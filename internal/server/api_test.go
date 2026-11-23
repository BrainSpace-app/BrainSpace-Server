package server

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWhatMembersMayUpload(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			for _, user := range []string{"ada", "bob", "eve"} {
				f.addUser(user, "password of "+user)
			}
			ada, bob, eve := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob"), f.signIn("eve", "password of eve")
			share := func(role string) []byte {
				return []byte(`{"role":"` + role + `","keys":[{"id":"aaaaaaaaaaaaaaaa","wrapped":"` + base64.StdEncoding.EncodeToString([]byte("key")) + `"}]}`)
			}
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			eve.expect(204, "PUT", "/keys", []byte(`{"publicKey":"eve-public"}`))
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("two"))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", share("read"))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/eve", share("write"))

			// a reader is refused before the body counts, however large it is
			tooLarge := bytes.Repeat([]byte("x"), 1<<20+1)
			image := strings.Repeat("ab", 32)
			bob.expect(403, "POST", "/docs/"+deck+"/updates", tooLarge)
			bob.expect(403, "PUT", "/docs/"+deck+"/media/"+image, tooLarge)

			// a writer adds updates, but only the owner replaces them by a snapshot
			eve.expect(200, "POST", "/docs/"+deck+"/updates", []byte("three"))
			eve.expect(403, "PUT", "/docs/"+deck+"/snapshot?upto=3", []byte("nothing"))
			bob.expect(403, "PUT", "/docs/"+deck+"/snapshot?upto=3", []byte("nothing"))
			if got := ada.updates(deck, 0); len(got) != 3 {
				t.Fatalf("after the refused snapshots: %v", got)
			}
			ada.expect(204, "PUT", "/docs/"+deck+"/snapshot?upto=3", []byte("one+two+three"))

			// images go to disk as they arrive, and nothing is left behind of one that is refused
			eve.expect(413, "PUT", "/docs/"+deck+"/media/"+image, tooLarge)
			ada.expect(400, "PUT", "/docs/"+deck+"/media/"+image, nil)
			for range 3 {
				ada.expect(200, "POST", "/docs/user/updates", bytes.Repeat([]byte("x"), 1<<20))
			}
			ada.expect(507, "PUT", "/docs/"+deck+"/media/"+image, bytes.Repeat([]byte("y"), 1<<20))
			left, _ := filepath.Glob(filepath.Join(f.cfg.DataDir, "media", "*", "*"))
			if len(left) != 0 {
				t.Fatalf("files left: %v", left)
			}
			eve.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image bytes"))
			if got := string(bob.expect(200, "GET", "/docs/"+deck+"/media/"+image, nil)); got != "image bytes" {
				t.Fatalf("the image: %q", got)
			}
			if left, _ := filepath.Glob(filepath.Join(f.cfg.DataDir, "media", "*", "*")); len(left) != 1 {
				t.Fatalf("files: %v", left)
			}
		})
	}
}

func TestInfoTellsNoVersion(t *testing.T) {
	f := start(t, "", nil)
	Version = "1.2.3"
	defer func() { Version = "dev" }()
	info := string(mustGet(t, f.server.URL+"/api/v1/info"))
	if strings.Contains(info, "1.2.3") || strings.Contains(info, `"version"`) || !strings.Contains(info, `"api":1`) {
		t.Fatalf("info: %s", info)
	}
	if !strings.Contains(info, `"features":["share","events","snapshot-owner","oidc-pkce","logout-all","clients","events-ticket","presence","account","sessions","collab","login-hint","oidc-available","identities","roles"]`) {
		t.Fatalf("info lists other features: %s", info)
	}
}

func TestABodyThatComesTooSlowlyIsCut(t *testing.T) {
	f := start(t, "", nil)
	f.srv.bodyTimeout = time.Second
	f.addUser("ada", "password of ada")
	ada := f.signIn("ada", "password of ada")

	conn, err := net.Dial("tcp", strings.TrimPrefix(f.server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /api/v1/docs/%s/updates HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: 1000\r\n\r\nonly a part", deck, ada.access)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer to a body that stopped coming: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("a body that stopped coming: %d", res.StatusCode)
	}
	req, _ := http.NewRequest("GET", f.server.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+ada.access)
	stream, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	time.Sleep(2 * time.Second)
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("change"))
	events := bufio.NewReader(stream.Body)
	line, err := events.ReadString('\n')
	for err == nil && !strings.HasPrefix(line, "event: doc") {
		line, err = events.ReadString('\n')
	}
	if err != nil {
		t.Fatalf("the events stream after the body timeout: %v", err)
	}
}

func TestTheBodyTimeFollowsTheUploadLimit(t *testing.T) {
	if got := bodyTimeoutFor(64 << 20); got != 10*time.Minute {
		t.Fatalf("for the default limit: %v", got)
	}
	if got := bodyTimeoutFor(512 << 20); got != 80*time.Minute {
		t.Fatalf("for 512 MB: %v", got)
	}
}

func TestParallelUploadsDoNotOvershootTheQuota(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			for range 3 {
				ada.expect(200, "POST", "/docs/"+deck+"/updates", bytes.Repeat([]byte("x"), 1<<20))
			}
			ada.expect(200, "POST", "/docs/"+deck+"/updates", bytes.Repeat([]byte("x"), 1<<19))
			// 3.5 of 4 MiB are used: of eight uploads of 0.4 MiB at once, one fits
			var wg sync.WaitGroup
			statuses := make(chan int, 8)
			for i := range 8 {
				wg.Go(func() {
					path := "/docs/" + deck + "/updates"
					if i%2 == 1 {
						path = fmt.Sprintf("/docs/%s/media/%064x", deck, i)
					}
					method := map[bool]string{true: "PUT", false: "POST"}[i%2 == 1]
					status, _, _ := ada.call(method, path, bytes.Repeat([]byte("y"), 400<<10))
					statuses <- status
				})
			}
			wg.Wait()
			close(statuses)
			stored := 0
			for status := range statuses {
				switch status {
				case 200, 204:
					stored++
				case 507:
				default:
					t.Errorf("an upload: %d", status)
				}
			}
			if stored != 1 {
				t.Fatalf("%d of the uploads were stored", stored)
			}
		})
	}
}

func TestParallelUploadsOfOneImageKeepIt(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			for range 3 {
				ada.expect(200, "POST", "/docs/"+deck+"/updates", bytes.Repeat([]byte("x"), 1<<20))
			}
			ada.expect(200, "POST", "/docs/"+deck+"/updates", bytes.Repeat([]byte("x"), 3<<18))
			image := fmt.Sprintf("/docs/%s/media/%064x", deck, 1)
			var wg sync.WaitGroup
			statuses := make(chan int, 8)
			for range 8 {
				wg.Go(func() {
					status, _, _ := ada.call("PUT", image, bytes.Repeat([]byte("y"), 200<<10))
					statuses <- status
				})
			}
			wg.Wait()
			close(statuses)
			for status := range statuses {
				if status != 204 {
					t.Errorf("an upload of the image: %d", status)
				}
			}
			ada.expect(200, "GET", image, nil)
		})
	}
}
