package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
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
	if !strings.Contains(info, `"registration":false,"registrationMode":"closed"`) {
		t.Fatalf("info has no registration mode: %s", info)
	}
	if !strings.Contains(info, `"features":["share","events","snapshot-owner","oidc-pkce","logout-all","clients","events-ticket","presence","account","sessions","collab","write-limits","login-hint","oidc-available","identities","roles","transfer-ownership","backchannel-logout","account-data","registration-mode","display-name","deletion-delay","invitation-name","media-delete"]`) {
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

func TestSnapshotsReplaceOnlyWhatTheAppRead(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			for _, update := range []string{"one", "two", "three"} {
				ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte(update))
			}
			snapshot := "/docs/" + deck + "/snapshot?upto=3"

			ada.expect(409, "PUT", snapshot, []byte("one+two"), "X-Seq", "2")
			ada.expect(409, "PUT", snapshot, bytes.Repeat([]byte("x"), 1<<20+1), "X-Seq", "2")
			if got := ada.updates(deck, 0); len(got) != 3 || got[3] != "three" {
				t.Fatalf("after the refused snapshot: %v", got)
			}
			for _, invalid := range []string{"none", "0", "-1", "4"} {
				ada.expect(400, "PUT", snapshot, []byte("x"), "X-Seq", invalid)
			}

			ada.expect(204, "PUT", "/docs/"+deck+"/snapshot?upto=2", []byte("one+two"), "X-Seq", "3")
			if got := ada.updates(deck, 0); len(got) != 2 || got[2] != "one+two" || got[3] != "three" {
				t.Fatalf("after the snapshot: %v", got)
			}

			// an app from before X-Seq is not checked
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("four"))
			ada.expect(204, "PUT", "/docs/"+deck+"/snapshot?upto=4", []byte("one+two+three+four"))
			if got := ada.updates(deck, 0); len(got) != 1 || got[4] != "one+two+three+four" {
				t.Fatalf("after the old app's snapshot: %v", got)
			}
		})
	}
}

// sharedDeck makes ada's deck, shared with eve for writing; it returns ada and eve.
func sharedDeck(f *fixture) (*session, *session) {
	f.addUser("ada", "password of ada")
	f.addUser("eve", "password of eve")
	ada, eve := f.signIn("ada", "password of ada"), f.signIn("eve", "password of eve")
	eve.expect(204, "PUT", "/keys", []byte(`{"publicKey":"eve-public"}`))
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
	ada.expect(204, "PUT", "/docs/"+deck+"/members/eve", []byte(`{"role":"write","keys":[{"id":"aaaaaaaaaaaaaaaa","wrapped":"a2V5"}]}`))
	return ada, eve
}

func expectTooMany(t *testing.T, s *session, method, path string, body []byte) {
	t.Helper()
	status, data, header := s.call(method, path, body)
	if wait, err := strconv.Atoi(header.Get("Retry-After")); status != 429 || err != nil || wait < 1 {
		t.Fatalf("%s %s: %d, Retry-After %q: %s", method, path, status, header.Get("Retry-After"), data)
	}
}

func TestMembersWriteOnlySoOften(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, func(c *config.Config) { c.MemberWritesPerMinute = 3 })
			ada, eve := sharedDeck(f)
			image := strings.Repeat("ab", 32)
			eve.expect(200, "POST", "/docs/"+deck+"/updates", []byte("two"))
			eve.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image"))
			// what stores nothing does not count
			for range 3 {
				eve.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image"))
				eve.expect(413, "POST", "/docs/"+deck+"/updates", bytes.Repeat([]byte("x"), 1<<20+1))
			}
			eve.expect(200, "POST", "/docs/"+deck+"/updates", []byte("three"))
			expectTooMany(t, eve, "POST", "/docs/"+deck+"/updates", []byte("four"))
			expectTooMany(t, eve, "PUT", "/docs/"+deck+"/media/"+strings.Repeat("cd", 32), []byte("image"))

			// neither the owner nor eve's own documents are slowed down by it
			for range 5 {
				ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("ada's"))
				eve.expect(200, "POST", "/docs/user/updates", []byte("eve's"))
			}
			if got := ada.updates(deck, 0); len(got) != 8 {
				t.Fatalf("updates: %v", got)
			}
		})
	}
}

func TestMembersUploadOnlySoMuch(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, func(c *config.Config) { c.MemberBytesPerDay = 2 << 20 })
			ada, eve := sharedDeck(f)
			megabyte := bytes.Repeat([]byte("x"), 1<<20)

			// what is refused does not count
			eve.expect(413, "POST", "/docs/"+deck+"/updates", append(megabyte, 'x'))
			eve.expect(200, "POST", "/docs/"+deck+"/updates", megabyte[:1<<19])
			eve.expect(204, "PUT", "/docs/"+deck+"/media/"+strings.Repeat("ab", 32), megabyte)
			expectTooMany(t, eve, "POST", "/docs/"+deck+"/updates", megabyte[:1<<19+4096])
			expectTooMany(t, eve, "PUT", "/docs/"+deck+"/media/"+strings.Repeat("cd", 32), megabyte[:1<<19+4096])
			eve.expect(200, "POST", "/docs/"+deck+"/updates", megabyte[:1<<19])
			expectTooMany(t, eve, "POST", "/docs/"+deck+"/updates", megabyte[:4096])

			ada.expect(200, "POST", "/docs/"+deck+"/updates", megabyte)
			if left, _ := filepath.Glob(filepath.Join(f.cfg.DataDir, "media", "*", "*")); len(left) != 1 {
				t.Fatalf("files: %v", left)
			}
		})
	}
}

func TestOwnersDeleteAnUpdate(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ada, eve := sharedDeck(f)
			eve.expect(200, "POST", "/docs/"+deck+"/updates", []byte("eve's large update"))
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("three"))
			used := func() string {
				var me struct{ UsedBytes int64 }
				_ = json.Unmarshal(ada.expect(200, "GET", "/me", nil), &me)
				return strconv.FormatInt(me.UsedBytes, 10)
			}
			if got := used(); got != "26" {
				t.Fatalf("used before: %s", got)
			}

			eve.expect(403, "DELETE", "/docs/"+deck+"/updates/2", nil)
			ada.expect(404, "DELETE", "/docs/"+deck+"/updates/9", nil)
			ada.expect(400, "DELETE", "/docs/"+deck+"/updates/two", nil)
			ada.expect(204, "DELETE", "/docs/"+deck+"/updates/2", nil)
			ada.expect(404, "DELETE", "/docs/"+deck+"/updates/2", nil)
			if got := eve.updates(deck, 0); len(got) != 2 || got[1] != "one" || got[3] != "three" {
				t.Fatalf("updates after the delete: %v", got)
			}
			if got := used(); got != "8" {
				t.Fatalf("used after: %s", got)
			}

			ada.expect(204, "DELETE", "/docs/"+deck+"/updates/3", nil)
			if status, data, header := eve.call("GET", "/docs/"+deck+"/updates?after=1", nil); status != 200 || len(data) != 0 || header.Get("X-More") != "" {
				t.Fatalf("after deleting the last update: %d %q X-More %q", status, data, header.Get("X-More"))
			}
		})
	}
}

func TestASnapshotIsNotDeletedAsOneUpdate(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			for _, update := range []string{"one", "two", "three"} {
				ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte(update))
			}
			ada.expect(204, "PUT", "/docs/"+deck+"/snapshot?upto=2", []byte("one+two"))

			status, data, _ := ada.call("DELETE", "/docs/"+deck+"/updates/2", nil)
			if status != 409 || !strings.Contains(string(data), `"error":"this is a snapshot`) {
				t.Fatalf("deleting the snapshot: %d %s", status, data)
			}
			ada.expect(204, "DELETE", "/docs/"+deck+"/updates/3", nil)
			if got := ada.updates(deck, 0); len(got) != 1 || got[2] != "one+two" {
				t.Fatalf("updates: %v", got)
			}
		})
	}
}

func TestDeletesDuringASnapshotKeepTheUsage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			for i := range 20 {
				ada.expect(200, "POST", "/docs/"+deck+"/updates", bytes.Repeat([]byte("x"), 1000+i))
			}
			var wg sync.WaitGroup
			for seq := 1; seq <= 19; seq++ {
				wg.Go(func() { ada.call("DELETE", fmt.Sprintf("/docs/%s/updates/%d", deck, seq), nil) })
			}
			wg.Go(func() { ada.call("PUT", "/docs/"+deck+"/snapshot?upto=19", []byte("snapshot")) })
			wg.Wait()
			stored := 0
			for _, update := range ada.updates(deck, 0) {
				stored += len(update)
			}
			var me struct{ UsedBytes int }
			_ = json.Unmarshal(ada.expect(200, "GET", "/me", nil), &me)
			if me.UsedBytes != stored {
				t.Fatalf("usage %d, the updates hold %d", me.UsedBytes, stored)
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

func TestARefusedLargeUploadIsReadToTheEnd(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.MaxUploadBytes = 64 << 20 })
	f.addUser("ada", "password of ada")
	ada := f.signIn("ada", "password of ada")
	for _, update := range []string{"one", "two"} {
		ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte(update))
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(f.server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	body := bytes.Repeat([]byte("x"), 32<<20)
	fmt.Fprintf(conn, "PUT /api/v1/docs/%s/snapshot?upto=2 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nX-Seq: 1\r\nContent-Length: %d\r\n\r\n", deck, ada.access, len(body))
	for chunk := range slices.Chunk(body, 64<<10) {
		if _, err := conn.Write(chunk); err != nil {
			t.Fatalf("the server stopped reading: %v", err)
		}
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || res.StatusCode != 409 {
		t.Fatalf("answer: %v %v", res, err)
	}
}

func TestASnapshotCountsAgainstTheQuota(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("two"))
			for range 3 {
				ada.expect(200, "POST", "/docs/user/updates", bytes.Repeat([]byte("x"), 1<<20))
			}
			ada.expect(200, "POST", "/docs/user/updates", bytes.Repeat([]byte("x"), 1<<20-16))
			usage := func() int {
				var me struct{ UsedBytes int }
				_ = json.Unmarshal(ada.expect(200, "GET", "/me", nil), &me)
				return me.UsedBytes
			}
			before := usage()

			// 10 bytes are left: a snapshot may grow by them, not by more
			ada.expect(507, "PUT", "/docs/"+deck+"/snapshot?upto=2", bytes.Repeat([]byte("s"), 1<<20))
			ada.expect(507, "PUT", "/docs/"+deck+"/snapshot?upto=2", []byte("one+two+three+four"))
			doc, err := f.store.Doc(context.Background(), f.userID("ada"), deck)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.store.Snapshot(context.Background(), doc, 2, bytes.Repeat([]byte("s"), 1<<20), f.cfg.QuotaBytes); !errors.Is(err, store.ErrQuota) {
				t.Fatalf("a snapshot over the quota in the store: %v", err)
			}
			if got := ada.updates(deck, 0); len(got) != 2 || usage() != before {
				t.Fatalf("after the refused snapshots: %v, usage %d of %d", got, usage(), before)
			}
			ada.expect(204, "PUT", "/docs/"+deck+"/snapshot?upto=2", []byte("one+two+four"))

			// over the quota, a snapshot that holds less still gives room back
			small := int64(1 << 20)
			if err := f.store.SetQuota(context.Background(), f.userID("ada"), &small); err != nil {
				t.Fatal(err)
			}
			ada.expect(204, "PUT", "/docs/"+deck+"/snapshot?upto=2", []byte("1+2"))
			if got := ada.updates(deck, 0); len(got) != 1 || got[2] != "1+2" || usage() != before-3 {
				t.Fatalf("after the smaller snapshot: %v, usage %d", got, usage())
			}
		})
	}
}

// Uploads without a length are not refused early, so they reach the store while the quota changes under them.
func TestAFailedUploadKeepsTheImageAParallelOneStored(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
			adaID := f.userID("ada")
			full, unlimited := int64(1), int64(0)
			upload := func(path string) {
				req, _ := http.NewRequest("PUT", f.server.URL+"/api/v1"+path, io.NopCloser(strings.NewReader("image bytes")))
				req.Header.Set("Authorization", "Bearer "+ada.access)
				if res, err := http.DefaultClient.Do(req); err == nil {
					res.Body.Close()
				}
			}
			for round := range 40 {
				image := fmt.Sprintf("/docs/%s/media/%064x", deck, round)
				done := make(chan struct{})
				var toggling sync.WaitGroup
				toggling.Go(func() {
					for i := 0; ; i++ {
						select {
						case <-done:
							return
						default:
						}
						quota := map[bool]*int64{true: &full, false: &unlimited}[i%2 == 0]
						_ = f.store.SetQuota(context.Background(), adaID, quota)
					}
				})
				var uploads sync.WaitGroup
				for range 6 {
					uploads.Go(func() { upload(image) })
				}
				uploads.Wait()
				close(done)
				toggling.Wait()
				query, _ := json.Marshal([]string{fmt.Sprintf("%064x", round)})
				listed := strings.TrimSpace(string(ada.expect(200, "POST", "/docs/"+deck+"/media/query", query))) != "[]"
				if status, _, _ := ada.call("GET", image, nil); listed && status != 200 {
					t.Fatalf("round %d: the image is listed, but reading it gives %d", round, status)
				}
			}
		})
	}
}

func TestASecondUploadKeepsTheStoredImage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			id := fmt.Sprintf("%064x", 1)
			ada.expect(204, "PUT", "/docs/"+deck+"/media/"+id, []byte("first bytes"))
			doc, err := f.store.Doc(t.Context(), f.userID("ada"), deck)
			if err != nil {
				t.Fatal(err)
			}
			later := filepath.Join(t.TempDir(), "later")
			if err := os.WriteFile(later, []byte("other bytes, longer"), 0o600); err != nil {
				t.Fatal(err)
			}
			// as an upload that passed the first check before the first one was noted
			if added, err := f.srv.place(t.Context(), doc, id, later, 19); err != nil || added {
				t.Fatalf("placing it again: %v %v", added, err)
			}
			if got := ada.expect(200, "GET", "/docs/"+deck+"/media/"+id, nil); string(got) != "first bytes" {
				t.Fatalf("the image: %q", got)
			}
		})
	}
}

func TestAFailedUploadKeepsTheImageFolder(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
			full := int64(1)
			if err := f.store.SetQuota(t.Context(), f.userID("ada"), &full); err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest("PUT", f.server.URL+"/api/v1/docs/"+deck+"/media/"+fmt.Sprintf("%064x", 1), io.NopCloser(strings.NewReader("image bytes")))
			req.Header.Set("Authorization", "Bearer "+ada.access)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusInsufficientStorage {
				t.Fatalf("an upload over the quota: %d", res.StatusCode)
			}
			doc, _ := f.store.Doc(t.Context(), f.userID("ada"), deck)
			if _, err := os.Stat(mediaDir(f.srv.cfg.DataDir, doc.PK)); err != nil {
				t.Fatalf("the folder another upload may write into: %v", err)
			}
		})
	}
}

func TestOwnersDeleteAnImage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			for _, user := range []string{"ada", "bob", "eve"} {
				f.addUser(user, "password of "+user)
			}
			ada, bob, eve := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob"), f.signIn("eve", "password of eve")
			share := func(role string) []byte {
				return []byte(`{"role":"` + role + `","keys":[{"id":"aaaaaaaaaaaaaaaa","wrapped":"a2V5"}]}`)
			}
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			eve.expect(204, "PUT", "/keys", []byte(`{"publicKey":"eve-public"}`))
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", share("read"))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/eve", share("write"))
			image := strings.Repeat("ab", 32)
			eve.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image bytes"))
			used := func() int64 {
				var me struct{ UsedBytes int64 }
				_ = json.Unmarshal(ada.expect(200, "GET", "/me", nil), &me)
				return me.UsedBytes
			}
			if got := used(); got != 14 {
				t.Fatalf("used with the image: %d", got)
			}
			if left, _ := filepath.Glob(filepath.Join(f.cfg.DataDir, "media", "*", image)); len(left) != 1 {
				t.Fatalf("files: %v", left)
			}

			// members, reading or writing, may not delete; an unknown document or a malformed id is answered as elsewhere
			bob.expect(403, "DELETE", "/docs/"+deck+"/media/"+image, nil)
			eve.expect(403, "DELETE", "/docs/"+deck+"/media/"+image, nil)
			ada.expect(400, "DELETE", "/docs/"+deck+"/media/not-an-id", nil)
			ada.expect(404, "DELETE", "/docs/d-99999999-8888-4777-8666-555555555555/media/"+image, nil)
			// deleting one that is not there answers 204, so a retry after a crash is safe
			ada.expect(204, "DELETE", "/docs/"+deck+"/media/"+strings.Repeat("cd", 32), nil)

			ada.expect(204, "DELETE", "/docs/"+deck+"/media/"+image, nil)
			ada.expect(204, "DELETE", "/docs/"+deck+"/media/"+image, nil)
			bob.expect(404, "GET", "/docs/"+deck+"/media/"+image, nil)
			if got := strings.TrimSpace(string(ada.expect(200, "POST", "/docs/"+deck+"/media/query", []byte(`["`+image+`"]`)))); got != "[]" {
				t.Fatalf("the query after the delete: %s", got)
			}
			if left, _ := filepath.Glob(filepath.Join(f.cfg.DataDir, "media", "*", "*")); len(left) != 0 {
				t.Fatalf("files left: %v", left)
			}
			if got := used(); got != 3 {
				t.Fatalf("used after the delete: %d", got)
			}
		})
	}
}
