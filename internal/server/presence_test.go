package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// openStream opens the session's event stream and returns a function that reads its next event.
func (s *session) openStream() func() (string, string) {
	t := s.f.t
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", s.f.server.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+s.access)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	lines := bufio.NewReader(res.Body)
	if line, _ := lines.ReadString('\n'); line != ": connected\n" {
		t.Fatalf("stream start: %q", line)
	}
	return func() (string, string) {
		t.Helper()
		var kind, data string
		for {
			line, err := lines.ReadString('\n')
			if err != nil {
				t.Fatalf("the stream ended: %v", err)
			}
			switch {
			case strings.HasPrefix(line, "event: "):
				kind = strings.TrimSpace(strings.TrimPrefix(line, "event: "))
			case strings.HasPrefix(line, "data: "):
				data = strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			case line == "\n" && kind != "":
				return kind, data
			}
		}
	}
}

func TestPresence(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			for _, user := range []string{"ada", "bob", "eve"} {
				f.addUser(user, "password of "+user)
			}
			ada, bob, eve := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob"), f.signIn("eve", "password of eve")
			adaOther := f.signIn("ada", "password of ada")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"read","keys":[]}`))
			adaNext, adaOtherNext, bobNext, eveNext := ada.openStream(), adaOther.openStream(), bob.openStream(), eve.openStream()

			cursor := []byte("encrypted cursor\x00\xff")
			bob.expect(204, "POST", "/docs/"+deck+"/presence", cursor)
			for _, next := range []func() (string, string){adaNext, adaOtherNext} {
				kind, data := next()
				var got presenceMessage
				if err := json.Unmarshal([]byte(data), &got); kind != "presence" || err != nil {
					t.Fatalf("event %q: %q (%v)", kind, data, err)
				}
				if got.Doc != deck || got.From != "bob" || !bytes.Equal(got.Data, cursor) || !strings.Contains(data, base64.StdEncoding.EncodeToString(cursor)) {
					t.Fatalf("presence: %s", data)
				}
			}

			ada.expect(204, "POST", "/docs/"+deck+"/presence", []byte("ada is here"))
			if kind, data := bobNext(); kind != "presence" || !strings.Contains(data, `"from":"ada"`) {
				t.Fatalf("bob's event %q: %s", kind, data)
			}
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card two"))
			for _, next := range []func() (string, string){adaNext, adaOtherNext, bobNext} {
				if kind, data := next(); kind != "doc" || data != deck {
					t.Fatalf("after the update: %q %q", kind, data)
				}
			}
			eve.expect(404, "POST", "/docs/"+deck+"/presence", []byte("eve looks"))
			eve.expect(200, "POST", "/docs/user/updates", []byte("eve's progress"))
			if kind, data := eveNext(); kind != "doc" || data != "user" {
				t.Fatalf("eve's first event: %q %q", kind, data)
			}

			bob.expect(204, "POST", "/docs/"+deck+"/presence", bytes.Repeat([]byte("x"), 4<<10))
			bob.expect(413, "POST", "/docs/"+deck+"/presence", bytes.Repeat([]byte("x"), 4<<10+1))
			bob.expect(400, "POST", "/docs/"+deck+"/presence", nil)
		})
	}
}

func TestPresenceIsLimitedPerMemberAndDocument(t *testing.T) {
	f := start(t, "", nil)
	f.srv.presence = newLimiter(2, time.Minute)
	f.addUser("ada", "password of ada")
	f.addUser("bob", "password of bob")
	ada, bob := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob")
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
	ada.expect(200, "POST", "/docs/user/updates", []byte("progress"))
	bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
	ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"write","keys":[]}`))

	ada.expect(400, "POST", "/docs/"+deck+"/presence", nil)
	ada.expect(413, "POST", "/docs/"+deck+"/presence", bytes.Repeat([]byte("x"), 4<<10+1))
	for range 2 {
		ada.expect(204, "POST", "/docs/"+deck+"/presence", []byte("here"))
	}
	expectPresenceTooMany(t, ada, deck)
	ada.expect(204, "POST", "/docs/user/presence", []byte("here"))
	bob.expect(204, "POST", "/docs/"+deck+"/presence", []byte("here"))
}

func TestPresenceIsLimitedPerSender(t *testing.T) {
	f := start(t, "", nil)
	f.srv.presenceSenders = newLimiter(3, time.Minute)
	f.addUser("ada", "password of ada")
	f.addUser("bob", "password of bob")
	ada, bob := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob")
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
	ada.expect(200, "POST", "/docs/user/updates", []byte("progress"))

	ada.expect(404, "POST", "/docs/d-99999999-2222-4333-8444-555555555555/presence", []byte("here"))
	ada.expect(204, "POST", "/docs/"+deck+"/presence", []byte("here"))
	ada.expect(204, "POST", "/docs/user/presence", []byte("here"))
	expectPresenceTooMany(t, ada, "user")
	expectPresenceTooMany(t, ada, "d-99999999-2222-4333-8444-555555555555")
	bob.expect(404, "POST", "/docs/"+deck+"/presence", []byte("here"))
}

func expectPresenceTooMany(t *testing.T, s *session, doc string) {
	t.Helper()
	status, body, header := s.call("POST", "/docs/"+doc+"/presence", []byte("here"))
	if wait, err := strconv.Atoi(header.Get("Retry-After")); status != 429 || err != nil || wait < 1 || wait > 61 {
		t.Fatalf("over the limit: %d %q, Retry-After %q", status, body, header.Get("Retry-After"))
	}
}

func TestPresenceLeavesRoomForDocEvents(t *testing.T) {
	h := newHub()
	ch, stop := h.listen(1)
	defer stop()
	for range streamBuffer {
		h.relay([]int64{1}, event{kind: "presence", data: "{}"})
	}
	h.tell([]int64{1}, deck)
	if len(ch) != streamBuffer/2+1 {
		t.Fatalf("%d events wait", len(ch))
	}
	for range streamBuffer / 2 {
		if e := <-ch; e.kind != "presence" {
			t.Fatalf("event: %+v", e)
		}
	}
	if e := <-ch; e.kind != "doc" || e.data != deck {
		t.Fatalf("the doc event: %+v", e)
	}
}
