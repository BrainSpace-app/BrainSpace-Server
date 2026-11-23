package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func (s *session) ticket() string {
	s.f.t.Helper()
	var got struct {
		Ticket    string `json:"ticket"`
		ExpiresIn int    `json:"expiresIn"`
	}
	if err := json.Unmarshal(s.expect(200, "POST", "/events/ticket", nil), &got); err != nil || got.Ticket == "" || got.ExpiresIn != 60 {
		s.f.t.Fatalf("ticket: %+v %v", got, err)
	}
	return got.Ticket
}

// openEvents opens the stream with a ticket and no Authorization header, as EventSource does.
func (f *fixture) openEvents(ctx context.Context, ticket string) *http.Response {
	f.t.Helper()
	req, _ := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/api/v1/events?ticket="+ticket, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { res.Body.Close() })
	return res
}

func TestEventsWithATicket(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	f.addUser("bob", "battery staple horse")
	ada, bob := f.signIn("ada", "correct horse battery"), f.signIn("bob", "battery staple horse")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ticket := ada.ticket()
	res := f.openEvents(ctx, ticket)
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream with a ticket: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	buffer := make([]byte, 256)
	if n, _ := res.Body.Read(buffer); !strings.Contains(string(buffer[:n]), "connected") {
		t.Fatalf("stream start: %q", buffer[:n])
	}
	// the stream is ada's: bob's own deck does not show, ada's does
	bob.expect(200, "POST", "/docs/"+deck+"/updates", []byte("bob's"))
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("ada's"))
	if n, _ := res.Body.Read(buffer); string(buffer[:n]) != "event: doc\ndata: "+deck+"\n\n" {
		t.Fatalf("event: %q", buffer[:n])
	}

	if again := f.openEvents(ctx, ticket); again.StatusCode != 401 {
		t.Fatalf("a ticket used twice: %d", again.StatusCode)
	}
	if wrong := f.openEvents(ctx, "not-a-ticket"); wrong.StatusCode != 401 {
		t.Fatalf("a made-up ticket: %d", wrong.StatusCode)
	}
	status, _, _ := (&session{f: f, access: "nonsense"}).call("POST", "/events/ticket", nil)
	if status != 401 {
		t.Fatalf("a ticket without signing in: %d", status)
	}
}

func TestTicketsExpire(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	ada := f.signIn("ada", "correct horse battery")
	clock := time.Now()
	f.srv.tickets.now = func() time.Time { return clock }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ticket := ada.ticket()
	clock = clock.Add(61 * time.Second)
	if res := f.openEvents(ctx, ticket); res.StatusCode != 401 {
		t.Fatalf("an expired ticket: %d", res.StatusCode)
	}

	// a sign-in has a few open at a time; expired ones make room
	for range ticketsPerSession {
		ada.ticket()
	}
	ada.expect(429, "POST", "/events/ticket", nil)
	clock = clock.Add(61 * time.Second)
	ada.ticket()
}

func TestATicketEndsWithItsSignIn(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	ada := f.signIn("ada", "correct horse battery")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ticket := ada.ticket()
	ada.expect(204, "POST", "/logout", nil)
	if res := f.openEvents(ctx, ticket); res.StatusCode != 401 {
		t.Fatalf("a ticket after signing out: %d", res.StatusCode)
	}

	f.addUser("bob", "battery staple horse")
	bob := f.signIn("bob", "battery staple horse")
	ticket = bob.ticket()
	user, err := f.store.UserByName(context.Background(), "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetDisabled(context.Background(), user.ID, true); err != nil {
		t.Fatal(err)
	}
	if res := f.openEvents(ctx, ticket); res.StatusCode != 401 {
		t.Fatalf("a ticket of a blocked account: %d", res.StatusCode)
	}
}
