package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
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

	for range ticketsPerSession {
		ada.ticket()
	}
	clock = clock.Add(20 * time.Second)
	status, _, headers := ada.call("POST", "/events/ticket", nil)
	if status != 429 || headers.Get("Retry-After") != "40" {
		t.Fatalf("one ticket too many: %d, Retry-After %q", status, headers.Get("Retry-After"))
	}
	clock = clock.Add(41 * time.Second)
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

func TestATicketOutlivesTheAccessToken(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			ada := f.signIn("ada", "correct horse battery")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			ticket := ada.ticket()
			if _, err := f.store.Exec(context.Background(), `UPDATE tokens SET expires_at = 0 WHERE kind = 'access'`); err != nil {
				t.Fatal(err)
			}
			if res := f.openEvents(ctx, ticket); res.StatusCode != 200 {
				t.Fatalf("a ticket after its access token expired: %d", res.StatusCode)
			}
			ticket = f.signIn("ada", "correct horse battery").ticket()
			if _, err := f.store.Exec(context.Background(), `UPDATE tokens SET session_ends = 1`); err != nil {
				t.Fatal(err)
			}
			if res := f.openEvents(ctx, ticket); res.StatusCode != 401 {
				t.Fatalf("a ticket after its sign-in ended: %d", res.StatusCode)
			}
		})
	}
}

func TestTheStreamEndsWithItsSignIn(t *testing.T) {
	f := start(t, "", nil)
	f.srv.pingEvery = 20 * time.Millisecond
	f.addUser("ada", "correct horse battery")
	ada := f.signIn("ada", "correct horse battery")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res := f.openEvents(ctx, ada.ticket())
	ada.expect(204, "POST", "/logout", nil)
	if _, err := io.ReadAll(res.Body); err != nil {
		t.Fatalf("the stream after signing out: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatal("the stream stayed open after signing out")
	}
}

func TestCORS(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.CORSOrigins = []string{"capacitor://localhost"} })
	f.addUser("ada", "correct horse battery")
	ada := f.signIn("ada", "correct horse battery")
	preflight := func(origin, path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("OPTIONS", f.server.URL+path, nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "authorization")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	res := preflight("capacitor://localhost", "/api/v1/events/ticket")
	if res.StatusCode != 204 || res.Header.Get("Access-Control-Allow-Origin") != "capacitor://localhost" ||
		!strings.Contains(res.Header.Get("Access-Control-Allow-Headers"), "Authorization") || res.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("preflight of an allowed origin: %d %v", res.StatusCode, res.Header)
	}
	if res := preflight("capacitor://localhost", "/token"); res.Header.Get("Access-Control-Allow-Origin") != "capacitor://localhost" {
		t.Fatalf("preflight of /token: %v", res.Header)
	}
	for _, other := range []struct{ origin, path string }{{"https://evil.example", "/api/v1/events/ticket"}, {"capacitor://localhost", "/login"}} {
		if res := preflight(other.origin, other.path); res.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("preflight of %s to %s: %v", other.origin, other.path, res.Header)
		}
	}
	_, _, headers := ada.call("GET", "/me", nil, "Origin", "capacitor://localhost")
	if headers.Get("Access-Control-Allow-Origin") != "capacitor://localhost" || !strings.Contains(headers.Get("Vary"), "Origin") || !strings.Contains(headers.Get("Access-Control-Expose-Headers"), "X-More") {
		t.Fatalf("an API answer to an allowed origin: %v", headers)
	}
}
