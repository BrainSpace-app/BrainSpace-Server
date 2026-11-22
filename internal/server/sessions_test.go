package server

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

type sessionEntry struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  *time.Time `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	EndsAt     time.Time  `json:"endsAt"`
	Current    bool       `json:"current"`
}

func (s *session) sessions() []sessionEntry {
	s.f.t.Helper()
	var out []sessionEntry
	if err := json.Unmarshal(s.expect(200, "GET", "/sessions", nil), &out); err != nil {
		s.f.t.Fatal(err)
	}
	return out
}

// signInOn signs in with a password as the app on the named device does.
func (f *fixture) signInOn(device, name, password string) *session {
	f.t.Helper()
	window, page, verifier := f.authorize()
	_, _, res := post(f.t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {name}, "password": {password}})
	return f.exchangeWith(res, verifier, url.Values{"device_name": {device}})
}

func TestSessionsPerDevice(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			laptop := f.signInOn("Laptop", "ada", "correct horse battery")
			phone := f.signInOn("Phone", "ada", "correct horse battery")
			bob := f.signInOn("Bob's", "bob", "bob's password here")

			got := laptop.sessions()
			if len(got) != 2 {
				t.Fatalf("ada's sessions: %+v", got)
			}
			byName := map[string]sessionEntry{}
			for _, x := range got {
				byName[x.Name] = x
			}
			if !byName["Laptop"].Current || byName["Phone"].Current || byName["Phone"].CreatedAt == nil || byName["Phone"].EndsAt.Before(time.Now()) {
				t.Fatalf("ada's sessions: %+v", got)
			}

			bob.expect(404, "DELETE", "/sessions/"+byName["Phone"].ID, nil)
			phone.expect(200, "GET", "/me", nil)
			laptop.expect(204, "DELETE", "/sessions/"+byName["Phone"].ID, nil)
			phone.expect(401, "GET", "/me", nil)
			if _, status := f.refresh(phone.refresh); status != 400 {
				t.Fatalf("refreshing an ended session: %d", status)
			}
			if got := laptop.sessions(); len(got) != 1 || got[0].Name != "Laptop" {
				t.Fatalf("after ending the phone's session: %+v", got)
			}
			laptop.expect(404, "DELETE", "/sessions/"+byName["Phone"].ID, nil)

			fresh, _ := f.tokens(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {laptop.refresh}, "device_name": {"Work laptop"}})
			laptop = &session{f: f, access: fresh.AccessToken, refresh: fresh.RefreshToken}
			if got := laptop.sessions(); got[0].Name != "Work laptop" || !got[0].Current {
				t.Fatalf("after renaming: %+v", got)
			}
		})
	}
}

func TestASessionFromBeforeNamesIsListed(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	ada := f.signInOn("Laptop", "ada", "correct horse battery")
	user, _ := f.store.UserByName(context.Background(), "ada")
	if _, err := f.store.Exec(context.Background(), `INSERT INTO tokens (hash, user_id, kind, session, session_ends, expires_at) VALUES ('old-hash', ?, 'refresh', 'old-session', ?, ?)`,
		user.ID, time.Now().Add(time.Hour).UnixMilli(), time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	got := ada.sessions()
	if len(got) != 2 {
		t.Fatalf("sessions: %+v", got)
	}
	for _, x := range got {
		if x.Name == "" && (x.CreatedAt != nil || x.LastUsedAt != nil) {
			t.Fatalf("the old session: %+v", x)
		}
	}
}

func TestDeviceNames(t *testing.T) {
	for given, want := range map[string]string{"  Laptop  ": "Laptop", "a\x00b": "", "\xff": "", strings.Repeat("ä", 70): strings.Repeat("ä", 64)} {
		if got := deviceName(given); got != want {
			t.Errorf("deviceName(%q) = %q", given, got)
		}
	}
}
