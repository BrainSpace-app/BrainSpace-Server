package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
)

const otherRedirect = "http://127.0.0.1:1/callback/other"

func withOtherClient(c *config.Config) {
	c.Clients = []config.Client{{ID: "myapp", RedirectURIs: []string{otherRedirect, "https://app.example.org/callback"}}}
}

// codeFor signs in as a client with a redirect address; it returns the code the window was sent back with.
func (f *fixture) codeFor(client, redirect, name, password, verifier string) string {
	f.t.Helper()
	sum := sha256.Sum256([]byte(verifier))
	window := browser()
	status, page := get(f.t, window, f.server.URL+"/authorize?"+url.Values{"client_id": {client}, "response_type": {"code"}, "redirect_uri": {redirect},
		"state": {"xyz"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}.Encode())
	if status != 200 {
		f.t.Fatalf("authorize for %s: %d", client, status)
	}
	_, _, res := post(f.t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {name}, "password": {password}})
	location, err := res.Location()
	if err != nil || !strings.HasPrefix(location.String(), redirect+"?") {
		f.t.Fatalf("not sent back to %s: %v", redirect, location)
	}
	return location.Query().Get("code")
}

func TestRegisteredClients(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, withOtherClient)
			f.addUser("ada", "correct horse battery")
			authorize := func(client, redirect string) int {
				status, _ := get(t, browser(), f.server.URL+"/authorize?"+url.Values{"client_id": {client}, "response_type": {"code"}, "redirect_uri": {redirect},
					"state": {"xyz"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"}}.Encode())
				return status
			}
			for _, refused := range [][2]string{{"myapp", "https://app.example.org/other"}, {"myapp", "http://127.0.0.1:5555/callback"}, {"nobody", otherRedirect},
				{"brainspace", "https://app.example.org/callback"}} {
				if status := authorize(refused[0], refused[1]); status != 400 {
					t.Errorf("client %s with %s: %d", refused[0], refused[1], status)
				}
			}
			if status := authorize("myapp", "https://app.example.org/callback"); status != 200 {
				t.Fatalf("the other client: %d", status)
			}

			code := f.codeFor("myapp", otherRedirect, "ada", "correct horse battery", "verifier-for-the-other-client-0123456789")
			form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {"verifier-for-the-other-client-0123456789"}, "redirect_uri": {otherRedirect}}
			form.Set("client_id", "brainspace")
			if _, status := f.tokens(form); status != 400 {
				t.Fatalf("another client exchanging the other client's code: %d", status)
			}
			code = f.codeFor("myapp", otherRedirect, "ada", "correct horse battery", "verifier-for-the-other-client-0123456789")
			form.Set("code", code)
			form.Set("client_id", "myapp")
			tokens, status := f.tokens(form)
			if status != 200 {
				t.Fatalf("the other client's exchange: %d", status)
			}
			if _, status := f.tokens(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {"brainspace"}}); status != 400 {
				t.Fatalf("another client using the other client's refresh token: %d", status)
			}
			if _, status := f.tokens(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {"myapp"}}); status != 200 {
				t.Fatalf("the other client's refresh after another client tried it: %d", status)
			}
			if _, status := f.tokens(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {"nobody"}}); status != 400 {
				t.Fatalf("an unknown client: %d", status)
			}
		})
	}
}

func TestPagesMaySendTheWindowToRegisteredClients(t *testing.T) {
	f := start(t, "", withOtherClient)
	res, err := http.Get(f.server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	csp := res.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' http://127.0.0.1:* http://localhost:* brainspace: http://127.0.0.1:1 https://app.example.org;") {
		t.Fatalf("CSP: %s", csp)
	}
}

func TestAWebClientElsewhereMayCallTheServer(t *testing.T) {
	f := start(t, "", withOtherClient)
	preflight, _ := http.NewRequest("OPTIONS", f.server.URL+"/token", nil)
	preflight.Header.Set("Origin", "https://app.example.org")
	preflight.Header.Set("Access-Control-Request-Method", "POST")
	res, err := http.DefaultClient.Do(preflight)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 || res.Header.Get("Access-Control-Allow-Origin") != "https://app.example.org" || !strings.Contains(res.Header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("preflight: %d %v", res.StatusCode, res.Header)
	}
	for origin, allowed := range map[string]bool{"https://app.example.org": true, "https://evil.example": false} {
		req, _ := http.NewRequest("GET", f.server.URL+"/api/v1/info", nil)
		req.Header.Set("Origin", origin)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if got := res.Header.Get("Access-Control-Allow-Origin") == origin; got != allowed || res.Header.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("CORS for %s: %v", origin, res.Header)
		}
	}
	req, _ := http.NewRequest("GET", f.server.URL+"/login", nil)
	req.Header.Set("Origin", "https://app.example.org")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS on the sign-in pages")
	}
}

func TestClientOriginsAreWrittenAsBrowsersSendThem(t *testing.T) {
	got := clientOrigins([]config.Client{{ID: "myapp", RedirectURIs: []string{"https://App.Example.org:443/cb", "HTTP://localhost:80/cb", "http://127.0.0.1:5173/cb"}}})
	if strings.Join(got, " ") != "https://app.example.org http://localhost http://127.0.0.1:5173" {
		t.Fatal(got)
	}
}

func TestARemovedClientIsSignedOut(t *testing.T) {
	f := start(t, "", withOtherClient)
	f.addUser("ada", "correct horse battery")
	app := f.signIn("ada", "correct horse battery")
	code := f.codeFor("myapp", otherRedirect, "ada", "correct horse battery", "verifier-for-the-other-client-0123456789")
	tokens, _ := f.tokens(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {"verifier-for-the-other-client-0123456789"},
		"redirect_uri": {otherRedirect}, "client_id": {"myapp"}})
	other := &session{f: f, access: tokens.AccessToken}
	other.expect(200, "GET", "/me", nil)

	f.cfg.Clients = nil
	if _, err := New(context.Background(), f.cfg, f.store, f.srv.log); err != nil {
		t.Fatal(err)
	}
	other.expect(401, "GET", "/me", nil)
	app.expect(200, "GET", "/me", nil)
}
