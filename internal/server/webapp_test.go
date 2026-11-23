package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
)

// webAppFiles is a small built web app to serve at /app/.
func webAppFiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"index.html":           "<!doctype html><html><body>brainspace web app</body></html>",
		"app.js":               "console.log('app')",
		"sw.js":                "self.addEventListener('install', () => {})",
		"manifest.webmanifest": `{"name":"BrainSpace","start_url":"/app/","display":"standalone"}`,
		"assets/logo.svg":      "<svg xmlns='http://www.w3.org/2000/svg'/>",
	}
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// startWebApp starts a server that serves the web app at /app/.
func startWebApp(t *testing.T, database string) *fixture {
	t.Helper()
	dir := webAppFiles(t)
	return start(t, database, func(c *config.Config) { c.WebAppDir = dir })
}

// webCallback is the web app's only redirect address in the fixture.
func (f *fixture) webCallback() string { return f.cfg.PublicURL + webCallbackPath }

func TestTheWebAppIsServedWithItsCSPAndCaching(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := startWebApp(t, database)
			getFile := func(path string, accept string) (int, http.Header, string) {
				t.Helper()
				req, _ := http.NewRequest("GET", f.server.URL+path, nil)
				if accept != "" {
					req.Header.Set("Accept", accept)
				}
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				return res.StatusCode, res.Header, string(body)
			}

			status, header, body := getFile("/app/", "text/html")
			if status != 200 || body != "<!doctype html><html><body>brainspace web app</body></html>" {
				t.Fatalf("index: %d %q", status, body)
			}
			if ct := header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
				t.Fatalf("index type: %s", ct)
			}
			csp := header.Get("Content-Security-Policy")
			for _, want := range []string{"default-src 'none'", "script-src 'self' 'wasm-unsafe-eval'", "connect-src 'self'", "worker-src 'self'",
				"form-action " + f.webCallback()} {
				if !strings.Contains(csp, want) {
					t.Fatalf("CSP lacks %q: %s", want, csp)
				}
			}
			if strings.Contains(csp, "unsafe-inline") {
				t.Fatalf("CSP allows inline script: %s", csp)
			}
			if cc := header.Get("Cache-Control"); cc != "no-cache" {
				t.Fatalf("index cache: %s", cc)
			}

			for _, file := range [][3]string{
				{"/app/app.js", "text/javascript; charset=utf-8", "public, max-age=300"},
				{"/app/sw.js", "text/javascript; charset=utf-8", "no-cache"},
				{"/app/manifest.webmanifest", "application/manifest+json", "no-cache"},
				{"/app/assets/logo.svg", "image/svg+xml", "public, max-age=300"},
			} {
				path, wantType, wantCache := file[0], file[1], file[2]
				status, header, body := getFile(path, "")
				if status != 200 || header.Get("Content-Type") != wantType || header.Get("Cache-Control") != wantCache ||
					header.Get("Content-Security-Policy") != csp || body == "" {
					t.Fatalf("%s: %d %v %q", path, status, header, body)
				}
			}

			// a client-side route gets the index, a file that is not there does not
			if status, _, body := getFile("/app/decks/now", "text/html,application/xhtml+xml"); status != 200 || !strings.Contains(body, "brainspace web app") {
				t.Fatalf("a client-side route: %d %q", status, body)
			}
			if status, _, _ := getFile("/app/decks/now", "application/json"); status != 404 {
				t.Fatalf("a missing file that wants no HTML: %d", status)
			}
			if status, _, _ := getFile("/app/nowhere.js", ""); status != 404 {
				t.Fatalf("a missing file: %d", status)
			}
			// no directory is listed
			if status, _, body := getFile("/app/assets/", "text/html"); status != 200 || strings.Contains(body, "logo.svg") {
				t.Fatalf("a directory: %d %q", status, body)
			}
			// nothing outside WEB_APP_DIR is served
			for _, path := range []string{"/app/../go.mod", "/app/%2e%2e/go.mod", "/app/..%2f..%2fgo.mod"} {
				if status, _, body := getFile(path, "text/html"); status == 200 && strings.Contains(body, "module ") {
					t.Fatalf("%s left the web app's directory: %d %q", path, status, body)
				}
			}
		})
	}
}

func TestTheWebAppIsOffWhenDisabled(t *testing.T) {
	dir := webAppFiles(t)
	f := start(t, "", func(c *config.Config) { c.WebAppDir = dir; c.WebAppDisabled = true })
	res, err := http.Get(f.server.URL + "/app/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("/app/ while disabled: %d", res.StatusCode)
	}
	info := string(mustGet(t, f.server.URL+"/api/v1/info"))
	if strings.Contains(info, `"web"`) {
		t.Fatalf("info lists the web app while disabled: %s", info)
	}
	status, _ := get(t, browser(), f.server.URL+"/authorize?"+url.Values{"client_id": {"web"}, "response_type": {"code"},
		"redirect_uri": {f.webCallback()}, "state": {"xyz"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"}}.Encode())
	if status != 400 {
		t.Fatalf("the web client while the web app is off: %d", status)
	}
}

func TestTheWebAppIsListedAsAFeature(t *testing.T) {
	f := startWebApp(t, "")
	info := string(mustGet(t, f.server.URL+"/api/v1/info"))
	if !strings.Contains(info, `"web"`) {
		t.Fatalf("info does not list the web app: %s", info)
	}
	f2 := start(t, "", nil)
	if info := string(mustGet(t, f2.server.URL+"/api/v1/info")); strings.Contains(info, `"web"`) {
		t.Fatalf("info lists a web app that is not served: %s", info)
	}
}

// webSignIn signs in as the web app's client: through /authorize with client_id=web and the callback address,
// then the app's callback page posts the code to /app/callback. It returns the access token and the refresh
// cookie the server set.
func (f *fixture) webSignIn(name, password string) (string, *http.Cookie) {
	f.t.Helper()
	verifier := randomToken()
	sum := sha256.Sum256([]byte(verifier))
	window := browser()
	status, page := get(f.t, window, f.server.URL+"/authorize?"+url.Values{"client_id": {"web"}, "response_type": {"code"},
		"redirect_uri": {f.webCallback()}, "state": {"xyz"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}}.Encode())
	if status != 200 {
		f.t.Fatalf("authorize for the web client: %d %s", status, page)
	}
	_, _, res := post(f.t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {name}, "password": {password}})
	code := res.Request.URL.Query().Get("code")
	if code == "" || !strings.HasPrefix(res.Request.URL.Path, webCallbackPath) {
		f.t.Fatalf("not sent back to the web app's callback: %v", res.Request.URL)
	}
	status, body, res := post(f.t, window, f.server.URL+webCallbackPath, url.Values{"code": {code}, "code_verifier": {verifier}})
	if status != 200 {
		f.t.Fatalf("the callback: %d %s", status, body)
	}
	var tokens tokenResponse
	if err := json.Unmarshal([]byte(body), &tokens); err != nil || tokens.AccessToken == "" {
		f.t.Fatalf("the callback's answer: %q %v", body, err)
	}
	if tokens.RefreshToken != "" {
		f.t.Fatalf("the callback's answer carries a refresh token in its body: %q", body)
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == webRefreshCookie {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value == "" {
		f.t.Fatalf("no refresh cookie: %v", res.Header)
	}
	return tokens.AccessToken, cookie
}

func TestTheWebAppSignsInWithACookie(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := startWebApp(t, database)
			f.addUser("ada", "correct horse battery")
			access, cookie := f.webSignIn("ada", "correct horse battery")

			if cookie.Path != "/token" || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge <= 0 {
				t.Fatalf("the refresh cookie: %+v", cookie)
			}
			s := &session{f: f, access: access}
			if status, _, _ := s.call("GET", "/me", nil); status != 200 {
				t.Fatalf("the access token from the callback: %d", status)
			}

			// renewing sends the cookie to /token, not a refresh token in the body; the answer sets the next
			// cookie and carries no refresh token in its body
			req, _ := http.NewRequest("POST", f.server.URL+"/token", strings.NewReader(url.Values{
				"grant_type": {"refresh_token"}, "client_id": {"web"}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Cookie", webRefreshCookie+"="+cookie.Value)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != 200 {
				t.Fatalf("refresh with the cookie: %d %s", res.StatusCode, body)
			}
			var renewed tokenResponse
			if err := json.Unmarshal(body, &renewed); err != nil || renewed.AccessToken == "" || renewed.RefreshToken != "" {
				t.Fatalf("the refresh answer: %s %v", body, err)
			}
			var next *http.Cookie
			for _, c := range res.Cookies() {
				if c.Name == webRefreshCookie {
					next = c
				}
			}
			if next == nil || next.Value == "" || next.Value == cookie.Value || next.Path != "/token" || !next.HttpOnly || !next.Secure || next.SameSite != http.SameSiteStrictMode {
				t.Fatalf("the next refresh cookie: %+v", next)
			}
			if status, _, _ := (&session{f: f, access: renewed.AccessToken}).call("GET", "/me", nil); status != 200 {
				t.Fatalf("the renewed access token: %d", status)
			}

			// a refresh token in the body is not taken from the web app's client
			if _, status := f.tokens(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {cookie.Value}, "client_id": {"web"}}); status != 400 {
				t.Fatalf("a refresh token in the body for the web client: %d", status)
			}
			// the cookie works once more within the grace period (for an answer that got lost), and its third
			// use ends the sign-in and is answered with the cookie taken away
			refreshWith := func(value string) (int, *http.Response) {
				t.Helper()
				req, _ := http.NewRequest("POST", f.server.URL+"/token", strings.NewReader(url.Values{
					"grant_type": {"refresh_token"}, "client_id": {"web"}}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Cookie", webRefreshCookie+"="+value)
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				return res.StatusCode, res
			}
			if status, _ := refreshWith(cookie.Value); status != 200 {
				t.Fatalf("the used cookie once more, within the grace period: %d", status)
			}
			status, res := refreshWith(cookie.Value)
			if status != 400 {
				t.Fatalf("the used cookie a third time: %d", status)
			}
			var cleared *http.Cookie
			for _, c := range res.Cookies() {
				if c.Name == webRefreshCookie {
					cleared = c
				}
			}
			if cleared == nil || cleared.MaxAge >= 0 {
				t.Fatalf("the used cookie was not taken away: %+v", cleared)
			}

			// a wrong code at the callback is refused
			if status, _, _ := post(t, browser(), f.server.URL+webCallbackPath, url.Values{"code": {"nonsense"}, "code_verifier": {"x"}}); status != 400 {
				t.Fatalf("a wrong code at the callback: %d", status)
			}
		})
	}
}

func TestTheWebAppsSignOutTakesTheCookieAway(t *testing.T) {
	f := startWebApp(t, "")
	f.addUser("ada", "correct horse battery")
	access, cookie := f.webSignIn("ada", "correct horse battery")
	s := &session{f: f, access: access}
	status, _, headers := s.call("POST", "/logout", nil)
	if status != 204 {
		t.Fatalf("logout: %d", status)
	}
	var cleared *http.Cookie
	for _, c := range (&http.Response{Header: headers}).Cookies() {
		if c.Name == webRefreshCookie {
			cleared = c
		}
	}
	if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Fatalf("the refresh cookie after signing out: %+v", cleared)
	}
	// the cookie's token is gone with the sign-in: renewing with it is refused and takes the cookie away
	req, _ := http.NewRequest("POST", f.server.URL+"/token", strings.NewReader(url.Values{
		"grant_type": {"refresh_token"}, "client_id": {"web"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", webRefreshCookie+"="+cookie.Value)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatalf("refresh after signing out: %d", res.StatusCode)
	}
}

func TestTheWebClientsRedirectAddress(t *testing.T) {
	f := startWebApp(t, "")
	f.addUser("ada", "correct horse battery")
	authorize := func(redirect string) int {
		status, _ := get(t, browser(), f.server.URL+"/authorize?"+url.Values{"client_id": {"web"}, "response_type": {"code"},
			"redirect_uri": {redirect}, "state": {"xyz"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"}}.Encode())
		return status
	}
	if status := authorize(f.webCallback()); status != 200 {
		t.Fatalf("the web app's own callback: %d", status)
	}
	for _, refused := range []string{
		f.webCallback() + "x", f.webCallback() + "/more", f.webCallback() + "?code=1",
		strings.Replace(f.webCallback(), "//", "//evil.", 1), "http://127.0.0.1:1/callback", "https://app.example.org/callback",
	} {
		if status := authorize(refused); status != 400 {
			t.Fatalf("%s: %d", refused, status)
		}
	}
	// another client's code is not exchanged at the web app's callback
	window := browser()
	status, page := get(t, window, f.server.URL+"/authorize?"+url.Values{"client_id": {"brainspace"}, "response_type": {"code"},
		"redirect_uri": {redirectURI}, "state": {"xyz"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"}}.Encode())
	if status != 200 {
		t.Fatalf("authorize for the app: %d", status)
	}
	_, _, res := post(t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {"correct horse battery"}})
	code := res.Request.URL.Query().Get("code")
	if status, _, _ := post(t, browser(), f.server.URL+webCallbackPath, url.Values{"code": {code}, "code_verifier": {strings.Repeat("a", 43)}}); status != 400 {
		t.Fatalf("the app's code at the web app's callback: %d", status)
	}
}

func TestTheWebAppsEventStreamWithATicket(t *testing.T) {
	f := startWebApp(t, "")
	f.addUser("ada", "correct horse battery")
	f.addUser("bob", "battery staple horse")
	access, _ := f.webSignIn("ada", "correct horse battery")
	ada := &session{f: f, access: access}
	bob := f.signIn("bob", "battery staple horse")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res := f.openEvents(ctx, ada.ticket())
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("the web app's stream with a ticket: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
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
}
