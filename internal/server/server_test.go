package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// The tests run against SQLite, and against Postgres too when TEST_DATABASE_URL names one (as in CI).
func databases(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{"sqlite": ""}
	if url := os.Getenv("TEST_DATABASE_URL"); url != "" {
		out["postgres"] = url
	}
	return out
}

type fixture struct {
	t      *testing.T
	cfg    *config.Config
	store  *store.Store
	server *httptest.Server
	srv    *Server
}

// outbox collects the mails the server sends.
type outbox struct {
	mu    sync.Mutex
	mails []sent
}

type sent struct{ to, subject, body string }

func (o *outbox) Send(_ context.Context, to, subject, body string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.mails = append(o.mails, sent{to, subject, body})
	return nil
}

// next waits for the mail after the first n and returns it with the link it carries.
func (o *outbox) next(t *testing.T, n int) (sent, string) {
	t.Helper()
	for range 200 {
		o.mu.Lock()
		if len(o.mails) > n {
			m := o.mails[n]
			o.mu.Unlock()
			_, link, _ := strings.Cut(m.body, "http")
			link, _, _ = strings.Cut("http"+link, "\n")
			return m, link
		}
		o.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no mail number %d", n+1)
	return sent{}, ""
}

func (o *outbox) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.mails)
}

// withMail makes the server of the fixture send its mail into an outbox.
func (f *fixture) withMail() *outbox {
	box := &outbox{}
	f.srv.mail = box
	return box
}

func start(t *testing.T, database string, change func(*config.Config)) *fixture {
	t.Helper()
	ctx := context.Background()
	cfg := &config.Config{DataDir: t.TempDir(), DatabaseURL: database, MaxUploadBytes: 1 << 20, QuotaBytes: 4 << 20, AuditRetention: 90 * 24 * time.Hour}
	cfg.Auth.Local.Enabled = true
	st, err := store.Open(ctx, database, cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if database != "" {
		// every test starts with an empty Postgres
		for _, table := range []string{"invite_links", "audit", "user_blocks", "doc_invitations", "mail_tokens", "media", "doc_keys", "doc_updates", "doc_members", "docs", "tokens", "sessions", "auth_requests", "identities", "users"} {
			if _, err := st.Exec(ctx, "DELETE FROM "+table); err != nil {
				t.Fatal(err)
			}
		}
	}
	f := &fixture{t: t, cfg: cfg, store: st}
	// the handler is made once the address is known: it is the public URL
	var handler http.Handler
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	cfg.PublicURL = f.server.URL
	if change != nil {
		change(cfg)
	}
	srv, err := New(ctx, cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv.auditLines = slog.New(slog.NewJSONHandler(io.Discard, nil))
	handler = srv.Handler()
	f.srv = srv
	t.Cleanup(func() {
		f.server.Close()
		st.Close()
	})
	return f
}

func (f *fixture) addUser(name, password string) {
	f.t.Helper()
	if _, err := f.store.CreateUser(context.Background(), name, "", HashPassword(password)); err != nil {
		f.t.Fatal(err)
	}
}

// browser is a window that follows redirects on the server, but not back to the app.
func browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if req.URL.Port() == "1" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

const redirectURI = "http://127.0.0.1:1/callback"

func formValue(page, name string) string {
	_, rest, ok := strings.Cut(page, `name="`+name+`" value="`)
	if !ok {
		return ""
	}
	value, _, _ := strings.Cut(rest, `"`)
	return value
}

type session struct {
	f       *fixture
	access  string
	refresh string
}

// authorize opens the sign-in page as the app does; it returns the window, the page and the PKCE verifier.
func (f *fixture) authorize() (*http.Client, string, string) {
	f.t.Helper()
	return f.authorizeWith(nil)
}

// authorizeWith is authorize with more parameters for /authorize.
func (f *fixture) authorizeWith(extra url.Values) (*http.Client, string, string) {
	f.t.Helper()
	verifier := randomToken()
	sum := sha256.Sum256([]byte(verifier))
	query := url.Values{"client_id": {"brainspace"}, "response_type": {"code"}, "redirect_uri": {redirectURI}, "state": {"xyz"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	for name, values := range extra {
		query[name] = values
	}
	window := browser()
	res, err := window.Get(f.server.URL + "/authorize?" + query.Encode())
	if err != nil {
		f.t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		f.t.Fatalf("authorize: %d %s", res.StatusCode, page)
	}
	return window, string(page), verifier
}

// exchange turns the redirect back to the app into tokens.
func (f *fixture) exchange(res *http.Response, verifier string) *session {
	f.t.Helper()
	return f.exchangeWith(res, verifier, nil)
}

func (f *fixture) exchangeWith(res *http.Response, verifier string, extra url.Values) *session {
	f.t.Helper()
	location, err := res.Location()
	if err != nil || !strings.HasPrefix(location.String(), redirectURI) || location.Query().Get("state") != "xyz" {
		body, _ := io.ReadAll(res.Body)
		f.t.Fatalf("not sent back to the app: %d %v %s", res.StatusCode, location, body)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {location.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {redirectURI}}
	for name, values := range extra {
		form[name] = values
	}
	tokens, status := f.tokens(form)
	if status != 200 {
		f.t.Fatalf("token: %d", status)
	}
	return &session{f: f, access: tokens.AccessToken, refresh: tokens.RefreshToken}
}

func (f *fixture) tokens(form url.Values) (tokenResponse, int) {
	f.t.Helper()
	if !form.Has("client_id") {
		form.Set("client_id", "brainspace")
	}
	res, err := http.PostForm(f.server.URL+"/token", form)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	var out tokenResponse
	_ = json.NewDecoder(res.Body).Decode(&out)
	return out, res.StatusCode
}

func (f *fixture) signIn(name, password string) *session {
	f.t.Helper()
	window, page, verifier := f.authorize()
	res, err := window.PostForm(f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {name}, "password": {password}})
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	return f.exchange(res, verifier)
}

// call makes an API request and returns the status and the body.
func (s *session) call(method, path string, body []byte, headers ...string) (int, []byte, http.Header) {
	s.f.t.Helper()
	req, _ := http.NewRequest(method, s.f.server.URL+"/api/v1"+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+s.access)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		s.f.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, data, res.Header
}

func (s *session) expect(want int, method, path string, body []byte, headers ...string) []byte {
	s.f.t.Helper()
	status, data, _ := s.call(method, path, body, headers...)
	if status != want {
		s.f.t.Fatalf("%s %s: %d, want %d: %s", method, path, status, want, data)
	}
	return data
}

// updates reads the document's updates after a number.
func (s *session) updates(doc string, after int64) map[int64]string {
	s.f.t.Helper()
	data := s.expect(200, "GET", fmt.Sprintf("/docs/%s/updates?after=%d", doc, after), nil)
	out := map[int64]string{}
	for len(data) >= 12 {
		seq, size := int64(binary.BigEndian.Uint64(data[:8])), binary.BigEndian.Uint32(data[8:12])
		out[seq] = string(data[12 : 12+size])
		data = data[12+size:]
	}
	return out
}

const deck = "d-11111111-2222-4333-8444-555555555555"

func TestSignInWithPassword(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")

			ada := f.signIn("ada", "correct horse battery")
			var me struct{ Name string }
			_ = json.Unmarshal(ada.expect(200, "GET", "/me", nil), &me)
			if me.Name != "ada" {
				t.Fatalf("me: %+v", me)
			}

			// a wrong password shows the page again and gives no code
			window, page, _ := f.authorize()
			res, _ := window.PostForm(f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {"wrong"}})
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != 401 || !strings.Contains(string(body), "Wrong email, user name or password") {
				t.Fatalf("wrong password: %d", res.StatusCode)
			}
			// a form posted without the window's sign-in is refused
			res, _ = http.PostForm(f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {"correct horse battery"}})
			res.Body.Close()
			if res.StatusCode != 400 {
				t.Fatalf("login without the cookie: %d", res.StatusCode)
			}

			// a code works once, and only with the verifier
			window, page, verifier := f.authorize()
			res, _ = window.PostForm(f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {"correct horse battery"}})
			res.Body.Close()
			location, _ := res.Location()
			form := url.Values{"grant_type": {"authorization_code"}, "code": {location.Query().Get("code")}, "code_verifier": {"another verifier"}, "redirect_uri": {redirectURI}}
			if _, status := f.tokens(form); status != 400 {
				t.Fatalf("wrong verifier: %d", status)
			}
			form.Set("code_verifier", verifier)
			if _, status := f.tokens(form); status != 400 {
				t.Fatalf("a code used twice: %d", status)
			}

			// a refresh token gives new tokens once
			fresh, status := f.tokens(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {ada.refresh}})
			if status != 200 || fresh.AccessToken == ada.access {
				t.Fatalf("refresh: %d", status)
			}
			ada.access = fresh.AccessToken
			ada.refresh = fresh.RefreshToken
			ada.expect(200, "GET", "/me", nil)
			// signing out ends every token of that sign-in
			ada.expect(204, "POST", "/logout", nil)
			ada.expect(401, "GET", "/me", nil)
			(&session{f: f, access: fresh.AccessToken}).expect(401, "GET", "/me", nil)

			// signing out everywhere ends every sign-in of the account, and only of that account
			f.addUser("carol", "a third password")
			carol := f.signIn("carol", "a third password")
			phone, laptop := f.signIn("ada", "correct horse battery"), f.signIn("ada", "correct horse battery")
			laptop.expect(204, "POST", "/logout/all", nil)
			phone.expect(401, "GET", "/me", nil)
			laptop.expect(401, "GET", "/me", nil)
			carol.expect(200, "GET", "/me", nil)
			if _, status := f.refresh(phone.refresh); status != 400 {
				t.Fatalf("refreshing after signing out everywhere: %d", status)
			}

			// a blocked account cannot sign in, and is signed out
			bob := func() *session { f.addUser("bob", "another password"); return f.signIn("bob", "another password") }()
			user, _ := f.store.UserByName(context.Background(), "bob")
			_ = f.store.SetDisabled(context.Background(), user.ID, true)
			bob.expect(401, "GET", "/me", nil)
		})
	}
}

func TestAuthorizeRefusesOtherAddresses(t *testing.T) {
	f := start(t, "", nil)
	for _, redirect := range []string{"https://evil.example/callback", "http://192.168.1.5:9/callback", "javascript:alert(1)", ""} {
		query := url.Values{"client_id": {"brainspace"}, "response_type": {"code"}, "redirect_uri": {redirect}, "state": {"s"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"}}
		res, _ := http.Get(f.server.URL + "/authorize?" + query.Encode())
		res.Body.Close()
		if res.StatusCode != 400 {
			t.Errorf("redirect to %q: %d", redirect, res.StatusCode)
		}
	}
	// and a sign-in without PKCE
	res, _ := http.Get(f.server.URL + "/authorize?" + url.Values{"client_id": {"brainspace"}, "response_type": {"code"}, "redirect_uri": {redirectURI}, "state": {"s"}}.Encode())
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Errorf("without a challenge: %d", res.StatusCode)
	}
	// and another client
	for _, client := range []string{"", "someone-else"} {
		query := url.Values{"client_id": {client}, "response_type": {"code"}, "redirect_uri": {redirectURI}, "state": {"s"}, "code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"}}
		res, _ := http.Get(f.server.URL + "/authorize?" + query.Encode())
		res.Body.Close()
		if res.StatusCode != 400 {
			t.Errorf("client %q: %d", client, res.StatusCode)
		}
	}
}

func TestSwitchingSignInWaysOff(t *testing.T) {
	// no passwords: the page has no form and the endpoint refuses
	issuer := newIssuer(t)
	f := start(t, "", func(c *config.Config) {
		c.Auth.Local.Enabled = false
		c.Auth.OIDC.Enabled = true
		c.Auth.OIDC.Providers = []config.OIDCProvider{{ID: "idp", Name: "Company", Issuer: issuer.server.URL, ClientID: "brainspace", ClientSecret: "secret", Scopes: []string{"openid"}}}
	})
	window, page, _ := f.authorize()
	if strings.Contains(page, `action="/login"`) || !strings.Contains(page, "Continue with Company") {
		t.Fatalf("the page without passwords:\n%s", page)
	}
	res, _ := window.PostForm(f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {"x"}})
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("login while switched off: %d", res.StatusCode)
	}

	// no OIDC: no button, no route; registration only when allowed
	f = start(t, "", nil)
	window, page, _ = f.authorize()
	if strings.Contains(page, "Continue with") || strings.Contains(page, "Create an account") {
		t.Fatalf("the page with passwords only:\n%s", page)
	}
	res, _ = window.Get(f.server.URL + "/oidc/idp/start")
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatalf("OIDC while switched off: %d", res.StatusCode)
	}
	res, _ = window.PostForm(f.server.URL+"/register", url.Values{"request": {formValue(page, "request")}, "username": {"eve"}, "email": {"eve@example.org"}, "password": {"long enough pw"}, "repeat": {"long enough pw"}})
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("registering while switched off: %d", res.StatusCode)
	}

	f = start(t, "", func(c *config.Config) { c.Auth.Local.Registration = config.RegistrationOpen })
	window, page, verifier := f.authorize()
	if !strings.Contains(page, "Create an account") || strings.Contains(page, "Forgot your password") {
		t.Fatal("no link to create an account")
	}
	res, err := window.PostForm(f.server.URL+"/register", url.Values{"request": {formValue(page, "request")}, "username": {"Eve"}, "email": {"Eve@Example.org"}, "password": {"long enough pw"}, "repeat": {"long enough pw"}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	eve := f.exchange(res, verifier)
	if !strings.Contains(string(eve.expect(200, "GET", "/me", nil)), `"name":"eve"`) {
		t.Fatal("the new account is not signed in")
	}
}

// issuer is a small OpenID Connect provider.
type issuer struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	// what the next sign-in is: the subject and the claims
	subject, username, email string
	// email_verified in the identity token: true, false, "true", or nil for none
	verified any
	// more claims in the identity token
	extra map[string]any
	nonce string
	// the PKCE challenge of the last sign-in
	challenge         string
	prompt, loginHint string
	// the session id ("sid") of each sign-in, in the order they happened
	sids []string
	down atomic.Bool
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// newSID is the session id the provider gives the next sign-in: each sign-in there gets its own.
func (i *issuer) newSID() string {
	i.sids = append(i.sids, fmt.Sprintf("sid-%d", len(i.sids)+1))
	return i.sids[len(i.sids)-1]
}

// signToken signs claims as a JWT with the key (the issuer's own when nil), adding iss, aud, iat and exp unless the
// claims have them.
func (i *issuer) signToken(key *rsa.PrivateKey, claims map[string]any) string {
	if key == nil {
		key = i.key
	}
	fields := map[string]any{"iss": i.server.URL, "aud": "brainspace", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for name, value := range claims {
		fields[name] = value
	}
	encoded, _ := json.Marshal(fields)
	unsigned := b64url([]byte(`{"alg":"RS256","kid":"k1"}`)) + "." + b64url(encoded)
	sum := sha256.Sum256([]byte(unsigned))
	signature, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	return unsigned + "." + b64url(signature)
}

// logoutToken is a valid back-channel logout token, with the sid and sub given, each empty for none.
func (i *issuer) logoutToken(sid, sub string) string {
	claims := map[string]any{"jti": randomToken(), "events": map[string]any{backchannelLogoutEvent: map[string]any{}}}
	if sid != "" {
		claims["sid"] = sid
	}
	if sub != "" {
		claims["sub"] = sub
	}
	return i.signToken(nil, claims)
}

func newIssuer(t *testing.T) *issuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &issuer{key: key, subject: "sub-1", username: "grace", email: "grace@example.org", verified: true}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"issuer": i.server.URL, "authorization_endpoint": i.server.URL + "/auth", "token_endpoint": i.server.URL + "/token",
			"jwks_uri": i.server.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}, "end_session_endpoint": i.server.URL + "/logout"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"keys": []map[string]string{{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
			"n": b64url(key.N.Bytes()), "e": b64url(big.NewInt(int64(key.E)).Bytes())}}})
	})
	// the user "signs in" at once and is sent back
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		i.nonce = r.URL.Query().Get("nonce")
		i.challenge = r.URL.Query().Get("code_challenge")
		i.prompt, i.loginHint = r.URL.Query().Get("prompt"), r.URL.Query().Get("login_hint")
		if r.URL.Query().Get("code_challenge_method") != "S256" {
			i.challenge = ""
		}
		back, _ := url.Parse(r.URL.Query().Get("redirect_uri"))
		back.RawQuery = url.Values{"code": {"idp-code"}, "state": {r.URL.Query().Get("state")}}.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if i.challenge == "" || b64url(sum[:]) != i.challenge {
			writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{"sub": i.subject, "nonce": i.nonce, "preferred_username": i.username, "email": i.email,
			"email_verified": i.verified, "sid": i.newSID()}
		for name, value := range i.extra {
			claims[name] = value
		}
		writeJSON(w, 200, map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": i.signToken(nil, claims)})
	})
	i.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if i.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(i.server.Close)
	return i
}

func TestSignInThroughOIDC(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			other := newIssuer(t)
			f := start(t, database, func(c *config.Config) {
				c.Auth.OIDC.Enabled = true
				yes := true
				c.Auth.OIDC.Providers = []config.OIDCProvider{
					{ID: "idp", Name: "Company", Issuer: idp.server.URL, ClientID: "brainspace", ClientSecret: "secret", Scopes: []string{"openid"}, CreateUsers: &yes},
					{ID: "closed", Name: "Members only", Issuer: other.server.URL, ClientID: "brainspace", ClientSecret: "secret", Scopes: []string{"openid"}},
				}
			})
			f.addUser("grace", "a local account of that name")

			through := func(provider string) (*http.Response, string) {
				window, page, verifier := f.authorize()
				if !strings.Contains(page, "Continue with Company") || !strings.Contains(page, "Continue with Members only") {
					t.Fatalf("the page does not offer both providers:\n%s", page)
				}
				res, err := window.Get(f.server.URL + "/oidc/" + provider + "/start")
				if err != nil {
					t.Fatal(err)
				}
				return res, verifier
			}
			// the first sign-in makes an account; the name is taken, so it gets a number
			res, verifier := through("idp")
			grace := f.exchange(res, verifier)
			res.Body.Close()
			if !strings.Contains(string(grace.expect(200, "GET", "/me", nil)), `"name":"grace2"`) {
				t.Fatalf("me: %s", grace.expect(200, "GET", "/me", nil))
			}
			// the second sign-in is the same account
			res, verifier = through("idp")
			again := f.exchange(res, verifier)
			res.Body.Close()
			if !strings.Contains(string(again.expect(200, "GET", "/me", nil)), `"name":"grace2"`) {
				t.Fatal("the second sign-in is another account")
			}
			// a provider that makes no accounts refuses someone unknown
			res, _ = through("closed")
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != 403 || !strings.Contains(string(body), "no account") {
				t.Fatalf("an unknown user at a closed provider: %d", res.StatusCode)
			}
			// a callback that does not belong to this window's sign-in is refused
			res, _ = http.Get(f.server.URL + "/oidc/idp/callback?code=idp-code&state=guessed")
			res.Body.Close()
			if res.StatusCode != 400 {
				t.Fatalf("a callback from elsewhere: %d", res.StatusCode)
			}
		})
	}
}

func TestDocuments(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "another password")
			ada, bob := f.signIn("ada", "correct horse battery"), f.signIn("bob", "another password")

			// updates come back in order, from where the app left off
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("two"))
			ada.expect(200, "POST", "/docs/user/updates", []byte("ada's progress"))
			if got := ada.updates(deck, 0); len(got) != 2 || got[1] != "one" || got[2] != "two" {
				t.Fatalf("updates: %v", got)
			}
			if got := ada.updates(deck, 1); len(got) != 1 || got[2] != "two" {
				t.Fatalf("updates after 1: %v", got)
			}
			if !strings.Contains(string(ada.expect(200, "GET", "/docs", nil)), `"id":"`+deck+`","role":"owner","owner":"ada","seq":2`) {
				t.Fatalf("docs: %s", ada.expect(200, "GET", "/docs", nil))
			}

			// another user sees none of it; the same ids are their own documents
			bob.expect(404, "GET", "/docs/"+deck+"/updates", nil)
			bob.expect(404, "GET", "/docs/user/updates", nil)
			bob.expect(200, "POST", "/docs/user/updates", []byte("bob's progress"))
			if got := bob.updates("user", 0); len(got) != 1 || got[1] != "bob's progress" {
				t.Fatalf("bob's user document: %v", got)
			}
			if got := ada.updates("user", 0); got[1] != "ada's progress" {
				t.Fatalf("ada's user document: %v", got)
			}
			ada.expect(400, "GET", "/docs/..%2Fetc/updates", nil)
			ada.expect(401, "GET", "/docs", nil, "Authorization", "Bearer nonsense")

			// a snapshot replaces the updates it holds; later ones stay
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("three"))
			ada.expect(204, "PUT", "/docs/"+deck+"/snapshot?upto=2", []byte("one+two"))
			if got := ada.updates(deck, 0); len(got) != 2 || got[2] != "one+two" || got[3] != "three" {
				t.Fatalf("after the snapshot: %v", got)
			}
			if got := ada.updates(deck, 2); len(got) != 1 || got[3] != "three" {
				t.Fatalf("after the snapshot, from 2: %v", got)
			}
			ada.expect(400, "PUT", "/docs/"+deck+"/snapshot?upto=9", []byte("x"))

			// images: stored once, found by id, not readable by others
			image := strings.Repeat("ab", 32)
			ada.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image bytes"))
			ada.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image bytes"))
			if got := string(ada.expect(200, "GET", "/docs/"+deck+"/media/"+image, nil)); got != "image bytes" {
				t.Fatalf("image: %q", got)
			}
			query, _ := json.Marshal([]string{image, strings.Repeat("cd", 32)})
			if got := string(ada.expect(200, "POST", "/docs/"+deck+"/media/query", query)); strings.TrimSpace(got) != `["`+image+`"]` {
				t.Fatalf("media query: %s", got)
			}
			bob.expect(404, "GET", "/docs/"+deck+"/media/"+image, nil)
			ada.expect(400, "PUT", "/docs/"+deck+"/media/not-an-id", []byte("x"))

			// limits: one upload, and what an owner may store in all
			ada.expect(413, "POST", "/docs/"+deck+"/updates", bytes.Repeat([]byte("x"), 1<<20+1))
			for i := 0; i < 3; i++ {
				ada.expect(200, "POST", "/docs/"+deck+"/updates", bytes.Repeat([]byte("x"), 1<<20))
			}
			ada.expect(507, "POST", "/docs/"+deck+"/updates", bytes.Repeat([]byte("x"), 1<<20))
			bob.expect(200, "POST", "/docs/user/updates", []byte("bob still has room"))
		})
	}
}

func TestKeysAndSharing(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			for _, user := range []string{"ada", "bob", "eve"} {
				f.addUser(user, "password of "+user)
			}
			ada, bob, eve := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob"), f.signIn("eve", "password of eve")

			// a user's keys: set once freely, replaced only by who has seen the current ones
			ada.expect(404, "GET", "/keys", nil)
			ada.expect(400, "PUT", "/keys", []byte(`{"vault":"x"}`))
			_, _, header := ada.call("PUT", "/keys", []byte(`{"publicKey":"ada-public","vault":"wrapped"}`))
			etag := header.Get("ETag")
			status, got, header := ada.call("GET", "/keys", nil)
			if status != 200 || !strings.Contains(string(got), `"vault":"wrapped"`) {
				t.Fatalf("keys: %d %s", status, got)
			}
			if header.Get("ETag") != etag {
				t.Fatalf("the keys' ETag: %q, the PUT's: %q", header.Get("ETag"), etag)
			}
			ada.expect(412, "PUT", "/keys", []byte(`{"publicKey":"other"}`))
			ada.expect(204, "PUT", "/keys", []byte(`{"publicKey":"ada-public","vault":"rewrapped"}`), "If-Match", etag)
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			if got := string(ada.expect(200, "GET", "/users/Bob/key", nil)); !strings.Contains(got, `"publicKey":"bob-public"`) {
				t.Fatalf("bob's public key: %s", got)
			}
			// a user who has not set up sync gets the same answer as a name without an account
			notSetUp := ada.expect(404, "GET", "/users/eve/key", nil)
			if unknown := ada.expect(404, "GET", "/users/nobody/key", nil); string(unknown) != string(notSetUp) {
				t.Fatalf("the answers tell the two apart: %s, %s", notSetUp, unknown)
			}

			// ada's deck with a key of her own
			b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			ada.expect(204, "PUT", "/docs/"+deck+"/keys/aaaaaaaaaaaaaaaa", []byte(`{"ada":"`+b64("key for ada")+`"}`))
			if got := string(ada.expect(200, "GET", "/docs/"+deck+"/keys", nil)); !strings.Contains(got, b64("key for ada")) {
				t.Fatalf("ada's key: %s", got)
			}

			// shared with bob for reading: he reads, gets his copy of the key, cannot write or share
			bob.expect(404, "GET", "/docs/"+deck+"/updates", nil)
			share := func(role string) []byte {
				return []byte(`{"role":"` + role + `","keys":[{"id":"aaaaaaaaaaaaaaaa","wrapped":"` + b64("key for bob") + `"}]}`)
			}
			bob.expect(404, "PUT", "/docs/"+deck+"/members/eve", share("read"))
			ada.expect(400, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"owner"}`))
			ada.expect(404, "PUT", "/docs/"+deck+"/members/nobody", share("read"))
			ada.expect(404, "PUT", "/docs/"+deck+"/members/eve", share("read"))
			eve.expect(204, "PUT", "/keys", []byte(`{"publicKey":"eve-public"}`))
			ada.expect(200, "POST", "/docs/user/updates", []byte("progress"))
			ada.expect(403, "PUT", "/docs/user/members/bob", share("read"))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", share("read"))
			if got := bob.updates(deck, 0); got[1] != "card" {
				t.Fatalf("bob reads: %v", got)
			}
			if got := string(bob.expect(200, "GET", "/docs/"+deck+"/keys", nil)); !strings.Contains(got, b64("key for bob")) || strings.Contains(got, b64("key for ada")) {
				t.Fatalf("bob's key: %s", got)
			}
			if got := string(bob.expect(200, "GET", "/docs", nil)); !strings.Contains(got, `"role":"read","owner":"ada"`) {
				t.Fatalf("bob's docs: %s", got)
			}
			bob.expect(403, "POST", "/docs/"+deck+"/updates", []byte("bob writes"))
			bob.expect(403, "PUT", "/docs/"+deck+"/media/"+strings.Repeat("ab", 32), []byte("x"))
			bob.expect(403, "PUT", "/docs/"+deck+"/members/eve", share("read"))
			eve.expect(404, "GET", "/docs/"+deck+"/updates", nil)
			if got := string(bob.expect(200, "GET", "/docs/"+deck+"/members", nil)); !strings.Contains(got, `{"name":"ada","role":"owner","state":"member"},{"name":"bob","role":"read","state":"member"}`) {
				t.Fatalf("members: %s", got)
			}

			// for writing
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", share("write"))
			bob.expect(200, "POST", "/docs/"+deck+"/updates", []byte("bob writes"))
			if got := ada.updates(deck, 1); got[2] != "bob writes" {
				t.Fatalf("ada reads bob's update: %v", got)
			}
			// a member adds a copy of a key for themselves only
			bob.expect(403, "PUT", "/docs/"+deck+"/keys/bbbbbbbbbbbbbbbb", []byte(`{"ada":"`+b64("from bob")+`"}`))

			// a new key for the remaining members is the one to write with
			ada.expect(204, "PUT", "/docs/"+deck+"/members/eve", share("read"))
			time.Sleep(5 * time.Millisecond)
			ada.expect(204, "DELETE", "/docs/"+deck+"/members/eve", nil)
			ada.expect(204, "PUT", "/docs/"+deck+"/keys/cccccccccccccccc", []byte(`{"ada":"`+b64("new for ada")+`","bob":"`+b64("new for bob")+`"}`))
			var keys []wireKey
			_ = json.Unmarshal(bob.expect(200, "GET", "/docs/"+deck+"/keys", nil), &keys)
			if len(keys) != 2 || keys[0].ID != "cccccccccccccccc" || keys[0].Wrapped != b64("new for bob") {
				t.Fatalf("bob's keys after the change: %+v", keys)
			}
			eve.expect(404, "GET", "/docs/"+deck+"/updates", nil)
			eve.expect(404, "GET", "/docs/"+deck+"/keys", nil)
			ada.expect(404, "PUT", "/docs/"+deck+"/keys/dddddddddddddddd", []byte(`{"eve":"`+b64("x")+`"}`))

			// someone who has a deck of the same id cannot get another one shared
			eve.expect(200, "POST", "/docs/"+deck+"/updates", []byte("eve's own copy"))
			ada.expect(409, "PUT", "/docs/"+deck+"/members/eve", share("read"))
			if got := eve.updates(deck, 0); len(got) != 1 || got[1] != "eve's own copy" {
				t.Fatalf("eve's own deck: %v", got)
			}

			// leaving, and the owner staying
			bob.expect(204, "DELETE", "/docs/"+deck+"/members/bob", nil)
			bob.expect(404, "GET", "/docs/"+deck+"/updates", nil)
			ada.expect(404, "DELETE", "/docs/"+deck+"/members/ada", nil)
			if got := ada.updates(deck, 0); len(got) != 2 {
				t.Fatalf("ada's deck after all that: %v", got)
			}
		})
	}
}

func TestKeysReplaceOnlyTheKeysSeen(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ctx := context.Background()
			ada, err := f.store.UserByName(ctx, "ada")
			if err != nil {
				t.Fatal(err)
			}
			first, second := `{"publicKey":"first"}`, `{"publicKey":"second"}`
			if err := f.store.SetKeys(ctx, ada.ID, "", first, "first"); err != nil {
				t.Fatal(err)
			}
			if err := f.store.SetKeys(ctx, ada.ID, "", second, "second"); !errors.Is(err, store.ErrKeysChanged) {
				t.Fatalf("a second first set: %v", err)
			}
			if err := f.store.SetKeys(ctx, ada.ID, first, second, "second"); err != nil {
				t.Fatal(err)
			}
			if err := f.store.SetKeys(ctx, ada.ID, first, `{"publicKey":"third"}`, "third"); !errors.Is(err, store.ErrKeysChanged) {
				t.Fatalf("replacing keys seen before they changed: %v", err)
			}
			if ada, err = f.store.UserByName(ctx, "ada"); err != nil || ada.Keys != second || ada.PublicKey != "second" {
				t.Fatalf("the keys: %+v %v", ada, err)
			}
			if err := f.store.SetKeys(ctx, ada.ID+1000, "", `{"publicKey":"x"}`, "x"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("keys for a user who is gone: %v", err)
			}
		})
	}
}

func TestKeysAreSetByOneDeviceAtATime(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "password of ada")
			ada := f.signIn("ada", "password of ada")
			// several devices store their keys at once; exactly one wins and its ETag is returned
			race := func(body string, headers ...string) string {
				t.Helper()
				const devices = 8
				statuses, etags := make([]int, devices), make([]string, devices)
				var wg sync.WaitGroup
				for i := range statuses {
					wg.Add(1)
					go func() {
						defer wg.Done()
						var header http.Header
						statuses[i], _, header = ada.call("PUT", "/keys", []byte(fmt.Sprintf(body, i)), headers...)
						etags[i] = header.Get("ETag")
					}()
				}
				wg.Wait()
				winner := ""
				for i, status := range statuses {
					if status == 204 && winner == "" {
						winner = etags[i]
					} else if status != 412 {
						t.Fatalf("not one device stored its keys: %v", statuses)
					}
				}
				if winner == "" {
					t.Fatalf("no device stored its keys: %v", statuses)
				}
				return winner
			}

			etag := race(`{"publicKey":"first-%d"}`)
			race(`{"publicKey":"second-%d"}`, "If-Match", etag)
		})
	}
}

func TestEvents(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	ada := f.signIn("ada", "correct horse battery")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+ada.access)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buffer := make([]byte, 256)
	n, _ := res.Body.Read(buffer) // ": connected"
	if !strings.Contains(string(buffer[:n]), "connected") {
		t.Fatalf("stream start: %q", buffer[:n])
	}
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
	n, _ = res.Body.Read(buffer)
	if got := string(buffer[:n]); got != "event: doc\ndata: "+deck+"\n\n" {
		t.Fatalf("event: %q", got)
	}
}

func TestEventsEndWithTheSignIn(t *testing.T) {
	f := start(t, "", nil)
	f.srv.pingEvery = 20 * time.Millisecond
	f.addUser("ada", "correct horse battery")
	ada := f.signIn("ada", "correct horse battery")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+ada.access)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	other := f.signIn("ada", "correct horse battery")
	other.expect(204, "POST", "/logout/all", nil)
	if _, err := io.ReadAll(res.Body); err != nil {
		t.Fatalf("the stream did not end: %v", err)
	}
}

func TestPasswords(t *testing.T) {
	hash := HashPassword("correct horse")
	if !CheckPassword(hash, "correct horse") || CheckPassword(hash, "wrong") || CheckPassword("", "") || CheckPassword("$argon2id$broken", "x") {
		t.Fatal("password check")
	}
	if strings.Contains(hash, "correct") || HashPassword("correct horse") == hash {
		t.Fatal("the hash is not salted")
	}
	for name, valid := range map[string]bool{"ada": true, "a.b-c_d@x": true, "a": false, "Ada": false, "a b": false, "../x": false} {
		if ValidName(name) != valid {
			t.Errorf("ValidName(%q) = %v", name, !valid)
		}
	}
}

// post fills in a form in the window and returns the status and the page.
func post(t *testing.T, window *http.Client, address string, form url.Values) (int, string, *http.Response) {
	t.Helper()
	res, err := window.PostForm(address, form)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res
}

func get(t *testing.T, window *http.Client, address string) (int, string) {
	t.Helper()
	res, err := window.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

func TestEmailAccounts(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, func(c *config.Config) { c.Auth.Local.Registration = config.RegistrationOpen })
			box := f.withMail()
			base := f.server.URL

			// someone creates an account: nothing is signed in before the address is confirmed
			window, page, verifier := f.authorize()
			if !strings.Contains(page, "Forgot your password?") || !strings.Contains(page, "Create an account") {
				t.Fatalf("the sign-in page:\n%s", page)
			}
			request := formValue(page, "request")
			account := url.Values{"request": {request}, "username": {"ada"}, "email": {"Ada@Example.org"}, "password": {"correct horse battery"}, "repeat": {"correct horse battery"}}
			for field, wrong := range map[string]string{"email": "not an address", "username": "a", "repeat": "different"} {
				bad := url.Values{}
				for k, v := range account {
					bad[k] = v
				}
				bad.Set(field, wrong)
				if status, _, _ := post(t, window, base+"/register", bad); status != 400 {
					t.Errorf("registering with a wrong %s: %d", field, status)
				}
			}
			status, page, _ := post(t, window, base+"/register", account)
			if status != 200 || !strings.Contains(page, "Check your mail") {
				t.Fatalf("registering: %d\n%s", status, page)
			}
			confirmation, link := box.next(t, 0)
			if confirmation.to != "ada@example.org" || !strings.Contains(confirmation.subject, "Confirm") || !strings.HasPrefix(link, base+"/verify?token=") {
				t.Fatalf("the confirmation mail: %+v", confirmation)
			}
			login := url.Values{"request": {request}, "username": {"ada@example.org"}, "password": {"correct horse battery"}}
			if status, page, _ := post(t, window, base+"/login", login); status != 403 || !strings.Contains(page, "Confirm your email address first") || !strings.Contains(page, "Send the link again") {
				t.Fatalf("signing in before confirming: %d", status)
			}
			// asking again within a minute sends no second mail
			post(t, window, base+"/verify/resend", url.Values{"request": {request}, "login": {"ada@example.org"}})
			time.Sleep(50 * time.Millisecond)
			if box.count() != 1 {
				t.Fatalf("%d mails after asking again at once", box.count())
			}

			// the link, opened in another browser, confirms; it works once
			if status, page := get(t, browser(), link); status != 200 || !strings.Contains(page, "is confirmed") {
				t.Fatalf("the confirmation link: %d", status)
			}
			if status, _ := get(t, browser(), link); status != 400 {
				t.Fatalf("the confirmation link a second time: %d", status)
			}
			// now the address signs in, in any case, and so does the user name
			_, _, res := post(t, window, base+"/login", url.Values{"request": {request}, "username": {"ADA@example.org"}, "password": {"correct horse battery"}})
			ada := f.exchange(res, verifier)
			if !strings.Contains(string(ada.expect(200, "GET", "/me", nil)), `"name":"ada"`) {
				t.Fatal("signed in as someone else")
			}
			byName := f.signIn("ada", "correct horse battery")
			byName.expect(200, "GET", "/me", nil)

			// the same address or name cannot be taken again, and the page does not tell who has an account
			window, page, _ = f.authorize()
			again := url.Values{"request": {formValue(page, "request")}, "username": {"other"}, "email": {"ada@example.org"}, "password": {"another password"}, "repeat": {"another password"}}
			if status, page, _ := post(t, window, base+"/register", again); status != 200 || !strings.Contains(page, "Check your mail") {
				t.Fatalf("registering with a taken address: %d", status)
			}
			again.Set("email", "second@example.org")
			again.Set("username", "ada")
			if status, page, _ := post(t, window, base+"/register", again); status != 409 || !strings.Contains(page, "taken") {
				t.Fatalf("registering with a taken name: %d", status)
			}
			if _, err := f.store.UserByName(context.Background(), "other"); err == nil {
				t.Fatal("an account was made for a taken address")
			}

			// a forgotten password: the page says the same for any address, a mail goes only to an account
			sentBefore := box.count()
			for _, address := range []string{"nobody@example.org", "ada@example.org"} {
				if status, page, _ := post(t, browser(), base+"/forgot", url.Values{"email": {address}}); status != 200 || !strings.Contains(page, "If there is an account with "+address) {
					t.Fatalf("forgot for %s: %d", address, status)
				}
			}
			reset, link := box.next(t, sentBefore)
			time.Sleep(50 * time.Millisecond)
			if box.count() != sentBefore+1 || reset.to != "ada@example.org" || !strings.HasPrefix(link, base+"/reset?token=") {
				t.Fatalf("the reset mails: %d, %+v", box.count()-sentBefore, reset)
			}
			token := strings.TrimPrefix(link, base+"/reset?token=")
			if status, page := get(t, browser(), link); status != 200 || !strings.Contains(page, "Set a new password") || !strings.Contains(page, "for ada on") {
				t.Fatalf("the reset page: %d", status)
			}
			if status, _, _ := post(t, browser(), base+"/reset", url.Values{"token": {token}, "password": {"short"}, "repeat": {"short"}}); status != 400 {
				t.Fatalf("a short new password: %d", status)
			}
			if status, _, _ := post(t, browser(), base+"/reset", url.Values{"token": {"guessed"}, "password": {"a brand new password"}, "repeat": {"a brand new password"}}); status != 400 {
				t.Fatalf("a guessed token: %d", status)
			}
			if status, page, _ := post(t, browser(), base+"/reset", url.Values{"token": {token}, "password": {"a brand new password"}, "repeat": {"a brand new password"}}); status != 200 || !strings.Contains(page, "password is changed") {
				t.Fatalf("setting the new password: %d", status)
			}
			// the link works once, the devices are signed out, the old password is gone, the new one works
			if status, _ := get(t, browser(), link); status != 400 {
				t.Fatalf("the reset link a second time: %d", status)
			}
			ada.expect(401, "GET", "/me", nil)
			window, page, _ = f.authorize()
			if status, _, _ := post(t, window, base+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada@example.org"}, "password": {"correct horse battery"}}); status != 401 {
				t.Fatalf("the old password: %d", status)
			}
			f.signIn("ada@example.org", "a brand new password").expect(200, "GET", "/me", nil)
		})
	}
}

func TestWithoutMail(t *testing.T) {
	// a server that cannot send mail: no reset, and a new account is signed in at once
	f := start(t, "", func(c *config.Config) { c.Auth.Local.Registration = config.RegistrationOpen })
	window, page, verifier := f.authorize()
	if strings.Contains(page, "Forgot your password") {
		t.Fatal("a reset link without mail")
	}
	if status, _ := get(t, window, f.server.URL+"/forgot"); status != 404 {
		t.Fatalf("the forgot page without mail: %d", status)
	}
	if status, _, _ := post(t, window, f.server.URL+"/forgot", url.Values{"email": {"ada@example.org"}}); status != 404 {
		t.Fatalf("asking for a reset without mail: %d", status)
	}
	_, _, res := post(t, window, f.server.URL+"/register", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "email": {"ada@example.org"},
		"password": {"correct horse battery"}, "repeat": {"correct horse battery"}})
	f.exchange(res, verifier).expect(200, "GET", "/me", nil)
	if !strings.Contains(string(mustGet(t, f.server.URL+"/api/v1/info")), `"passwordReset":false`) {
		t.Fatal("info says the password can be reset")
	}
}

func mustGet(t *testing.T, address string) []byte {
	t.Helper()
	_, body := get(t, http.DefaultClient, address)
	return []byte(body)
}

func TestMailMessage(t *testing.T) {
	got := string(message("BrainSpace <sync@example.org>", "ada@example.org", "Bestätige deine Adresse\r\nBcc: eve@example.org", "line one\nline two", time.Unix(0, 0).UTC()))
	for _, want := range []string{"From: BrainSpace <sync@example.org>\r\n", "To: ada@example.org\r\n", "Content-Type: text/plain; charset=utf-8\r\n", "\r\n\r\nline one\r\nline two"} {
		if !strings.Contains(got, want) {
			t.Errorf("the message lacks %q:\n%s", want, got)
		}
	}
	// what was typed cannot add a header
	if strings.Contains(got, "\r\nBcc:") {
		t.Errorf("a header was added:\n%s", got)
	}
}

func TestPagesLookLikeTheApp(t *testing.T) {
	f := start(t, "", nil)
	_, page, _ := f.authorize()
	// the pages carry no styles of their own: the look comes from the app's stylesheet and its logo
	if strings.Contains(page, "<style") || strings.Contains(page, "style=") {
		t.Error("the page has styles of its own")
	}
	for name, kind := range map[string]string{"theme.css": "text/css; charset=utf-8", "components.css": "text/css; charset=utf-8", "pages.css": "text/css; charset=utf-8", "icon.svg": "image/svg+xml"} {
		address := "/assets/" + name + "?v=" + look
		if !strings.Contains(page, `"`+address+`"`) {
			t.Errorf("the page does not use %s", address)
		}
		res, err := http.Get(f.server.URL + address)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != kind || len(body) == 0 {
			t.Errorf("%s: %d %s, %d bytes", name, res.StatusCode, res.Header.Get("Content-Type"), len(body))
		}
	}
	// the controls are the app's components, with the attributes the app gives them
	for _, want := range []string{`<button data-slot="button" data-variant="default" data-size="default" class="button-button button-variant-default button-size-default">Sign in</button>`,
		`<input data-slot="input" class="input-input" name="username"`, `<div data-slot="card" class="card-card page">`} {
		if !strings.Contains(page, want) {
			t.Errorf("the sign-in page lacks %s", want)
		}
	}
	for _, name := range []string{"auth.go", "button.module.css"} {
		res, err := http.Get(f.server.URL + "/assets/" + name)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 404 {
			t.Errorf("/assets/%s: %d", name, res.StatusCode)
		}
	}
}

// TestAssetsAreTheApps checks that assets/app.json names where the copies of the app's files come from;
// scripts/update-assets.sh --check compares them with the app repository, which CI does when it can read it.
func TestAssetsAreTheApps(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("assets", "app.json"))
	if err != nil {
		t.Fatal(err)
	}
	var app struct {
		Repository string
		Ref        string
		Commit     string
		Files      map[string]string
	}
	if err := json.Unmarshal(data, &app); err != nil {
		t.Fatalf("assets/app.json: %v", err)
	}
	if app.Repository == "" || app.Ref == "" || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(app.Commit) {
		t.Errorf("assets/app.json names no repository, ref and commit: %+v", app)
	}
	copies := []string{"theme.css", "icon.svg"}
	for _, module := range componentModules {
		copies = append(copies, module+".module.css")
	}
	for _, copied := range copies {
		if app.Files[copied] == "" {
			t.Errorf("assets/app.json does not say where assets/%s comes from", copied)
		}
		if _, err := assetFiles.ReadFile("assets/" + copied); err != nil {
			t.Error(err)
		}
	}
	// what the pages lay out with is in the app's stylesheet
	theme, _ := assetFiles.ReadFile("assets/theme.css")
	for _, want := range []string{"--accent:", "prefers-color-scheme: dark", ".form-grid", ".muted", ".small"} {
		if !bytes.Contains(theme, []byte(want)) {
			t.Errorf("the app's stylesheet lacks %q, which the pages use", want)
		}
	}
}

// the classes the template functions name are in the app's components
func TestComponentsAreTheAppsModules(t *testing.T) {
	for _, class := range []string{".button-button", ".button-variant-destructive", ".button-size-sm", ".input-input", ".alert-alert",
		".alert-variant-destructive", ".alert-alertDescription", ".badge-badge", ".badge-variant-outline", ".card-card", ".card-cardHeader",
		".card-cardTitle", ".card-cardDescription", ".card-cardContent", "button[data-slot]"} {
		if !bytes.Contains(componentsCSS, []byte(class+" ")) && !bytes.Contains(componentsCSS, []byte(class+",")) {
			t.Errorf("components.css lacks %s", class)
		}
	}
	if bytes.Contains(componentsCSS, []byte(":global")) {
		t.Error("components.css keeps :global")
	}
	got := string(scopeModule("button", []byte(`/* a .comment */ .button { gap: .5rem; width: 0.75rem; background: url("a.svg"); &:has(>.icon) {} } :global(.page) .x {}`)))
	want := `/* a .comment */ .button-button { gap: .5rem; width: 0.75rem; background: url("a.svg"); &:has(>.button-icon) {} } .page .button-x {}`
	if got != want {
		t.Errorf("scopeModule:\n got %s\nwant %s", got, want)
	}
}

// TestSMTP sends a mail through a small SMTP server, as the real mailer does.
func TestSMTP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		say := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
		say("220 test ESMTP")
		var log strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			log.WriteString(line)
			switch command := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(command, "EHLO"):
				say("250-test")
				say("250 AUTH PLAIN")
			case strings.HasPrefix(command, "DATA"):
				say("354 go ahead")
				for {
					data, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					if data == ".\r\n" {
						break
					}
					log.WriteString(data)
				}
				say("250 queued")
			case strings.HasPrefix(command, "QUIT"):
				say("221 bye")
				received <- log.String()
				return
			case strings.HasPrefix(command, "AUTH"):
				say("235 ok")
			default:
				say("250 ok")
			}
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	// plain authentication is only sent to this computer without TLS, which is what the test does
	mailer := smtpMailer{cfg: config.Mail{Host: host, Port: port, From: "BrainSpace <sync@example.org>", TLS: "none", User: "sync", Password: "secret"}}
	if err := mailer.Send(context.Background(), "ada@example.org", "Set a new password", "Open this link:\nhttps://sync.example.org/reset?token=abc"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		for _, want := range []string{"MAIL FROM:<sync@example.org>", "RCPT TO:<ada@example.org>", "Subject: Set a new password", "https://sync.example.org/reset?token=abc"} {
			if !strings.Contains(got, want) {
				t.Errorf("the server did not get %q:\n%s", want, got)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no mail arrived")
	}
}
