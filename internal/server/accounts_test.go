package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
	"github.com/coreos/go-oidc/v3/oidc"
)

// throughProvider starts a sign-in at the provider in a new window; it returns where the server sent the window
// back to and the PKCE verifier.
func (f *fixture) throughProvider(provider string) (*http.Response, string) {
	f.t.Helper()
	window, _, verifier := f.authorize()
	res, err := window.Get(f.server.URL + "/oidc/" + provider + "/start")
	if err != nil {
		f.t.Fatal(err)
	}
	return res, verifier
}

func withProvider(idp *issuer, change func(*config.OIDCProvider)) func(*config.Config) {
	return func(c *config.Config) {
		c.Auth.OIDC.Enabled = true
		yes := true
		p := config.OIDCProvider{ID: "idp", Name: "Company", Issuer: idp.server.URL, ClientID: "brainspace", ClientSecret: "secret", Scopes: []string{"openid"}, CreateUsers: &yes}
		if change != nil {
			change(&p)
		}
		c.Auth.OIDC.Providers = []config.OIDCProvider{p}
	}
}

func TestEmailAddressesAreUnique(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			ada, err := f.store.CreateUser(ctx, "ada", "Ada@Example.org", HashPassword("correct horse battery"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.CreateUser(ctx, "other", "ada@example.org", HashPassword("another password")); !errors.Is(err, store.ErrEmailTaken) {
				t.Fatalf("a second account with the address: %v", err)
			}
			if _, err := f.store.CreateUser(ctx, "ada", "", ""); !errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrEmailTaken) {
				t.Fatalf("a second account with the name: %v", err)
			}
			bob, err := f.store.CreateUser(ctx, "bob", "", HashPassword("another password"))
			if err != nil {
				t.Fatal(err)
			}
			if err := f.store.SetEmail(ctx, bob.ID, "ADA@example.org", true); !errors.Is(err, store.ErrEmailTaken) {
				t.Fatalf("taking another account's address: %v", err)
			}
			// accounts without an address do not collide
			if err := f.store.SetEmail(ctx, ada.ID, "", false); err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.CreateUser(ctx, "carol", "", ""); err != nil {
				t.Fatal(err)
			}
			if err := f.store.SetEmail(ctx, bob.ID, "ada@example.org", true); err != nil {
				t.Fatal(err)
			}
			if found, err := f.store.UserByEmail(ctx, "Ada@Example.org"); err != nil || found.ID != bob.ID {
				t.Fatalf("by address: %+v %v", found, err)
			}
			// an identity whose address another account has gets an account without it
			grace, err := f.store.CreateIdentityUser(ctx, "https://id.example", "sub", "grace", "ada@example.org")
			if err != nil || grace.Email != "" || grace.Name != "grace" {
				t.Fatalf("identity with a taken address: %+v %v", grace, err)
			}
		})
	}
}

func TestRegisteringWithAnIdentitysAddress(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", func(c *config.Config) {
		withProvider(idp, nil)(c)
		c.Auth.Local.Registration = true
	})
	res, verifier := f.throughProvider("idp")
	f.exchange(res, verifier)
	res.Body.Close()

	window, page, _ := f.authorize()
	status, body, _ := post(t, window, f.server.URL+"/register", map[string][]string{"request": {formValue(page, "request")}, "username": {"someone"},
		"email": {"grace@example.org"}, "password": {"long enough pw"}, "repeat": {"long enough pw"}})
	if status != http.StatusConflict || !strings.Contains(body, "There is an account with this email address") {
		t.Fatalf("registering with the address of an identity: %d", status)
	}
}

func TestOIDCKeepsVerifiedAddressesOnly(t *testing.T) {
	for _, c := range []struct {
		verified any
		want     string
	}{{true, "grace@example.org"}, {"true", "grace@example.org"}, {false, ""}, {nil, ""}, {"false", ""}} {
		idp := newIssuer(t)
		idp.verified = c.verified
		f := start(t, "", withProvider(idp, nil))
		res, verifier := f.throughProvider("idp")
		me := f.exchange(res, verifier).expect(200, "GET", "/me", nil)
		res.Body.Close()
		if !strings.Contains(string(me), `"email":"`+c.want+`"`) {
			t.Errorf("email_verified %v: %s", c.verified, me)
		}
	}
}

func TestProviderAllowLists(t *testing.T) {
	groups := func(names ...string) map[string]any { return map[string]any{"groups": names} }
	brainspace := &config.Claim{Name: "groups", Value: "brainspace"}
	cases := []struct {
		name     string
		email    string
		verified any
		extra    map[string]any
		domains  []string
		claim    *config.Claim
		want     int
	}{
		{"an allowed domain", "grace@example.org", true, nil, []string{"example.org"}, nil, 303},
		{"another domain", "grace@elsewhere.org", true, nil, []string{"example.org"}, nil, 403},
		{"a subdomain is another domain", "grace@evil.example.org", true, nil, []string{"example.org"}, nil, 403},
		{"an address the provider did not verify", "grace@example.org", false, nil, []string{"example.org"}, nil, 403},
		{"a group the claim lists", "grace@example.org", true, groups("staff", "brainspace"), nil, brainspace, 303},
		{"a claim of that value", "", nil, map[string]any{"groups": "brainspace"}, nil, brainspace, 303},
		{"groups without it", "grace@example.org", true, groups("staff"), nil, brainspace, 403},
		{"no such claim", "grace@example.org", true, nil, nil, brainspace, 403},
		{"both, one missing", "grace@example.org", true, nil, []string{"example.org"}, brainspace, 403},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			idp := newIssuer(t)
			idp.email, idp.verified, idp.extra = c.email, c.verified, c.extra
			f := start(t, "", withProvider(idp, func(p *config.OIDCProvider) {
				p.AllowedDomains = c.domains
				p.RequiredClaim = c.claim
			}))
			res, _ := f.throughProvider("idp")
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != c.want {
				t.Fatalf("%d, want %d", res.StatusCode, c.want)
			}
			if c.want == 403 && !strings.Contains(string(body), "may not use this server") {
				t.Fatalf("the refusal:\n%s", body)
			}
			if _, err := f.store.UserByName(context.Background(), "grace"); (err == nil) != (c.want == 303) {
				t.Fatalf("an account: %v", err)
			}
		})
	}
}

func TestAProviderThatIsDownDoesNotStopTheServer(t *testing.T) {
	idp := newIssuer(t)
	idp.down.Store(true)
	f := start(t, "", withProvider(idp, nil))
	f.addUser("ada", "correct horse battery")
	f.signIn("ada", "correct horse battery").expect(200, "GET", "/me", nil)

	res, _ := f.throughProvider("idp")
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "cannot be reached") {
		t.Fatalf("signing in through a provider that is down: %d", res.StatusCode)
	}

	idp.down.Store(false)
	res, _ = f.throughProvider("idp")
	res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("asked again within oidcRetry: %d", res.StatusCode)
	}
	provider := f.srv.oidc["idp"]
	provider.mu.Lock()
	provider.retry = 0
	provider.mu.Unlock()
	res, verifier := f.throughProvider("idp")
	defer res.Body.Close()
	if !strings.Contains(string(f.exchange(res, verifier).expect(200, "GET", "/me", nil)), `"name":"grace"`) {
		t.Fatal("not signed in through the provider once it is back")
	}
}

func TestSignInsFollowTheProvider(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			f := start(t, database, withProvider(idp, func(p *config.OIDCProvider) { p.SessionDays = 2 }))
			ctx := context.Background()

			res, verifier := f.throughProvider("idp")
			f.exchange(res, verifier)
			res.Body.Close()
			if idp.prompt != "select_account" {
				t.Fatalf("prompt sent to the provider: %q", idp.prompt)
			}
			soon, later := time.Now().AddDate(0, 0, 2), time.Now().AddDate(0, 0, 2).Add(time.Minute)
			if n, err := f.store.Exec(ctx, `UPDATE tokens SET kind = kind WHERE session_ends BETWEEN ? AND ?`, soon.Add(-time.Minute).UnixMilli(), later.UnixMilli()); err != nil || n != 2 {
				t.Fatalf("tokens that end with the provider's session_days: %d %v", n, err)
			}

			idp.email = "grace@new.example.org"
			res, verifier = f.throughProvider("idp")
			f.exchange(res, verifier)
			res.Body.Close()
			grace, err := f.store.UserByName(ctx, "grace")
			if err != nil || grace.Email != "grace@new.example.org" || !grace.EmailVerified {
				t.Fatalf("grace after her address changed: %+v %v", grace, err)
			}
			other, err := f.store.CreateUser(ctx, "other", "", HashPassword("other's password"))
			if err != nil {
				t.Fatal(err)
			}
			if err := f.store.SetEmail(ctx, other.ID, "taken@example.org", true); err != nil {
				t.Fatal(err)
			}
			idp.email = "taken@example.org"
			res, verifier = f.throughProvider("idp")
			f.exchange(res, verifier)
			res.Body.Close()
			if grace, _ = f.store.UserByName(ctx, "grace"); grace.Email != "grace@new.example.org" {
				t.Fatalf("grace took another account's address: %s", grace.Email)
			}
			idp.email, idp.verified = "unverified@example.org", false
			res, verifier = f.throughProvider("idp")
			f.exchange(res, verifier)
			res.Body.Close()
			if grace, _ = f.store.UserByName(ctx, "grace"); grace.Email != "grace@new.example.org" {
				t.Fatalf("grace's address after an unverified one: %s", grace.Email)
			}
		})
	}
}

func TestTheAppNamesTheAccountToSignIn(t *testing.T) {
	idp := newIssuer(t)
	none := ""
	f := start(t, "", withProvider(idp, func(p *config.OIDCProvider) { p.Prompt = &none }))
	window, page, _ := f.authorizeWith(url.Values{"login_hint": {"grace@example.org"}})
	if !strings.Contains(page, `value="grace@example.org"`) {
		t.Fatal("the sign-in page does not fill in the account the app asked for")
	}
	if _, page := get(t, window, f.server.URL+"/login"); !strings.Contains(page, `value="grace@example.org"`) {
		t.Fatal("the sign-in page shown again lost the account")
	}
	res, err := window.Get(f.server.URL + "/oidc/idp/start")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if idp.loginHint != "grace@example.org" || idp.prompt != "" {
		t.Fatalf("sent to the provider: login_hint %q, prompt %q", idp.loginHint, idp.prompt)
	}
}

func TestInfoTellsWhichProvidersCanBeReached(t *testing.T) {
	idp := newIssuer(t)
	idp.down.Store(true)
	f := start(t, "", withProvider(idp, nil))
	if info := string(mustGet(t, f.server.URL+"/api/v1/info")); !strings.Contains(info, `"id":"idp","name":"Company","available":false`) {
		t.Fatalf("info while the provider is down: %s", info)
	}
	idp.down.Store(false)
	provider := f.srv.oidc["idp"]
	provider.mu.Lock()
	provider.retry = 0
	provider.mu.Unlock()
	for range 100 {
		if strings.Contains(string(mustGet(t, f.server.URL+"/api/v1/info")), `"available":true`) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the provider stays unavailable once it is back")
}

func TestALoginHintThatIsNoTextIsIgnored(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			for _, hint := range []string{"\xff\xfe", "ada\x7f", strings.Repeat("a", 255)} {
				_, page, _ := f.authorizeWith(url.Values{"login_hint": {hint}})
				if !strings.Contains(page, `name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus value=""`) {
					t.Errorf("the hint %q was filled in", hint)
				}
			}
		})
	}
}

func TestABlockedAccountKeepsItsAddress(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProvider(idp, nil))
	ctx := context.Background()
	res, verifier := f.throughProvider("idp")
	f.exchange(res, verifier)
	res.Body.Close()
	grace, _ := f.store.UserByName(ctx, "grace")
	if err := f.store.SetDisabled(ctx, grace.ID, true); err != nil {
		t.Fatal(err)
	}
	idp.email = "grace@new.example.org"
	res, _ = f.throughProvider("idp")
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("a blocked account signing in: %d", res.StatusCode)
	}
	if grace, _ = f.store.UserByName(ctx, "grace"); grace.Email != "grace@example.org" {
		t.Fatalf("the blocked account's address: %s", grace.Email)
	}
}

func TestAProviderThatIsSetUpWrongStopsTheStart(t *testing.T) {
	idp := newIssuer(t)
	cfg := &config.Config{DataDir: t.TempDir(), PublicURL: "http://localhost"}
	withProvider(idp, func(p *config.OIDCProvider) { p.Issuer = idp.server.URL + "/realms/typo" })(cfg)
	st, err := store.Open(context.Background(), "", cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := New(context.Background(), cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("the server started with an issuer that does not exist")
	}
}

func TestUnreachable(t *testing.T) {
	for err, want := range map[error]bool{
		&url.Error{Op: "Get", URL: "https://idp", Err: errors.New("connection refused")}: true,
		context.DeadlineExceeded:                                  true,
		errors.New("503 Service Unavailable: down"):               true,
		errors.New("404 Not Found: no such realm"):                false,
		&oidc.IssuerMismatchError{Provided: "a", Discovered: "b"}: false,
	} {
		if got := unreachable(err); got != want {
			t.Errorf("unreachable(%v) = %v", err, got)
		}
	}
}

func TestAnAccountMadeThroughAProviderGetsNoResetLink(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProvider(idp, nil))
	box := f.withMail()
	res, verifier := f.throughProvider("idp")
	f.exchange(res, verifier)
	res.Body.Close()
	if status, _, _ := post(t, browser(), f.server.URL+"/forgot", url.Values{"email": {"grace@example.org"}}); status != 200 {
		t.Fatalf("forgot: %d", status)
	}
	time.Sleep(50 * time.Millisecond)
	if box.count() != 0 {
		t.Fatal("a reset link went to an account without a password")
	}
}

func TestAUserNameIsNotSentToTheProvider(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProvider(idp, nil))
	window, _, _ := f.authorizeWith(url.Values{"login_hint": {"grace"}})
	res, err := window.Get(f.server.URL + "/oidc/idp/start")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if idp.loginHint != "" {
		t.Fatalf("login_hint sent to the provider: %q", idp.loginHint)
	}
}
