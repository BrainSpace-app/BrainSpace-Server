package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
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
			if err := f.store.SetEmail(ctx, ada.ID, "ada@example.org", true); err != nil {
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
		c.Auth.Local.Registration = config.RegistrationOpen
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

// register fills in the form to create an account in a new window and returns the status and the page.
func (f *fixture) register(name, email, password string) (int, string) {
	f.t.Helper()
	window, page, _ := f.authorize()
	status, body, _ := post(f.t, window, f.server.URL+"/register", url.Values{"request": {formValue(page, "request")}, "username": {name},
		"email": {email}, "password": {password}, "repeat": {password}})
	return status, body
}

func TestUnconfirmedAccountsDoNotHoldAnAddress(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, func(c *config.Config) { c.Auth.Local.Registration = config.RegistrationOpen })
			box := f.withMail()
			ctx := context.Background()

			// someone registers with Ada's address; Ada can still register with it, and her link confirms her account
			if status, _ := f.register("mallory", "ada@example.org", "mallory's password"); status != 200 {
				t.Fatalf("registering with someone else's address: %d", status)
			}
			_, mallorys := box.next(t, 0)
			// a registration that fails replaces nobody
			if _, err := f.store.CreateConfirmedUser(ctx, "bob", "bob@example.org", HashPassword("bob's password")); err != nil {
				t.Fatal(err)
			}
			if status, _ := f.register("bob", "ada@example.org", "correct horse battery"); status != 409 {
				t.Fatalf("registering with a taken name: %d", status)
			}
			if _, err := f.store.UserByName(ctx, "mallory"); err != nil {
				t.Fatalf("the unconfirmed account after a failed registration: %v", err)
			}
			if status, page := f.register("ada", "ada@example.org", "correct horse battery"); status != 200 || !strings.Contains(page, "Check your mail") {
				t.Fatalf("registering with an address an unconfirmed account has: %d", status)
			}
			if _, err := f.store.UserByName(ctx, "mallory"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the unconfirmed account that had the address: %v", err)
			}
			_, adas := box.next(t, 1)
			if status, _ := get(t, browser(), mallorys); status != 400 {
				t.Fatalf("the link of the replaced account: %d", status)
			}
			if status, _ := get(t, browser(), adas); status != 200 {
				t.Fatalf("Ada's link: %d", status)
			}
			f.signIn("ada@example.org", "correct horse battery").expect(200, "GET", "/me", nil)

			// a confirmed account is never replaced
			if status, _ := f.register("mallory", "ada@example.org", "mallory's password"); status != 200 {
				t.Fatalf("registering with a confirmed address: %d", status)
			}
			if _, err := f.store.UserByName(ctx, "mallory"); err == nil {
				t.Fatal("an account was made for a confirmed address")
			}

			// an account that was never confirmed gives its name back once its link is too old
			if status, _ := f.register("squatter", "squat@example.org", "squatter's password"); status != 200 {
				t.Fatalf("registering: %d", status)
			}
			if status, _ := f.register("squatter", "owner@example.org", "the owner's password"); status != 409 {
				t.Fatalf("registering with a name an unconfirmed account has: %d", status)
			}
			if _, err := f.store.Exec(ctx, "UPDATE users SET created_at = ? WHERE name = 'squatter'", time.Now().Add(-49*time.Hour).UnixMilli()); err != nil {
				t.Fatal(err)
			}
			// a link that still works, such as one asked for again, keeps the account
			f.srv.swept = recent{}
			if status, _ := f.register("squatter", "owner@example.org", "the owner's password"); status != 409 {
				t.Fatalf("registering with the name of an old account whose link still works: %d", status)
			}
			if _, err := f.store.Exec(ctx, "UPDATE mail_tokens SET expires_at = ? WHERE user_id = (SELECT id FROM users WHERE name = 'squatter')", time.Now().Add(-time.Hour).UnixMilli()); err != nil {
				t.Fatal(err)
			}
			f.srv.swept = recent{}
			if status, _ := f.register("squatter", "owner@example.org", "the owner's password"); status != 200 {
				t.Fatalf("registering with the name of an old unconfirmed account: %d", status)
			}
			if found, err := f.store.UserByName(ctx, "squatter"); err != nil || found.Email != "owner@example.org" {
				t.Fatalf("the name's account: %+v %v", found, err)
			}
		})
	}
}

func TestDeletingAnAccountKeepsWhatOthersHave(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			f.addUser("ada", "password of ada")
			f.addUser("bob", "password of bob")
			ada, bob := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob")
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			image := strings.Repeat("ab", 32)
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			ada.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image bytes"))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"read","keys":[]}`))
			bob.expect(200, "POST", "/docs/user/updates", []byte("bob's progress"))
			user, err := f.store.UserByName(ctx, "ada")
			if err != nil {
				t.Fatal(err)
			}
			doc, err := f.store.Doc(ctx, user.ID, deck)
			if err != nil {
				t.Fatal(err)
			}
			images := mediaDir(f.cfg.DataDir, doc.PK)

			if err := DeleteAccount(ctx, f.store, f.cfg.DataDir, user.ID); !errors.Is(err, store.ErrShared) {
				t.Fatalf("deleting an account that shares a deck: %v", err)
			}
			if got := bob.updates(deck, 0); got[1] != "card" {
				t.Fatalf("bob's shared deck after the refused deletion: %v", got)
			}

			ada.expect(204, "DELETE", "/docs/"+deck+"/members/bob", nil)
			if err := DeleteAccount(ctx, f.store, f.cfg.DataDir, user.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(images); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the deleted account's images: %v", err)
			}
			ada.expect(401, "GET", "/me", nil)
			if _, err := f.store.Doc(ctx, user.ID, deck); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the deleted account's deck: %v", err)
			}
			if _, err := f.store.UserByName(ctx, "ada"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the deleted account: %v", err)
			}
			bob.expect(404, "GET", "/docs/"+deck+"/updates?after=0", nil)
			if got := bob.updates("user", 0); got[1] != "bob's progress" {
				t.Fatalf("bob's own document: %v", got)
			}
		})
	}
}

func TestAConfirmedAddressReplacesAnUnconfirmedOne(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", func(c *config.Config) {
		withProvider(idp, nil)(c)
		c.Auth.Local.Registration = config.RegistrationOpen
	})
	ctx := context.Background()
	// without mail an address is taken as given, unconfirmed
	if status, _ := f.register("mallory", "grace@example.org", "mallory's password"); status != 303 {
		t.Fatalf("registering without mail: %d", status)
	}
	// the provider has checked the address: Grace gets it
	res, verifier := f.throughProvider("idp")
	f.exchange(res, verifier)
	res.Body.Close()
	grace, err := f.store.UserByName(ctx, "grace")
	if err != nil || grace.Email != "grace@example.org" {
		t.Fatalf("grace: %+v %v", grace, err)
	}
	mallory, err := f.store.UserByName(ctx, "mallory")
	if err != nil || mallory.Email != "" {
		t.Fatalf("the account that had the address unconfirmed: %+v %v", mallory, err)
	}
	// the provider's address counts as confirmed: it is not taken from Grace in turn
	if !grace.EmailVerified {
		t.Fatal("the address of an account made through a provider is not confirmed")
	}
	if err := f.store.SetEmail(ctx, mallory.ID, "grace@example.org", true); !errors.Is(err, store.ErrEmailTaken) {
		t.Fatalf("taking a provider account's address: %v", err)
	}
	// and so does an address an administrator sets, with user add or user email
	if _, err := f.store.CreateUser(ctx, "eve", "ada@example.org", HashPassword("eve's password")); err != nil {
		t.Fatal(err)
	}
	ada, err := f.store.CreateConfirmedUser(ctx, "ada", "ada@example.org", HashPassword("correct horse battery"))
	if err != nil || !ada.EmailVerified || ada.Email != "ada@example.org" {
		t.Fatalf("an administrator adding an account with an address an unconfirmed account has: %+v %v", ada, err)
	}
	if _, err := f.store.CreateUser(ctx, "mel", "mel@example.org", HashPassword("mel's password")); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetEmail(ctx, ada.ID, "mel@example.org", true); err != nil {
		t.Fatalf("an administrator setting an address an unconfirmed account has: %v", err)
	}
}

func TestNewAccountsAreLogged(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", func(c *config.Config) {
		withProvider(idp, nil)(c)
		c.Auth.Local.Registration = config.RegistrationOpen
	})
	var logged strings.Builder
	f.srv.log = slog.New(slog.NewTextHandler(&logged, nil))
	window, page, _ := f.authorize()
	post(t, window, f.server.URL+"/register", url.Values{"request": {formValue(page, "request")}, "username": {"eve"},
		"email": {"eve@example.org"}, "password": {"long enough pw"}, "repeat": {"long enough pw"}})
	res, verifier := f.throughProvider("idp")
	f.exchange(res, verifier)
	res.Body.Close()
	for _, line := range []string{`"account created" user=eve`, `"signed in" user=eve with=password`,
		`"account created" user=grace provider=idp`, `"signed in" user=grace with=idp`} {
		if !strings.Contains(logged.String(), line) {
			t.Errorf("not in the log: %s\n%s", line, logged.String())
		}
	}
}

func TestSignInsAndSharingAreLogged(t *testing.T) {
	f := start(t, "", nil)
	var logged strings.Builder
	f.srv.log = slog.New(slog.NewTextHandler(&logged, nil))
	f.addUser("ada", "password of ada")
	f.addUser("bob", "password of bob")
	window, page, _ := f.authorize()
	post(t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {"wrong password"}})
	ada, bob := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob")
	bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
	ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"read","keys":[]}`))
	ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"write","keys":[]}`))
	bob.expect(204, "DELETE", "/docs/"+deck+"/members/bob", nil)
	for _, line := range []string{`"sign-in failed" login=ada`, `"signed in" user=ada with=password`, `msg=shared owner=ada doc=` + deck + ` with=bob role=read`,
		`"role changed" owner=ada doc=` + deck + ` member=bob role=write`, `"sharing ended" doc=` + deck + ` owner=ada member=bob by=bob`} {
		if !strings.Contains(logged.String(), line) {
			t.Errorf("not in the log: %s\n%s", line, logged.String())
		}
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
