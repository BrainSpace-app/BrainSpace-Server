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

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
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

func TestNewAccountsAreLogged(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", func(c *config.Config) {
		withProvider(idp, nil)(c)
		c.Auth.Local.Registration = true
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
