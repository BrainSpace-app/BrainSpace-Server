package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace/server/internal/config"
	"github.com/BrainSpace-app/BrainSpace/server/internal/store"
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
