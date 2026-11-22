package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
)

type identityList struct {
	Password   bool `json:"password"`
	Identities []struct {
		ID, Provider, Name string
	} `json:"identities"`
}

func (s *session) identities() identityList {
	s.f.t.Helper()
	var out identityList
	if err := json.Unmarshal(s.expect(200, "GET", "/account/identities", nil), &out); err != nil {
		s.f.t.Fatal(err)
	}
	return out
}

// linkURL asks for a link to the provider, as the app does.
func (s *session) linkURL(provider string) string {
	s.f.t.Helper()
	var out struct{ URL string }
	_ = json.Unmarshal(s.expect(201, "POST", "/account/identities/"+provider, nil), &out)
	return out.URL
}

func TestLinkingAProvider(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			f := start(t, database, withProvider(idp, func(p *config.OIDCProvider) { p.CreateUsers = nil }))
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			ada, bob := f.signIn("ada", "correct horse battery"), f.signIn("bob", "bob's password here")
			if got := ada.identities(); !got.Password || len(got.Identities) != 0 {
				t.Fatalf("before linking: %+v", got)
			}
			ada.expect(404, "POST", "/account/identities/nowhere", nil)

			link := ada.linkURL("idp")
			if status, page := get(t, browser(), link); status != 200 || !strings.Contains(page, "Linked") {
				t.Fatalf("linking: %d\n%s", status, page)
			}
			if status, _ := get(t, browser(), link); status != 400 {
				t.Fatalf("the link a second time: %d", status)
			}
			got := ada.identities()
			if len(got.Identities) != 1 || got.Identities[0].Provider != "idp" || got.Identities[0].Name != "Company" {
				t.Fatalf("after linking: %+v", got)
			}
			res, verifier := f.throughProvider("idp")
			if !strings.Contains(string(f.exchange(res, verifier).expect(200, "GET", "/me", nil)), `"name":"ada"`) {
				t.Fatal("the provider does not sign in to the linked account")
			}
			res.Body.Close()

			// the identity signs in to one account only
			if status, page := get(t, browser(), bob.linkURL("idp")); status != http.StatusConflict || !strings.Contains(page, "another account") {
				t.Fatalf("linking an identity another account has: %d", status)
			}

			ada.expect(204, "DELETE", "/account/identities/"+got.Identities[0].ID, nil)
			ada.expect(404, "DELETE", "/account/identities/"+got.Identities[0].ID, nil)
			res, _ = f.throughProvider("idp")
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "No account") {
				t.Fatalf("the provider after unlinking: %d", res.StatusCode)
			}
		})
	}
}

func TestALinkNeverSignsIn(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProvider(idp, nil))
	f.addUser("ada", "correct horse battery")
	link := f.signIn("ada", "correct horse battery").linkURL("idp")
	window := browser()
	window.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := window.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/oidc/idp/start" {
		t.Fatalf("the link: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if status, _ := get(t, window, f.server.URL+"/login"); status != 400 {
		t.Fatalf("the sign-in page for a link: %d", status)
	}
	if res, _ := window.Get(f.server.URL + "/oidc/other/start"); res.StatusCode != 400 {
		t.Fatalf("a link going to another provider: %d", res.StatusCode)
	}
}

func TestPasswordsAndTheLastWayToSignIn(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			f := start(t, database, withProvider(idp, nil))
			res, verifier := f.throughProvider("idp")
			grace := f.exchange(res, verifier)
			res.Body.Close()
			other := func() *session {
				res, verifier := f.throughProvider("idp")
				defer res.Body.Close()
				return f.exchange(res, verifier)
			}()

			got := grace.identities()
			if got.Password || len(got.Identities) != 1 {
				t.Fatalf("an account made through the provider: %+v", got)
			}
			grace.expect(409, "DELETE", "/account/identities/"+got.Identities[0].ID, nil)

			grace.expect(400, "PUT", "/account/password", []byte(`{"password":"short"}`))
			grace.expect(204, "PUT", "/account/password", []byte(`{"password":"a long new password"}`))
			grace.expect(200, "GET", "/me", nil)
			other.expect(401, "GET", "/me", nil)
			if !grace.identities().Password {
				t.Fatal("no password after adding one")
			}
			grace.expect(403, "PUT", "/account/password", []byte(`{"current":"wrong","password":"another new password"}`))
			grace.expect(204, "PUT", "/account/password", []byte(`{"current":"a long new password","password":"another new password"}`))
			f.signIn("grace", "another new password").expect(200, "GET", "/me", nil)

			grace.expect(204, "DELETE", "/account/identities/"+got.Identities[0].ID, nil)
			user, _ := f.store.UserByName(context.Background(), "grace")
			if ids, _ := f.store.Identities(context.Background(), user.ID); len(ids) != 0 {
				t.Fatalf("identities after unlinking: %+v", ids)
			}
		})
	}
}

func TestNoPasswordsWhereTheyAreSwitchedOff(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", func(c *config.Config) {
		withProvider(idp, nil)(c)
		c.Auth.Local.Enabled = false
	})
	res, verifier := f.throughProvider("idp")
	defer res.Body.Close()
	f.exchange(res, verifier).expect(403, "PUT", "/account/password", []byte(`{"password":"a long new password"}`))
}
