package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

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

// link asks for a link as the app does: path is /account/identities/<provider> or /account/password/link.
func (s *session) link(path string) string {
	s.f.t.Helper()
	var out struct{ URL string }
	_ = json.Unmarshal(s.expect(201, "POST", path, nil), &out)
	return out.URL
}

// unlinkLink asks to unlink an identity as the app does and returns the link for the window.
func (s *session) unlinkLink(id string) string {
	s.f.t.Helper()
	var out struct{ URL string }
	_ = json.Unmarshal(s.expect(202, "DELETE", "/account/identities/"+id, nil), &out)
	return out.URL
}

// openLink opens a link in a new window and returns the window and the page asking for the proof.
func (f *fixture) openLink(link string) (*http.Client, string) {
	f.t.Helper()
	window := browser()
	status, page := get(f.t, window, link)
	if status != 200 || !strings.Contains(page, "Confirm it is you") {
		f.t.Fatalf("the link: %d\n%s", status, page)
	}
	return window, page
}

// withSecondProvider adds a provider "other" for idp2.
func withSecondProvider(idp2 *issuer) func(*config.Config) {
	return func(c *config.Config) {
		c.Auth.OIDC.Providers = append(c.Auth.OIDC.Providers, config.OIDCProvider{ID: "other", Name: "Other", Issuer: idp2.server.URL,
			ClientID: "brainspace", ClientSecret: "secret", Scopes: []string{"openid"}})
	}
}

func TestLinkingAProviderWithThePassword(t *testing.T) {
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

			link := ada.link("/account/identities/idp")
			window, page := f.openLink(link)
			if !strings.Contains(page, "Password of ada") || !strings.Contains(page, "To link a Company account to ada") {
				t.Fatalf("the proof page:\n%s", page)
			}
			if status, _ := get(t, browser(), link); status != 400 {
				t.Fatalf("the link a second time: %d", status)
			}
			if status, _, _ := post(t, window, f.server.URL+"/link/prove", url.Values{"request": {formValue(page, "request")}, "password": {"wrong"}}); status != 401 {
				t.Fatalf("a wrong password: %d", status)
			}
			status, page, _ := post(t, window, f.server.URL+"/link/prove", url.Values{"request": {formValue(page, "request")}, "password": {"correct horse battery"}})
			if status != 200 || !strings.Contains(page, `href="/oidc/idp/start?link=1"`) {
				t.Fatalf("after the password: %d\n%s", status, page)
			}
			if status, page := get(t, window, f.server.URL+"/oidc/idp/start?link=1"); status != 200 || !strings.Contains(page, "Linked") {
				t.Fatalf("linking: %d\n%s", status, page)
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

			window, page = f.openLink(bob.link("/account/identities/idp"))
			post(t, window, f.server.URL+"/link/prove", url.Values{"request": {formValue(page, "request")}, "password": {"bob's password here"}})
			if status, page := get(t, window, f.server.URL+"/oidc/idp/start?link=1"); status != http.StatusConflict || !strings.Contains(page, "another account") {
				t.Fatalf("linking an identity another account has: %d", status)
			}

			window, page = f.openLink(ada.unlinkLink(got.Identities[0].ID))
			if !strings.Contains(page, "To unlink an account from ada") {
				t.Fatalf("the proof page for unlinking:\n%s", page)
			}
			if len(ada.identities().Identities) != 1 {
				t.Fatal("asking to unlink unlinked without the proof")
			}
			status, page, _ = post(t, window, f.server.URL+"/link/prove", url.Values{"request": {formValue(page, "request")}, "password": {"correct horse battery"}})
			if status != 200 || !strings.Contains(page, "Unlinked") {
				t.Fatalf("unlinking after the password: %d\n%s", status, page)
			}
			ada.expect(404, "DELETE", "/account/identities/"+got.Identities[0].ID, nil)
			res, _ = f.throughProvider("idp")
			res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Fatalf("the provider after unlinking: %d", res.StatusCode)
			}
		})
	}
}

func TestALinkSentToSomeoneElseLinksNothing(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProvider(idp, func(p *config.OIDCProvider) { p.CreateUsers = nil }))
	f.addUser("mallory", "mallory's password")
	mallory := f.signIn("mallory", "mallory's password")

	window, page := f.openLink(mallory.link("/account/identities/idp"))
	if strings.Contains(page, "/oidc/idp/start") {
		t.Fatal("the proof page offers the provider being linked")
	}
	if status, _ := get(t, window, f.server.URL+"/oidc/idp/start?link=1"); status != 400 {
		t.Fatalf("going to the provider before the proof: %d", status)
	}
	if status, _ := get(t, window, f.server.URL+"/login"); status != 400 {
		t.Fatalf("the sign-in page in a link window: %d", status)
	}
	if got := mallory.identities(); len(got.Identities) != 0 {
		t.Fatalf("linked: %+v", got)
	}
}

func TestLinkingWithAnotherProviderAsProof(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp, idp2 := newIssuer(t), newIssuer(t)
			f := start(t, database, func(c *config.Config) {
				withProvider(idp, nil)(c)
				withSecondProvider(idp2)(c)
			})
			res, verifier := f.throughProvider("idp")
			grace := f.exchange(res, verifier)
			res.Body.Close()

			window, page := f.openLink(grace.link("/account/identities/other"))
			if strings.Contains(page, "Password of") || !strings.Contains(page, `href="/oidc/idp/start?link=1"`) {
				t.Fatalf("the proof page of an account without a password:\n%s", page)
			}
			idp2.subject = "grace-at-other"
			if status, page := get(t, window, f.server.URL+"/oidc/idp/start?link=1"); status != 200 || !strings.Contains(page, "Linked") {
				t.Fatalf("linking with a provider as proof: %d\n%s", status, page)
			}
			if got := grace.identities(); len(got.Identities) != 2 {
				t.Fatalf("after linking: %+v", got)
			}

			window, _ = f.openLink(grace.link("/account/identities/other"))
			idp.subject = "someone-else"
			if status, page := get(t, window, f.server.URL+"/oidc/idp/start?link=1"); status != http.StatusForbidden || !strings.Contains(page, "Not your account") {
				t.Fatalf("a proof by someone else: %d", status)
			}
		})
	}
}

func TestAFirstPasswordNeedsTheWindowProof(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			f := start(t, database, withProvider(idp, nil))
			res, verifier := f.throughProvider("idp")
			grace := f.exchange(res, verifier)
			res.Body.Close()

			got := grace.identities()
			if got.Password || len(got.Identities) != 1 {
				t.Fatalf("an account made through the provider: %+v", got)
			}
			grace.expect(409, "DELETE", "/account/identities/"+got.Identities[0].ID, nil)
			grace.expect(409, "PUT", "/account/password", []byte(`{"password":"a long new password"}`))

			window, _ := f.openLink(grace.link("/account/password/link"))
			status, page := get(t, window, f.server.URL+"/oidc/idp/start?link=1")
			if status != 200 || !strings.Contains(page, "Set a password") {
				t.Fatalf("after the proof: %d\n%s", status, page)
			}
			form := url.Values{"request": {formValue(page, "request")}, "password": {"a long new password"}, "repeat": {"something else"}}
			if status, _, _ := post(t, window, f.server.URL+"/link/password", form); status != 400 {
				t.Fatalf("two different passwords: %d", status)
			}
			form.Set("repeat", "a long new password")
			if status, page, _ := post(t, window, f.server.URL+"/link/password", form); status != 200 || !strings.Contains(page, "Password set") {
				t.Fatalf("setting the password: %d", status)
			}
			grace.expect(409, "POST", "/account/password/link", nil)
			f.signIn("grace", "a long new password").expect(200, "GET", "/me", nil)

			grace.expect(403, "PUT", "/account/password", []byte(`{"current":"wrong","password":"another new password"}`))
			other := f.signIn("grace", "a long new password")
			grace.expect(204, "PUT", "/account/password", []byte(`{"current":"a long new password","password":"another new password"}`))
			other.expect(401, "GET", "/me", nil)
			grace.expect(200, "GET", "/me", nil)

			window, _ = f.openLink(grace.unlinkLink(got.Identities[0].ID))
			if status, page := get(t, window, f.server.URL+"/oidc/idp/start?link=1"); status != 200 || !strings.Contains(page, "Unlinked") {
				t.Fatalf("unlinking after the proof through the provider: %d\n%s", status, page)
			}
			user, _ := f.store.UserByName(context.Background(), "grace")
			if ids, _ := f.store.Identities(context.Background(), user.ID); len(ids) != 0 {
				t.Fatalf("identities after unlinking: %+v", ids)
			}
		})
	}
}

func TestAPasswordThatCannotSignInIsNoWayToSignIn(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", func(c *config.Config) {
		withProvider(idp, nil)(c)
		c.Auth.Local.Enabled = false
	})
	res, verifier := f.throughProvider("idp")
	defer res.Body.Close()
	grace := f.exchange(res, verifier)
	user, _ := f.store.UserByName(context.Background(), "grace")
	if err := f.store.SetPassword(context.Background(), user.ID, HashPassword("set while passwords worked")); err != nil {
		t.Fatal(err)
	}
	grace.expect(409, "DELETE", "/account/identities/"+grace.identities().Identities[0].ID, nil)
	grace.expect(403, "PUT", "/account/password", []byte(`{"current":"set while passwords worked","password":"a long new password"}`))
	grace.expect(403, "POST", "/account/password/link", nil)
}

func TestALinkKeepsTheSignInOfTheWindow(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProvider(idp, nil))
	f.addUser("ada", "correct horse battery")
	link := f.signIn("ada", "correct horse battery").link("/account/identities/idp")

	window, page, verifier := f.authorize()
	if status, _ := get(t, window, link); status != 200 {
		t.Fatalf("the link: %d", status)
	}
	_, _, res := post(t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {"correct horse battery"}})
	f.exchange(res, verifier).expect(200, "GET", "/me", nil)
}

func TestChangingThePasswordEndsResetLinks(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			ctx := context.Background()
			user, err := f.store.UserByName(ctx, "ada")
			if err != nil {
				t.Fatal(err)
			}
			if err := f.store.AddMailToken(ctx, hashToken("old link"), user.ID, "reset", time.Hour); err != nil {
				t.Fatal(err)
			}
			f.signIn("ada", "correct horse battery").expect(204, "PUT", "/account/password", []byte(`{"current":"correct horse battery","password":"a long new password"}`))
			if _, err := f.store.MailTokenUser(ctx, hashToken("old link"), "reset"); err == nil {
				t.Fatal("a reset link from before still works")
			}
		})
	}
}

func TestChangingThePasswordThroughTheAPIEndsAPendingEmailChange(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			box := f.withMail()
			f.addUser("ada", "correct horse battery")
			user, _ := f.store.UserByName(t.Context(), "ada")
			_ = f.store.SetEmail(t.Context(), user.ID, "ada@example.org", true)
			ada := f.signIn("ada", "correct horse battery")
			ada.expect(200, "PUT", "/account/email", []byte(`{"email":"ada@new.example.org","current":"correct horse battery"}`))
			_, pending := box.next(t, 0)
			ada.expect(204, "PUT", "/account/password", []byte(`{"current":"correct horse battery","password":"a long new password"}`))
			if status, _ := get(t, browser(), pending); status != 400 {
				t.Fatalf("the link of a change from before the password changed: %d", status)
			}
			if u, _ := f.store.UserByName(t.Context(), "ada"); u.Email != "ada@example.org" {
				t.Fatalf("the address: %s", u.Email)
			}
		})
	}
}

func TestChangingThePasswordEndsASignInNotYetExchanged(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			ada := f.signIn("ada", "correct horse battery")
			window, page, verifier := f.authorize()
			res, err := window.PostForm(f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {"correct horse battery"}})
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			location, err := res.Location()
			if err != nil {
				t.Fatalf("not sent back to the app: %d", res.StatusCode)
			}
			ada.expect(204, "PUT", "/account/password", []byte(`{"current":"correct horse battery","password":"a long new password"}`))
			form := url.Values{"grant_type": {"authorization_code"}, "code": {location.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {redirectURI}}
			if _, status := f.tokens(form); status != 400 {
				t.Fatalf("exchanging a code from before the password changed: %d", status)
			}
		})
	}
}
