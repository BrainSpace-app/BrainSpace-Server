package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
)

// accountWindow signs in to the account page in a new window; it returns the window and the account page.
func (f *fixture) accountWindow(name, password string) (*http.Client, string) {
	f.t.Helper()
	window := browser()
	status, page := get(f.t, window, f.server.URL+"/account")
	if status != 200 || !strings.Contains(page, "Sign in") {
		f.t.Fatalf("the account page before signing in: %d", status)
	}
	status, page, _ = post(f.t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {name}, "password": {password}})
	if status != 200 || !strings.Contains(page, "Your account") {
		f.t.Fatalf("signing in to the account page: %d\n%s", status, page)
	}
	return window, page
}

func TestTheAccountPageSession(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			app := f.signIn("ada", "correct horse battery")

			window := browser()
			window.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			_, page := get(t, window, f.server.URL+"/account")
			_, _, res := post(t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {"correct horse battery"}})
			if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/account" {
				t.Fatalf("after signing in: %d %s", res.StatusCode, res.Header.Get("Location"))
			}
			cookie := res.Header.Values("Set-Cookie")
			found := false
			for _, c := range cookie {
				if strings.HasPrefix(c, accountCookie+"=") {
					found = strings.Contains(c, "HttpOnly") && strings.Contains(c, "SameSite=Lax") && strings.Contains(c, "Path=/")
				}
			}
			if !found {
				t.Fatalf("the session cookie: %v", cookie)
			}
			if _, page := get(t, window, f.server.URL+"/account"); !strings.Contains(page, "ada on") || strings.Contains(page, "bob") {
				t.Fatalf("the account page:\n%s", page)
			}

			window, page = f.accountWindow("ada", "correct horse battery")
			csrf := formValue(page, "csrf")
			for _, token := range []string{"", "guessed", strings.Repeat("0", 32)} {
				if status, _, _ := post(t, window, f.server.URL+"/account/name", url.Values{"csrf": {token}, "username": {"ada2"}}); status != http.StatusForbidden {
					t.Errorf("a form with the CSRF token %q: %d", token, status)
				}
			}
			bobWindow, bobPage := f.accountWindow("bob", "bob's password here")
			if status, _, _ := post(t, bobWindow, f.server.URL+"/account/name", url.Values{"csrf": {csrf}, "username": {"ada2"}}); status != http.StatusForbidden {
				t.Fatalf("another session's CSRF token: %d", status)
			}
			if strings.Contains(bobPage, "ada") {
				t.Fatal("bob's page shows ada")
			}

			// an app's token is no browser session
			jar := browser()
			u, _ := url.Parse(f.server.URL)
			jar.Jar.SetCookies(u, []*http.Cookie{{Name: accountCookie, Value: app.access}})
			if _, page := get(t, jar, f.server.URL+"/account"); strings.Contains(page, "Your account") {
				t.Fatal("an app's access token opens the account page")
			}

			if status, page, _ := post(t, window, f.server.URL+"/account/logout", url.Values{"csrf": {csrf}}); status != 200 || !strings.Contains(page, "Signed out") {
				t.Fatalf("signing out: %d", status)
			}
			if _, page := get(t, window, f.server.URL+"/account"); strings.Contains(page, "Your account") {
				t.Fatal("still signed in after signing out")
			}
			app.expect(200, "GET", "/me", nil)
		})
	}
}

func TestChangingTheAccountOnItsPage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			box := f.withMail()
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			user, _ := f.store.UserByName(t.Context(), "ada")
			_ = f.store.SetEmail(t.Context(), user.ID, "ada@example.org", true)
			bob, _ := f.store.UserByName(t.Context(), "bob")
			_ = f.store.SetEmail(t.Context(), bob.ID, "bob@example.org", true)
			app := f.signIn("ada", "correct horse battery")
			window, page := f.accountWindow("ada", "correct horse battery")
			csrf := formValue(page, "csrf")
			form := func(path string, values url.Values) (int, string) {
				values.Set("csrf", csrf)
				status, page, _ := post(t, window, f.server.URL+path, values)
				return status, page
			}

			if status, page := form("/account/name", url.Values{"username": {"bob"}}); status != 400 || !strings.Contains(page, "taken") {
				t.Fatalf("a taken name: %d", status)
			}
			if status, page := form("/account/name", url.Values{"username": {"ada.l"}}); status != 200 || !strings.Contains(page, "user name is changed") {
				t.Fatalf("renaming: %d", status)
			}

			if status, page := form("/account/email", url.Values{"email": {"bob@example.org"}}); status != 200 || !strings.Contains(page, "Check your mail") {
				t.Fatalf("an address another account has: %d", status)
			}
			if status, page := form("/account/email", url.Values{"email": {"ada@new.example.org"}}); status != 200 || !strings.Contains(page, "Check your mail") {
				t.Fatalf("a new address: %d", status)
			}
			confirm, link := box.next(t, 0)
			if confirm.to != "ada@new.example.org" || !strings.Contains(link, "/account/email/confirm?token=") {
				t.Fatalf("the confirmation mail: %+v", confirm)
			}
			if status, _ := get(t, browser(), link); status != 200 {
				t.Fatalf("the confirmation link: %d", status)
			}
			notice, _ := box.next(t, 1)
			if notice.to != "ada@example.org" || !strings.Contains(notice.body, "ada@new.example.org") {
				t.Fatalf("the notice to the old address: %+v", notice)
			}
			if status, _ := get(t, browser(), link); status != 400 {
				t.Fatalf("the confirmation link twice: %d", status)
			}
			if u, _ := f.store.UserByName(t.Context(), "ada.l"); u.Email != "ada@new.example.org" || !u.EmailVerified {
				t.Fatalf("after confirming: %+v", u)
			}
			if box.count() != 2 {
				t.Fatalf("%d mails; the taken address must get none", box.count())
			}

			if status, _ := form("/account/password", url.Values{"current": {"wrong"}, "password": {"a long new password"}, "repeat": {"a long new password"}}); status != http.StatusForbidden {
				t.Fatalf("a wrong current password: %d", status)
			}
			if status, _ := form("/account/password", url.Values{"current": {"correct horse battery"}, "password": {"a long new password"}, "repeat": {"other"}}); status != 400 {
				t.Fatalf("two different new passwords: %d", status)
			}
			if status, page := form("/account/password", url.Values{"current": {"correct horse battery"}, "password": {"a long new password"}, "repeat": {"a long new password"}}); status != 200 || !strings.Contains(page, "password is changed") {
				t.Fatalf("changing the password: %d", status)
			}
			app.expect(401, "GET", "/me", nil)
			if _, page := get(t, window, f.server.URL+"/account"); !strings.Contains(page, "Your account") {
				t.Fatal("the page's own session ended with the password change")
			}
			f.signIn("ada.l", "a long new password").expect(200, "GET", "/me", nil)
		})
	}
}

func TestChangingTheAccountThroughTheAPI(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	f.addUser("bob", "bob's password here")
	ada := f.signIn("ada", "correct horse battery")
	ada.expect(400, "PUT", "/account/name", []byte(`{"name":"bob"}`))
	ada.expect(204, "PUT", "/account/name", []byte(`{"name":"ada.l"}`))
	if got := string(ada.expect(200, "PUT", "/account/email", []byte(`{"email":"ada@example.org"}`))); !strings.Contains(got, `"confirming":false`) {
		t.Fatalf("without mail: %s", got)
	}
	if u, _ := f.store.UserByName(t.Context(), "ada.l"); u.Email != "ada@example.org" || u.EmailVerified {
		t.Fatalf("the address without mail: %+v", u)
	}
	ada.expect(400, "PUT", "/account/email", []byte(`{"email":"not an address"}`))
}

func TestSigningOutAtTheProviderToo(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProviderConfig(idp))
	window := browser()
	window.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if strings.HasSuffix(req.URL.Path, "/logout") {
			return http.ErrUseLastResponse
		}
		return nil
	}
	_, page := get(t, window, f.server.URL+"/account")
	_ = page
	status, page := get(t, window, f.server.URL+"/oidc/idp/start")
	if status != 200 || !strings.Contains(page, "Sign out at Company too") {
		t.Fatalf("the account page through the provider: %d\n%s", status, page)
	}
	res, err := window.PostForm(f.server.URL+"/account/logout", url.Values{"csrf": {formValue(page, "csrf")}, "at": {"provider"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	location, _ := res.Location()
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(location.String(), idp.server.URL+"/logout?") || location.Query().Get("id_token_hint") == "" ||
		location.Query().Get("post_logout_redirect_uri") != f.server.URL+"/account/signed-out" {
		t.Fatalf("signing out at the provider: %d %v", res.StatusCode, location)
	}
	csp := res.Header.Get("Content-Security-Policy")
	if _, page := get(t, browser(), f.server.URL+"/account"); !strings.Contains(page, "Sign in") {
		t.Fatal("the account page after signing out")
	}
	res, _ = http.Get(f.server.URL + "/account")
	res.Body.Close()
	if csp = res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, idp.server.URL) {
		t.Fatalf("the pages may not go on to the provider's sign-out: %s", csp)
	}
}

func withProviderConfig(idp *issuer) func(*config.Config) {
	return func(c *config.Config) {
		c.Auth.OIDC.Enabled = true
		yes := true
		c.Auth.OIDC.Providers = []config.OIDCProvider{{ID: "idp", Name: "Company", Issuer: idp.server.URL, ClientID: "brainspace", ClientSecret: "secret",
			Scopes: []string{"openid"}, CreateUsers: &yes}}
	}
}
