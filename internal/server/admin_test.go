package server

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// adminWindow signs in to the account page as an administrator and opens /admin; it returns the window and the page.
func (f *fixture) adminWindow(name, password string) (*http.Client, string) {
	f.t.Helper()
	window, _ := f.accountWindow(name, password)
	status, page := get(f.t, window, f.server.URL+"/admin")
	if status != 200 || !strings.Contains(page, "Administration") {
		f.t.Fatalf("the administration page: %d\n%s", status, page)
	}
	return window, page
}

func TestTheAdminPage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			box := f.withMail()
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			f.addUser("carol", "carol's password here")
			ada, _ := f.store.UserByName(ctx, "ada")
			if err := f.store.SetRole(ctx, ada.ID, store.RoleAdmin); err != nil {
				t.Fatal(err)
			}
			_ = f.store.SetEmail(ctx, ada.ID, "ada@example.org", true)
			bob, _ := f.store.UserByName(ctx, "bob")
			_ = f.store.SetEmail(ctx, bob.ID, "bob@example.org", true)
			adaID, bobID := strconv.FormatInt(ada.ID, 10), strconv.FormatInt(bob.ID, 10)
			bobApp := f.signIn("bob", "bob's password here")
			bobApp.expect(200, "POST", "/docs/"+deck+"/updates", []byte("bob's data"))

			// anonymous: sent to sign in, and the sign-in sends the window on to /admin
			window := browser()
			window.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			res, err := window.Get(f.server.URL + "/admin")
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/account?next=/admin" {
				t.Fatalf("anonymous /admin: %d %s", res.StatusCode, res.Header.Get("Location"))
			}
			// an anonymous form is sent to sign in too
			res, err = window.PostForm(f.server.URL+"/admin/quota", url.Values{"user": {bobID}, "quota": {"5"}})
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/account?next=/admin" {
				t.Fatalf("an anonymous form: %d %s", res.StatusCode, res.Header.Get("Location"))
			}
			window.CheckRedirect = nil
			status, page := get(t, window, f.server.URL+"/account?next=/admin")
			if status != 200 || !strings.Contains(page, `name="next" value="/admin"`) {
				t.Fatalf("the sign-in page for /admin: %d\n%s", status, page)
			}
			status, page, _ = post(t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "next": {"/admin"},
				"username": {"ada"}, "password": {"correct horse battery"}})
			if status != 200 || !strings.Contains(page, "Administration") {
				t.Fatalf("signing in on to /admin: %d\n%s", status, page)
			}
			// a next that leaves the server is not followed
			window2 := browser()
			_, page = get(t, window2, f.server.URL+"/account?next="+url.QueryEscape("//evil.example/"))
			if strings.Contains(page, `name="next" value="//evil.example/"`) {
				t.Fatal("a next to another host is kept")
			}

			// a signed-in non-admin gets 403, on the page and on its forms; their page has no link to /admin
			bobWindow, bobPage := f.accountWindow("bob", "bob's password here")
			if strings.Contains(bobPage, `href="/admin"`) {
				t.Fatal("a non-admin's account page links to /admin")
			}
			if status, page := get(t, bobWindow, f.server.URL+"/admin"); status != http.StatusForbidden || !strings.Contains(page, "administrator") {
				t.Fatalf("a non-admin on /admin: %d\n%s", status, page)
			}
			bobCSRF := formValue(bobPage, "csrf")
			if status, _, _ := post(t, bobWindow, f.server.URL+"/admin/disable", url.Values{"csrf": {bobCSRF}, "user": {adaID}}); status != http.StatusForbidden {
				t.Fatalf("a non-admin's form: %d", status)
			}

			// the administrator sees the user list and the settings, and the account page links to /admin
			adaWindow, accountPage := f.accountWindow("ada", "correct horse battery")
			if !strings.Contains(accountPage, `href="/admin"`) {
				t.Fatal("no link to the administration page")
			}
			status, page = get(t, adaWindow, f.server.URL+"/admin")
			if status != 200 {
				t.Fatalf("the administration page: %d", status)
			}
			for _, want := range []string{"Administration", "ada", "bob", "carol", "bob@example.org", "user", "admin",
				"default", "10 B", "Settings", "Public URL", f.server.URL, "Registration", "closed", "Max upload", "Default quota"} {
				if !strings.Contains(page, want) {
					t.Errorf("the administration page lacks %q:\n%s", want, page)
				}
			}
			csrf := formValue(page, "csrf")
			form := func(path string, values url.Values) (int, string) {
				t.Helper()
				values.Set("csrf", csrf)
				status, page, _ := post(t, adaWindow, f.server.URL+path, values)
				return status, page
			}

			// a form without or with a wrong CSRF token, or another session's, is refused
			for _, token := range []string{"", "guessed", strings.Repeat("0", 32), bobCSRF} {
				if status, _, _ := post(t, adaWindow, f.server.URL+"/admin/quota", url.Values{"csrf": {token}, "user": {bobID}, "quota": {"5"}}); status != http.StatusForbidden {
					t.Errorf("a form with the CSRF token %q: %d", token, status)
				}
			}
			if u, _ := f.store.UserByName(ctx, "bob"); u.Quota != nil {
				t.Fatalf("a refused form changed the quota: %+v", u.Quota)
			}

			// disable and enable, visible in the store, ending the account's sign-ins at once
			if status, page := form("/admin/disable", url.Values{"user": {bobID}}); status != 200 || !strings.Contains(page, "blocked") {
				t.Fatalf("disabling: %d\n%s", status, page)
			}
			if u, _ := f.store.UserByName(ctx, "bob"); !u.Disabled {
				t.Fatal("bob is not disabled in the store")
			}
			bobApp.expect(401, "GET", "/me", nil)
			if _, page := get(t, bobWindow, f.server.URL+"/account"); strings.Contains(page, "Your account") {
				t.Fatal("bob's browser session did not end")
			}
			if status, page := form("/admin/enable", url.Values{"user": {bobID}}); status != 200 || !strings.Contains(page, "unblocked") {
				t.Fatalf("enabling: %d\n%s", status, page)
			}
			if u, _ := f.store.UserByName(ctx, "bob"); u.Disabled {
				t.Fatal("bob is still disabled in the store")
			}
			// the administrator's own account cannot be blocked from the page
			if status, page := form("/admin/disable", url.Values{"user": {adaID}}); status != http.StatusBadRequest || !strings.Contains(page, "own account") {
				t.Fatalf("disabling oneself: %d\n%s", status, page)
			}
			if u, _ := f.store.UserByName(ctx, "ada"); u.Disabled {
				t.Fatal("ada got disabled")
			}

			// quotas, visible in the store
			if status, page := form("/admin/quota", url.Values{"user": {bobID}, "quota": {"5"}}); status != 200 || !strings.Contains(page, "quota is changed") {
				t.Fatalf("setting a quota: %d\n%s", status, page)
			}
			if u, _ := f.store.UserByName(ctx, "bob"); u.Quota == nil || *u.Quota != 5<<20 {
				t.Fatalf("bob's quota: %+v", u.Quota)
			}
			if _, page := get(t, adaWindow, f.server.URL+"/admin"); !strings.Contains(page, "5 MB") {
				t.Fatal("the new quota is not on the page")
			}
			if status, _ := form("/admin/quota", url.Values{"user": {bobID}, "quota": {"0"}}); status != 200 {
				t.Fatalf("a quota of none: %d", status)
			}
			if u, _ := f.store.UserByName(ctx, "bob"); u.Quota == nil || *u.Quota != 0 {
				t.Fatalf("bob's quota of none: %+v", u.Quota)
			}
			if status, _ := form("/admin/quota", url.Values{"user": {bobID}, "quota": {"default"}}); status != 200 {
				t.Fatalf("the default quota: %d", status)
			}
			if u, _ := f.store.UserByName(ctx, "bob"); u.Quota != nil {
				t.Fatalf("bob's quota is not the default: %+v", u.Quota)
			}
			if status, page := form("/admin/quota", url.Values{"user": {bobID}, "quota": {"plenty"}}); status != http.StatusBadRequest || !strings.Contains(page, "megabytes") {
				t.Fatalf("a quota that is no number: %d\n%s", status, page)
			}
			// an account that is gone
			if status, page := form("/admin/quota", url.Values{"user": {"424242"}, "quota": {"5"}}); status != http.StatusNotFound {
				t.Fatalf("a form for a deleted account: %d\n%s", status, page)
			}

			// a reset link mailed to the account's confirmed address
			mails := box.count()
			if status, page := form("/admin/password", url.Values{"user": {bobID}}); status != 200 || !strings.Contains(page, "reset link") {
				t.Fatalf("mailing a reset link: %d\n%s", status, page)
			}
			reset, link := box.next(t, mails)
			if reset.to != "bob@example.org" || !strings.Contains(link, "/reset?token=") {
				t.Fatalf("the reset mail: %+v", reset)
			}
			if status, page := get(t, browser(), link); status != 200 || !strings.Contains(page, "Set a new password") {
				t.Fatalf("the reset link from the admin mail: %d", status)
			}
			// an account without an address, or with one that is not confirmed, gets no link
			carolID := strconv.FormatInt(f.userID("carol"), 10)
			if status, page := form("/admin/password", url.Values{"user": {carolID}}); status != http.StatusBadRequest || !strings.Contains(page, "no email address") {
				t.Fatalf("a reset link without an address: %d\n%s", status, page)
			}
			_ = f.store.SetEmail(ctx, f.userID("carol"), "carol@example.org", false)
			if status, page := form("/admin/password", url.Values{"user": {carolID}}); status != http.StatusBadRequest || !strings.Contains(page, "not confirmed") {
				t.Fatalf("a reset link to an unconfirmed address: %d\n%s", status, page)
			}

			// a test mail through the configured mailer
			mails = box.count()
			if status, page := form("/admin/mail", url.Values{"email": {"ada@example.org"}}); status != 200 || !strings.Contains(page, "test mail") {
				t.Fatalf("the test mail: %d\n%s", status, page)
			}
			test, _ := box.next(t, mails)
			if test.to != "ada@example.org" || !strings.Contains(test.subject, "test") {
				t.Fatalf("the test mail: %+v", test)
			}
			// to the administrator's own address when the form has none
			mails = box.count()
			f.srv.mailed = recent{}
			if status, _ := form("/admin/mail", url.Values{}); status != 200 {
				t.Fatalf("the test mail to oneself: %d", status)
			}
			if own, _ := box.next(t, mails); own.to != "ada@example.org" {
				t.Fatalf("the test mail to oneself: %+v", own)
			}
		})
	}
}

func TestTheAdminPageWithoutMail(t *testing.T) {
	f := start(t, "", nil)
	ctx := context.Background()
	f.addUser("ada", "correct horse battery")
	f.addUser("bob", "bob's password here")
	ada, _ := f.store.UserByName(ctx, "ada")
	if err := f.store.SetRole(ctx, ada.ID, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	bob, _ := f.store.UserByName(ctx, "bob")
	_ = f.store.SetEmail(ctx, bob.ID, "bob@example.org", true)
	window, page := f.adminWindow("ada", "correct horse battery")
	csrf := formValue(page, "csrf")
	bobID := strconv.FormatInt(bob.ID, 10)
	for path, values := range map[string]url.Values{
		"/admin/password": {"user": {bobID}},
		"/admin/mail":     {"email": {"ada@example.org"}},
	} {
		values.Set("csrf", csrf)
		if status, page, _ := post(t, window, f.server.URL+path, values); status != http.StatusBadRequest || !strings.Contains(page, "cannot send mail") {
			t.Fatalf("%s without mail: %d\n%s", path, status, page)
		}
	}
	if _, page := get(t, window, f.server.URL+"/admin"); !strings.Contains(page, "Mail") || !strings.Contains(page, "off") {
		t.Fatal("the settings do not say that mail is off")
	}
}
