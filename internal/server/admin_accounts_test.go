package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// withAdmin adds the administrator ada and returns their window on /admin with the page's CSRF token.
func (f *fixture) withAdmin() (*http.Client, string) {
	f.t.Helper()
	f.addUser("ada", "correct horse battery")
	if err := f.store.SetRole(context.Background(), f.userID("ada"), store.RoleAdmin); err != nil {
		f.t.Fatal(err)
	}
	window, page := f.adminWindow("ada", "correct horse battery")
	return window, formValue(page, "csrf")
}

func TestAddingAnAccountOnTheAdminPage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			box := f.withMail()
			ctx := context.Background()
			window, csrf := f.withAdmin()
			add := func(values url.Values) (int, string) {
				t.Helper()
				values.Set("csrf", csrf)
				status, page, _ := post(t, window, f.server.URL+"/admin/users", values)
				return status, page
			}

			// the CSRF token is checked, and only an administrator adds accounts
			f.addUser("bob", "bob's password here")
			bobWindow, bobPage := f.accountWindow("bob", "bob's password here")
			for _, token := range []string{"", "guessed", strings.Repeat("0", 32), formValue(bobPage, "csrf")} {
				form := url.Values{"csrf": {token}, "username": {"eve"}, "password": {"eve's password here"}}
				if status, _, _ := post(t, window, f.server.URL+"/admin/users", form); status != http.StatusForbidden {
					t.Errorf("adding an account with the CSRF token %q: %d", token, status)
				}
			}
			form := url.Values{"csrf": {formValue(bobPage, "csrf")}, "username": {"eve"}, "password": {"eve's password here"}}
			if status, _, _ := post(t, bobWindow, f.server.URL+"/admin/users", form); status != http.StatusForbidden {
				t.Fatalf("a non-admin adding an account: %d", status)
			}
			if _, err := f.store.UserByName(ctx, "eve"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a refused form added an account: %v", err)
			}

			for problem, values := range map[string]url.Values{
				"2 to 63":                  {"username": {"x"}, "password": {"a long password"}},
				"10 characters":            {"username": {"carol"}, "password": {"short"}},
				"one email address":        {"username": {"carol"}, "email": {"not an address"}, "password": {"a long password"}},
				"or an email address":      {"username": {"carol"}},
				"carol@example.org":        {"username": {"bob"}, "email": {"carol@example.org"}, "password": {"a long password"}},
				"bob is taken":             {"username": {"bob"}, "password": {"a long password"}},
				"has the address":          {"username": {"carol"}, "email": {"bob@example.org"}, "password": {"a long password"}},
				`value="dave@example.org"`: {"username": {"dave"}, "email": {"dave@example.org"}, "password": {"short"}},
			} {
				if problem == "has the address" {
					_ = f.store.SetEmail(ctx, f.userID("bob"), "bob@example.org", true)
				}
				status, page := add(values)
				if status != http.StatusBadRequest || !strings.Contains(page, problem) {
					t.Errorf("adding %v: %d, want %q\n%s", values, status, problem, page)
				}
				if strings.Contains(page, "a long password") {
					t.Error("the refused form shows the password again")
				}
			}

			// with a password, the account signs in at once
			if status, page := add(url.Values{"username": {"Carol"}, "email": {"Carol@Example.org"}, "password": {"carol's password here"}}); status != 200 || !strings.Contains(page, "account is added") {
				t.Fatalf("adding carol: %d\n%s", status, page)
			}
			carol, err := f.store.UserByName(ctx, "carol")
			if err != nil || carol.Email != "carol@example.org" || !carol.EmailVerified || carol.Role != store.RoleUser {
				t.Fatalf("carol: %+v %v", carol, err)
			}
			f.signIn("carol", "carol's password here").expect(200, "GET", "/me", nil)

			// an administrator, without a password: mailed a link to set one
			mails := box.count()
			if status, page := add(url.Values{"username": {"dan"}, "email": {"dan@example.org"}, "admin": {"1"}}); status != 200 || !strings.Contains(page, "link to set its password") {
				t.Fatalf("adding dan: %d\n%s", status, page)
			}
			if dan, _ := f.store.UserByName(ctx, "dan"); dan.Role != store.RoleAdmin || dan.PasswordHash != "" {
				t.Fatalf("dan: %+v", dan)
			}
			mail, link := box.next(t, mails)
			if mail.to != "dan@example.org" || !strings.Contains(link, "/reset?token=") || !strings.Contains(mail.body, "user name dan") {
				t.Fatalf("dan's mail: %+v", mail)
			}
			token := strings.TrimPrefix(link[strings.Index(link, "?token="):], "?token=")
			if status, _, _ := post(t, browser(), f.server.URL+"/reset", url.Values{"token": {token}, "password": {"dan's password here"}, "repeat": {"dan's password here"}}); status != 200 {
				t.Fatalf("setting dan's password: %d", status)
			}
			f.signIn("dan", "dan's password here").expect(200, "GET", "/me", nil)
		})
	}
}

func TestAddingAnAccountWithoutMailNeedsAPassword(t *testing.T) {
	f := start(t, "", nil)
	window, csrf := f.withAdmin()
	if _, page := get(t, window, f.server.URL+"/admin"); !strings.Contains(page, `minlength="10" required`) {
		t.Fatal("without mail, the password is not required in the form")
	}
	status, page, _ := post(t, window, f.server.URL+"/admin/users", url.Values{"csrf": {csrf}, "username": {"bob"}, "email": {"bob@example.org"}})
	if status != http.StatusBadRequest || !strings.Contains(page, "Give the account a password") {
		t.Fatalf("an account without a password or mail: %d\n%s", status, page)
	}
}

func TestDeletingAnAccountOnTheAdminPage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, withDeletionDelay)
			ctx := context.Background()
			window, csrf := f.withAdmin()
			f.addUser("bob", "bob's password here")
			f.addUser("carol", "carol's password here")
			bob := f.signIn("bob", "bob's password here")
			carol := f.signIn("carol", "carol's password here")
			bob.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			carol.expect(204, "PUT", "/keys", []byte(`{"publicKey":"carol-public"}`))
			bob.expect(204, "PUT", "/docs/"+deck+"/members/carol", []byte(`{"role":"read","keys":[]}`))
			bobID, adaID := strconv.FormatInt(f.userID("bob"), 10), strconv.FormatInt(f.userID("ada"), 10)

			if _, page := get(t, window, f.server.URL+"/admin"); !strings.Contains(page, `action="/admin/delete"`) {
				t.Fatal("the user list does not offer to delete an account")
			}
			status, page := get(t, window, f.server.URL+"/admin/delete?user="+bobID)
			if status != 200 || !strings.Contains(page, ">Delete bob</h1>") || !strings.Contains(page, "<li>"+deck+"</li>") || !strings.Contains(page, "Your password (ada)") {
				t.Fatalf("the deletion page: %d\n%s", status, page)
			}
			if status, _ := get(t, window, f.server.URL+"/admin/delete?user=424242"); status != http.StatusNotFound {
				t.Fatalf("the deletion page of an account that is gone: %d", status)
			}
			if status, page := get(t, window, f.server.URL+"/admin/delete?user="+adaID); status != http.StatusBadRequest || !strings.Contains(page, "account page") {
				t.Fatalf("the deletion page of the administrator's own account: %d\n%s", status, page)
			}
			carolWindow, carolPage := f.accountWindow("carol", "carol's password here")
			if status, _ := get(t, carolWindow, f.server.URL+"/admin/delete?user="+bobID); status != http.StatusForbidden {
				t.Fatalf("a non-admin's deletion page: %d", status)
			}

			// the CSRF token and the administrator's password are checked
			for _, token := range []string{"", "guessed", strings.Repeat("0", 32), formValue(carolPage, "csrf")} {
				form := url.Values{"csrf": {token}, "user": {bobID}, "password": {"correct horse battery"}}
				if status, _, _ := post(t, window, f.server.URL+"/admin/delete", form); status != http.StatusForbidden {
					t.Errorf("a deletion with the CSRF token %q: %d", token, status)
				}
			}
			form := url.Values{"csrf": {formValue(carolPage, "csrf")}, "user": {bobID}, "password": {"carol's password here"}}
			if status, _, _ := post(t, carolWindow, f.server.URL+"/admin/delete", form); status != http.StatusForbidden {
				t.Fatalf("a non-admin's deletion: %d", status)
			}
			for _, password := range []string{"", "a wrong password", "bob's password here"} {
				form := url.Values{"csrf": {csrf}, "user": {bobID}, "password": {password}}
				if status, page, _ := post(t, window, f.server.URL+"/admin/delete", form); status != http.StatusForbidden || !strings.Contains(page, "password is wrong") {
					t.Fatalf("a deletion with the password %q: %d\n%s", password, status, page)
				}
			}
			if _, err := f.store.UserByName(ctx, "bob"); err != nil {
				t.Fatalf("bob was deleted by a refused form: %v", err)
			}
			form = url.Values{"csrf": {csrf}, "user": {adaID}, "password": {"correct horse battery"}}
			if status, _, _ := post(t, window, f.server.URL+"/admin/delete", form); status != http.StatusBadRequest {
				t.Fatalf("deleting the administrator's own account: %d", status)
			}

			// deleted at once, without a waiting period, also for the members of its shared decks
			events := eventsOf(t, f, carol.access)
			form = url.Values{"csrf": {csrf}, "user": {bobID}, "password": {"correct horse battery"}}
			if status, page, _ := post(t, window, f.server.URL+"/admin/delete", form); status != 200 || !strings.Contains(page, "account and its decks are deleted") {
				t.Fatalf("deleting bob: %d\n%s", status, page)
			}
			if _, err := f.store.UserByName(ctx, "bob"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("bob after the deletion: %v", err)
			}
			if got := events(); got != "event: doc\ndata: "+deck+"\n\n" {
				t.Fatalf("carol's apps are not told the shared deck is gone: %q", got)
			}
			bob.expect(401, "GET", "/me", nil)
			carol.expect(404, "GET", "/docs/"+deck+"/updates?after=0", nil)
			if status, _, _ := post(t, window, f.server.URL+"/admin/delete", form); status != http.StatusNotFound {
				t.Fatalf("deleting bob twice: %d", status)
			}
		})
	}
}

func TestDeletingOnTheAdminPageNeedsTheAdministratorsPassword(t *testing.T) {
	f := start(t, "", nil)
	ctx := context.Background()
	f.addUser("bob", "bob's password here")
	admin, err := f.store.CreateUser(ctx, "ida", "", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.store.SetRole(ctx, admin.ID, store.RoleAdmin)
	cookie := randomToken()
	if err := f.store.AddBrowserSession(ctx, hashToken(cookie), admin.ID, "", "", browserTTL); err != nil {
		t.Fatal(err)
	}
	window := browser()
	u, _ := url.Parse(f.server.URL)
	window.Jar.SetCookies(u, []*http.Cookie{{Name: accountCookie, Value: cookie}})
	bobID := strconv.FormatInt(f.userID("bob"), 10)
	if status, page := get(t, window, f.server.URL+"/admin/delete?user="+bobID); status != 200 || !strings.Contains(page, "no password here") {
		t.Fatalf("the deletion page for an administrator without a password: %d\n%s", status, page)
	}
	form := url.Values{"csrf": {csrfToken(cookie)}, "user": {bobID}, "password": {"anything at all"}}
	if status, _, _ := post(t, window, f.server.URL+"/admin/delete", form); status != http.StatusForbidden {
		t.Fatalf("a deletion by an administrator without a password: %d", status)
	}
	if _, err := f.store.UserByName(ctx, "bob"); err != nil {
		t.Fatalf("bob was deleted: %v", err)
	}
}

func TestTheUserListShowsHowAccountsSignIn(t *testing.T) {
	f := start(t, "", nil)
	ctx := context.Background()
	f.addUser("bob", "bob's password here")
	oidc, err := f.store.CreateIdentityUser(ctx, "https://idp.example.org/realms/main", "sub-1", "olga", "")
	if err != nil {
		t.Fatal(err)
	}
	f.addUser("carol", "carol's password here")
	if err := f.store.MarkForDeletion(ctx, f.userID("carol"), time.Date(2030, 1, 2, 3, 4, 0, 0, time.Local)); err != nil {
		t.Fatal(err)
	}
	_ = f.store.SetDisplayName(ctx, f.userID("bob"), "Bob Builder")
	f.signIn("bob", "bob's password here")
	window, _ := f.withAdmin()
	_, page := get(t, window, f.server.URL+"/admin")
	row := func(name string) string {
		t.Helper()
		start := strings.Index(page, "<tr>\n<td>"+name)
		if start < 0 {
			t.Fatalf("no row for %s:\n%s", name, page)
		}
		end := strings.Index(page[start:], "</tr>")
		return page[start : start+end]
	}
	if bob := row("bob"); !strings.Contains(bob, "Bob Builder") || !strings.Contains(bob, "<td>password\n") || !strings.Contains(bob, "last "+time.Now().Format("2 Jan 2006")) {
		t.Errorf("bob's row:\n%s", bob)
	}
	if olga := row(oidc.Name); !strings.Contains(olga, "<td>idp.example.org\n") || !strings.Contains(olga, "not signed in yet") {
		t.Errorf("olga's row:\n%s", olga)
	}
	if carol := row("carol"); !strings.Contains(carol, "to be deleted</span><br><span class=\"muted small\">on 2 Jan 2030 03:04") {
		t.Errorf("carol's row:\n%s", carol)
	}
}
