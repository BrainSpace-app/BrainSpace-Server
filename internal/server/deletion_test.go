package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

func withDeletionDelay(cfg *config.Config) { cfg.DeletionDelay = 7 * 24 * time.Hour }

// appSignIn signs in as an app would, and returns the status and page of the answer to the sign-in form.
func (f *fixture) appSignIn(name, password string) (int, string) {
	f.t.Helper()
	window, page, _ := f.authorize()
	res, err := window.PostForm(f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {name}, "password": {password}})
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

func TestAnAccountWaitsBeforeItIsDeleted(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, withDeletionDelay)
			box := f.withMail()
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			user, _ := f.store.UserByName(ctx, "ada")
			_ = f.store.SetEmail(ctx, user.ID, "ada@example.org", true)
			if info := string(mustGet(t, f.server.URL+"/api/v1/info")); !strings.Contains(info, `"accountDeletionDays":7`) {
				t.Fatalf("info does not name the waiting period: %s", info)
			}
			ada := f.signIn("ada", "correct horse battery")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			window, _ := f.accountWindow("ada", "correct horse battery")
			if _, page := get(t, window, f.server.URL+"/account/delete"); !strings.Contains(page, "deleted\nfor good after 7 days") {
				t.Fatalf("the deletion page does not name the waiting period:\n%s", page)
			}

			ada.expect(204, "DELETE", "/account", []byte(`{"password":"correct horse battery"}`))
			ada.expect(401, "GET", "/me", nil)
			if _, page := get(t, window, f.server.URL+"/account"); strings.Contains(page, "Your account") {
				t.Fatal("the account page is still signed in after the deletion")
			}
			marked, err := f.store.UserByName(ctx, "ada")
			if err != nil || !marked.Deleting() || marked.DeleteAt.Before(time.Now().Add(6*24*time.Hour)) {
				t.Fatalf("the account marked for deletion: %+v %v", marked, err)
			}
			if mail, _ := box.next(t, 0); mail.to != "ada@example.org" || !strings.Contains(mail.body, "/account") {
				t.Fatalf("the notice of the deletion: %+v", mail)
			}

			// the apps cannot sign in, the account page can
			if status, page := f.appSignIn("ada", "correct horse battery"); status != http.StatusForbidden || !strings.Contains(page, "Account to be deleted") {
				t.Fatalf("an app's sign-in to the marked account: %d\n%s", status, page)
			}
			window, page := f.accountWindow("ada", "correct horse battery")
			if !strings.Contains(page, "Keep the account") || strings.Contains(page, "Change user name") {
				t.Fatalf("the account page of the marked account:\n%s", page)
			}
			if status, _, _ := post(t, window, f.server.URL+"/account/keep", url.Values{"csrf": {"guessed"}}); status != http.StatusForbidden {
				t.Fatalf("keeping the account without the CSRF token: %d", status)
			}
			if status, page, _ := post(t, window, f.server.URL+"/account/keep", url.Values{"csrf": {formValue(page, "csrf")}}); status != 200 || !strings.Contains(page, "account is kept") {
				t.Fatalf("keeping the account: %d\n%s", status, page)
			}
			if kept, _ := f.store.UserByName(ctx, "ada"); kept.Deleting() {
				t.Fatalf("the kept account: %+v", kept)
			}
			ada = f.signIn("ada", "correct horse battery")
			if got := ada.updates(deck, 0); got[1] != "card" {
				t.Fatalf("the kept account's deck: %v", got)
			}

			// the account page's deletion marks it too, and tells when it is deleted
			window, page = f.accountWindow("ada", "correct horse battery")
			status, page, _ := post(t, window, f.server.URL+"/account/delete", url.Values{"csrf": {formValue(page, "csrf")}, "password": {"correct horse battery"}})
			if status != 200 || !strings.Contains(page, "Account to be deleted") {
				t.Fatalf("deleting on the account page: %d\n%s", status, page)
			}
			ada.expect(401, "GET", "/me", nil)
			if marked, _ := f.store.UserByName(ctx, "ada"); !marked.Deleting() {
				t.Fatalf("the account deleted on its page: %+v", marked)
			}
		})
	}
}

func TestAnAccountIsDeletedAfterItsWaitingPeriod(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, withDeletionDelay)
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			f.addUser("carol", "carol's password here")
			ada := f.signIn("ada", "correct horse battery")
			bob := f.signIn("bob", "bob's password here")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"read","keys":[]}`))
			adaUser, _ := f.store.UserByName(ctx, "ada")
			carolUser, _ := f.store.UserByName(ctx, "carol")
			if err := f.store.MarkForDeletion(ctx, adaUser.ID, time.Now().Add(-time.Minute)); err != nil {
				t.Fatal(err)
			}
			if err := f.store.MarkForDeletion(ctx, carolUser.ID, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}

			events := eventsOf(t, f, bob.access)
			f.srv.deleteDueAccounts(ctx)
			if _, err := f.store.UserByName(ctx, "ada"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the account past its waiting period: %v", err)
			}
			if got := events(); got != "event: doc\ndata: "+deck+"\n\n" {
				t.Fatalf("bob's apps are not told the shared deck is gone: %q", got)
			}
			bob.expect(404, "GET", "/docs/"+deck+"/updates?after=0", nil)
			if carol, err := f.store.UserByName(ctx, "carol"); err != nil || !carol.Deleting() {
				t.Fatalf("the account still in its waiting period: %+v %v", carol, err)
			}
			// one kept after it was listed as due is not deleted
			f.addUser("dan", "dan's password here")
			danUser, _ := f.store.UserByName(ctx, "dan")
			if err := f.store.MarkForDeletion(ctx, danUser.ID, time.Now().Add(-time.Minute)); err != nil {
				t.Fatal(err)
			}
			if err := f.store.KeepAccount(ctx, danUser.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.DeleteDueUser(ctx, danUser.ID, time.Now()); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("deleting a kept account: %v", err)
			}
		})
	}
}

func TestWithoutAWaitingPeriodTheAccountIsDeletedAtOnce(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	if info := string(mustGet(t, f.server.URL+"/api/v1/info")); !strings.Contains(info, `"accountDeletionDays":0`) {
		t.Fatalf("info: %s", info)
	}
	window, _ := f.accountWindow("ada", "correct horse battery")
	if _, page := get(t, window, f.server.URL+"/account/delete"); !strings.Contains(page, "deleted as\nsoon as the password is right") {
		t.Fatalf("the deletion page:\n%s", page)
	}
}
