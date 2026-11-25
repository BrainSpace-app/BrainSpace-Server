package server

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// adminForms signs in ada as an administrator on /admin and returns a function that sends a form of the page.
func (f *fixture) adminForms() func(path string, values url.Values) (int, string) {
	f.t.Helper()
	f.addUser("ada", "correct horse battery")
	if err := f.store.SetRole(context.Background(), f.userID("ada"), store.RoleAdmin); err != nil {
		f.t.Fatal(err)
	}
	window, page := f.adminWindow("ada", "correct horse battery")
	csrf := formValue(page, "csrf")
	return func(path string, values url.Values) (int, string) {
		f.t.Helper()
		if !values.Has("csrf") {
			values.Set("csrf", csrf)
		}
		status, page, _ := post(f.t, window, f.server.URL+path, values)
		return status, page
	}
}

// newInviteLink is the invite link the administration page shows after making one.
func newInviteLink(t *testing.T, page string) string {
	t.Helper()
	_, rest, ok := strings.Cut(page, `readonly value="`)
	if !ok {
		t.Fatalf("no new invite link on the page:\n%s", page)
	}
	link, _, _ := strings.Cut(rest, `"`)
	if !strings.Contains(link, "/invite?token=") {
		t.Fatalf("the new invite link: %q", link)
	}
	return link
}

func (f *fixture) acceptInviteLink(window *http.Client, link, name, email, password string) (int, string) {
	f.t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		f.t.Fatal(err)
	}
	status, page, _ := post(f.t, window, f.server.URL+"/invite", url.Values{"token": {u.Query().Get("token")}, "username": {name},
		"email": {email}, "password": {password}, "repeat": {password}})
	return status, page
}

func TestInviteLinks(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, func(c *config.Config) { c.Auth.Local.Registration = config.RegistrationInvite })
			box := f.withMail()
			ctx := context.Background()
			form := f.adminForms()

			// the sign-in page offers no form to create an account, and /register stays shut
			_, page, _ := f.authorize()
			if strings.Contains(page, "Create an account") {
				t.Fatal("the sign-in page offers to create an account")
			}
			if status, _ := f.register("mallory", "mallory@example.org", "long enough pw"); status != http.StatusForbidden {
				t.Fatalf("registering without a link: %d", status)
			}
			if info := string(mustGet(t, f.server.URL+"/api/v1/info")); !strings.Contains(info, `"registration":false,"registrationMode":"invite"`) {
				t.Fatalf("info: %s", info)
			}

			// forms that are refused
			for _, values := range []url.Values{{"days": {"0"}}, {"days": {"91"}}, {"days": {"soon"}}, {"days": {"7"}, "quota": {"plenty"}},
				{"days": {"7"}, "note": {strings.Repeat("x", 101)}}} {
				if status, page := form("/admin/invite", values); status != http.StatusBadRequest || strings.Contains(page, "/invite?token=") {
					t.Errorf("an invite link with %v: %d", values, status)
				}
			}
			if status, _ := form("/admin/invite", url.Values{"csrf": {"guessed"}, "days": {"7"}}); status != http.StatusForbidden {
				t.Fatalf("an invite link with a wrong CSRF token: %d", status)
			}
			if links, _ := f.store.InviteLinks(ctx); len(links) != 0 {
				t.Fatalf("a refused form made a link: %+v", links)
			}

			status, page := form("/admin/invite", url.Values{"note": {"for Eve"}, "days": {"3"}, "quota": {"5"}})
			if status != 200 {
				t.Fatalf("making an invite link: %d\n%s", status, page)
			}
			link := newInviteLink(t, page)
			if !strings.HasPrefix(link, f.server.URL+"/invite?token=") || !strings.Contains(page, "for Eve") || !strings.Contains(page, "5 MB") {
				t.Fatalf("the page after making a link:\n%s", page)
			}
			// the link is shown once: the page opened again lists it without its address
			if _, page := form("/admin/quota", url.Values{"user": {strconv.FormatInt(f.userID("ada"), 10)}, "quota": {"default"}}); strings.Contains(page, link) || !strings.Contains(page, "for Eve") {
				t.Fatalf("the page opened again:\n%s", page)
			}

			window := browser()
			if status, page := get(t, window, link); status != 200 || !strings.Contains(page, "You are invited") {
				t.Fatalf("the invite page: %d\n%s", status, page)
			}
			if status, page := f.acceptInviteLink(window, link, "eve", "eve@example.org", "short"); status != http.StatusBadRequest || !strings.Contains(page, "10 characters") {
				t.Fatalf("a short password: %d\n%s", status, page)
			}
			if status, page := f.acceptInviteLink(window, link, "ada", "eve@example.org", "long enough pw"); status != http.StatusConflict || !strings.Contains(page, "taken") {
				t.Fatalf("a taken name: %d\n%s", status, page)
			}
			mails := box.count()
			if status, page := f.acceptInviteLink(window, link, "eve", "eve@example.org", "long enough pw"); status != 200 || !strings.Contains(page, "Check your mail") {
				t.Fatalf("accepting the link: %d\n%s", status, page)
			}
			eve, err := f.store.UserByName(ctx, "eve")
			if err != nil || eve.Pending || eve.Disabled || eve.Quota == nil || *eve.Quota != 5<<20 {
				t.Fatalf("the invited account: %+v %v", eve, err)
			}
			verify, verifyLink := box.next(t, mails)
			if verify.to != "eve@example.org" {
				t.Fatalf("the confirmation mail: %+v", verify)
			}
			get(t, browser(), verifyLink)
			f.signIn("eve", "long enough pw").expect(200, "GET", "/me", nil)

			// used up
			if status, page := get(t, browser(), link); status != http.StatusBadRequest || !strings.Contains(page, "no longer works") {
				t.Fatalf("a used link: %d", status)
			}
			if status, _ := f.acceptInviteLink(browser(), link, "frank", "frank@example.org", "long enough pw"); status != http.StatusBadRequest {
				t.Fatalf("a link used twice: %d", status)
			}
			if _, err := f.store.UserByName(ctx, "frank"); err == nil {
				t.Fatal("a used link made a second account")
			}

			// withdrawn
			_, page = form("/admin/invite", url.Values{"days": {"7"}, "quota": {"default"}})
			withdrawn := newInviteLink(t, page)
			links, _ := f.store.InviteLinks(ctx)
			if len(links) != 1 || links[0].Quota != nil {
				t.Fatalf("the links: %+v", links)
			}
			if status, page := form("/admin/invite/withdraw", url.Values{"link": {strconv.FormatInt(links[0].ID, 10)}}); status != 200 || !strings.Contains(page, "withdrawn") {
				t.Fatalf("withdrawing: %d\n%s", status, page)
			}
			if status, _ := get(t, browser(), withdrawn); status != http.StatusBadRequest {
				t.Fatalf("a withdrawn link: %d", status)
			}
			if status, _ := form("/admin/invite/withdraw", url.Values{"link": {strconv.FormatInt(links[0].ID, 10)}}); status != http.StatusNotFound {
				t.Fatalf("withdrawing twice: %d", status)
			}
			if status, _ := get(t, browser(), f.server.URL+"/invite?token=guessed"); status != http.StatusBadRequest {
				t.Fatalf("a guessed link: %d", status)
			}
		})
	}
}

func TestInviteLinksNeedARegistrationMode(t *testing.T) {
	f := start(t, "", nil)
	form := f.adminForms()
	if status, page := form("/admin/invite", url.Values{"days": {"7"}}); status != http.StatusBadRequest || !strings.Contains(page, "switched off") {
		t.Fatalf("an invite link while registration is closed: %d\n%s", status, page)
	}
	_, page := form("/admin/quota", url.Values{"user": {strconv.FormatInt(f.userID("ada"), 10)}, "quota": {"default"}})
	if !strings.Contains(page, "Invite links work once") || strings.Contains(page, `action="/admin/invite"`) {
		t.Fatalf("the page while registration is closed:\n%s", page)
	}
	// a link made while they were on stops working when they are switched off
	if err := f.store.AddInviteLink(context.Background(), hashToken("token"), f.userID("ada"), "", nil, time.Hour); err != nil {
		t.Fatal(err)
	}
	if status, _ := get(t, browser(), f.server.URL+"/invite?token=token"); status != http.StatusBadRequest {
		t.Fatalf("an invite link while registration is closed: %d", status)
	}
	if status, _ := f.acceptInviteLink(browser(), f.server.URL+"/invite?token=token", "eve", "eve@example.org", "long enough pw"); status != http.StatusBadRequest {
		t.Fatalf("accepting an invite link while registration is closed: %d", status)
	}
}

func TestRegistrationWithApproval(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, func(c *config.Config) { c.Auth.Local.Registration = config.RegistrationApproval })
			ctx := context.Background()
			form := f.adminForms()

			if status, page := f.register("eve", "eve@example.org", "long enough pw"); status != 200 || !strings.Contains(page, "approves new accounts") {
				t.Fatalf("registering: %d\n%s", status, page)
			}
			eve, err := f.store.UserByName(ctx, "eve")
			if err != nil || !eve.Pending || !eve.Disabled {
				t.Fatalf("the new account: %+v %v", eve, err)
			}
			// the right password learns that the account waits; a wrong one learns nothing
			window, page, _ := f.authorize()
			if status, page, _ := post(t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"eve"}, "password": {"long enough pw"}}); status != http.StatusForbidden || !strings.Contains(page, "yet to approve") {
				t.Fatalf("signing in before approval: %d\n%s", status, page)
			}
			if status, page, _ := post(t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"eve"}, "password": {"wrong password"}}); status != http.StatusUnauthorized || strings.Contains(page, "approve") {
				t.Fatalf("a wrong password before approval: %d\n%s", status, page)
			}

			_, page = form("/admin/quota", url.Values{"user": {strconv.FormatInt(f.userID("ada"), 10)}, "quota": {"default"}})
			if !strings.Contains(page, "Waiting for approval") || !strings.Contains(page, "eve@example.org") {
				t.Fatalf("the administration page lists no registration:\n%s", page)
			}
			eveID := strconv.FormatInt(eve.ID, 10)
			if status, page := form("/admin/approve", url.Values{"user": {eveID}}); status != 200 || !strings.Contains(page, "approved") || strings.Contains(page, "Waiting for approval") {
				t.Fatalf("approving: %d\n%s", status, page)
			}
			f.signIn("eve", "long enough pw").expect(200, "GET", "/me", nil)
			if status, _ := form("/admin/approve", url.Values{"user": {eveID}}); status != http.StatusNotFound {
				t.Fatalf("approving twice: %d", status)
			}
			if status, _ := form("/admin/reject", url.Values{"user": {eveID}}); status != http.StatusNotFound {
				t.Fatalf("rejecting an approved account: %d", status)
			}

			f.register("frank", "frank@example.org", "long enough pw")
			frankID := strconv.FormatInt(f.userID("frank"), 10)
			if status, page := form("/admin/reject", url.Values{"user": {frankID}}); status != 200 || !strings.Contains(page, "rejected") {
				t.Fatalf("rejecting: %d\n%s", status, page)
			}
			if _, err := f.store.UserByName(ctx, "frank"); err == nil {
				t.Fatal("the rejected account is still there")
			}

			// an invite link needs no approval
			_, page = form("/admin/invite", url.Values{"days": {"1"}})
			if status, page := f.acceptInviteLink(browser(), newInviteLink(t, page), "grace", "grace@example.org", "long enough pw"); status != 200 || !strings.Contains(page, "ready") {
				t.Fatalf("accepting an invite link: %d\n%s", status, page)
			}
			f.signIn("grace", "long enough pw").expect(200, "GET", "/me", nil)
		})
	}
}

func TestApprovalIsMailed(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.Auth.Local.Registration = config.RegistrationApproval })
	box := f.withMail()
	form := f.adminForms()
	mails := box.count()
	if status, page := f.register("eve", "eve@example.org", "long enough pw"); status != 200 || !strings.Contains(page, "Check your mail") {
		t.Fatalf("registering: %d\n%s", status, page)
	}
	_, link := box.next(t, mails)
	get(t, browser(), link)
	mails = box.count()
	if status, _ := form("/admin/approve", url.Values{"user": {strconv.FormatInt(f.userID("eve"), 10)}}); status != 200 {
		t.Fatalf("approving: %d", status)
	}
	if approved, _ := box.next(t, mails); approved.to != "eve@example.org" || !strings.Contains(approved.body, "approved") {
		t.Fatalf("the approval mail: %+v", approved)
	}
	f.signIn("eve", "long enough pw").expect(200, "GET", "/me", nil)
}

func TestANewInviteLinkIsShownOnce(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.Auth.Local.Registration = config.RegistrationInvite })
	f.addUser("ada", "correct horse battery")
	if err := f.store.SetRole(context.Background(), f.userID("ada"), store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	window, page := f.adminWindow("ada", "correct horse battery")
	status, page, res := post(t, window, f.server.URL+"/admin/invite", url.Values{"csrf": {formValue(page, "csrf")}, "days": {"7"}})
	if status != 200 || res.Request.Method != http.MethodGet {
		t.Fatalf("making a link: %d %s", status, res.Request.Method)
	}
	link := newInviteLink(t, page)
	// reloading the page after the form makes no other link and shows this one no more
	status, page = get(t, window, res.Request.URL.String())
	if status != 200 || strings.Contains(page, link) || !strings.Contains(page, "invite link is made") {
		t.Fatalf("the page reloaded: %d\n%s", status, page)
	}
	if links, _ := f.store.InviteLinks(context.Background()); len(links) != 1 {
		t.Fatalf("the links: %+v", links)
	}
	// nor does another browser session
	other, _ := f.adminWindow("ada", "correct horse battery")
	shown := f.srv.newLinks.put("another session", link)
	if _, page := get(t, other, f.server.URL+"/admin?done=invite&link="+shown); strings.Contains(page, link) {
		t.Fatal("another session sees the link")
	}
}

func TestApprovalPagesTellNoAddresses(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.Auth.Local.Registration = config.RegistrationApproval })
	box := f.withMail()
	if _, err := f.store.CreateConfirmedUser(context.Background(), "ada", "ada@example.org", HashPassword("correct horse battery")); err != nil {
		t.Fatal(err)
	}
	_, taken := f.register("eve", "ada@example.org", "long enough pw")
	mails := box.count()
	_, free := f.register("frank", "frank@example.org", "long enough pw")
	box.next(t, mails)
	clean := func(page, email string) string {
		page = strings.ReplaceAll(page, email, "")
		return strings.ReplaceAll(page, formValue(page, "request"), "")
	}
	if clean(taken, "ada@example.org") != clean(free, "frank@example.org") || !strings.Contains(free, "approves new accounts") {
		t.Fatalf("a taken address answers otherwise:\n%s\n---\n%s", taken, free)
	}
	// an unconfirmed account that waits can still have its link sent again
	window, page, _ := f.authorize()
	status, page, _ := post(t, window, f.server.URL+"/login", url.Values{"request": {formValue(page, "request")}, "username": {"frank"}, "password": {"long enough pw"}})
	if status != http.StatusForbidden || !strings.Contains(page, "/verify/resend") {
		t.Fatalf("signing in unconfirmed while waiting: %d\n%s", status, page)
	}
}
