package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// formID returns the value of the hidden id field in the item that contains marker.
func formID(page, marker string) string {
	_, rest, ok := strings.Cut(page, marker)
	if !ok {
		return ""
	}
	return formValue(rest, "id")
}

func TestTheAccountDevicesPage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			laptop := f.signInOn("Laptop", "ada", "correct horse battery")
			phone := f.signInOn("Phone", "ada", "correct horse battery")
			f.signInOn("Bob's", "bob", "bob's password here")

			window, page := f.accountWindow("ada", "correct horse battery")
			csrf := formValue(page, "csrf")
			status, devices := get(t, window, f.server.URL+"/account/devices")
			if status != 200 || !strings.Contains(devices, "This browser") || !strings.Contains(devices, "Laptop") || !strings.Contains(devices, "Phone") {
				t.Fatalf("the devices page: %d\n%s", status, devices)
			}

			// a form without the right CSRF token changes nothing
			phoneID := ""
			for _, x := range laptop.sessions() {
				if x.Name == "Phone" {
					phoneID = x.ID
				}
			}
			if phoneID == "" {
				t.Fatal("no phone session")
			}
			for _, token := range []string{"", "guessed"} {
				if status, _, _ := post(t, window, f.server.URL+"/account/devices/end", url.Values{"csrf": {token}, "id": {phoneID}}); status != http.StatusForbidden {
					t.Fatalf("ending a session with the CSRF token %q: %d", token, status)
				}
			}
			phone.expect(200, "GET", "/me", nil)

			// another account cannot end ada's sign-ins
			bobWindow, bobPage := f.accountWindow("bob", "bob's password here")
			if status, _, _ := post(t, bobWindow, f.server.URL+"/account/devices/end", url.Values{"csrf": {formValue(bobPage, "csrf")}, "id": {phoneID}}); status != http.StatusNotFound {
				t.Fatalf("bob ending ada's session: %d", status)
			}
			if _, page := get(t, bobWindow, f.server.URL+"/account/devices"); strings.Contains(page, "Laptop") || strings.Contains(page, "Phone") {
				t.Fatal("bob's devices page shows ada's devices")
			}

			if status, page, _ := post(t, window, f.server.URL+"/account/devices/end", url.Values{"csrf": {csrf}, "id": {phoneID}}); status != 200 || !strings.Contains(page, "That sign-in is ended") {
				t.Fatalf("ending the phone's session: %d\n%s", status, page)
			}
			phone.expect(401, "GET", "/me", nil)
			if _, devices := get(t, window, f.server.URL+"/account/devices"); strings.Contains(devices, "Phone") {
				t.Fatal("the phone is still listed")
			}

			// ending the browser's own sign-in signs the window out
			_, devices = get(t, window, f.server.URL+"/account/devices")
			own := formID(devices, "This browser")
			if own == "" {
				t.Fatal("no current session on the page")
			}
			if status, page, _ := post(t, window, f.server.URL+"/account/devices/end", url.Values{"csrf": {csrf}, "id": {own}}); status != 200 || !strings.Contains(page, "Sign in") {
				t.Fatalf("ending the browser's own session: %d\n%s", status, page)
			}
			if _, page := get(t, window, f.server.URL+"/account/devices"); !strings.Contains(page, "Sign in") {
				t.Fatal("the devices page after signing out")
			}
		})
	}
}

// accountWindowProvider signs in to the account page through the provider, for an account without a password.
func (f *fixture) accountWindowProvider(provider string) (*http.Client, string) {
	f.t.Helper()
	window := browser()
	_, page := get(f.t, window, f.server.URL+"/account")
	_, rest, ok := strings.Cut(page, `href="/oidc/`+provider+`/start?account=1"`)
	if !ok {
		f.t.Fatalf("no provider sign-in on the account page's sign-in:\n%s", page)
	}
	href := "/oidc/" + provider + "/start?account=1"
	status, page := get(f.t, window, f.server.URL+href)
	_ = rest
	if status != 200 || !strings.Contains(page, "Your account") {
		f.t.Fatalf("signing in to the account page through the provider: %d\n%s", status, page)
	}
	return window, page
}

func TestTheAccountMethodsPage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			idp2 := newIssuer(t)
			f := start(t, database, func(c *config.Config) {
				withProviderConfig(idp)(c)
				yes := true
				c.Auth.OIDC.Providers = append(c.Auth.OIDC.Providers, config.OIDCProvider{ID: "other", Name: "Other", Issuer: idp2.server.URL,
					ClientID: "brainspace", ClientSecret: "secret", Scopes: []string{"openid"}, CreateUsers: &yes})
			})
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			ada, _ := f.store.UserByName(ctx, "ada")
			if err := f.store.LinkIdentity(ctx, ada.ID, idp.server.URL, "sub-1"); err != nil {
				t.Fatal(err)
			}

			window, page := f.accountWindow("ada", "correct horse battery")
			csrf := formValue(page, "csrf")
			status, methods := get(t, window, f.server.URL+"/account/methods")
			if status != 200 || !strings.Contains(methods, "Company") || !strings.Contains(methods, "linked") || !strings.Contains(methods, "Password") {
				t.Fatalf("the methods page: %d\n%s", status, methods)
			}
			id := formID(methods, "Company")
			if id == "" {
				t.Fatal("no identity on the page")
			}
			if status, _, _ := post(t, window, f.server.URL+"/account/methods/unlink", url.Values{"csrf": {"guessed"}, "id": {id}}); status != http.StatusForbidden {
				t.Fatalf("unlinking without the CSRF token: %d", status)
			}
			if status, _, _ := post(t, window, f.server.URL+"/account/methods/unlink", url.Values{"csrf": {csrf}, "id": {"nosuch"}}); status != http.StatusNotFound {
				t.Fatalf("unlinking an unknown identity: %d", status)
			}
			// unlinking goes to the link window, which asks for the password or a linked provider first
			if status, page, _ := post(t, window, f.server.URL+"/account/methods/unlink", url.Values{"csrf": {csrf}, "id": {id}}); status != 200 || !strings.Contains(page, "Confirm it is you") {
				t.Fatalf("unlinking: %d\n%s", status, page)
			}
			if ids, _ := f.store.Identities(ctx, ada.ID); len(ids) != 1 {
				t.Fatal("the identity was unlinked without the proof")
			}

			// an account that signs in through the provider only can set a password from the page
			graceWindow, gracePage := f.accountWindowProvider("other")
			graceCSRF := formValue(gracePage, "csrf")
			_, methods = get(t, graceWindow, f.server.URL+"/account/methods")
			if !strings.Contains(methods, "None: this account signs in through a provider only") || !strings.Contains(methods, "Set a password") {
				t.Fatalf("the provider-only account's methods page:\n%s", methods)
			}
			graceID := formID(methods, "Other")
			if status, page, _ := post(t, graceWindow, f.server.URL+"/account/methods/unlink", url.Values{"csrf": {graceCSRF}, "id": {graceID}}); status != http.StatusConflict || !strings.Contains(page, "last way to sign in") {
				t.Fatalf("unlinking the last way to sign in: %d\n%s", status, page)
			}
			if status, page, _ := post(t, graceWindow, f.server.URL+"/account/methods/password", url.Values{"csrf": {graceCSRF}}); status != 200 || !strings.Contains(page, "Confirm it is you") {
				t.Fatalf("setting a first password: %d\n%s", status, page)
			}
			// the provider not linked yet is offered to link
			if !strings.Contains(methods, "Link Company") {
				t.Fatal("the unlinked provider is not offered on the page")
			}
			if status, page, _ := post(t, graceWindow, f.server.URL+"/account/methods/link", url.Values{"csrf": {graceCSRF}, "provider": {"idp"}}); status != 200 || !strings.Contains(page, "Confirm it is you") {
				t.Fatalf("linking a provider: %d\n%s", status, page)
			}
		})
	}
}

func TestTheAccountStoragePage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			ada := f.signIn("ada", "correct horse battery")
			bob := f.signIn("bob", "bob's password here")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))

			// the page needs the browser session
			if _, page := get(t, browser(), f.server.URL+"/account/storage"); !strings.Contains(page, "Sign in") {
				t.Fatal("the storage page without a browser session")
			}

			window, _ := f.accountWindow("ada", "correct horse battery")
			status, page := get(t, window, f.server.URL+"/account/storage")
			if status != 200 || !strings.Contains(page, deck) || !strings.Contains(page, "used") || !strings.Contains(page, "4.0 MB") {
				t.Fatalf("the storage page: %d\n%s", status, page)
			}

			bobWindow, _ := f.accountWindow("bob", "bob's password here")
			if _, page := get(t, bobWindow, f.server.URL+"/account/storage"); !strings.Contains(page, "No decks of your own yet") || strings.Contains(page, deck) {
				t.Fatal("bob's storage page shows ada's deck")
			}

			// the same as JSON for an app
			var storage struct {
				UsedBytes  int64 `json:"usedBytes"`
				QuotaBytes int64 `json:"quotaBytes"`
				Decks      []struct {
					ID    string `json:"id"`
					Bytes int64  `json:"bytes"`
				} `json:"decks"`
			}
			if err := json.Unmarshal(ada.expect(200, "GET", "/account/storage", nil), &storage); err != nil {
				t.Fatal(err)
			}
			if storage.UsedBytes <= 0 || storage.QuotaBytes != 4<<20 || len(storage.Decks) != 1 || storage.Decks[0].ID != deck || storage.Decks[0].Bytes != storage.UsedBytes {
				t.Fatalf("ada's storage as JSON: %+v", storage)
			}
			storage.Decks = nil
			if err := json.Unmarshal(bob.expect(200, "GET", "/account/storage", nil), &storage); err != nil {
				t.Fatal(err)
			}
			if storage.UsedBytes != 0 || len(storage.Decks) != 0 {
				t.Fatalf("bob's storage as JSON: %+v", storage)
			}
		})
	}
}

func TestTheAccountDecksPage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			ada := f.signIn("ada", "correct horse battery")
			bob := f.signIn("bob", "bob's password here")
			ada.expect(204, "PUT", "/keys", []byte(`{"publicKey":"ada-public"}`))
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))

			adaWindow, adaPage := f.accountWindow("ada", "correct horse battery")
			adaCSRF := formValue(adaPage, "csrf")
			bobWindow, bobPage := f.accountWindow("bob", "bob's password here")
			bobCSRF := formValue(bobPage, "csrf")

			status, page := get(t, adaWindow, f.server.URL+"/account/decks")
			if status != 200 || !strings.Contains(page, deck) || !strings.Contains(page, "owner: ada") || !strings.Contains(page, "bob") || !strings.Contains(page, "End sharing") {
				t.Fatalf("ada's decks page: %d\n%s", status, page)
			}
			if _, page := get(t, bobWindow, f.server.URL+"/account/decks"); !strings.Contains(page, deck) || !strings.Contains(page, "owner: ada") ||
				!strings.Contains(page, "Leave this deck") || strings.Contains(page, "End sharing") {
				t.Fatal("bob's decks page")
			}

			// without the CSRF token nothing changes
			if status, _, _ := post(t, bobWindow, f.server.URL+"/account/decks/leave", url.Values{"doc": {deck}}); status != http.StatusForbidden {
				t.Fatalf("leaving without the CSRF token: %d", status)
			}
			if member, _ := f.store.IsMember(ctx, mustDoc(t, f, "ada", deck), mustUser(t, f, "bob").ID); !member {
				t.Fatal("bob left without a CSRF token")
			}

			// a member who is not the owner cannot end sharing with anyone
			if status, page, _ := post(t, bobWindow, f.server.URL+"/account/decks/unshare", url.Values{"csrf": {bobCSRF}, "doc": {deck}, "name": {"ada"}}); status != http.StatusForbidden ||
				!strings.Contains(page, "Only the owner") {
				t.Fatalf("bob ending sharing: %d\n%s", status, page)
			}
			// the owner cannot leave their own deck, and cannot end sharing with themselves
			if status, page, _ := post(t, adaWindow, f.server.URL+"/account/decks/leave", url.Values{"csrf": {adaCSRF}, "doc": {deck}}); status != http.StatusForbidden ||
				!strings.Contains(page, "You own that deck") {
				t.Fatalf("ada leaving their own deck: %d\n%s", status, page)
			}
			if status, page, _ := post(t, adaWindow, f.server.URL+"/account/decks/unshare", url.Values{"csrf": {adaCSRF}, "doc": {deck}, "name": {"ada"}}); status != http.StatusBadRequest ||
				!strings.Contains(page, "its owner") {
				t.Fatalf("ada ending sharing with herself: %d\n%s", status, page)
			}

			// bob leaves the deck
			if status, page, _ := post(t, bobWindow, f.server.URL+"/account/decks/leave", url.Values{"csrf": {bobCSRF}, "doc": {deck}}); status != 200 || !strings.Contains(page, "You left the deck") {
				t.Fatalf("bob leaving: %d\n%s", status, page)
			}
			if member, _ := f.store.IsMember(ctx, mustDoc(t, f, "ada", deck), mustUser(t, f, "bob").ID); member {
				t.Fatal("bob is still a member after leaving")
			}
			if got := string(bob.expect(200, "GET", "/docs", nil)); strings.Contains(got, deck) {
				t.Fatal("bob's app still lists the deck")
			}
			if _, page := get(t, bobWindow, f.server.URL+"/account/decks"); !strings.Contains(page, "No decks yet") {
				t.Fatal("bob's decks page after leaving")
			}

			// ada shares again, then ends the sharing
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			if status, page, _ := post(t, adaWindow, f.server.URL+"/account/decks/unshare", url.Values{"csrf": {adaCSRF}, "doc": {deck}, "name": {"bob"}}); status != 200 ||
				!strings.Contains(page, "Sharing with that person is ended") {
				t.Fatalf("ada ending the sharing: %d\n%s", status, page)
			}
			if member, _ := f.store.IsMember(ctx, mustDoc(t, f, "ada", deck), mustUser(t, f, "bob").ID); member {
				t.Fatal("bob is still a member after the unshare")
			}
			bob.expect(404, "GET", "/docs/"+deck+"/updates", nil)

			// a deck the account does not have is not there
			if status, page, _ := post(t, bobWindow, f.server.URL+"/account/decks/leave", url.Values{"csrf": {bobCSRF}, "doc": {deck}}); status != http.StatusNotFound {
				t.Fatalf("leaving a deck bob is not in: %d\n%s", status, page)
			}
		})
	}
}

func mustUser(t *testing.T, f *fixture, name string) *store.User {
	t.Helper()
	u, err := f.store.UserByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func mustDoc(t *testing.T, f *fixture, owner, id string) *store.Doc {
	t.Helper()
	doc, err := f.store.Doc(context.Background(), mustUser(t, f, owner).ID, id)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}
