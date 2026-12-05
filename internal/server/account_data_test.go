package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// accountExportGet asks for the data download on the account page without following redirects, so a sign-in's
// redirect can be seen.
func accountExportGet(t *testing.T, window *http.Client, base string) (int, http.Header, []byte) {
	t.Helper()
	client := &http.Client{Jar: window.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(base + "/account/export")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, body
}

// unzip reads a download into its files by name.
func unzip(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("the download is not a zip archive: %v", err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = b
	}
	return out
}

// checkData checks a download of ada's data: everything of hers in it, nothing she cannot read herself.
func checkData(t *testing.T, raw []byte) {
	t.Helper()
	files := unzip(t, raw)
	var account exportAccount
	if err := json.Unmarshal(files["account.json"], &account); err != nil {
		t.Fatalf("account.json: %v\n%s", err, files["account.json"])
	}
	if account.Name != "ada" || !strings.Contains(account.Keys, "ada's wrapped vault") {
		t.Fatalf("the download's account: %+v", account)
	}
	if len(account.Identities) != 1 || account.Identities[0].Issuer != "https://id.example" || account.Identities[0].Subject != "sub-ada" {
		t.Fatalf("the identities: %+v", account.Identities)
	}
	if len(account.Sessions) == 0 {
		t.Fatal("no sign-ins in the download")
	}
	for _, x := range account.Sessions {
		if len(x.ID) != 22 {
			t.Fatalf("a sign-in's raw id in the download: %q", x.ID)
		}
	}

	// exactly ada's documents: her own two and the one bob shared with her
	docs := map[string]bool{}
	for name := range files {
		if rest, ok := strings.CutPrefix(name, "docs/"); ok {
			docs[strings.SplitN(rest, "/", 2)[0]] = true
		}
	}
	if len(docs) != 3 || !docs[deck] || !docs["user"] || !docs[bobDeck] {
		t.Fatalf("the download's documents: %v", docs)
	}

	docJSON := func(id string) exportDoc {
		var d exportDoc
		if err := json.Unmarshal(files["docs/"+id+"/doc.json"], &d); err != nil {
			t.Fatalf("docs/%s/doc.json: %v", id, err)
		}
		return d
	}
	own := docJSON(deck)
	if own.Role != "owner" || own.Owner != "ada" || own.Seq != 2 || own.Bytes == 0 {
		t.Fatalf("ada's deck in the download: %+v", own)
	}
	if len(own.Updates) != 2 || own.Updates[0].Seq != 1 || string(files["docs/"+deck+"/"+own.Updates[0].File]) != "card one" ||
		own.Updates[1].Seq != 2 || string(files["docs/"+deck+"/"+own.Updates[1].File]) != "card two" {
		t.Fatalf("the deck's updates: %+v", own.Updates)
	}
	if len(own.Keys) != 1 || own.Keys[0].ID != "aaaaaaaaaaaaaaaa" || string(files["docs/"+deck+"/"+own.Keys[0].File]) != "key for ada" {
		t.Fatalf("the deck's keys: %+v", own.Keys)
	}
	if len(own.Media) != 1 || own.Media[0].ID != image || string(files["docs/"+deck+"/"+own.Media[0].File]) != "image bytes" {
		t.Fatalf("the deck's images: %+v", own.Media)
	}
	if user := docJSON("user"); len(user.Updates) != 1 || string(files["docs/user/"+user.Updates[0].File]) != "ada's progress" {
		t.Fatalf("ada's user document: %+v", user)
	}
	// the deck shared with ada comes with the role and owner it has for her
	shared := docJSON(bobDeck)
	if shared.Role != "read" || shared.Owner != "bob" || len(shared.Updates) != 1 ||
		string(files["docs/"+bobDeck+"/"+shared.Updates[0].File]) != "bob's shared card" {
		t.Fatalf("the deck shared with ada: %+v", shared)
	}

	// nothing of bob's that ada cannot read herself
	for _, other := range []string{"bob's secret", "bob's progress", "bob's vault", "bob-public", bobImage, bobSecret} {
		if bytes.Contains(raw, []byte(other)) {
			t.Fatalf("the download holds %q, which is not ada's to read", other)
		}
		for name, content := range files {
			if bytes.Contains(content, []byte(other)) {
				t.Fatalf("the download's file %s holds %q, which is not ada's to read", name, other)
			}
		}
	}
}

const (
	image     = "abababababababababababababababababababababababababababababababab"
	bobImage  = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	bobDeck   = "d-99999999-8888-7777-6666-555555555555"
	bobSecret = "d-00000000-1111-2222-3333-444444444444"
)

func TestDownloadingTheAccountsData(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			ada := f.signIn("ada", "correct horse battery")
			bob := f.signIn("bob", "bob's password here")

			ada.expect(204, "PUT", "/keys", []byte(`{"publicKey":"ada-public","vault":"ada's wrapped vault"}`))
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card one"))
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card two"))
			ada.expect(204, "PUT", "/docs/"+deck+"/keys/aaaaaaaaaaaaaaaa", []byte(`{"ada":"a2V5IGZvciBhZGE="}`))
			ada.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image bytes"))
			ada.expect(200, "POST", "/docs/user/updates", []byte("ada's progress"))
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public","vault":"bob's vault"}`))
			bob.expect(200, "POST", "/docs/"+bobDeck+"/updates", []byte("bob's shared card"))
			bob.expect(200, "POST", "/docs/"+bobSecret+"/updates", []byte("bob's secret"))
			bob.expect(204, "PUT", "/docs/"+bobSecret+"/media/"+bobImage, []byte("bob's image"))
			bob.expect(200, "POST", "/docs/user/updates", []byte("bob's progress"))
			bob.expect(204, "PUT", "/docs/"+bobDeck+"/members/ada", []byte(`{"role":"read","keys":[]}`))
			user, err := f.store.UserByName(ctx, "ada")
			if err != nil {
				t.Fatal(err)
			}
			if err := f.store.LinkIdentity(ctx, user.ID, "https://id.example", "sub-ada"); err != nil {
				t.Fatal(err)
			}

			// an app gets the download through the API
			status, body, header := ada.call("GET", "/account/export", nil)
			if status != 200 {
				t.Fatalf("the API download: %d %s", status, body)
			}
			if header.Get("Content-Type") != "application/zip" ||
				!strings.HasPrefix(header.Get("Content-Disposition"), `attachment; filename="brainspace-ada-`) ||
				!strings.HasSuffix(header.Get("Content-Disposition"), `.zip"`) {
				t.Fatalf("the download's headers: %v", header)
			}
			checkData(t, body)

			// the account page offers it and serves it to the browser session
			window, page := f.accountWindow("ada", "correct horse battery")
			if !strings.Contains(page, `href="/account/export"`) || !strings.Contains(page, `href="/account/delete"`) {
				t.Fatalf("the account page does not link to the download and the deletion:\n%s", page)
			}
			status, header, body = accountExportGet(t, window, f.server.URL)
			if status != 200 || header.Get("Content-Type") != "application/zip" {
				t.Fatalf("the page's download: %d %s", status, header.Get("Content-Type"))
			}
			checkData(t, body)

			// without a browser session the download sends to sign in, and the API wants a token
			if status, header, _ := accountExportGet(t, browser(), f.server.URL); status != http.StatusSeeOther || header.Get("Location") != "/account" {
				t.Fatalf("an anonymous download: %d %s", status, header.Get("Location"))
			}
			res, err := http.Get(f.server.URL + "/api/v1/account/export")
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("the API download without a token: %d", res.StatusCode)
			}
		})
	}
}

func TestDeletingTheAccountOnItsPage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			ada := f.signIn("ada", "correct horse battery")
			bob := f.signIn("bob", "bob's password here")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			ada.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image bytes"))
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"read","keys":[]}`))
			bob.expect(200, "POST", "/docs/user/updates", []byte("bob's progress"))
			user, err := f.store.UserByName(ctx, "ada")
			if err != nil {
				t.Fatal(err)
			}
			doc, err := f.store.Doc(ctx, user.ID, deck)
			if err != nil {
				t.Fatal(err)
			}
			images := mediaDir(f.cfg.DataDir, doc.PK)

			// without a session the deletion page sends to sign in
			client := &http.Client{Jar: nil, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			res, err := client.Get(f.server.URL + "/account/delete")
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/account" {
				t.Fatalf("an anonymous deletion page: %d %s", res.StatusCode, res.Header.Get("Location"))
			}

			window, page := f.accountWindow("ada", "correct horse battery")
			csrf := formValue(page, "csrf")
			form := url.Values{"csrf": {csrf}, "password": {"correct horse battery"}}

			// the CSRF token is checked
			for _, token := range []string{"", "guessed", strings.Repeat("0", 32)} {
				bad := url.Values{"csrf": {token}, "password": {"correct horse battery"}}
				if status, _, _ := post(t, window, f.server.URL+"/account/delete", bad); status != http.StatusForbidden {
					t.Fatalf("a deletion with the CSRF token %q: %d", token, status)
				}
			}
			// a wrong password is refused
			wrong := url.Values{"csrf": {csrf}, "password": {"a wrong password"}}
			if status, page, _ := post(t, window, f.server.URL+"/account/delete", wrong); status != http.StatusForbidden || !strings.Contains(page, "password is wrong") {
				t.Fatalf("a wrong password: %d\n%s", status, page)
			}
			if _, err := f.store.UserByName(ctx, "ada"); err != nil {
				t.Fatalf("the account was deleted with a wrong password: %v", err)
			}

			// the page names the shared deck that the deletion deletes for bob too
			if _, page := get(t, window, f.server.URL+"/account/delete"); !strings.Contains(page, "<li>"+deck+"</li>") ||
				!strings.Contains(page, "deleted for\nthem too") {
				t.Fatalf("the deletion page does not name the shared deck:\n%s", page)
			}
			events := eventsOf(t, f, bob.access)
			if status, page, _ := post(t, window, f.server.URL+"/account/delete", form); status != 200 || !strings.Contains(page, "Signed out") {
				t.Fatalf("deleting the account: %d\n%s", status, page)
			}
			if got := events(); got != "event: doc\ndata: "+deck+"\n\n" {
				t.Fatalf("bob's apps are not told the shared deck is gone: %q", got)
			}
			// the browser cookie is cleared
			u, _ := url.Parse(f.server.URL)
			for _, c := range window.Jar.Cookies(u) {
				if c.Name == accountCookie {
					t.Fatal("the browser session cookie is still in the window")
				}
			}
			// the account, its deck and its images are gone, and its sign-ins ended
			if _, err := f.store.UserByName(ctx, "ada"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the deleted account: %v", err)
			}
			if _, err := f.store.Doc(ctx, user.ID, deck); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the deleted account's deck: %v", err)
			}
			if _, err := os.Stat(images); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the deleted account's images: %v", err)
			}
			if sessions, err := f.store.Sessions(ctx, user.ID); err != nil || len(sessions) != 0 {
				t.Fatalf("the ended sign-ins: %v %v", sessions, err)
			}
			ada.expect(401, "GET", "/me", nil)
			// the account page and the download ask for a sign-in again
			if _, page := get(t, window, f.server.URL+"/account"); strings.Contains(page, "Your account") {
				t.Fatal("still signed in after the deletion")
			}
			if status, header, _ := accountExportGet(t, window, f.server.URL); status != http.StatusSeeOther || header.Get("Location") != "/account" {
				t.Fatalf("the download after the deletion: %d %s", status, header.Get("Location"))
			}
			// bob is untouched
			bob.expect(200, "GET", "/me", nil)
			if got := bob.updates("user", 0); got[1] != "bob's progress" {
				t.Fatalf("bob's own document: %v", got)
			}
			bob.expect(404, "GET", "/docs/"+deck+"/updates?after=0", nil)
		})
	}
}

func TestDeletingAnAccountWithoutAPassword(t *testing.T) {
	f := start(t, "", nil)
	ctx := context.Background()
	oidcOnly, err := f.store.CreateUser(ctx, "ida", "", "")
	if err != nil {
		t.Fatal(err)
	}
	cookie := randomToken()
	if err := f.store.AddBrowserSession(ctx, hashToken(cookie), oidcOnly.ID, "", "", browserTTL); err != nil {
		t.Fatal(err)
	}
	jar := browser()
	u, _ := url.Parse(f.server.URL)
	jar.Jar.SetCookies(u, []*http.Cookie{{Name: accountCookie, Value: cookie}})
	if status, page := get(t, jar, f.server.URL+"/account/delete"); status != 200 || !strings.Contains(page, "no password") {
		t.Fatalf("the deletion page of an account without a password: %d\n%s", status, page)
	}
	_, page := get(t, jar, f.server.URL+"/account")
	form := url.Values{"csrf": {formValue(page, "csrf")}, "password": {"any password at all"}}
	if status, page, _ := post(t, jar, f.server.URL+"/account/delete", form); status != http.StatusForbidden || !strings.Contains(page, "no password") {
		t.Fatalf("deleting an account without a password: %d\n%s", status, page)
	}
	if _, err := f.store.UserByName(ctx, "ida"); err != nil {
		t.Fatalf("the account was deleted without a password: %v", err)
	}
}

func TestDeletingTheAccountThroughTheAPI(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			f.addUser("bob", "bob's password here")
			f.addUser("carol", "carol's password here")
			ada := f.signIn("ada", "correct horse battery")
			bob := f.signIn("bob", "bob's password here")
			carol := f.signIn("carol", "carol's password here")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			carol.expect(204, "PUT", "/keys", []byte(`{"publicKey":"carol-public"}`))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"read","keys":[]}`))

			ada.expect(400, "DELETE", "/account", []byte(`not json`))
			ada.expect(403, "DELETE", "/account", []byte(`{"password":"a wrong password"}`))
			ada.expect(202, "PUT", "/docs/"+deck+"/members/carol?invite=1", []byte(`{"role":"read","keys":[]}`))
			bobEvents, carolEvents := eventsOf(t, f, bob.access), eventsOf(t, f, carol.access)
			ada.expect(204, "DELETE", "/account", []byte(`{"password":"correct horse battery"}`))
			if got := bobEvents(); got != "event: doc\ndata: "+deck+"\n\n" {
				t.Fatalf("the member is not told the deck is gone: %q", got)
			}
			if got := carolEvents(); got != "event: invitations\ndata: \n\n" {
				t.Fatalf("the invitee is not told the invitation is gone: %q", got)
			}
			bob.expect(404, "GET", "/docs/"+deck+"/updates?after=0", nil)
			if got := string(carol.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("carol's invitations after the owner's account is deleted: %s", got)
			}
			ada.expect(401, "GET", "/me", nil)
			if _, err := f.store.UserByName(context.Background(), "ada"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the deleted account: %v", err)
			}
			bob.expect(200, "GET", "/me", nil)
		})
	}
}

// eventsOf opens the event stream of the token and returns a function that reads its next event.
func eventsOf(t *testing.T, f *fixture, access string) func() string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	buffer := make([]byte, 256)
	_, _ = res.Body.Read(buffer)
	return func() string {
		n, _ := res.Body.Read(buffer)
		return string(buffer[:n])
	}
}

func TestImagesLeftByADeletionAreNotedAndRemovedLater(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes the folder in spite of its permissions")
	}
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			ada := f.signIn("ada", "correct horse battery")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			ada.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image bytes"))
			user, _ := f.store.UserByName(ctx, "ada")
			doc, err := f.store.Doc(ctx, user.ID, deck)
			if err != nil {
				t.Fatal(err)
			}
			images := mediaDir(f.cfg.DataDir, doc.PK)
			media := filepath.Dir(images)
			if err := os.Chmod(media, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(media, 0o750) })

			ada.expect(204, "DELETE", "/account", []byte(`{"password":"correct horse battery"}`))
			if _, err := f.store.UserByName(ctx, "ada"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the account is kept when its images cannot be removed: %v", err)
			}
			if _, err := os.Stat(images); err != nil {
				t.Fatalf("the test meant the images to stay: %v", err)
			}
			left, err := f.store.MediaCleanups(ctx)
			if err != nil || len(left) != 1 || left[0].DocPK != doc.PK || left[0].Owner != "ada" || left[0].Attempts != 1 ||
				left[0].LastError == "" {
				t.Fatalf("the images left on the disk are not noted: %+v %v", left, err)
			}

			if err := RemoveLeftImages(ctx, f.store, f.cfg.DataDir); err == nil {
				t.Fatal("trying again while the folder is still read-only does not fail")
			}
			if left, _ := f.store.MediaCleanups(ctx); len(left) != 1 || left[0].Attempts != 2 {
				t.Fatalf("the second try is not counted: %+v", left)
			}

			if err := os.Chmod(media, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := RemoveLeftImages(ctx, f.store, f.cfg.DataDir); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(images); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the images after trying again: %v", err)
			}
			if left, err := f.store.MediaCleanups(ctx); err != nil || len(left) != 0 {
				t.Fatalf("still noted after the removal: %+v %v", left, err)
			}
		})
	}
}

func TestImageFilesNoDocumentListsAreRemoved(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			ada := f.signIn("ada", "correct horse battery")
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
			ada.expect(204, "PUT", "/docs/"+deck+"/media/"+image, []byte("image bytes"))
			user, _ := f.store.UserByName(ctx, "ada")
			doc, err := f.store.Doc(ctx, user.ID, deck)
			if err != nil {
				t.Fatal(err)
			}
			images := mediaDir(f.cfg.DataDir, doc.PK)
			unlisted := filepath.Join(images, strings.Repeat("cd", 32))
			staleUpload := filepath.Join(images, image+".tmp-1")
			runningUpload := filepath.Join(images, image+".tmp-2")
			otherFile := filepath.Join(images, "notes.txt")
			deletedDoc := filepath.Join(mediaDir(f.cfg.DataDir, doc.PK+1000), strings.Repeat("ef", 32))
			for _, path := range []string{unlisted, staleUpload, runningUpload, otherFile, deletedDoc} {
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("left"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			old := time.Now().Add(-25 * time.Hour)
			if err := os.Chtimes(staleUpload, old, old); err != nil {
				t.Fatal(err)
			}

			if err := f.srv.removeUnlistedImages(ctx); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{unlisted, staleUpload} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s is left: %v", filepath.Base(path), err)
				}
			}
			for _, path := range []string{filepath.Join(images, image), runningUpload, otherFile, deletedDoc} {
				if _, err := os.Stat(path); err != nil {
					t.Errorf("%s is removed: %v", filepath.Base(path), err)
				}
			}
			ada.expect(200, "GET", "/docs/"+deck+"/media/"+image, nil)
		})
	}
}
