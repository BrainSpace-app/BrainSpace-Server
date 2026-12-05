package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// Downloading and deleting the account's data, on the account page and as JSON for the apps. Everything in a
// download is still encrypted: the server stores bytes and cannot read them.

var _ = must(pages.Parse(`
{{define "accountDelete"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Delete your account</h1><p {{card "description" "host"}}>{{.Name}} on {{.Host}}</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
{{if .HasPassword}}
<p>This deletes the account, every deck it owns with all their updates and images, and ends every sign-in of it, in
the apps and here. {{if .DeletionWait}}Once the password is right, the account is signed out everywhere and deleted
for good after {{.DeletionWait}}; until then, sign in on this page again to keep it.{{else}}The account is deleted as
soon as the password is right.{{end}} Wrong passwords are counted as at sign-in, with a wait after too many.</p>
{{if .Shared}}<div {{alert "destructive"}}><div {{alertDescription}}><p>These decks of yours are shared with others and are deleted for
them too:</p><ul>{{range .Shared}}<li>{{.}}</li>{{end}}</ul><p>To keep one for them, hand it over to a member with
write first.</p></div></div>{{end}}
<form method="post" action="/account/delete" class="form-grid">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <label>Password of {{.Name}}<input {{input}} name="password" type="password" autocomplete="current-password" required autofocus></label>
  <button {{button "destructive" "default"}}>Delete the account</button>
</form>
{{else}}
<div {{alert "default"}}><div {{alertDescription}}><p>This account signs in through a provider and has no password here. Set one first,
in an app or on the account page, to delete the account.</p></div></div>
{{end}}
<p class="muted small">The account password is not the sync password that encrypts the decks.</p>
{{template "foot" .}}{{end}}
`))

var _ = must(pages.Parse(`
{{define "accountDeleting"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Your account is to be deleted</h1><p {{card "description" "host"}}>{{.Name}} on {{.Host}}</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
<p>This account was deleted on its account page or in an app. It is deleted for good, with every deck it owns, on
{{.DeleteAt}}. Until then it cannot sign in to the apps.</p>
<form method="post" action="/account/keep" class="row">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <button {{button "default" "default"}}>Keep the account</button>
</form>
<form method="post" action="/account/logout" class="row">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <button {{button "outline" "default"}} name="at" value="">Sign out</button>
</form>
{{template "foot" .}}{{end}}
`))

// The download is a zip archive: account.json names the account and its sign-ins and linked providers, and every
// document has a folder of its own with its updates, wrapped keys and images exactly as the server stores them,
// plus a doc.json that says what each file is. The ids in the paths match their patterns, so they are safe as file
// names.

type exportAccount struct {
	Name        string           `json:"name"`
	DisplayName string           `json:"displayName"`
	Email       string           `json:"email"`
	Keys        string           `json:"keys"`
	ExportedAt  time.Time        `json:"exportedAt"`
	Identities  []exportIdentity `json:"identities"`
	Sessions    []exportSession  `json:"sessions"`
}

type exportDoc struct {
	ID      string         `json:"id"`
	Owner   string         `json:"owner"`
	Role    string         `json:"role"`
	Seq     int64          `json:"seq"`
	Bytes   int64          `json:"bytes"`
	Updates []exportUpdate `json:"updates"`
	Keys    []exportKey    `json:"keys"`
	Media   []exportMedia  `json:"media"`
}

type exportUpdate struct {
	Seq  int64  `json:"seq"`
	File string `json:"file"`
}

type exportKey struct {
	ID   string `json:"id"`
	File string `json:"file"`
}

type exportMedia struct {
	ID   string `json:"id"`
	File string `json:"file"`
}

type exportIdentity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

type exportSession struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  *time.Time `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	EndsAt     time.Time  `json:"endsAt"`
}

// exportArchive builds the account's download: everything the server holds for it, still encrypted, as a zip. The
// sign-ins are named by their API ids, not by the sessions themselves, which are secrets.
func (s *Server) exportArchive(user *store.User, data *store.AccountData) ([]byte, error) {
	known := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	account := exportAccount{Name: data.Name, DisplayName: data.DisplayName, Email: data.Email, Keys: data.Keys, ExportedAt: time.Now().UTC(),
		Identities: []exportIdentity{}, Sessions: []exportSession{}}
	for _, i := range data.Identities {
		account.Identities = append(account.Identities, exportIdentity{Issuer: i.Issuer, Subject: i.Subject})
	}
	for _, x := range data.Sessions {
		account.Sessions = append(account.Sessions, exportSession{ID: sessionID(x.ID), Name: x.Name,
			CreatedAt: known(x.CreatedAt), LastUsedAt: known(x.LastUsedAt), EndsAt: x.EndsAt})
	}

	buf := &bytes.Buffer{}
	archive := zip.NewWriter(buf)
	writeJSON := func(name string, value any) error {
		entry, err := archive.Create(name)
		if err != nil {
			return err
		}
		return json.NewEncoder(entry).Encode(value)
	}
	writeBytes := func(name string, raw []byte) error {
		entry, err := archive.Create(name)
		if err != nil {
			return err
		}
		_, err = entry.Write(raw)
		return err
	}
	for _, doc := range data.Docs {
		dir := "docs/" + doc.ID + "/"
		manifest := exportDoc{ID: doc.ID, Owner: doc.Owner, Role: doc.Role, Seq: doc.LastSeq, Bytes: doc.Bytes,
			Updates: []exportUpdate{}, Keys: []exportKey{}, Media: []exportMedia{}}
		for _, u := range doc.Updates {
			file := "updates/" + strconv.FormatInt(u.Seq, 10)
			if err := writeBytes(dir+file, u.Data); err != nil {
				return nil, err
			}
			manifest.Updates = append(manifest.Updates, exportUpdate{Seq: u.Seq, File: file})
		}
		for _, k := range doc.Keys {
			file := "keys/" + k.ID
			if err := writeBytes(dir+file, k.Wrapped); err != nil {
				return nil, err
			}
			manifest.Keys = append(manifest.Keys, exportKey{ID: k.ID, File: file})
		}
		for _, id := range doc.Media {
			raw, err := os.ReadFile(filepath.Join(mediaDir(s.cfg.DataDir, doc.PK), id))
			if errors.Is(err, os.ErrNotExist) {
				continue // an image row whose file is gone is left out
			}
			if err != nil {
				return nil, err
			}
			file := "media/" + id
			if err := writeBytes(dir+file, raw); err != nil {
				return nil, err
			}
			manifest.Media = append(manifest.Media, exportMedia{ID: id, File: file})
		}
		if err := writeJSON(dir+"doc.json", manifest); err != nil {
			return nil, err
		}
	}
	if err := writeJSON("account.json", account); err != nil {
		return nil, err
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// accountExport answers with everything the server holds for the account, still encrypted, as a zip file to
// download.
func (s *Server) accountExport(w http.ResponseWriter, r *http.Request, user *store.User) {
	data, err := s.store.Export(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	archive, err := s.exportArchive(user, data)
	if err != nil {
		s.failStore(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="brainspace-`+user.Name+`-`+time.Now().UTC().Format("20060102")+`.zip"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	_, _ = w.Write(archive)
}

// accountExportPage is the download on the account page; without a browser session it sends the window to sign in.
func (s *Server) accountExportPage(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.accountUser(r)
	if !ok {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	s.accountExport(w, r, user)
}

// accountDeletePage shows the form that deletes the account, with the shared decks it deletes for others too.
func (s *Server) accountDeletePage(w http.ResponseWriter, r *http.Request) {
	user, cookie, ok := s.accountUser(r)
	if !ok {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	s.deletePage(w, r, http.StatusOK, user, cookie, "")
}

func (s *Server) deletePage(w http.ResponseWriter, r *http.Request, status int, user *store.User, cookie, problem string) {
	shared, err := s.store.SharedDocs(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	s.page(w, status, "accountDelete", pageData{Title: "Delete your account", Name: user.Name, Error: problem,
		CSRF: csrfToken(cookie), HasPassword: user.PasswordHash != "", Shared: shared, DeletionWait: s.deletionWait()})
}

// deletionWait is how long an account waits before it is deleted for good, as people read it; empty for not at all.
func (s *Server) deletionWait() string {
	switch n := int(s.cfg.DeletionDelay.Hours() / 24); n {
	case 0:
		return ""
	case 1:
		return "a day"
	default:
		return strconv.Itoa(n) + " days"
	}
}

func deletionTime(t time.Time) string { return t.UTC().Format("2 January 2006, 15:04 UTC") }

// deletingPage is the account page of an account marked for deletion: it offers to keep the account.
func (s *Server) deletingPage(w http.ResponseWriter, status int, user *store.User, cookie, problem string) {
	s.page(w, status, "accountDeleting", pageData{Title: "Your account is to be deleted", Name: user.Name, Error: problem,
		CSRF: csrfToken(cookie), DeleteAt: deletionTime(user.DeleteAt)})
}

// accountKeep takes back the deletion of the account, which can then sign in to the apps again.
func (s *Server) accountKeep(w http.ResponseWriter, r *http.Request) {
	user, _ := s.accountForm(w, r)
	if user == nil {
		return
	}
	err := s.store.KeepAccount(r.Context(), user.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.failStore(w, err)
		return
	}
	if err == nil {
		s.auditInfo(r.Context(), "account kept before its deletion", "user", user.Name, "address", s.clientIP(r))
	}
	http.Redirect(w, r, "/account?done=kept", http.StatusSeeOther)
}

// accountDelete deletes the account once its password is right, and ends the browser session with it: the account's
// row takes its tokens with it.
func (s *Server) accountDelete(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	again := func(status int, problem string) { s.deletePage(w, r, status, user, cookie, problem) }
	wait, problem := s.checkDeletePassword(r, user, r.PostFormValue("password"), "account deletion with a wrong password")
	switch {
	case wait > 0:
		again(http.StatusTooManyRequests, problem)
	case problem != "":
		again(http.StatusForbidden, problem)
	default:
		at, err := s.deleteOrMark(r.Context(), user, "on the account page", s.clientIP(r))
		if err != nil {
			s.failStore(w, err)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: accountCookie, Path: "/", MaxAge: -1})
		if at.IsZero() {
			http.Redirect(w, r, "/account/signed-out", http.StatusSeeOther)
			return
		}
		s.message(w, http.StatusOK, "Account to be deleted", "You are signed out everywhere. The account is deleted for good on "+
			deletionTime(at)+". Until then, sign in on the account page again to keep it.")
	}
}

// apiDeleteAccount deletes the account through the API, after the account's password in the body.
func (s *Server) apiDeleteAccount(w http.ResponseWriter, r *http.Request, user *store.User) {
	var body struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	wait, problem := s.checkDeletePassword(r, user, body.Password, "account deletion with a wrong password")
	switch {
	case wait > 0:
		setRetryAfter(w, wait)
		fail(w, http.StatusTooManyRequests, "too many wrong passwords")
	case problem != "":
		fail(w, http.StatusForbidden, problem)
	default:
		if _, err := s.deleteOrMark(r.Context(), user, "through the API", s.clientIP(r)); err != nil {
			s.failStore(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// checkDeletePassword checks the account's password for a deletion, as the sign-in checks it: wrong ones are counted
// per user name and address. It returns how long to wait before another try, and what is wrong, empty when the
// password is right.
func (s *Server) checkDeletePassword(r *http.Request, user *store.User, password, event string) (time.Duration, string) {
	if user.PasswordHash == "" {
		return 0, "This account has no password. Set one first, in an app or on the account page, to delete the account."
	}
	client := s.clientIP(r)
	if wait := s.failures.wait(user.Name, client); wait > 0 {
		return wait, "Too many wrong passwords. Try again in " + strconv.Itoa(int(wait.Seconds())+1) + " seconds."
	}
	if !CheckPassword(user.PasswordHash, password) {
		s.failures.add(user.Name, client)
		s.auditWarn(r.Context(), event, "user", user.Name, "address", client)
		return 0, "The password is wrong."
	}
	s.failures.clear(user.Name, client)
	return 0, ""
}

// deleteOrMark carries out the owner's deletion of the account, which they asked for in the way named by where:
// at once without a waiting period, or else it marks the account for deletion after it, signs it out everywhere
// and tells its confirmed address. It returns when the account is deleted for good, zero for now.
func (s *Server) deleteOrMark(ctx context.Context, user *store.User, where string, address netip.Addr) (time.Time, error) {
	if s.cfg.DeletionDelay == 0 {
		if err := s.deleteTheAccount(ctx, user); err != nil {
			return time.Time{}, err
		}
		s.auditInfo(ctx, "account deleted "+where, "user", user.Name, "address", address)
		return time.Time{}, nil
	}
	at := time.Now().Add(s.cfg.DeletionDelay)
	if err := s.store.MarkForDeletion(ctx, user.ID, at); err != nil {
		return time.Time{}, err
	}
	s.auditInfo(ctx, "account marked for deletion "+where, "user", user.Name, "address", address, "until", deletionTime(at))
	if user.EmailVerified {
		s.send(user.Email, "Your BrainSpace sync account is to be deleted", "Hello "+user.Name+",\n\nyour account was deleted and is signed out everywhere. "+
			"It is deleted for good, with every deck it owns, on "+deletionTime(at)+".\n\nTo keep it, sign in on the account page before then:\n"+
			s.cfg.PublicURL+"/account\n")
	}
	return at, nil
}

// DeleteDueAccounts deletes the accounts whose waiting period after their deletion is over, now and then every
// ten minutes, until ctx ends.
func (s *Server) DeleteDueAccounts(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		s.deleteDueAccounts(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) deleteDueAccounts(ctx context.Context) {
	due, err := s.store.DueForDeletion(ctx, time.Now())
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("accounts due for deletion cannot be listed; trying again later", "err", err)
		}
		return
	}
	for _, user := range due {
		docs, err := removeAccount(ctx, s.store, s.cfg.DataDir, func() ([]store.DeletedDoc, error) {
			return s.store.DeleteDueUser(ctx, user.ID, time.Now())
		})
		if errors.Is(err, store.ErrNotFound) {
			continue // kept or deleted meanwhile
		}
		if err := s.deleted(ctx, user, docs, err); err != nil {
			s.log.Error("an account due for deletion was not deleted; trying again later", "user", user.Name, "err", err)
			continue
		}
		s.auditInfo(ctx, "account deleted after its waiting period", "user", user.Name)
	}
}

// deleteTheAccount deletes the account with its documents and their images, also for the members of its shared
// decks, and tells their apps; the account's sign-ins end with its row (ON DELETE CASCADE). Images left on disk do
// not fail it, since the account is gone by then: they stay noted in the database and are removed later.
func (s *Server) deleteTheAccount(ctx context.Context, user *store.User) error {
	docs, err := DeleteAccount(ctx, s.store, s.cfg.DataDir, user.ID)
	return s.deleted(ctx, user, docs, err)
}

// deleted tells the members of the deleted account's documents that they are gone, and logs images left on the disk.
func (s *Server) deleted(ctx context.Context, user *store.User, docs []store.DeletedDoc, err error) error {
	if docs == nil && err != nil {
		return err
	}
	for _, d := range docs {
		if len(d.Members) > 0 {
			s.auditInfo(ctx, "shared deck deleted with its owner's account", "doc", d.ID, "owner", user.Name, "members", len(d.Members))
		}
		s.hub.tell(d.Members, d.ID)
		for _, id := range d.Invited {
			s.hub.invited(id)
		}
	}
	if err != nil {
		s.log.Error("images of a deleted account are left on the disk; they are noted in media_cleanup and removed later",
			"user", user.Name, "err", err)
	}
	return nil
}

// RemoveLeftImages tries to remove the image folders of deleted documents and the image files no document lists that
// are left on the disk, now and then every hour, until ctx ends. What is still left is logged as an error each time.
func (s *Server) RemoveLeftImages(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		if err := RemoveLeftImages(ctx, s.store, s.cfg.DataDir); err != nil && ctx.Err() == nil {
			s.log.Error("images of deleted documents are left on the disk; trying again in an hour", "err", err)
		}
		if err := s.removeUnlistedImages(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("images no document lists are left on the disk; trying again in an hour", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
