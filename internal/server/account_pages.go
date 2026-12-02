package server

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// The pages under /account, next to the account page itself: devices and sign-ins, sign-in methods, storage and
// shared decks. Like that page, each needs the browser session in its cookie and a CSRF token in every form, and
// none needs JavaScript. Each does what the API does for an app, through the same store calls.

var _ = must(pages.Parse(`
{{define "accountNav"}}<nav class="sidenav" aria-label="Your account">
<a href="/account"{{if eq .Nav "account"}} class="on" aria-current="page"{{end}}>Account</a>
<a href="/account/devices"{{if eq .Nav "devices"}} class="on" aria-current="page"{{end}}>Devices</a>
<a href="/account/methods"{{if eq .Nav "methods"}} class="on" aria-current="page"{{end}}>Sign-in methods</a>
<a href="/account/storage"{{if eq .Nav "storage"}} class="on" aria-current="page"{{end}}>Storage</a>
<a href="/account/decks"{{if eq .Nav "decks"}} class="on" aria-current="page"{{end}}>Shared decks</a>
{{if .IsAdmin}}<a href="/admin">Administration</a>{{end}}
</nav>{{end}}

{{define "devices"}}{{template "head" .}}
{{template "error" .Error}}
{{template "info" .Info}}
<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}><h2 {{card "title" "sectionTitle"}}>Your devices</h2></div>
<div {{card "content" "sectionContent"}}>
{{range .Sessions}}<div class="setting">
  <div class="label"><p>{{if .Current}}This browser{{else if .Name}}{{.Name}}{{else}}Unnamed device{{end}}</p><p class="description">last used {{.LastUsed}}{{if .Created}} · signed in {{.Created}}{{end}} · ends {{.Ends}}</p></div>
  <form method="post" action="/account/devices/end" class="controls">
    <input type="hidden" name="csrf" value="{{$.CSRF}}">
    <input type="hidden" name="id" value="{{.ID}}">
    <button {{button "outline" "default"}}>Sign out</button>
  </form>
</div>
{{else}}<p class="muted small note">No sign-ins.</p>{{end}}
<p class="muted small note">Signing out ends every token of that sign-in at once, as <code>DELETE /api/v1/sessions/{id}</code> does for an app.</p>
</div>
</section>
{{template "foot" .}}{{end}}

{{define "methods"}}{{template "head" .}}
{{template "error" .Error}}
{{template "info" .Info}}
<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}><h2 {{card "title" "sectionTitle"}}>Ways to sign in</h2></div>
<div {{card "content" "sectionContent"}}>
<div class="setting">
  <div class="label"><p>Password</p>
    {{if .HasPassword}}<p class="description">Set. Change it on the <a href="/account">account page</a>, which signs the other devices out.</p>
    {{else}}<p class="description">None: this account signs in through a provider only.{{if not .Local}} Passwords are switched off on this server.{{end}}</p>{{end}}
  </div>
  {{if and (not .HasPassword) .Local}}<form method="post" action="/account/methods/password" class="controls">
    <input type="hidden" name="csrf" value="{{.CSRF}}">
    <button {{button "outline" "default"}}>Set a password</button>
  </form>{{end}}
</div>
{{range .Identities}}<div class="setting">
  <div class="label"><p>{{if .Name}}{{.Name}}{{else}}{{.Issuer}}{{end}} {{if .Provider}}<span {{badge "secondary"}}>linked</span>{{end}}</p>{{if not .Provider}}<p class="description">issuer {{.Issuer}}</p>{{end}}</div>
  <form method="post" action="/account/methods/unlink" class="controls">
    <input type="hidden" name="csrf" value="{{$.CSRF}}">
    <input type="hidden" name="id" value="{{.ID}}">
    <button {{button "outline" "default"}}>Unlink</button>
  </form>
</div>{{end}}
{{range .NotLinked}}<div class="setting">
  <div class="label"><p>{{.Name}} <span {{badge "outline"}}>not linked</span></p></div>
  <form method="post" action="/account/methods/link" class="controls">
    <input type="hidden" name="csrf" value="{{$.CSRF}}">
    <input type="hidden" name="provider" value="{{.ID}}">
    <button {{button "outline" "default"}}>Link {{.Name}}</button>
  </form>
</div>{{end}}
<p class="muted small note">Linking and unlinking open a page that first asks for the account's password or a sign-in through a provider linked already, so a session taken from a device cannot take a way to sign in away.</p>
</div>
</section>
{{template "foot" .}}{{end}}

{{define "storage"}}{{template "head" .}}
{{template "error" .Error}}
<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}><h2 {{card "title" "sectionTitle"}}>Your decks</h2></div>
<div {{card "content" "sectionContent"}}>
<div class="setting">
  <div class="label"><p>{{.Used}} used</p><p class="description">of {{.Quota}}</p></div>
</div>
{{range .Sizes}}<div class="setting">
  <div class="label"><p class="docid">{{.ID}}</p></div>
  <div class="controls"><span class="muted small">{{.Size}}</span></div>
</div>
{{else}}<p class="muted small note">No decks of your own yet.</p>{{end}}
<p class="muted small note">The server cannot read your decks: it sees ids and sizes only. A deck shared with you counts for its owner, not for you; see <a href="/account/decks">shared decks</a>.</p>
</div>
</section>
{{template "foot" .}}{{end}}

{{define "decks"}}{{template "head" .}}
{{template "error" .Error}}
{{template "info" .Info}}
<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}><h2 {{card "title" "sectionTitle"}}>Shared with you and by you</h2></div>
<div {{card "content" "sectionContent"}}>
{{range $deck := .Decks}}<div class="setting">
  <div class="label"><p class="docid">{{$deck.ID}}</p><p class="description">your role: {{$deck.Role}} · owner: {{$deck.Owner}}</p>
  <div class="members">
  {{range $m := $deck.Members}}<p class="row"><span>{{$m.Name}}{{if $m.Invited}} <span {{badge "outline"}}>invited</span>{{end}}</span><span {{badge "secondary"}}>{{$m.Role}}</span>
    {{if and $deck.Owned (not $m.Self)}}<form method="post" action="/account/decks/unshare" class="inline">
      <input type="hidden" name="csrf" value="{{$.CSRF}}">
      <input type="hidden" name="doc" value="{{$deck.ID}}">
      <input type="hidden" name="name" value="{{$m.Name}}">
      <button {{button "link" "xs" "inline"}}>End sharing</button>
    </form>{{end}}</p>
  {{end}}
  </div>
  </div>
  {{if not $deck.Owned}}<form method="post" action="/account/decks/leave" class="controls">
    <input type="hidden" name="csrf" value="{{$.CSRF}}">
    <input type="hidden" name="doc" value="{{$deck.ID}}">
    <button {{button "outline" "default"}}>Leave this deck</button>
  </form>{{end}}
</div>
{{else}}<p class="muted small note">No decks yet: your own and the ones shared with you appear here.</p>{{end}}
<p class="muted small note">Leaving a deck and ending sharing with someone do what <code>DELETE /api/v1/docs/{doc}/members/{name}</code> does for an app.</p>
</div>
</section>
{{template "foot" .}}{{end}}
`))

// sessionRow is one sign-in on the devices page.
type sessionRow struct {
	ID                      string
	Name                    string
	Created, LastUsed, Ends string
	Current                 bool
}

// identityRow is one linked provider on the sign-in methods page.
type identityRow struct {
	ID, Provider, Name, Issuer string
}

// sizeRow is one of the account's own decks on the storage page.
type sizeRow struct {
	ID, Size string
}

// deckRow is one document on the shared decks page.
type deckRow struct {
	ID, Owner, Role string
	Owned           bool
	Members         []memberRow
}

// memberRow is one of a deck's members there.
type memberRow struct {
	Name, Role    string
	Invited, Self bool
}

var accountPageNotices = map[string]string{
	"ended":    "That sign-in is ended. Its tokens stop working at once.",
	"left":     "You left the deck. Its updates and keys are no longer yours to read.",
	"unshared": "Sharing with that person is ended.",
}

// accountBrowser finds the account of the browser session for a page of the account site; it sends the window to
// the sign-in when there is none.
func (s *Server) accountBrowser(w http.ResponseWriter, r *http.Request) (*store.User, string, bool) {
	user, cookie, ok := s.accountUser(r)
	if !ok {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
	return user, cookie, ok
}

// ago writes when a time was, the way the pages say it; empty for a time the server does not know.
func ago(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	default:
		return t.UTC().Format("2006-01-02")
	}
}

// day writes a day of a time the pages name, e.g. when a sign-in ends.
func day(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format("2006-01-02")
}

// --- devices ---

func (s *Server) devicesPage(w http.ResponseWriter, r *http.Request, status int, user *store.User, cookie, done, problem string) {
	sessions, err := s.store.Sessions(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	current := hashToken(cookie)
	rows := []sessionRow{}
	for _, x := range sessions {
		rows = append(rows, sessionRow{ID: sessionID(x.ID), Name: x.Name,
			Created: ago(x.CreatedAt), LastUsed: usedAgo(x.LastUsedAt), Ends: day(x.EndsAt), Current: x.ID == current})
	}
	s.page(w, status, "devices", pageData{Title: "Devices and sign-ins", Nav: "devices", Name: user.Name, CSRF: csrfToken(cookie),
		Sessions: rows, Info: accountPageNotices[done], Error: problem, IsAdmin: user.Role == store.RoleAdmin})
}

// usedAgo writes when a sign-in was last used, "unknown" for one from before the server noted it.
func usedAgo(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return ago(t)
}

func (s *Server) accountDevices(w http.ResponseWriter, r *http.Request) {
	user, cookie, ok := s.accountBrowser(w, r)
	if !ok {
		return
	}
	s.devicesPage(w, r, http.StatusOK, user, cookie, r.URL.Query().Get("done"), "")
}

// accountDeviceEnd ends one sign-in from the devices page, as DELETE /api/v1/sessions/{id} does for an app.
func (s *Server) accountDeviceEnd(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	sessions, err := s.store.Sessions(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	id := r.PostFormValue("id")
	for _, x := range sessions {
		if sessionID(x.ID) != id {
			continue
		}
		if err := s.store.DeleteSessionOf(r.Context(), user.ID, x.ID); err != nil {
			s.failStore(w, err)
			return
		}
		s.auditInfo(r.Context(), "signed out one device from the account page", "user", user.Name, "device", x.Name)
		if x.ID == hashToken(cookie) {
			http.SetCookie(w, &http.Cookie{Name: accountCookie, Path: "/", MaxAge: -1})
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/account/devices?done=ended", http.StatusSeeOther)
		return
	}
	s.devicesPage(w, r, http.StatusNotFound, user, cookie, "", "That sign-in is gone already.")
}

// --- sign-in methods ---

func (s *Server) methodsPage(w http.ResponseWriter, r *http.Request, status int, user *store.User, cookie, done, problem string) {
	identities, err := s.store.Identities(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	rows := []identityRow{}
	linked := map[string]bool{}
	for _, i := range identities {
		row := identityRow{ID: identityID(i), Issuer: i.Issuer}
		if p := s.providerOf(i.Issuer); p != nil {
			row.Provider, row.Name = p.config.ID, p.config.Name
			linked[p.config.ID] = true
		}
		rows = append(rows, row)
	}
	offered := []config.OIDCProvider{}
	for _, p := range s.cfg.Auth.OIDC.Providers {
		if !linked[p.ID] {
			offered = append(offered, p)
		}
	}
	s.page(w, status, "methods", pageData{Title: "Sign-in methods", Nav: "methods", Name: user.Name, CSRF: csrfToken(cookie),
		Identities: rows, NotLinked: offered, HasPassword: user.PasswordHash != "",
		Info: accountPageNotices[done], Error: problem, IsAdmin: user.Role == store.RoleAdmin})
}

func (s *Server) accountMethods(w http.ResponseWriter, r *http.Request) {
	user, cookie, ok := s.accountBrowser(w, r)
	if !ok {
		return
	}
	s.methodsPage(w, r, http.StatusOK, user, cookie, r.URL.Query().Get("done"), "")
}

// accountLink starts linking a provider, as POST /api/v1/account/identities/{provider} does for an app.
func (s *Server) accountLink(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	provider, ok := s.oidc[r.PostFormValue("provider")]
	if !ok {
		s.methodsPage(w, r, http.StatusNotFound, user, cookie, "", "There is no such provider on this server.")
		return
	}
	s.openLink(w, r, user, store.LinkIdentity, provider.config.ID)
}

// accountUnlink starts unlinking an identity, as DELETE /api/v1/account/identities/{id} does for an app.
func (s *Server) accountUnlink(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	id := r.PostFormValue("id")
	_, left, err := s.identityOf(r.Context(), user.ID, id)
	if err != nil {
		s.methodsPage(w, r, http.StatusNotFound, user, cookie, "", "That provider is not linked any more.")
		return
	}
	if !s.canSignIn(left, user.PasswordHash != "") {
		s.methodsPage(w, r, http.StatusConflict, user, cookie, "", lastSignIn)
		return
	}
	s.openLink(w, r, user, store.LinkUnlink, id)
}

// accountPasswordLink starts setting a first password, as POST /api/v1/account/password/link does for an app.
func (s *Server) accountPasswordLink(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	switch {
	case !s.cfg.Auth.Local.Enabled:
		s.methodsPage(w, r, http.StatusForbidden, user, cookie, "", "Signing in with a password is switched off on this server.")
	case user.PasswordHash != "":
		s.methodsPage(w, r, http.StatusConflict, user, cookie, "", "The account has a password already: change it on the account page.")
	default:
		s.openLink(w, r, user, store.LinkPassword, "")
	}
}

// openLink stores a link request for the account and sends the window to it.
func (s *Server) openLink(w http.ResponseWriter, r *http.Request, user *store.User, purpose, provider string) {
	link, err := s.linkURL(r.Context(), user.ID, purpose, provider)
	if err != nil {
		s.failStore(w, err)
		return
	}
	s.auditInfo(r.Context(), "link request from the account page", "user", user.Name, "purpose", purpose)
	http.Redirect(w, r, link, http.StatusSeeOther)
}

// --- storage ---

func (s *Server) storagePage(w http.ResponseWriter, r *http.Request, status int, user *store.User, cookie, problem string) {
	own, used, err := s.store.QuotaAndUsage(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	sizes, err := s.store.DeckSizes(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	rows := []sizeRow{}
	for _, d := range sizes {
		rows = append(rows, sizeRow{ID: d.ID, Size: humanBytes(d.Bytes)})
	}
	quota := s.quotaOf(own)
	quotaText := humanBytes(quota)
	if quota == 0 {
		quotaText = "no limit"
	}
	s.page(w, status, "storage", pageData{Title: "Storage", Nav: "storage", Name: user.Name, CSRF: csrfToken(cookie),
		Used: humanBytes(used), Quota: quotaText, Sizes: rows, Error: problem, IsAdmin: user.Role == store.RoleAdmin})
}

func (s *Server) accountStorage(w http.ResponseWriter, r *http.Request) {
	user, cookie, ok := s.accountBrowser(w, r)
	if !ok {
		return
	}
	s.storagePage(w, r, http.StatusOK, user, cookie, "")
}

// apiStorage is the storage page as JSON, for the apps: what the account's own decks hold, the total and the quota.
func (s *Server) apiStorage(w http.ResponseWriter, r *http.Request, user *store.User) {
	own, used, err := s.store.QuotaAndUsage(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	sizes, err := s.store.DeckSizes(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	type entry struct {
		ID    string `json:"id"`
		Bytes int64  `json:"bytes"`
	}
	decks := []entry{}
	for _, d := range sizes {
		decks = append(decks, entry{ID: d.ID, Bytes: d.Bytes})
	}
	writeJSON(w, http.StatusOK, map[string]any{"usedBytes": used, "quotaBytes": s.quotaOf(own), "decks": decks})
}

// --- shared decks ---

func (s *Server) decksPage(w http.ResponseWriter, r *http.Request, status int, user *store.User, cookie, done, problem string) {
	docs, err := s.store.Docs(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	rows := []deckRow{}
	for _, d := range docs {
		row := deckRow{ID: d.ID, Owner: d.Owner, Role: d.Role, Owned: d.Role == "owner"}
		members, err := s.store.Members(r.Context(), d)
		if err != nil {
			s.failStore(w, err)
			return
		}
		for _, m := range members {
			row.Members = append(row.Members, memberRow{Name: m.Name, Role: m.Role, Self: m.UserID == user.ID})
		}
		if row.Owned {
			invited, err := s.store.Invited(r.Context(), d)
			if err != nil {
				s.failStore(w, err)
				return
			}
			for _, m := range invited {
				row.Members = append(row.Members, memberRow{Name: m.Name, Role: m.Role, Invited: true})
			}
		}
		rows = append(rows, row)
	}
	s.page(w, status, "decks", pageData{Title: "Shared decks", Nav: "decks", Name: user.Name, CSRF: csrfToken(cookie),
		Decks: rows, Info: accountPageNotices[done], Error: problem, IsAdmin: user.Role == store.RoleAdmin})
}

func (s *Server) accountDecks(w http.ResponseWriter, r *http.Request) {
	user, cookie, ok := s.accountBrowser(w, r)
	if !ok {
		return
	}
	s.decksPage(w, r, http.StatusOK, user, cookie, r.URL.Query().Get("done"), "")
}

// accountDoc finds the caller's document of the id the form carries; it renders the decks page itself when there is
// none.
func (s *Server) accountDoc(w http.ResponseWriter, r *http.Request, user *store.User, cookie, id string) *store.Doc {
	if !docPattern.MatchString(id) {
		s.decksPage(w, r, http.StatusBadRequest, user, cookie, "", "Not a deck id.")
		return nil
	}
	doc, err := s.store.Doc(r.Context(), user.ID, id)
	if err != nil {
		s.decksPage(w, r, http.StatusNotFound, user, cookie, "", "That deck is not shared with you any more.")
		return nil
	}
	return doc
}

// accountLeave leaves a deck shared with the account, as DELETE /api/v1/docs/{doc}/members/{self} does for an app.
func (s *Server) accountLeave(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	doc := s.accountDoc(w, r, user, cookie, r.PostFormValue("doc"))
	if doc == nil {
		return
	}
	if doc.Role == "owner" {
		s.decksPage(w, r, http.StatusForbidden, user, cookie, "", "You own that deck: end sharing with its members instead.")
		return
	}
	if err := s.endSharing(r.Context(), doc, user, user); err != nil {
		s.failStore(w, err)
		return
	}
	http.Redirect(w, r, "/account/decks?done=left", http.StatusSeeOther)
}

// accountUnshareMember ends sharing with one member, as DELETE /api/v1/docs/{doc}/members/{name} does for an app.
func (s *Server) accountUnshareMember(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	doc := s.accountDoc(w, r, user, cookie, r.PostFormValue("doc"))
	if doc == nil {
		return
	}
	if doc.Role != "owner" {
		s.decksPage(w, r, http.StatusForbidden, user, cookie, "", "Only the owner of a deck ends sharing with others.")
		return
	}
	other, err := s.store.UserByName(r.Context(), r.PostFormValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		s.decksPage(w, r, http.StatusNotFound, user, cookie, "", "There is no account of that name.")
		return
	}
	if err != nil {
		s.failStore(w, err)
		return
	}
	if other.ID == user.ID {
		s.decksPage(w, r, http.StatusBadRequest, user, cookie, "", "A deck cannot stop being shared with its owner.")
		return
	}
	if err := s.endSharing(r.Context(), doc, user, other); err != nil {
		s.failStore(w, err)
		return
	}
	http.Redirect(w, r, "/account/decks?done=unshared", http.StatusSeeOther)
}

// messageAccount is message with a link back to the account page when this window has its session there.
func (s *Server) messageAccount(w http.ResponseWriter, r *http.Request, status int, title, message string) {
	_, _, ok := s.accountUser(r)
	s.page(w, status, "message", pageData{Title: title, Message: message, Account: ok})
}
