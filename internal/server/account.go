package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// The account page: a person signs in in the browser with the same sign-in page as the apps, and the server keeps
// a browser session of its own in an HttpOnly cookie. Every form carries a CSRF token derived from that cookie.

const (
	accountCookie = "bs_account"
	// accountAuthCookie holds a sign-in to the account page in progress, apart from an app's sign-in in authCookie
	accountAuthCookie = "bs_account_auth"
	browserTTL        = 12 * time.Hour
	emailTTL          = 24 * time.Hour
)

var _ = must(pages.Parse(`
{{define "account"}}{{template "head" .}}
{{template "error" .Error}}
{{template "info" .Info}}
<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}><h2 {{card "title" "sectionTitle"}}>Profile</h2></div>
<div {{card "content" "sectionContent"}}>
<form method="post" action="/account/name" class="setting">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <div class="label"><label for="username">User name</label><p class="description">Others enter it to share a deck with you. The decks shared with you stay shared; people who share with you later need the new name.</p></div>
  <div class="controls"><input id="username" {{input}} name="username" autocomplete="nickname" autocapitalize="none" spellcheck="false" required value="{{.Name}}"><button {{button "outline" "default"}}>Change</button></div>
</form>
<form method="post" action="/account/display-name" class="setting">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <div class="label"><label for="display">Display name</label><p class="description">Optional: how you are called besides your user name.</p></div>
  <div class="controls"><input id="display" {{input}} name="display" autocomplete="name" maxlength="64" value="{{.DisplayName}}"><button {{button "outline" "default"}}>Change</button></div>
</form>
<form method="post" action="/account/email" class="setting">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <div class="label"><label for="email">Email {{if and .Email (not .Confirmed)}}<span {{badge "outline"}}>not confirmed</span>{{end}}</label><p class="description">A new address is confirmed by a mail to it before it is switched.</p></div>
  <div class="controls"><input id="email" {{input}} name="email" type="email" autocomplete="email" required value="{{.Email}}">{{if .HasPassword}}<input {{input}} name="current" type="password" autocomplete="current-password" placeholder="Current password" aria-label="Current password" required>{{end}}<button {{button "outline" "default"}}>Change</button></div>
</form>
</div>
</section>
<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}><h2 {{card "title" "sectionTitle"}}>Password</h2></div>
<div {{card "content" "sectionContent"}}>
{{if .HasPassword}}
<form method="post" action="/account/password" class="setting">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <div class="label"><p>Change the password</p><p class="description">Changing it signs out your other devices. Your sync password, which encrypts your decks, stays as it is.</p></div>
  <div class="controls"><input {{input}} name="current" type="password" autocomplete="current-password" placeholder="Current password" aria-label="Current password" required><input {{input}} name="password" type="password" autocomplete="new-password" placeholder="New password · at least 10 characters" aria-label="New password" required minlength="10"><input {{input}} name="repeat" type="password" autocomplete="new-password" placeholder="Repeat the new password" aria-label="Repeat the new password" required minlength="10"><button {{button "outline" "default"}}>Change</button></div>
</form>
{{else}}<p class="muted small note">This account signs in through a provider and has no password here.</p>{{end}}
</div>
</section>
<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}><h2 {{card "title" "sectionTitle"}}>Your data</h2></div>
<div {{card "content" "sectionContent"}}>
<div class="setting">
  <div class="label"><p>Download everything</p><p class="description">Everything the server holds for your account, still encrypted, as one zip archive.</p></div>
  <div class="controls"><a {{button "outline" "default"}} href="/account/export">Download</a></div>
</div>
<div class="setting">
  <div class="label"><p>Delete the account</p><p class="description">Asks for the account password, and deletes your decks also for those you share them with.</p></div>
  <div class="controls"><a {{button "destructive" "default"}} href="/account/delete">Delete</a></div>
</div>
</div>
</section>
<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}><h2 {{card "title" "sectionTitle"}}>This browser</h2></div>
<div {{card "content" "sectionContent"}}>
<form method="post" action="/account/logout" class="setting">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  <div class="label"><p>Sign out</p><p class="description">Ends the sign-in of this browser on this server.</p></div>
  <div class="controls"><button {{button "outline" "default"}} name="at" value="">Sign out</button>{{if .SignOutAt}}<button {{button "outline" "default"}} name="at" value="provider">Sign out at {{.SignOutAt}} too</button>{{end}}</div>
</form>
</div>
</section>
{{template "foot" .}}{{end}}
`))

func must[T any](t T, err error) T {
	if err != nil {
		panic(err)
	}
	return t
}

// accountUser finds the account of the browser session in the request's cookie.
func (s *Server) accountUser(r *http.Request) (*store.User, string, bool) {
	cookie, err := r.Cookie(accountCookie)
	if err != nil || cookie.Value == "" {
		return nil, "", false
	}
	user, _, err := s.store.TokenUser(r.Context(), hashToken(cookie.Value), "browser")
	if err != nil {
		return nil, "", false
	}
	return user, cookie.Value, true
}

// csrfToken is the value every form of a browser session carries: another site can neither read the cookie it is
// made from nor the page it is in.
func csrfToken(cookie string) string { return hashToken("csrf\n" + cookie)[:32] }

// accountForm finds the account a form of the account page is sent for; it answers itself when the session or the
// form's CSRF token is missing or wrong.
func (s *Server) accountForm(w http.ResponseWriter, r *http.Request) (*store.User, string) {
	user, cookie, ok := s.accountUser(r)
	if !ok {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return nil, ""
	}
	if subtle.ConstantTimeCompare([]byte(csrfToken(cookie)), []byte(r.PostFormValue("csrf"))) != 1 {
		s.message(w, http.StatusForbidden, "Not sent from this page", "Open your account page again and try once more.")
		return nil, ""
	}
	return user, cookie
}

// account shows the account page, or the sign-in page for it.
func (s *Server) account(w http.ResponseWriter, r *http.Request) {
	user, cookie, ok := s.accountUser(r)
	if !ok {
		request, err := s.pendingAccount(r)
		if err != nil {
			request = &store.AuthRequest{ID: randomToken(), ForAccount: true}
			if err := s.store.CreateAuthRequest(r.Context(), *request, authRequestTTL); err != nil {
				s.failStore(w, err)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: accountAuthCookie, Value: request.ID, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
				Secure: strings.HasPrefix(s.cfg.PublicURL, "https://"), MaxAge: int(authRequestTTL.Seconds())})
		}
		s.page(w, http.StatusOK, "login", pageData{Title: "Sign in", Request: request.ID, ForAccount: true, Next: safeNext(r.URL.Query().Get("next"))})
		return
	}
	if user.Deleting() {
		s.deletingPage(w, http.StatusOK, user, cookie, "")
		return
	}
	s.accountPage(w, r, http.StatusOK, user, cookie, r.URL.Query().Get("done"), "")
}

var accountNotices = map[string]string{
	"name":      "Your user name is changed.",
	"display":   "Your display name is changed.",
	"kept":      "Your account is kept. Sign in to the apps again.",
	"password":  "Your password is changed. Your other devices were signed out.",
	"email":     "Your email address is changed.",
	"emailsent": "Check your mail: open the link we sent to the new address to change it. It works for a day.",
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, status int, user *store.User, cookie, done, problem string) {
	data := pageData{Title: "Your account", Nav: "account", Name: user.Name, DisplayName: user.DisplayName, Email: user.Email, Confirmed: user.EmailVerified, Error: problem,
		Info: accountNotices[done], CSRF: csrfToken(cookie), HasPassword: user.PasswordHash != "",
		IsAdmin: user.Role == store.RoleAdmin}
	if provider, _ := s.browserProvider(r.Context(), cookie); provider != nil {
		data.SignOutAt = provider.config.Name
	}
	s.page(w, status, "account", data)
}

// browserProvider is the provider a browser session went through, when that provider can sign out its users too.
func (s *Server) browserProvider(ctx context.Context, cookie string) (*oidcProvider, string) {
	providerID, idToken, err := s.store.BrowserSession(ctx, hashToken(cookie))
	if err != nil || idToken == "" {
		return nil, ""
	}
	if p, ok := s.oidc[providerID]; ok && p.signOutPage() != "" {
		return p, idToken
	}
	return nil, ""
}

// finishAccount ends a sign-in for the account page: the window gets a browser session instead of an app a code. It
// sends the window on to next, a path on this server, when the sign-in asked for one.
func (s *Server) finishAccount(w http.ResponseWriter, r *http.Request, request *store.AuthRequest, user *store.User, provider, idToken, next string) {
	if err := s.store.EndAuthRequest(r.Context(), request.ID); err != nil {
		s.failStore(w, err)
		return
	}
	cookie := randomToken()
	if err := s.store.AddBrowserSession(r.Context(), hashToken(cookie), user.ID, provider, idToken, browserTTL); err != nil {
		s.failStore(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: accountAuthCookie, Path: "/", MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: accountCookie, Value: cookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: strings.HasPrefix(s.cfg.PublicURL, "https://"), MaxAge: int(browserTTL.Seconds())})
	s.auditInfo(r.Context(), "signed in to the account page", "user", user.Name, "address", s.clientIP(r))
	if next = safeNext(next); next != "" {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) accountName(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	changed, problem, err := s.rename(r.Context(), user, r.PostFormValue("username"))
	switch {
	case err != nil:
		s.failStore(w, err)
	case problem != "":
		s.accountPage(w, r, http.StatusBadRequest, user, cookie, "", problem)
	case changed:
		http.Redirect(w, r, "/account?done=name", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
}

func (s *Server) accountDisplayName(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	changed, problem, err := s.setDisplayName(r.Context(), user, r.PostFormValue("display"))
	switch {
	case err != nil:
		s.failStore(w, err)
	case problem != "":
		s.accountPage(w, r, http.StatusBadRequest, user, cookie, "", problem)
	case changed:
		http.Redirect(w, r, "/account?done=display", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	}
}

const maxDisplayName = 64

// setDisplayName gives the account another display name, or none for an empty one. It tells whether the name
// changed, or what is wrong with it.
func (s *Server) setDisplayName(ctx context.Context, user *store.User, name string) (bool, string, error) {
	name = strings.Join(strings.Fields(name), " ")
	switch {
	case name == user.DisplayName:
		return false, "", nil
	case !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxDisplayName:
		return false, fmt.Sprintf("A display name has at most %d characters.", maxDisplayName), nil
	case strings.IndexFunc(name, hiddenRune) >= 0:
		return false, "A display name cannot hold control characters.", nil
	}
	if err := s.store.SetDisplayName(ctx, user.ID, name); err != nil {
		return false, "", err
	}
	s.auditInfo(ctx, "display name changed", "user", user.Name)
	return true, "", nil
}

// hiddenRune tells a character that does not show but changes how text around it shows: control characters and
// the marks that change the direction of text.
func hiddenRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)
}

// rename gives the account another user name. It tells whether the name changed, or what is wrong with it.
func (s *Server) rename(ctx context.Context, user *store.User, name string) (bool, string, error) {
	name = store.CleanName(name)
	switch {
	case name == user.Name:
		return false, "", nil
	case !ValidName(name) || strings.Contains(name, "@"):
		return false, "A user name has 2 to 63 letters, digits, dots, dashes or underscores.", nil
	}
	err := s.store.SetName(ctx, user.ID, name)
	if errors.Is(err, store.ErrConflict) {
		return false, "That user name is taken.", nil
	}
	if err != nil {
		return false, "", err
	}
	s.failures.forget(user.Name)
	s.auditInfo(ctx, "user name changed", "user", user.Name, "to", name)
	return true, "", nil
}

func (s *Server) accountEmail(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	done, problem, err := s.changeEmail(r, user, r.PostFormValue("email"), r.PostFormValue("current"))
	switch {
	case err != nil:
		s.failStore(w, err)
	case problem != "":
		s.accountPage(w, r, http.StatusBadRequest, user, cookie, "", problem)
	default:
		http.Redirect(w, r, "/account?done="+done, http.StatusSeeOther)
	}
}

// changeEmail gives the account another address. An account with a password must give it: the address sets a new
// password through "Forgot your password?", so a session or token alone must not be able to change it. With mail,
// a link to the new address confirms it, and the answer is the same whether or not another account has it;
// without mail, it is set unconfirmed. The current address cancels a change under way. It returns what was done (a
// key of accountNotices) or what is wrong.
func (s *Server) changeEmail(r *http.Request, user *store.User, email, current string) (string, string, error) {
	ctx, client := r.Context(), s.clientIP(r)
	email = store.CleanName(email)
	if !validEmail(email) {
		return "", "Enter one email address.", nil
	}
	if user.PasswordHash != "" {
		if wait := s.failures.wait(user.Name, client); wait > 0 {
			return "", "Too many wrong passwords. Try again in " + strconv.Itoa(int(wait.Seconds())+1) + " seconds.", nil
		}
		if !CheckPassword(user.PasswordHash, current) {
			s.failures.add(user.Name, client)
			s.auditWarn(r.Context(), "email change with a wrong password", "user", user.Name, "address", client)
			return "", "The current password is wrong.", nil
		}
		s.failures.clear(user.Name, client)
	}
	if email == user.Email {
		return "", "", s.store.CancelEmailChange(ctx, user.ID)
	}
	if s.mail == nil {
		err := s.store.SetEmail(ctx, user.ID, email, false)
		if errors.Is(err, store.ErrEmailTaken) {
			return "", "There is an account with this email address already.", nil
		}
		if err != nil {
			return "", "", err
		}
		s.auditInfo(r.Context(), "email address changed, unconfirmed", "user", user.Name)
		return "email", "", nil
	}
	if _, err := s.store.UserByEmail(ctx, email); err == nil || !s.mailed.once("email "+email, mailGap) {
		return "emailsent", "", nil
	}
	token := randomToken()
	if err := s.store.AddEmailChange(ctx, hashToken(token), user.ID, email, emailTTL); err != nil {
		return "", "", err
	}
	s.send(email, "Confirm your new email address for BrainSpace sync", "Hello "+user.Name+",\n\nsomeone, hopefully you, asked to use this address for a BrainSpace sync account. Open this link to confirm it; it works for a day:\n\n"+
		s.cfg.PublicURL+"/account/email/confirm?token="+token+"\n\nIf this was not you, ignore this mail; nothing changes.\n")
	return "emailsent", "", nil
}

// send sends a mail without making the request wait for it; failures are logged.
func (s *Server) send(to, subject, body string) {
	if s.mail == nil || to == "" {
		return
	}
	host := s.cfg.PublicURL
	if u, err := url.Parse(s.cfg.PublicURL); err == nil {
		host = u.Host
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := s.mail.Send(ctx, to, subject, body+"\nBrainSpace sync on "+host+"\n"); err != nil {
			s.log.Error("sending mail failed", "subject", subject, "error", err)
		}
	}()
}

// confirmEmail is the link from the mail to a new address; it tells the old address too.
func (s *Server) confirmEmail(w http.ResponseWriter, r *http.Request) {
	before, email, err := s.store.ConfirmEmailChange(r.Context(), hashToken(r.URL.Query().Get("token")))
	switch {
	case errors.Is(err, store.ErrEmailTaken):
		s.message(w, http.StatusConflict, "Not possible", "Another account has this address now.")
		return
	case err != nil:
		s.message(w, http.StatusBadRequest, "This link no longer works", "It was used already or is older than a day. Change the address again on your account page.")
		return
	}
	s.auditInfo(r.Context(), "email address changed", "user", before.Name)
	if before.Email != "" && before.Email != email {
		s.send(before.Email, "Your email address for BrainSpace sync was changed", "Hello "+before.Name+",\n\nthe address of your BrainSpace sync account is now "+email+
			". If this was not you, sign in, change your password, and ask the server's administrator for help.\n")
	}
	s.message(w, http.StatusOK, "Your email address is changed", "It is "+email+" now.")
}

func (s *Server) accountPassword(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	again := func(status int, problem string) { s.accountPage(w, r, status, user, cookie, "", problem) }
	client := s.clientIP(r)
	if user.PasswordHash == "" {
		again(http.StatusBadRequest, "This account has no password.")
		return
	}
	if wait := s.failures.wait(user.Name, client); wait > 0 {
		again(http.StatusTooManyRequests, "Too many wrong passwords. Try again in "+strconv.Itoa(int(wait.Seconds())+1)+" seconds.")
		return
	}
	if !CheckPassword(user.PasswordHash, r.PostFormValue("current")) {
		s.failures.add(user.Name, client)
		s.auditWarn(r.Context(), "password change with a wrong password", "user", user.Name, "address", client)
		again(http.StatusForbidden, "The current password is wrong.")
		return
	}
	password := r.PostFormValue("password")
	if len(password) < 10 {
		again(http.StatusBadRequest, "The new password needs at least 10 characters.")
		return
	}
	if password != r.PostFormValue("repeat") {
		again(http.StatusBadRequest, "The two new passwords differ.")
		return
	}
	if err := s.store.ChangePassword(r.Context(), user.ID, HashPassword(password), hashToken(cookie)); err != nil {
		s.failStore(w, err)
		return
	}
	s.failures.forget(user.Name, user.Email)
	s.auditInfo(r.Context(), "password changed on the account page; other devices signed out", "user", user.Name, "address", client)
	http.Redirect(w, r, "/account?done=password", http.StatusSeeOther)
}

// accountLogout ends the browser session, and on request the provider's session too.
func (s *Server) accountLogout(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.accountForm(w, r)
	if user == nil {
		return
	}
	provider, idToken := s.browserProvider(r.Context(), cookie)
	if _, _, err := s.store.EndBrowserSession(r.Context(), hashToken(cookie)); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.failStore(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: accountCookie, Path: "/", MaxAge: -1})
	if provider != nil && r.PostFormValue("at") == "provider" {
		end, err := url.Parse(provider.signOutPage())
		if err == nil {
			query := end.Query()
			query.Set("id_token_hint", idToken)
			query.Set("client_id", provider.config.ClientID)
			query.Set("post_logout_redirect_uri", s.cfg.PublicURL+"/account/signed-out")
			end.RawQuery = query.Encode()
			http.Redirect(w, r, end.String(), http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/account/signed-out", http.StatusSeeOther)
}

func (s *Server) signedOut(w http.ResponseWriter, _ *http.Request) {
	s.message(w, http.StatusOK, "Signed out", "You are signed out of your account page.")
}

// --- the same as JSON, for the apps ---

func (s *Server) apiName(w http.ResponseWriter, r *http.Request, user *store.User) {
	var body struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	_, problem, err := s.rename(r.Context(), user, body.Name)
	switch {
	case err != nil:
		s.failStore(w, err)
	case problem != "":
		fail(w, http.StatusBadRequest, problem)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) apiDisplayName(w http.ResponseWriter, r *http.Request, user *store.User) {
	var body struct {
		DisplayName string `json:"displayName"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	_, problem, err := s.setDisplayName(r.Context(), user, body.DisplayName)
	switch {
	case err != nil:
		s.failStore(w, err)
	case problem != "":
		fail(w, http.StatusBadRequest, problem)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) apiEmail(w http.ResponseWriter, r *http.Request, user *store.User) {
	var body struct {
		Email   string `json:"email"`
		Current string `json:"current"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	done, problem, err := s.changeEmail(r, user, body.Email, body.Current)
	switch {
	case err != nil:
		s.failStore(w, err)
	case problem != "":
		fail(w, http.StatusBadRequest, problem)
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"confirming": done == "emailsent"})
	}
}

// readJSON reads a small JSON body into value; it answers itself when that fails.
func readJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	data, ok := readBody(w, r, 4<<10)
	if !ok {
		return false
	}
	if err := json.Unmarshal(data, value); err != nil {
		fail(w, http.StatusBadRequest, "the body must be JSON")
		return false
	}
	return true
}
