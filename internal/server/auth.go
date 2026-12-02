package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/crypto/argon2"
	"golang.org/x/oauth2"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// Signing in works like OAuth 2.0 for a native app (authorization code with PKCE, RFC 8252): the app opens
// /authorize in a window, the user signs in on the server's own page (with a password, or through one of the
// configured OpenID Connect providers), and the server sends the window back to the app with a code that the app
// exchanges for tokens. The app never sees a password.

const (
	authRequestTTL = 15 * time.Minute
	codeTTL        = time.Minute
	accessTTL      = time.Hour
	refreshTTL     = 90 * 24 * time.Hour
	// refreshGrace is how long a used refresh token still works once more, for an app whose answer got lost
	refreshGrace = 30 * time.Second
	authCookie   = "bs_auth"
	linkCookie   = "bs_link"
)

// --- passwords ---

const (
	argonTime    = 3
	argonMemory  = 32 * 1024 // KiB
	argonThreads = 1
	argonKeyLen  = 32
)

// HashPassword makes the hash that is stored for a password (Argon2id, in the usual text format).
func HashPassword(password string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	key := withHashSlot(func() []byte {
		return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	})
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// CheckPassword tells whether the password is the one the hash was made from.
func CheckPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false
	}
	var version int
	var memory, iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version || parts[2] != fmt.Sprintf("v=%d", version) {
		return false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil ||
		parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", memory, iterations, threads) {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || !sensibleArgon(memory, iterations, threads, len(salt), len(want)) {
		return false
	}
	got := withHashSlot(func() []byte {
		return argon2.IDKey([]byte(password), salt, iterations, memory, threads, uint32(len(want)))
	})
	return subtle.ConstantTimeCompare(got, want) == 1
}

// sensibleArgon tells whether a stored hash's parameters are close to the ones this server makes: a broken or
// planted hash must not make a check cost much more than withHashSlot plans for, or panic (argon2 does for no
// threads).
func sensibleArgon(memory, iterations uint32, threads uint8, saltLen, keyLen int) bool {
	const maxCost = 4 * argonMemory * argonTime
	return threads >= 1 && threads <= 4 && memory >= 8*uint32(threads) && memory <= 4*argonMemory &&
		iterations >= 1 && uint64(memory)*uint64(iterations) <= maxCost &&
		saltLen >= 8 && saltLen <= 64 && keyLen >= 16 && keyLen <= 64
}

// dummyHash is checked for names without an account.
var dummyHash = HashPassword(randomToken())

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{1,62}$`)

// ValidName tells whether a (cleaned) user name can be used.
func ValidName(name string) bool { return namePattern.MatchString(name) }

// --- the pages ---

// The pages look like the app they open in: assets/theme.css (colors, light and dark, type, panels), the CSS
// modules of the app's shadcn components (components.go) and assets/icon.svg are copies of the app's own files, at
// the app commit assets/app.json names; update them with scripts/update-assets.sh. assets/pages.css only lays the
// pages out, as the app's own CSS modules do.
var pages = template.Must(template.New("pages").Funcs(componentFuncs).Parse(`
{{define "head"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · BrainSpace</title>
<link rel="icon" href="/assets/icon.svg?v={{.Look}}">
<link rel="stylesheet" href="/assets/theme.css?v={{.Look}}">
<link rel="stylesheet" href="/assets/components.css?v={{.Look}}">
<link rel="stylesheet" href="/assets/pages.css?v={{.Look}}">
</head><body>
{{if .Nav}}<main class="account">
<div class="brand"><img src="/assets/icon.svg?v={{.Look}}" alt=""><span>BrainSpace</span></div>
<header class="pagehead"><h1>{{.Title}}</h1><p class="muted small">{{.Name}} on {{.Host}}</p></header>
<div class="settings">
{{template "accountNav" .}}
<div class="settingsBody">
{{else}}<main{{if .Wide}} class="wide{{if .Admin}} admin{{end}}"{{end}}>
<div class="brand"><img src="/assets/icon.svg?v={{.Look}}" alt=""><span>BrainSpace</span></div>
<div {{card "" "page"}}>{{end}}{{end}}

{{define "foot"}}{{if .Nav}}</div>
</div>
{{else}}</div>
</div>{{end}}
<p class="muted small foot">Your decks are encrypted on your device. This server cannot read them.</p>
</main></body></html>{{end}}

{{define "error"}}{{if .}}<div {{alert "destructive"}}><div {{alertDescription}}>{{.}}</div></div>{{end}}{{end}}
{{define "info"}}{{if .}}<div {{alert "default"}}><div {{alertDescription}}>{{.}}</div></div>{{end}}{{end}}

{{define "login"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Sign in</h1><p {{card "description" "host"}}>to sync with {{.Host}}</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
{{template "info" .Info}}
{{if .Unverified}}
<form method="post" action="/verify/resend" class="inline">
  <input type="hidden" name="request" value="{{.Request}}">
  <input type="hidden" name="login" value="{{.Name}}">
  <p class="small">No mail? <button {{button "link" "xs" "inline"}}>Send the link again</button></p>
</form>
{{end}}
{{if .Local}}
<form method="post" action="/login" class="form-grid">
  <input type="hidden" name="request" value="{{.Request}}">
  {{if .Next}}<input type="hidden" name="next" value="{{.Next}}">{{end}}
  <label>Email or user name<input {{input}} name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus value="{{.Name}}"></label>
  <label>Password<input {{input}} name="password" type="password" autocomplete="current-password" required></label>
  <button {{button "default" "default"}}>Sign in</button>
</form>
{{end}}
{{if and .Local .Providers}}<p class="or small">or</p>{{end}}
{{if .Providers}}<div class="providers">
  {{range .Providers}}<a {{button "outline" "default"}} href="/oidc/{{.ID}}/start{{if $.ForAccount}}?account=1{{end}}">Continue with {{.Name}}</a>{{end}}
</div>{{end}}
{{if .Local}}{{if or .Registration .Reset}}<p class="row small">
  {{if .Reset}}<a href="/forgot">Forgot your password?</a>{{end}}
  {{if and .Registration (not .ForAccount)}}<a href="/register">Create an account</a>{{end}}
</p>{{end}}{{end}}
{{template "foot" .}}{{end}}

{{define "register"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Create an account</h1><p {{card "description" "host"}}>on {{.Host}}</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
<form method="post" action="/register" class="form-grid">
  <input type="hidden" name="request" value="{{.Request}}">
  <label>Email<input {{input}} name="email" type="email" autocomplete="email" required autofocus value="{{.Email}}"></label>
  <label><span>User name <span class="hint">· others enter it to share a deck with you</span></span><input {{input}} name="username" autocomplete="nickname" autocapitalize="none" spellcheck="false" required value="{{.Name}}"></label>
  <label><span>Password <span class="hint">· at least 10 characters</span></span><input {{input}} name="password" type="password" autocomplete="new-password" required minlength="10"></label>
  <label>Repeat the password<input {{input}} name="repeat" type="password" autocomplete="new-password" required minlength="10"></label>
  <button {{button "default" "default"}}>Create account</button>
</form>
<p class="small"><a href="/login">Back to signing in</a></p>
{{template "foot" .}}{{end}}

{{define "forgot"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Forgot your password?</h1><p {{card "description" "host"}}>Enter the email address of your account on {{.Host}}. We send you a link to set a new password.</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
<form method="post" action="/forgot" class="form-grid">
  <label>Email<input {{input}} name="email" type="email" autocomplete="email" required autofocus value="{{.Email}}"></label>
  <button {{button "default" "default"}}>Send the link</button>
</form>
<p class="small"><a href="/login">Back to signing in</a></p>
{{template "foot" .}}{{end}}

{{define "reset"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Set a new password</h1><p {{card "description" "host"}}>for {{.Name}} on {{.Host}}</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
<form method="post" action="/reset" class="form-grid">
  <input type="hidden" name="token" value="{{.Token}}">
  <label><span>New password <span class="hint">· at least 10 characters</span></span><input {{input}} name="password" type="password" autocomplete="new-password" required minlength="10" autofocus></label>
  <label>Repeat the password<input {{input}} name="repeat" type="password" autocomplete="new-password" required minlength="10"></label>
  <button {{button "default" "default"}}>Set password</button>
</form>
<p class="muted small">This changes the password of your account. Your sync password, which encrypts your decks, stays as it is.</p>
{{template "foot" .}}{{end}}

{{define "linkProve"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Confirm it is you</h1><p {{card "description" "host"}}>{{.Message}}</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
{{if .PasswordProof}}
<form method="post" action="/link/prove" class="form-grid">
  <input type="hidden" name="request" value="{{.Request}}">
  <label>Password of {{.Name}}<input {{input}} name="password" type="password" autocomplete="current-password" required autofocus></label>
  <button {{button "default" "default"}}>Continue</button>
</form>
{{end}}
{{if and .PasswordProof .LinkProviders}}<p class="or small">or</p>{{end}}
{{if .LinkProviders}}<div class="providers">
  {{range .LinkProviders}}<a {{button "outline" "default"}} href="/oidc/{{.ID}}/start?link=1">Continue with {{.Name}}</a>{{end}}
</div>{{end}}
<p class="muted small">If you did not start this in BrainSpace yourself, close this window.</p>
{{template "foot" .}}{{end}}

{{define "linkContinue"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Link {{.Name}}</h1><p {{card "description" "host"}}>It is you. Now sign in to the {{.Name}} account to link.</p></div>
<div {{card "content" "body"}}>
<div class="providers"><a {{button "default" "default"}} href="{{.Continue}}">Continue with {{.Name}}</a></div>
{{template "foot" .}}{{end}}

{{define "linkPassword"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Set a password</h1><p {{card "description" "host"}}>for {{.Name}} on {{.Host}}</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
<form method="post" action="/link/password" class="form-grid">
  <input type="hidden" name="request" value="{{.Request}}">
  <label><span>Password <span class="hint">· at least 10 characters</span></span><input {{input}} name="password" type="password" autocomplete="new-password" required minlength="10" autofocus></label>
  <label>Repeat the password<input {{input}} name="repeat" type="password" autocomplete="new-password" required minlength="10"></label>
  <button {{button "default" "default"}}>Set password</button>
</form>
<p class="muted small">With it, the account signs in with its user name or address and this password too, also without the provider.</p>
{{template "foot" .}}{{end}}

{{define "message"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>{{.Title}}</h1></div>
<div {{card "content" "body"}}>
<p>{{.Message}}</p>
{{if .Back}}<p class="small"><a href="/login">Back to signing in</a></p>{{end}}
{{if .Account}}<p class="small"><a href="/account">Back to your account</a></p>{{end}}
{{template "foot" .}}{{end}}
`))

//go:embed assets/icon.svg assets/theme.css assets/pages.css assets/*.module.css
var assetFiles embed.FS

var assetTypes = map[string]string{".svg": "image/svg+xml", ".css": "text/css; charset=utf-8"}

// look changes with the assets, so a browser never shows a page with the styles of an older server.
var look = func() string {
	sum := sha256.New()
	for _, name := range []string{"icon.svg", "theme.css", "pages.css"} {
		data, err := assetFiles.ReadFile("assets/" + name)
		if err != nil {
			panic(err)
		}
		sum.Write(data)
	}
	sum.Write(componentsCSS)
	return hex.EncodeToString(sum.Sum(nil))[:12]
}()

func (s *Server) asset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	data, err := assetFiles.ReadFile("assets/" + name)
	if name == "components.css" {
		data, err = componentsCSS, nil
	}
	if err != nil || strings.HasSuffix(name, ".module.css") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", assetTypes[path.Ext(name)])
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	if r.URL.Query().Get("v") != look {
		w.Header().Set("Cache-Control", "no-cache")
	}
	_, _ = w.Write(data)
}

type pageData struct {
	Title        string
	Host         string
	Error        string
	Info         string
	Message      string
	Request      string
	Token        string
	Name, Email  string
	DisplayName  string
	Local        bool
	Registration bool
	// Reset tells that the server can send the link to set a new password.
	Reset bool
	// Unverified offers to send the confirmation link again.
	Unverified bool
	// Back links to the sign-in page, when a sign-in is in progress in this window.
	Back bool
	// Look is the version of the assets, part of their addresses.
	Look      string
	Providers []config.OIDCProvider
	// PasswordProof and LinkProviders are the ways a link window can show that it is the account's owner.
	PasswordProof bool
	LinkProviders []config.OIDCProvider
	// Continue is where a link window goes on to once it has shown to be the account's owner.
	Continue string
	// for the account page: the form's CSRF token, whether the address is confirmed and the account has a
	// password, and the provider to sign out at too
	CSRF                   string
	Confirmed, HasPassword bool
	SignOutAt              string
	// IsAdmin tells that the signed-in account is an administrator, for the link to /admin
	IsAdmin bool
	// ForAccount tells that the sign-in page is for the account page, not for an app
	ForAccount bool
	// Next is where to send the window after signing in to the account page, a path on this server
	Next string
	// Wide makes the panel wider, for the administration page
	Wide bool
	// Nav names the section of the account site a page stands for, "" for the pages outside it; it lays the page
	// out like the app's settings view, with the sidebar of the account site's sections
	Nav string
	// the lists the account pages show: the account's sign-ins, its linked identities and the providers not linked
	// yet, its own decks with their sizes, and its documents with their members
	Sessions    []sessionRow
	Identities  []identityRow
	NotLinked   []config.OIDCProvider
	Sizes       []sizeRow
	Used, Quota string
	Decks       []deckRow
	// Shared names the account's decks that its deletion deletes for others too
	Shared []string
	// DeletionWait is how long a deleted account waits before it is deleted for good, empty for not at all;
	// DeleteAt when an account marked for deletion is deleted
	DeletionWait, DeleteAt string
	// Account links back to the account page on a message page, when the window has its session there
	Account bool
	// Admin is the administration page's data; nil on the other pages
	Admin *adminPage
}

func (s *Server) page(w http.ResponseWriter, status int, name string, data pageData) {
	if u, err := url.Parse(s.cfg.PublicURL); err == nil {
		data.Host = u.Host
	}
	data.Local = s.cfg.Auth.Local.Enabled
	data.Registration = s.cfg.Auth.Local.Registration.Form()
	data.Reset = s.cfg.Auth.Local.Enabled && s.mail != nil
	data.Providers = s.cfg.Auth.OIDC.Providers
	data.Look = look
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action "+s.formTargets()+"; base-uri 'none'")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		s.log.Error("page", "error", err)
	}
}

func (s *Server) message(w http.ResponseWriter, status int, title, message string) {
	s.page(w, status, "message", pageData{Title: title, Message: message})
}

// messageBack is message with a link back to the sign-in page, when this window has a sign-in in progress.
func (s *Server) messageBack(w http.ResponseWriter, r *http.Request, status int, title, message string) {
	_, err := s.pending(r)
	s.page(w, status, "message", pageData{Title: title, Message: message, Back: err == nil})
}

func (s *Server) home(w http.ResponseWriter, _ *http.Request) {
	s.message(w, http.StatusOK, "BrainSpace sync", "This is a BrainSpace sync server. Enter its address in BrainSpace under Settings › Sync to use it.")
}

// --- the sign-in flow ---

// validRedirect tells whether the client may be sent back to the address: one of a registered client's addresses,
// exactly; for BrainSpace's own apps, a port on the same computer (desktop apps listen there for the answer) or
// the mobile app's own scheme, nothing on the network; for the web app at /app/, its own callback address.
func (s *Server) validRedirect(clientID, raw string) bool {
	if clientID == config.BuiltInClient {
		return appRedirect(raw)
	}
	for _, c := range s.cfg.Clients {
		if c.ID == clientID {
			return slices.Contains(c.RedirectURIs, raw)
		}
	}
	if clientID == config.BuiltInWebClient {
		return s.cfg.ServesWebApp() && raw == s.webCallbackURL()
	}
	return false
}

// knownClient tells whether the client may sign in.
func (s *Server) knownClient(clientID string) bool {
	if clientID == config.BuiltInClient {
		return true
	}
	if slices.ContainsFunc(s.cfg.Clients, func(c config.Client) bool { return c.ID == clientID }) {
		return true
	}
	return clientID == config.BuiltInWebClient && s.cfg.ServesWebApp()
}

// webCallbackURL is the web app's only redirect address.
func (s *Server) webCallbackURL() string { return s.cfg.PublicURL + webCallbackPath }

func appRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case "http":
		host := u.Hostname()
		return (host == "127.0.0.1" || host == "localhost" || host == "::1") && u.User == nil
	case "brainspace":
		return true
	}
	return false
}

func (s *Server) setAuthCookie(w http.ResponseWriter, id string) {
	s.setRequestCookie(w, authCookie, id)
}

// setRequestCookie binds a sign-in or link request to this browser window.
func (s *Server) setRequestCookie(w http.ResponseWriter, name, id string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: strings.HasPrefix(s.cfg.PublicURL, "https://"), MaxAge: int(authRequestTTL.Seconds()),
	})
}

// pendingLink finds the link request in progress in this browser window.
func (s *Server) pendingLink(r *http.Request) (*store.AuthRequest, error) {
	cookie, err := r.Cookie(linkCookie)
	if err != nil {
		return nil, store.ErrNotFound
	}
	request, err := s.store.AuthRequest(r.Context(), cookie.Value)
	if err == nil && request.LinkUserID == 0 {
		return nil, store.ErrNotFound
	}
	return request, err
}

// atProvider finds the request a provider's answer belongs to: the window's sign-in, the account page's or the
// link request whose id is the state the provider sent back.
func (s *Server) atProvider(r *http.Request) *store.AuthRequest {
	state := r.URL.Query().Get("state")
	if request := s.windowRequest(r, state); request != nil {
		return request
	}
	if request, err := s.pendingLink(r); err == nil && subtle.ConstantTimeCompare([]byte(request.ID), []byte(state)) == 1 {
		return request
	}
	return nil
}

// pending finds the sign-in in progress in this browser window.
func (s *Server) pending(r *http.Request) (*store.AuthRequest, error) {
	cookie, err := r.Cookie(authCookie)
	if err != nil {
		return nil, store.ErrNotFound
	}
	return s.store.AuthRequest(r.Context(), cookie.Value)
}

func (s *Server) expired(w http.ResponseWriter) {
	s.message(w, http.StatusBadRequest, "Signing in took too long", "Close this window and start signing in again.")
}

func (s *Server) linkExpired(w http.ResponseWriter) {
	s.message(w, http.StatusBadRequest, "This took too long", "Close this window and start again from the app.")
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	client, redirect := q.Get("client_id"), q.Get("redirect_uri")
	if !s.validRedirect(client, redirect) {
		s.message(w, http.StatusBadRequest, "This sign-in link is not valid", "Start signing in again from the app.")
		return
	}
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) < 43 || q.Get("state") == "" {
		s.message(w, http.StatusBadRequest, "This sign-in link is not valid", "This version of the app cannot sign in to this server.")
		return
	}
	request := store.AuthRequest{ID: randomToken(), ClientID: client, RedirectURI: redirect, Challenge: q.Get("code_challenge"), State: q.Get("state"),
		LoginHint: loginHint(q.Get("login_hint"))}
	if err := s.store.CreateAuthRequest(r.Context(), request, authRequestTTL); err != nil {
		s.failStore(w, err)
		return
	}
	s.setAuthCookie(w, request.ID)
	s.page(w, http.StatusOK, "login", pageData{Title: "Sign in", Request: request.ID, Name: request.LoginHint})
}

// loginHint is the account an app asks to sign in (an email address or a user name), when it is a plausible one.
func loginHint(hint string) string {
	hint = strings.TrimSpace(hint)
	if utf8.RuneCountInString(hint) > 254 || !utf8.ValidString(hint) || strings.ContainsFunc(hint, unicode.IsControl) {
		return ""
	}
	return hint
}

// finish sends the window back to the app with a code for the user who signed in, with a password or through
// the provider named by with. sid is the session id the provider gave the sign-in, empty for a password. next is
// where a sign-in for the account page sends the window instead.
func (s *Server) finish(w http.ResponseWriter, r *http.Request, request *store.AuthRequest, user *store.User, with, sid, next string) {
	if request.LinkUserID != 0 {
		s.expired(w)
		return
	}
	if request.ForAccount {
		s.finishAccount(w, r, request, user, "", "", next)
		return
	}
	if user.Deleting() {
		s.auditWarn(r.Context(), "sign-in to an account marked for deletion", "user", user.Name, "with", with, "address", s.clientIP(r))
		s.message(w, http.StatusForbidden, "Account to be deleted", "This account is deleted for good on "+deletionTime(user.DeleteAt)+
			". To keep it, sign in on the account page at "+s.cfg.PublicURL+"/account before then.")
		return
	}
	provider := with
	if with == "password" {
		provider = ""
	}
	code := randomToken()
	if err := s.store.CompleteAuthRequest(r.Context(), request.ID, user.ID, provider, sid, hashToken(code), codeTTL); err != nil {
		s.expired(w)
		return
	}
	s.auditInfo(r.Context(), "signed in", "user", user.Name, "with", with, "address", s.clientIP(r))
	back, _ := url.Parse(request.RedirectURI)
	query := back.Query()
	query.Set("code", code)
	query.Set("state", request.State)
	back.RawQuery = query.Encode()
	http.SetCookie(w, &http.Cookie{Name: authCookie, Path: "/", MaxAge: -1})
	http.Redirect(w, r, back.String(), http.StatusSeeOther)
}

// loggedLogin keeps what was typed as the name short: people sometimes type their password there.
func loggedLogin(login string) string {
	if runes := []rune(login); len(runes) > 64 {
		return string(runes[:64]) + "…"
	}
	return login
}

// formRequest finds the sign-in a form belongs to: the one of this window (cookie), named by the form too, so
// another site cannot post the form for the user.
func (s *Server) formRequest(w http.ResponseWriter, r *http.Request) *store.AuthRequest {
	if err := r.ParseForm(); errors.Is(err, os.ErrDeadlineExceeded) {
		s.message(w, http.StatusRequestTimeout, "Too slow", "The form took too long to arrive. Go back and send it again.")
		return nil
	}
	if request := s.windowRequest(r, r.PostFormValue("request")); request != nil {
		return request
	}
	s.expired(w)
	return nil
}

// windowRequest finds the sign-in of this window whose id is given: the app's (authCookie) or the account page's
// (accountAuthCookie). A window can have both at once.
func (s *Server) windowRequest(r *http.Request, id string) *store.AuthRequest {
	for _, find := range []func(*http.Request) (*store.AuthRequest, error){s.pending, s.pendingAccount} {
		if request, err := find(r); err == nil && request.LinkUserID == 0 && subtle.ConstantTimeCompare([]byte(request.ID), []byte(id)) == 1 {
			return request
		}
	}
	return nil
}

// pendingAccount finds the sign-in to the account page in progress in this browser window.
func (s *Server) pendingAccount(r *http.Request) (*store.AuthRequest, error) {
	cookie, err := r.Cookie(accountAuthCookie)
	if err != nil {
		return nil, store.ErrNotFound
	}
	request, err := s.store.AuthRequest(r.Context(), cookie.Value)
	if err == nil && !request.ForAccount {
		return nil, store.ErrNotFound
	}
	return request, err
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Auth.Local.Enabled {
		s.message(w, http.StatusForbidden, "Not possible", "Signing in with a password is switched off on this server.")
		return
	}
	request := s.formRequest(w, r)
	if request == nil {
		return
	}
	name := store.CleanName(r.PostFormValue("username"))
	again := func(status int, message string) {
		s.page(w, status, "login", pageData{Title: "Sign in", Request: request.ID, ForAccount: request.ForAccount, Name: name, Error: message})
	}
	client := s.clientIP(r)
	if wait := s.failures.wait(name, client); wait > 0 {
		s.auditWarn(r.Context(), "sign-in refused after wrong passwords", "login", loggedLogin(name), "address", client, "wait", wait.Round(time.Second).String())
		again(http.StatusTooManyRequests, fmt.Sprintf("Too many wrong passwords. Try again in %d seconds.", int(wait.Seconds())+1))
		return
	}
	user, err := s.store.UserByLogin(r.Context(), name)
	// check a password in any case, so the answer takes as long for a name that does not exist
	hash := dummyHash
	if err == nil && user.PasswordHash != "" {
		hash = user.PasswordHash
	}
	if !CheckPassword(hash, r.PostFormValue("password")) || err != nil || (user.Disabled && !user.Pending) || user.PasswordHash == "" {
		s.failures.add(name, client)
		s.auditWarn(r.Context(), "sign-in failed", "login", loggedLogin(name), "address", client)
		again(http.StatusUnauthorized, "Wrong email, user name or password.")
		return
	}
	s.failures.clear(name, client)
	// an account someone created here themselves counts once its address is confirmed
	if s.mail != nil && user.Email != "" && !user.EmailVerified {
		s.page(w, http.StatusForbidden, "login", pageData{Title: "Sign in", Request: request.ID, ForAccount: request.ForAccount, Name: name, Unverified: true,
			Info: "Confirm your email address first: open the link we sent to " + user.Email + "."})
		return
	}
	if user.Pending {
		again(http.StatusForbidden, "An administrator has yet to approve this account. Sign in once that is done.")
		return
	}
	s.finish(w, r, request, user, "password", "", safeNext(r.PostFormValue("next")))
}

// safeNext is a path on this server to send a window to after it signed in to the account page, or empty: anything
// that could send it elsewhere (another host, a scheme-relative address) is refused.
func safeNext(raw string) string {
	if raw == "" || raw[0] != '/' || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\\\r\n\t") {
		return ""
	}
	return raw
}

// loginPage shows the sign-in page again for the sign-in in progress, e.g. coming back from the account form.
func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	request, err := s.pending(r)
	if err != nil {
		request, err = s.pendingAccount(r)
	}
	if err != nil || request.LinkUserID != 0 {
		s.expired(w)
		return
	}
	s.page(w, http.StatusOK, "login", pageData{Title: "Sign in", Request: request.ID, Name: request.LoginHint, ForAccount: request.ForAccount})
}

func (s *Server) registerPage(w http.ResponseWriter, r *http.Request) {
	request, err := s.pending(r)
	if !s.cfg.Auth.Local.Registration.Form() || err != nil || request.LinkUserID != 0 {
		s.expired(w)
		return
	}
	s.page(w, http.StatusOK, "register", pageData{Title: "Create an account", Request: request.ID, ForAccount: request.ForAccount})
}

const (
	verifyTTL = 48 * time.Hour
	resetTTL  = time.Hour
	// mailGap is the least time between two mails to one address, so the forms cannot be used to flood someone.
	mailGap = time.Minute
)

// validEmail tells whether the text is one plain email address.
func validEmail(email string) bool {
	address, err := mail.ParseAddress(email)
	return err == nil && address.Address == email && len(email) <= 254 && strings.Contains(email[strings.LastIndex(email, "@")+1:], ".")
}

// mailTo sends a mail with a link, unless one went to the address a moment ago. Failures are logged, not shown:
// the pages say the same whether or not there is an account.
func (s *Server) mailTo(ctx context.Context, user *store.User, kind string, ttl time.Duration, subject, text, path string) {
	if s.mail == nil || user.Email == "" {
		return
	}
	if !s.mailed.once(kind+" "+user.Email, mailGap) {
		return
	}
	token := randomToken()
	if err := s.store.AddMailToken(ctx, hashToken(token), user.ID, kind, ttl); err != nil {
		s.log.Error("mail token", "error", err)
		return
	}
	host := s.cfg.PublicURL
	if u, err := url.Parse(s.cfg.PublicURL); err == nil {
		host = u.Host
	}
	body := "Hello " + user.Name + ",\n\n" + text + "\n\n" + s.cfg.PublicURL + path + "?token=" + token +
		"\n\nIf this was not you, ignore this mail; nothing changes.\n\nBrainSpace sync on " + host + "\n"
	// not in the request's time: the page answers at once, whether or not a mail goes out
	go func() {
		send, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := s.mail.Send(send, user.Email, subject, body); err != nil {
			s.log.Error("sending mail failed", "kind", kind, "error", err)
		}
	}()
}

func (s *Server) sendVerification(ctx context.Context, user *store.User) {
	s.mailTo(ctx, user, "verify", verifyTTL, "Confirm your email address for BrainSpace sync",
		"someone, hopefully you, created a BrainSpace sync account with this email address. Open this link to confirm the address:", "/verify")
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Auth.Local.Registration.Form() {
		s.message(w, http.StatusForbidden, "Not possible", "Creating accounts is switched off on this server.")
		return
	}
	request := s.formRequest(w, r)
	if request == nil {
		return
	}
	name, email, password := store.CleanName(r.PostFormValue("username")), store.CleanName(r.PostFormValue("email")), r.PostFormValue("password")
	again := func(status int, message string) {
		s.page(w, status, "register", pageData{Title: "Create an account", Request: request.ID, ForAccount: request.ForAccount, Name: name, Email: email, Error: message})
	}
	if problem := registrationProblem(name, email, password, r.PostFormValue("repeat")); problem != "" {
		again(http.StatusBadRequest, problem)
		return
	}
	pending := s.cfg.Auth.Local.Registration == config.RegistrationApproval
	waiting := func() {
		info := "An administrator approves new accounts on this server. Sign in here once that is done."
		if s.mail != nil {
			info = "Check your mail: we sent a link to " + email + ". Open it to confirm your address. An administrator approves new accounts on this server; sign in here once that is done."
		}
		s.page(w, http.StatusOK, "login", pageData{Title: "Sign in", Request: request.ID, ForAccount: request.ForAccount, Name: email, Unverified: s.mail != nil, Info: info})
	}
	emailTaken := func() {
		// not told apart from success where mail can be sent: the page must not reveal who has an account
		switch {
		case s.mail != nil && pending:
			waiting()
		case s.mail != nil:
			s.page(w, http.StatusOK, "login", pageData{Title: "Sign in", Request: request.ID, ForAccount: request.ForAccount, Name: email,
				Info: "Check your mail: we sent a link to " + email + ". Open it, then sign in here."})
		default:
			again(http.StatusConflict, "There is an account with this email address already.")
		}
	}
	user, err := s.createAccount(r.Context(), store.Registration{Name: name, Email: email, PasswordHash: HashPassword(password), Pending: pending})
	if errors.Is(err, store.ErrEmailTaken) {
		emailTaken()
		return
	}
	if errors.Is(err, store.ErrConflict) {
		again(http.StatusConflict, "That user name is taken.")
		return
	}
	if err != nil {
		s.failStore(w, err)
		return
	}
	if pending {
		s.auditInfo(r.Context(), "account created, waiting for approval", "user", user.Name, "address", s.clientIP(r))
		if s.mail != nil {
			s.mailed.forget("verify " + user.Email)
			s.sendVerification(r.Context(), user)
		}
		waiting()
		return
	}
	s.auditInfo(r.Context(), "account created", "user", user.Name, "address", s.clientIP(r))
	if s.mail == nil {
		// a server that cannot send mail takes the address as given
		s.finish(w, r, request, user, "password", "", safeNext(r.PostFormValue("next")))
		return
	}
	// the account may have replaced an unconfirmed one that was mailed a moment ago: the new one gets its link too
	s.mailed.forget("verify " + user.Email)
	s.sendVerification(r.Context(), user)
	s.page(w, http.StatusOK, "login", pageData{Title: "Sign in", Request: request.ID, ForAccount: request.ForAccount, Name: email, Unverified: true,
		Info: "Check your mail: we sent a link to " + email + ". Open it, then sign in here."})
}

// registrationProblem tells what is wrong with the form to create an account, or nothing.
func registrationProblem(name, email, password, repeat string) string {
	switch {
	case !validEmail(email):
		return "Enter your email address. It signs you in and lets you set a new password."
	case !ValidName(name) || strings.Contains(name, "@"):
		return "A user name has 2 to 63 letters, digits, dots, dashes or underscores."
	case len(password) < 10:
		return "The password needs at least 10 characters."
	case password != repeat:
		return "The two passwords differ."
	}
	return ""
}

// createAccount adds an account made through a form. With mail, it replaces an unused account that has the address
// unconfirmed, and accounts that were never confirmed give their names back once their links no longer work.
func (s *Server) createAccount(ctx context.Context, registration store.Registration) (*store.User, error) {
	if s.mail == nil {
		return s.store.Register(ctx, registration)
	}
	if s.swept.once("unconfirmed", time.Hour) {
		n, err := s.store.DeleteUnconfirmed(ctx, time.Now().Add(-verifyTTL))
		if err != nil {
			s.swept.forget("unconfirmed")
			return nil, err
		}
		if n > 0 {
			s.auditInfo(ctx, "deleted accounts whose address was never confirmed", "count", n)
		}
	}
	registration.ReplaceUnconfirmed = true
	return s.store.Register(ctx, registration)
}

// resendVerification sends the confirmation link again to an account that has not confirmed its address.
func (s *Server) resendVerification(w http.ResponseWriter, r *http.Request) {
	request := s.formRequest(w, r)
	if request == nil {
		return
	}
	login := store.CleanName(r.PostFormValue("login"))
	if user, err := s.store.UserByLogin(r.Context(), login); err == nil && !user.EmailVerified && user.PasswordHash != "" {
		s.sendVerification(r.Context(), user)
	}
	s.page(w, http.StatusOK, "login", pageData{Title: "Sign in", Request: request.ID, ForAccount: request.ForAccount, Name: login, Unverified: true,
		Info: "If the account still needs it, the link is on its way. It can take a minute; look in the spam folder too."})
}

// verify is the link from the confirmation mail. It is usually opened in the browser, not in the app's window.
func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	user, err := s.store.ConfirmEmail(r.Context(), hashToken(r.URL.Query().Get("token")))
	if err != nil {
		s.messageBack(w, r, http.StatusBadRequest, "This link no longer works", "It was used already or is too old. Sign in from the app; if your address still needs confirming, you can have a new link sent there.")
		return
	}
	s.auditInfo(r.Context(), "email address confirmed", "user", user.Name)
	s.messageBack(w, r, http.StatusOK, "Your email address is confirmed", "Go back to the app and sign in.")
}

func (s *Server) forgotPage(w http.ResponseWriter, _ *http.Request) {
	if !s.cfg.Auth.Local.Enabled || s.mail == nil {
		s.message(w, http.StatusNotFound, "Not possible", "This server cannot send mail. Ask its administrator to set a new password for you.")
		return
	}
	s.page(w, http.StatusOK, "forgot", pageData{Title: "Forgot your password?"})
}

func (s *Server) forgot(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Auth.Local.Enabled || s.mail == nil {
		s.forgotPage(w, r)
		return
	}
	email := store.CleanName(r.PostFormValue("email"))
	if !validEmail(email) {
		s.page(w, http.StatusBadRequest, "forgot", pageData{Title: "Forgot your password?", Email: email, Error: "Enter the email address of your account."})
		return
	}
	// an account that signs in only through a provider gets no password this way: whoever changed its address with a
	// stolen token would get a lasting sign-in
	if user, err := s.store.UserByEmail(r.Context(), email); err == nil && !user.Disabled && user.PasswordHash != "" {
		s.mailTo(r.Context(), user, "reset", resetTTL, "Set a new password for BrainSpace sync",
			"someone, hopefully you, asked to set a new password for your BrainSpace sync account. This link works for an hour:", "/reset")
	}
	// the same whether or not there is such an account
	s.messageBack(w, r, http.StatusOK, "Check your mail", "If there is an account with "+email+", we sent a link to set a new password. It works for an hour; look in the spam folder too.")
}

func (s *Server) resetPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	user, err := s.store.MailTokenUser(r.Context(), hashToken(token), "reset")
	if err != nil {
		s.messageBack(w, r, http.StatusBadRequest, "This link no longer works", "It was used already or is older than an hour. Ask for a new one on the sign-in page.")
		return
	}
	s.page(w, http.StatusOK, "reset", pageData{Title: "Set a new password", Token: token, Name: user.Name})
}

func (s *Server) reset(w http.ResponseWriter, r *http.Request) {
	token, password := r.PostFormValue("token"), r.PostFormValue("password")
	user, err := s.store.MailTokenUser(r.Context(), hashToken(token), "reset")
	if err != nil {
		s.messageBack(w, r, http.StatusBadRequest, "This link no longer works", "It was used already or is older than an hour. Ask for a new one on the sign-in page.")
		return
	}
	again := func(message string) {
		s.page(w, http.StatusBadRequest, "reset", pageData{Title: "Set a new password", Token: token, Name: user.Name, Error: message})
	}
	if len(password) < 10 {
		again("The password needs at least 10 characters.")
		return
	}
	if password != r.PostFormValue("repeat") {
		again("The two passwords differ.")
		return
	}
	if _, err := s.store.ResetPassword(r.Context(), hashToken(token), HashPassword(password)); err != nil {
		s.failStore(w, err)
		return
	}
	s.failures.forget(user.Name, user.Email)
	s.auditInfo(r.Context(), "password set through the mailed link; signed out everywhere", "user", user.Name, "address", s.clientIP(r))
	s.messageBack(w, r, http.StatusOK, "Your password is changed", "Your devices were signed out. Go back to the app and sign in with the new password. Your sync password is still the same.")
}

// --- OpenID Connect ---

type oidcProvider struct {
	config    config.OIDCProvider
	publicURL string
	retry     time.Duration

	mu       sync.Mutex
	ready    atomic.Bool
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	failedAt time.Time
	lastErr  error
	retrying atomic.Bool
	// endSession is the provider's end_session_endpoint, empty when it has none
	endSession string
}

const oidcRetry = 30 * time.Second

// oidcClient also fetches the keys of the providers' tokens later, so it must not be bound to a request.
var oidcClient = &http.Client{Timeout: 10 * time.Second}

var errLookingUp = errors.New("the provider is being looked up")

// discover looks the provider up the first time it is needed, and after a failure again once retry has passed,
// so a provider that is down neither stops the server from starting nor is asked on every request.
// A request that finds a lookup running does not wait for it.
func (p *oidcProvider) discover(ctx context.Context) error {
	if p.ready.Load() {
		return nil
	}
	if !p.mu.TryLock() {
		return errLookingUp
	}
	defer p.mu.Unlock()
	if p.ready.Load() {
		return nil
	}
	if p.lastErr != nil && time.Since(p.failedAt) < p.retry {
		return fmt.Errorf("not tried again yet: %w", p.lastErr)
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, oidcClient), p.config.Issuer)
	if err != nil {
		p.failedAt, p.lastErr = time.Now(), err
		return err
	}
	p.oauth = oauth2.Config{
		ClientID: p.config.ClientID, ClientSecret: p.config.ClientSecret, Endpoint: provider.Endpoint(), Scopes: p.config.Scopes,
		RedirectURL: p.publicURL + "/oidc/" + p.config.ID + "/callback",
	}
	p.verifier = provider.Verifier(&oidc.Config{ClientID: p.config.ClientID})
	var logout struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if provider.Claims(&logout) == nil && signOutAddress(logout.EndSession) {
		p.endSession = logout.EndSession
	}
	p.lastErr = nil
	p.ready.Store(true)
	return nil
}

// available tells whether the provider has been looked up. One that has not is tried again in the background, so
// it becomes available without anyone having to try signing in through it.
func (p *oidcProvider) available() bool {
	if p.ready.Load() {
		return true
	}
	if p.retrying.CompareAndSwap(false, true) {
		go func() {
			defer p.retrying.Store(false)
			_ = p.discover(context.Background())
		}()
	}
	return false
}

// signOutPage is the provider's end_session_endpoint once the provider has been looked up, else empty.
func (p *oidcProvider) signOutPage() string {
	if !p.ready.Load() {
		return ""
	}
	return p.endSession
}

// signOutAddress tells whether the browser may be sent to a provider's end_session_endpoint with an identity token:
// https, or http on this computer only.
func signOutAddress(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost"))
}

// unreachable tells a provider that is down, which is tried again later, from one that is set up wrong.
func unreachable(err error) bool {
	var urlErr *url.Error
	if errors.As(err, &urlErr) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	status, _, _ := strings.Cut(err.Error(), " ")
	return len(status) == 3 && status[0] == '5'
}

// setupOIDC looks the providers up at the same time. One that cannot be reached is tried again when someone
// signs in with it; one that answers but is set up wrong stops the start.
func (s *Server) setupOIDC(ctx context.Context) error {
	s.oidc = map[string]*oidcProvider{}
	errs := make([]error, len(s.cfg.Auth.OIDC.Providers))
	var wg sync.WaitGroup
	for i, p := range s.cfg.Auth.OIDC.Providers {
		provider := &oidcProvider{config: p, publicURL: s.cfg.PublicURL, retry: oidcRetry}
		s.oidc[p.ID] = provider
		wg.Go(func() {
			err := provider.discover(ctx)
			switch {
			case err == nil:
			case unreachable(err):
				s.log.Warn("OIDC provider cannot be reached; signing in through it is tried again later", "provider", p.ID, "error", err)
			default:
				errs[i] = fmt.Errorf("OIDC provider %s: %w", p.ID, err)
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// readyProvider finds the provider named in the path, looked up; it answers itself when that is not possible.
func (s *Server) readyProvider(w http.ResponseWriter, r *http.Request) *oidcProvider {
	provider, ok := s.oidc[r.PathValue("provider")]
	if !ok {
		s.expired(w)
		return nil
	}
	if err := provider.discover(context.WithoutCancel(r.Context())); err != nil {
		s.log.Warn("OIDC provider cannot be reached", "provider", provider.config.ID, "error", err)
		s.messageBack(w, r, http.StatusServiceUnavailable, "Not possible right now",
			provider.config.Name+" cannot be reached. Try again in a minute, or sign in another way.")
		return nil
	}
	return provider
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	find := s.pending
	if r.URL.Query().Get("account") == "1" {
		find = s.pendingAccount
	}
	if r.URL.Query().Get("link") == "1" {
		find = s.pendingLink
	}
	request, err := find(r)
	if r.URL.Query().Get("link") == "1" && (err != nil || !s.mayLinkThrough(r.Context(), request, r.PathValue("provider"))) {
		s.linkExpired(w)
		return
	}
	if err != nil {
		s.expired(w)
		return
	}
	provider := s.readyProvider(w, r)
	if provider == nil {
		return
	}
	nonce, verifier := randomToken(), oauth2.GenerateVerifier()
	if err := s.store.SetAuthProvider(r.Context(), request.ID, provider.config.ID, nonce, verifier); err != nil {
		s.failStore(w, err)
		return
	}
	// the state is the sign-in's id, which this window also holds in its cookie
	options := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if prompt := strings.Join(strings.Fields(provider.config.PromptValue()), " "); prompt != "" {
		options = append(options, oauth2.SetAuthURLParam("prompt", prompt))
	}
	if validEmail(request.LoginHint) {
		options = append(options, oauth2.SetAuthURLParam("login_hint", request.LoginHint))
	}
	http.Redirect(w, r, provider.oauth.AuthCodeURL(request.ID, options...), http.StatusSeeOther)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	request := s.atProvider(r)
	if request == nil || request.Provider != r.PathValue("provider") {
		s.expired(w)
		return
	}
	provider := s.readyProvider(w, r)
	if provider == nil {
		return
	}
	refused := func(why string) {
		s.auditWarn(r.Context(), "OIDC sign-in failed", "provider", provider.config.ID, "reason", why)
		title := "Signing in did not work"
		if request.LinkUserID != 0 {
			title = "That did not work"
		}
		s.message(w, http.StatusUnauthorized, title, "The sign-in through "+provider.config.Name+" failed. Close this window and try again.")
	}
	if problem := r.URL.Query().Get("error"); problem != "" {
		refused(problem)
		return
	}
	token, err := provider.oauth.Exchange(oidc.ClientContext(r.Context(), oidcClient), r.URL.Query().Get("code"), oauth2.VerifierOption(request.ProviderVerifier))
	if err != nil {
		refused(err.Error())
		return
	}
	raw, _ := token.Extra("id_token").(string)
	idToken, err := provider.verifier.Verify(oidc.ClientContext(r.Context(), oidcClient), raw)
	if err != nil || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(request.Nonce)) != 1 {
		refused("the identity token is not valid")
		return
	}
	var claims struct {
		Email         string          `json:"email"`
		EmailVerified json.RawMessage `json:"email_verified"`
		Username      string          `json:"preferred_username"`
		SID           string          `json:"sid"`
	}
	var all map[string]any
	if err := idToken.Claims(&claims); err != nil || idToken.Claims(&all) != nil {
		refused("the identity token's claims cannot be read")
		return
	}
	// an address the provider has not checked could be anyone's
	if !verifiedClaim(claims.EmailVerified) {
		claims.Email = ""
	}
	if why := allowed(provider.config, store.CleanName(claims.Email), all); why != "" {
		s.auditWarn(r.Context(), "OIDC sign-in not allowed", "provider", provider.config.ID, "subject", idToken.Subject, "reason", why)
		s.message(w, http.StatusForbidden, "Not allowed", "Your "+provider.config.Name+" account may not use this server. Ask its administrator.")
		return
	}

	if request.LinkUserID != 0 {
		s.finishLink(w, r, request, provider, idToken, all)
		return
	}
	user, err := s.store.UserByIdentity(r.Context(), idToken.Issuer, idToken.Subject)
	if errors.Is(err, store.ErrNotFound) {
		if !provider.config.CreatesUsers() {
			s.auditWarn(r.Context(), "OIDC sign-in without an account", "provider", provider.config.ID, "subject", idToken.Subject)
			s.message(w, http.StatusForbidden, "No account", "You have no account on this server. Ask its administrator.")
			return
		}
		name := store.CleanName(claims.Username)
		if !ValidName(name) {
			name, _, _ = strings.Cut(store.CleanName(claims.Email), "@")
		}
		if !ValidName(name) {
			name = "user"
		}
		user, err = s.store.CreateIdentityUser(r.Context(), idToken.Issuer, idToken.Subject, name, claims.Email)
		if err == nil {
			s.auditInfo(r.Context(), "account created", "user", user.Name, "provider", provider.config.ID, "address", s.clientIP(r))
		}
	}
	if err != nil {
		s.failStore(w, err)
		return
	}
	if user.Disabled {
		s.auditWarn(r.Context(), "OIDC sign-in to a blocked account", "user", user.Name, "provider", provider.config.ID)
		s.message(w, http.StatusForbidden, "Account blocked", "This account is blocked. Ask the server's administrator.")
		return
	}
	s.followAddress(r.Context(), user, store.CleanName(claims.Email))
	if err := s.followClaims(r.Context(), provider.config, user, all); err != nil {
		s.failStore(w, err)
		return
	}
	if request.ForAccount {
		s.finishAccount(w, r, request, user, provider.config.ID, raw, "")
		return
	}
	s.finish(w, r, request, user, provider.config.ID, claims.SID, "")
}

// followClaims gives the account the role and quota the provider's claims say, when the provider is set up for it.
// A role it cannot take away is an error, so the sign-in fails rather than keep the administrator.
func (s *Server) followClaims(ctx context.Context, p config.OIDCProvider, user *store.User, claims map[string]any) error {
	if c := p.AdminClaim; c != nil {
		role := store.RoleUser
		if claimHas(claims[c.Name], c.Value) {
			role = store.RoleAdmin
		}
		if role != user.Role {
			if err := s.store.SetRole(ctx, user.ID, role); err != nil {
				if role == store.RoleUser {
					return fmt.Errorf("role from the provider: %w", err)
				}
				s.log.Error("role from the provider", "error", err)
			} else {
				s.auditInfo(ctx, "role taken over from the provider", "user", user.Name, "role", role)
				user.Role = role
			}
		}
	}
	if p.QuotaClaim != "" {
		quota := quotaClaim(claims[p.QuotaClaim])
		if (quota == nil) != (user.Quota == nil) || (quota != nil && *quota != *user.Quota) {
			if err := s.store.SetQuota(ctx, user.ID, quota); err != nil {
				s.log.Error("quota from the provider", "error", err)
			} else {
				user.Quota = quota
			}
		}
	}
	return nil
}

// quotaClaim reads a quota in megabytes from a claim, a number or a numeric string; nil when there is none.
func quotaClaim(claim any) *int64 {
	var mb float64
	switch v := claim.(type) {
	case float64:
		mb = v
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return nil
		}
		mb = parsed
	default:
		return nil
	}
	if !(mb >= 0 && mb <= 1<<40) || math.Signbit(mb) {
		return nil
	}
	// rounded up, since 0 bytes would mean no limit
	bytes := int64(math.Ceil(mb * (1 << 20)))
	return &bytes
}

// followAddress takes over the address the provider has verified for the account, when it changed there and the
// store lets it have it (store.SetEmail with a confirmed address).
func (s *Server) followAddress(ctx context.Context, user *store.User, email string) {
	if email == "" || (email == user.Email && user.EmailVerified) {
		return
	}
	err := s.store.SetEmail(ctx, user.ID, email, true)
	switch {
	case err == nil:
		s.auditInfo(ctx, "email address taken over from the provider", "user", user.Name)
		user.Email, user.EmailVerified = email, true
	case errors.Is(err, store.ErrEmailTaken):
		s.auditInfo(ctx, "another account has the provider's address for this account; kept the old one", "user", user.Name)
	default:
		s.log.Error("email address from the provider", "error", err)
	}
}

// allowed tells why the provider's allow list refuses someone, or is empty when it lets them in. email is their
// verified address, or empty.
func allowed(p config.OIDCProvider, email string, claims map[string]any) string {
	if len(p.AllowedDomains) > 0 {
		_, domain, _ := strings.Cut(email, "@")
		if domain == "" || !slices.Contains(p.AllowedDomains, domain) {
			return "no verified address in an allowed domain"
		}
	}
	if c := p.RequiredClaim; c != nil && !claimHas(claims[c.Name], c.Value) {
		return "the claim " + c.Name + " lacks the required value"
	}
	return ""
}

// claimHas tells whether a claim is the value, or a list that holds it.
func claimHas(claim any, value string) bool {
	switch v := claim.(type) {
	case string:
		return v == value
	case bool, float64:
		return fmt.Sprint(v) == value
	case []any:
		for _, item := range v {
			if claimHas(item, value) {
				return true
			}
		}
	}
	return false
}

// verifiedClaim tells whether email_verified is true; some providers send it as the string "true".
func verifiedClaim(raw json.RawMessage) bool {
	value := strings.TrimSpace(string(raw))
	return value == "true" || value == `"true"`
}

// logoutBodyLimit is how large a back-channel logout request may be: one form field with a signed token.
const logoutBodyLimit = 8 << 10

// backchannelLogoutEvent is the event a logout token's events claim must name (OIDC Back-Channel Logout 1.0);
// VerifyLogout checks it.
const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// oidcLogout is the provider's back-channel logout (OIDC Back-Channel Logout 1.0): it POSTs a form with a
// logout_token and no Authorization header, at the address the provider was given as its backchannel_logout_uri.
// The token's signature says it is the provider, so the request needs no other credential.
func (s *Server) oidcLogout(w http.ResponseWriter, r *http.Request) {
	provider, ok := s.oidc[r.PathValue("provider")]
	if !ok {
		fail(w, http.StatusNotFound, "no such provider")
		return
	}
	if err := provider.discover(context.WithoutCancel(r.Context())); err != nil {
		s.log.Warn("OIDC back-channel logout while the provider cannot be reached", "provider", provider.config.ID, "error", err)
		fail(w, http.StatusServiceUnavailable, "the provider cannot be reached")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, logoutBodyLimit)
	if err := r.ParseForm(); err != nil {
		failBody(w, err)
		return
	}
	raw := r.PostFormValue("logout_token")
	if raw == "" {
		fail(w, http.StatusBadRequest, "no logout_token")
		return
	}
	// VerifyLogout checks the signature, issuer, audience (the client id) and expiry, and per the spec that the
	// events claim names a back-channel logout, that there is no nonce, and that sub and/or sid is present
	token, err := provider.verifier.VerifyLogout(oidc.ClientContext(r.Context(), oidcClient), raw)
	if err != nil {
		s.auditWarn(r.Context(), "OIDC back-channel logout refused", "provider", provider.config.ID, "error", err)
		fail(w, http.StatusBadRequest, "the logout token is not valid")
		return
	}
	if token.SessionID != "" {
		users, err := s.store.EndSessionsBySID(r.Context(), token.SessionID)
		if err != nil {
			s.failStore(w, err)
			return
		}
		for _, user := range users {
			s.auditInfo(r.Context(), "signed out by the provider", "user", user.Name, "provider", provider.config.ID, "sid", token.SessionID)
		}
	} else {
		user, err := s.store.UserByIdentity(r.Context(), token.Issuer, token.Subject)
		switch {
		case errors.Is(err, store.ErrNotFound):
			// no account here has that identity: nothing to end, and the answer stays the same
		case err != nil:
			s.failStore(w, err)
			return
		default:
			if err := s.store.DeleteSessions(r.Context(), user.ID); err != nil {
				s.failStore(w, err)
				return
			}
			s.auditInfo(r.Context(), "signed out by the provider", "user", user.Name, "provider", provider.config.ID, "subject", token.Subject)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- tokens ---

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
}

// sessionEnds is when a sign-in that starts now ends, however often its tokens are renewed: after SESSION_MAX_DAYS,
// or the session_days of the provider it went through, whichever comes first.
func (s *Server) sessionEnds(provider string) time.Time {
	ends := time.Now().AddDate(100, 0, 0)
	if s.cfg.SessionLifetime > 0 {
		ends = time.Now().Add(s.cfg.SessionLifetime)
	}
	if p, ok := s.oidc[provider]; ok && p.config.SessionDays > 0 {
		if byProvider := time.Now().AddDate(0, 0, p.config.SessionDays); byProvider.Before(ends) {
			ends = byProvider
		}
	}
	return ends
}

func newTokens() (tokenResponse, []store.NewToken) {
	response := tokenResponse{AccessToken: randomToken(), RefreshToken: randomToken(), TokenType: "Bearer"}
	return response, []store.NewToken{
		{Hash: hashToken(response.AccessToken), Kind: "access", TTL: accessTTL},
		{Hash: hashToken(response.RefreshToken), Kind: "refresh", TTL: refreshTTL},
	}
}

func issued(w http.ResponseWriter, response tokenResponse, grant store.Grant) {
	response.ExpiresIn = int(min(accessTTL, time.Until(grant.SessionEnds)).Seconds())
	writeJSON(w, http.StatusOK, response)
}

func oauthError(w http.ResponseWriter, code string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": code})
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	client := r.PostFormValue("client_id")
	if !s.knownClient(client) {
		oauthError(w, "invalid_client")
		return
	}
	// the web app's client while the web app is served: its refresh token travels only in the cookie scoped to
	// /token, never in a body (a client named "web" in the config is refused there, so this is never ambiguous)
	web := client == config.BuiltInWebClient && s.cfg.ServesWebApp()
	switch r.PostFormValue("grant_type") {

	case "authorization_code":
		response, grant, ok := s.exchangeCode(w, r, client, r.PostFormValue("code"), r.PostFormValue("code_verifier"), r.PostFormValue("redirect_uri"))
		if !ok {
			return
		}
		if web {
			s.webTokens(w, response, grant)
			return
		}
		issued(w, response, grant)
	case "refresh_token":
		refresh := r.PostFormValue("refresh_token")
		if web {
			// only the cookie: script in the web app cannot read it, so a page taken over cannot keep
			// signing in with it
			cookie, err := r.Cookie(webRefreshCookie)
			if err != nil || cookie.Value == "" {
				s.clearWebCookie(w)
				oauthError(w, "invalid_grant")
				return
			}
			refresh = cookie.Value
		}
		// a refresh token works once: the app gets a new one with the new access token
		response, tokens := newTokens()
		grant, err := s.store.UseRefreshToken(r.Context(), client, hashToken(refresh), refreshGrace, s.sessionEnds(""), tokens...)
		switch {
		case errors.Is(err, store.ErrReused):
			s.auditWarn(r.Context(), "a used refresh token came again: its sign-in was ended")
			if web {
				s.clearWebCookie(w)
			}
			oauthError(w, "invalid_grant")
			return
		case errors.Is(err, store.ErrNotFound):
			if web {
				s.clearWebCookie(w)
			}
			oauthError(w, "invalid_grant")
			return
		case err != nil:
			s.failStore(w, err)
			return
		}
		// note the session's use, with the device's name when the app renamed it; the new tokens are stored already.
		// A sign-in ended meanwhile is refused here: its refresh token is gone.
		grant.DeviceName = deviceName(r.PostFormValue("device_name"))
		if err := s.store.AddTokens(r.Context(), *grant); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				if web {
					s.clearWebCookie(w)
				}
				oauthError(w, "invalid_grant")
				return
			}
			s.failStore(w, err)
			return
		}
		if web {
			s.webTokens(w, response, *grant)
			return
		}
		issued(w, response, *grant)

	default:
		oauthError(w, "unsupported_grant_type")
	}
}

// exchangeCode checks a code with its PKCE verifier, the redirect address and the client it was issued to, and
// stores the sign-in's tokens; it answers itself and returns ok=false when it refuses.
func (s *Server) exchangeCode(w http.ResponseWriter, r *http.Request, client, code, verifier, redirect string) (tokenResponse, store.Grant, bool) {
	request, err := s.store.TakeAuthCode(r.Context(), hashToken(code))
	if err != nil {
		oauthError(w, "invalid_grant")
		return tokenResponse{}, store.Grant{}, false
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(challenge), []byte(request.Challenge)) != 1 || redirect != request.RedirectURI || client != request.ClientID {
		oauthError(w, "invalid_grant")
		return tokenResponse{}, store.Grant{}, false
	}
	grant := store.Grant{ClientID: client, UserID: request.UserID, Session: randomToken(), SessionEnds: s.sessionEnds(request.Provider), DeviceName: deviceName(r.PostFormValue("device_name")), SID: request.SID}
	response, tokens := newTokens()
	if err := s.store.AddTokens(r.Context(), grant, tokens...); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			oauthError(w, "invalid_grant")
			return tokenResponse{}, store.Grant{}, false
		}
		s.failStore(w, err)
		return tokenResponse{}, store.Grant{}, false
	}
	return response, grant, true
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, _ *store.User) {
	session, _ := r.Context().Value(sessionKey{}).(string)
	if err := s.store.DeleteSession(r.Context(), session); err != nil {
		s.failStore(w, err)
		return
	}
	// the web app's browser keeps no refresh cookie of the ended sign-in
	if s.cfg.ServesWebApp() {
		s.clearWebCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}

// logoutAll signs the account out on every device, this one too: for a device that was lost.
func (s *Server) logoutAll(w http.ResponseWriter, r *http.Request, user *store.User) {
	if err := s.store.DeleteSessions(r.Context(), user.ID); err != nil {
		s.failStore(w, err)
		return
	}
	if s.cfg.ServesWebApp() {
		s.clearWebCookie(w)
	}
	s.auditInfo(r.Context(), "signed out everywhere", "user", user.Name)
	w.WriteHeader(http.StatusNoContent)
}
