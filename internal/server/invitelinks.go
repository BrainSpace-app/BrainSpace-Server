package server

import (
	"errors"
	"net/http"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// An invite link, made by an administrator on /admin, opens a form to create one account in the browser. It works
// once, until it expires, and gives the account the quota set on the link. No sign-in of an app is in progress here:
// afterwards the person signs in from the app as usual.

var _ = must(pages.Parse(`
{{define "invite"}}{{template "head" .}}
<div {{card "header"}}><h1 {{card "title"}}>Create an account</h1><p {{card "description" "host"}}>You are invited to sync with {{.Host}}</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
<form method="post" action="/invite" class="form-grid">
  <input type="hidden" name="token" value="{{.Token}}">
  <label>Email<input {{input}} name="email" type="email" autocomplete="email" required autofocus value="{{.Email}}"></label>
  <label><span>User name <span class="hint">· others enter it to share a deck with you</span></span><input {{input}} name="username" autocomplete="nickname" autocapitalize="none" spellcheck="false" required value="{{.Name}}"></label>
  <label><span>Password <span class="hint">· at least 10 characters</span></span><input {{input}} name="password" type="password" autocomplete="new-password" required minlength="10"></label>
  <label>Repeat the password<input {{input}} name="repeat" type="password" autocomplete="new-password" required minlength="10"></label>
  <button {{button "default" "default"}}>Create account</button>
</form>
<p class="muted small">The link works for one account. Afterwards, enter this server's address in BrainSpace under Settings › Sync and sign in.</p>
{{template "foot" .}}{{end}}
`))

func (s *Server) inviteLinkGone(w http.ResponseWriter) {
	s.message(w, http.StatusBadRequest, "This link no longer works", "It was used already, withdrawn or is too old. Ask whoever sent it for a new one.")
}

// invitePage shows the form an invite link opens.
func (s *Server) invitePage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if !s.cfg.Auth.Local.Registration.InviteLinks() {
		s.inviteLinkGone(w)
		return
	}
	if _, err := s.store.InviteLinkByHash(r.Context(), hashToken(token)); err != nil {
		if !errors.Is(err, store.ErrInviteLinkUsed) {
			s.failStore(w, err)
			return
		}
		s.inviteLinkGone(w)
		return
	}
	s.page(w, http.StatusOK, "invite", pageData{Title: "Create an account", Token: token})
}

// acceptInviteLink creates the account of an invite link. It needs no approval, also where registration does.
func (s *Server) acceptInviteLink(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Auth.Local.Registration.InviteLinks() {
		s.inviteLinkGone(w)
		return
	}
	token := r.PostFormValue("token")
	name, email, password := store.CleanName(r.PostFormValue("username")), store.CleanName(r.PostFormValue("email")), r.PostFormValue("password")
	again := func(status int, message string) {
		s.page(w, status, "invite", pageData{Title: "Create an account", Token: token, Name: name, Email: email, Error: message})
	}
	if problem := registrationProblem(name, email, password, r.PostFormValue("repeat")); problem != "" {
		again(http.StatusBadRequest, problem)
		return
	}
	user, err := s.createAccount(r.Context(), store.Registration{Name: name, Email: email, PasswordHash: HashPassword(password), InviteLink: hashToken(token)})
	switch {
	case errors.Is(err, store.ErrInviteLinkUsed):
		s.inviteLinkGone(w)
		return
	case errors.Is(err, store.ErrEmailTaken) && s.mail != nil:
		// as on /register: the page must not reveal who has an account
		s.checkMail(w, email, name)
		return
	case errors.Is(err, store.ErrEmailTaken):
		again(http.StatusConflict, "There is an account with this email address already.")
		return
	case errors.Is(err, store.ErrConflict):
		again(http.StatusConflict, "That user name is taken.")
		return
	case err != nil:
		s.failStore(w, err)
		return
	}
	s.auditInfo(r.Context(), "account created through an invite link", "user", user.Name, "address", s.clientIP(r))
	if s.mail == nil {
		s.message(w, http.StatusOK, "Your account is ready", "In BrainSpace, enter this server's address under Settings › Sync and sign in as "+user.Name+".")
		return
	}
	s.mailed.forget("verify " + user.Email)
	s.sendVerification(r.Context(), user)
	s.checkMail(w, email, user.Name)
}

func (s *Server) checkMail(w http.ResponseWriter, email, name string) {
	s.message(w, http.StatusOK, "Check your mail", "We sent a link to "+email+". Open it to confirm your address, then sign in as "+name+" from BrainSpace (Settings › Sync).")
}
