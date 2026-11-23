package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// Link requests: a signed-in app asks for a link (to link a provider's identity, or to set a first password) and
// opens it in a browser window. The link's ticket works once. The app's token says which account the request is
// for, but not who sits at the window: the link could have been sent to anyone. So the window first shows that it
// is the account's owner, with the account's password or a sign-in through an identity linked to it already, and
// only then links the new identity or sets the password.

const linkTTL = 10 * time.Minute

// identityID names an identity in the API without showing its subject.
func identityID(i store.Identity) string { return hashToken(i.Issuer + "\n" + i.Subject)[:16] }

// providerOf finds the configured provider an identity's issuer belongs to, or nil.
func (s *Server) providerOf(issuer string) *oidcProvider {
	for _, p := range s.oidc {
		if strings.TrimSuffix(p.config.Issuer, "/") == strings.TrimSuffix(issuer, "/") {
			return p
		}
	}
	return nil
}

// signInProviders lists the configured providers the identities sign in through.
func (s *Server) signInProviders(identities []store.Identity) []config.OIDCProvider {
	var out []config.OIDCProvider
	for _, i := range identities {
		if p := s.providerOf(i.Issuer); p != nil && !hasProvider(out, p.config.ID) {
			out = append(out, p.config)
		}
	}
	return out
}

func hasProvider(list []config.OIDCProvider, id string) bool {
	return slices.ContainsFunc(list, func(p config.OIDCProvider) bool { return p.ID == id })
}

// usablePassword tells whether a password signs in to an account here.
func (s *Server) usablePassword(user *store.User) bool {
	return s.cfg.Auth.Local.Enabled && user.PasswordHash != ""
}

func (s *Server) listIdentities(w http.ResponseWriter, r *http.Request, user *store.User) {
	identities, err := s.store.Identities(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	type entry struct {
		ID       string `json:"id"`
		Provider string `json:"provider"`
		Name     string `json:"name"`
		Issuer   string `json:"issuer"`
	}
	out := []entry{}
	for _, i := range identities {
		e := entry{ID: identityID(i), Issuer: i.Issuer}
		if p := s.providerOf(i.Issuer); p != nil {
			e.Provider, e.Name = p.config.ID, p.config.Name
		}
		out = append(out, e)
	}
	writeJSON(w, http.StatusOK, map[string]any{"password": user.PasswordHash != "", "identities": out})
}

// newLink answers with a link for a link request of the account.
func (s *Server) newLink(w http.ResponseWriter, r *http.Request, user *store.User, purpose, provider string, status int) {
	link, err := s.linkURL(r.Context(), user.ID, purpose, provider)
	if err != nil {
		s.failStore(w, err)
		return
	}
	writeJSON(w, status, map[string]string{"url": link})
}

// linkURL stores a link request for the account and returns the link a browser window opens.
func (s *Server) linkURL(ctx context.Context, userID int64, purpose, provider string) (string, error) {
	ticket := randomToken()
	if err := s.store.CreateLinkRequest(ctx, hashToken(ticket), userID, purpose, provider, linkTTL); err != nil {
		return "", err
	}
	return s.cfg.PublicURL + "/link?ticket=" + ticket, nil
}

func (s *Server) startLink(w http.ResponseWriter, r *http.Request, user *store.User) {
	provider, ok := s.oidc[r.PathValue("provider")]
	if !ok {
		fail(w, http.StatusNotFound, "there is no such provider")
		return
	}
	s.newLink(w, r, user, store.LinkIdentity, provider.config.ID, http.StatusCreated)
}

func (s *Server) startPasswordLink(w http.ResponseWriter, r *http.Request, user *store.User) {
	switch {
	case !s.cfg.Auth.Local.Enabled:
		fail(w, http.StatusForbidden, "signing in with a password is switched off on this server")
	case user.PasswordHash != "":
		fail(w, http.StatusConflict, "the account has a password: change it with PUT /api/v1/account/password")
	default:
		s.newLink(w, r, user, store.LinkPassword, "", http.StatusCreated)
	}
}

func (s *Server) canSignIn(left []store.Identity, password bool) bool {
	return (password && s.cfg.Auth.Local.Enabled) || len(s.signInProviders(left)) > 0
}

// identityOf finds the account's identity with the id the API shows for it.
func (s *Server) identityOf(ctx context.Context, userID int64, id string) (*store.Identity, []store.Identity, error) {
	identities, err := s.store.Identities(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	for i := range identities {
		if identityID(identities[i]) == id {
			left := slices.Delete(slices.Clone(identities), i, i+1)
			return &identities[i], left, nil
		}
	}
	return nil, nil, store.ErrNotFound
}

// startUnlink answers with a link: a token taken from a device must not be enough to take a way to sign in away.
func (s *Server) startUnlink(w http.ResponseWriter, r *http.Request, user *store.User) {
	_, left, err := s.identityOf(r.Context(), user.ID, r.PathValue("id"))
	if err != nil {
		s.failStore(w, err)
		return
	}
	if !s.canSignIn(left, user.PasswordHash != "") {
		fail(w, http.StatusConflict, lastSignIn)
		return
	}
	s.newLink(w, r, user, store.LinkUnlink, r.PathValue("id"), http.StatusAccepted)
}

const lastSignIn = "this is the account's last way to sign in: add a password or link another provider first"

// unlink removes the identity of a link request whose window has shown to be the account's owner.
func (s *Server) unlink(w http.ResponseWriter, r *http.Request, request *store.AuthRequest) {
	s.endLink(w, r, request)
	user, err := s.store.User(r.Context(), request.LinkUserID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	identity, _, err := s.identityOf(r.Context(), user.ID, request.LinkProvider)
	if err == nil {
		err = s.store.UnlinkIdentity(r.Context(), user.ID, identity.Issuer, identity.Subject, s.canSignIn)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.messageAccount(w, r, http.StatusNotFound, "Unlinked already", "This account does not sign in to "+user.Name+" any more. Go back to the app.")
	case errors.Is(err, store.ErrLastSignIn):
		s.messageAccount(w, r, http.StatusConflict, "Not possible", "This is the last way to sign in to "+user.Name+". Add a password or link another account first.")
	case err != nil:
		s.failStore(w, err)
	default:
		s.log.Info("identity unlinked", "user", user.Name, "issuer", identity.Issuer)
		s.messageAccount(w, r, http.StatusOK, "Unlinked", "It no longer signs in to "+user.Name+". Go back to the app.")
	}
}

// link is the page the app opens: it takes the ticket and asks the window to show that it is the account's owner.
func (s *Server) link(w http.ResponseWriter, r *http.Request) {
	id := randomToken()
	request, err := s.store.ClaimLinkRequest(r.Context(), hashToken(r.URL.Query().Get("ticket")), id)
	if err != nil {
		s.message(w, http.StatusBadRequest, "This link no longer works", "It was used already or is too old. Start again from the app.")
		return
	}
	s.setRequestCookie(w, linkCookie, id)
	s.proofPage(w, r, request, http.StatusOK, "")
}

// proofPage asks the person in a link window to show that they own the account.
func (s *Server) proofPage(w http.ResponseWriter, r *http.Request, request *store.AuthRequest, status int, problem string) {
	user, identities, ok := s.linkAccount(w, r, request)
	if !ok {
		return
	}
	data := pageData{Title: "Confirm it is you", Request: request.ID, Name: user.Name, Error: problem,
		PasswordProof: s.usablePassword(user), LinkProviders: s.signInProviders(identities)}
	if !data.PasswordProof && len(data.LinkProviders) == 0 {
		s.message(w, http.StatusForbidden, "Not possible", "This account has no way to sign in here that could confirm it. Ask the server's administrator.")
		return
	}
	data.Message = "To set a password for " + user.Name + ", first sign in to it here."
	switch request.LinkPurpose {
	case store.LinkUnlink:
		data.Message = "To unlink an account from " + user.Name + ", first sign in to " + user.Name + " here."
	case store.LinkIdentity:
		data.Message = "To link a " + s.oidc[request.LinkProvider].config.Name + " account to " + user.Name + ", first sign in to " + user.Name + " here."
	}
	s.page(w, status, "linkProve", data)
}

// linkAccount finds the account of a link request with its identities; it answers itself when the account cannot
// be changed.
func (s *Server) linkAccount(w http.ResponseWriter, r *http.Request, request *store.AuthRequest) (*store.User, []store.Identity, bool) {
	user, err := s.store.User(r.Context(), request.LinkUserID)
	if err != nil || user.Disabled {
		s.endLink(w, r, request)
		s.message(w, http.StatusForbidden, "Not possible", "This account cannot be changed. Ask the server's administrator.")
		return nil, nil, false
	}
	if request.LinkPurpose == store.LinkIdentity && s.oidc[request.LinkProvider] == nil {
		s.endLink(w, r, request)
		s.message(w, http.StatusBadRequest, "Not possible", "This server no longer offers that provider.")
		return nil, nil, false
	}
	identities, err := s.store.Identities(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return nil, nil, false
	}
	return user, identities, true
}

func (s *Server) endLink(w http.ResponseWriter, r *http.Request, request *store.AuthRequest) {
	http.SetCookie(w, &http.Cookie{Name: linkCookie, Path: "/", MaxAge: -1})
	_ = s.store.EndAuthRequest(r.Context(), request.ID)
}

// linkForm finds the link request a form of a link window belongs to: the window's, named by the form too.
func (s *Server) linkForm(w http.ResponseWriter, r *http.Request) *store.AuthRequest {
	request, err := s.pendingLink(r)
	if err != nil || subtle.ConstantTimeCompare([]byte(request.ID), []byte(r.PostFormValue("request"))) != 1 {
		s.linkExpired(w)
		return nil
	}
	return request
}

// proveWithPassword takes the account's password as the proof of a link window.
func (s *Server) proveWithPassword(w http.ResponseWriter, r *http.Request) {
	request := s.linkForm(w, r)
	if request == nil {
		return
	}
	user, _, ok := s.linkAccount(w, r, request)
	if !ok {
		return
	}
	client := s.clientIP(r)
	if wait := s.failures.wait(user.Name, client); wait > 0 {
		s.proofPage(w, r, request, http.StatusTooManyRequests, "Too many wrong passwords. Try again in "+strconv.Itoa(int(wait.Seconds())+1)+" seconds.")
		return
	}
	if !s.usablePassword(user) || !CheckPassword(user.PasswordHash, r.PostFormValue("password")) {
		s.failures.add(user.Name, client)
		s.log.Warn("link confirmation with a wrong password", "user", user.Name, "address", client)
		s.proofPage(w, r, request, http.StatusUnauthorized, "Wrong password.")
		return
	}
	s.failures.clear(user.Name, client)
	s.proven(w, r, request, true)
}

// proven goes on with a link request whose window has shown to be the account's owner.
func (s *Server) proven(w http.ResponseWriter, r *http.Request, request *store.AuthRequest, fromForm bool) {
	if err := s.store.ProveLinkRequest(r.Context(), request.ID); errors.Is(err, store.ErrNotFound) {
		s.linkExpired(w)
		return
	} else if err != nil {
		s.failStore(w, err)
		return
	}
	if request.LinkPurpose == store.LinkUnlink {
		s.unlink(w, r, request)
		return
	}
	if request.LinkPurpose == store.LinkIdentity {
		start := "/oidc/" + request.LinkProvider + "/start?link=1"
		if fromForm {
			// the page's form-action would refuse a redirect from the form on to the provider
			s.page(w, http.StatusOK, "linkContinue", pageData{Title: "Link an account", Continue: start,
				Name: s.oidc[request.LinkProvider].config.Name})
			return
		}
		http.Redirect(w, r, start, http.StatusSeeOther)
		return
	}
	user, err := s.store.User(r.Context(), request.LinkUserID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	s.page(w, http.StatusOK, "linkPassword", pageData{Title: "Set a password", Request: request.ID, Name: user.Name})
}

// mayLinkThrough tells whether a link window may go to the provider: to one of the account's own to show that it
// is the owner, or, once it has, to the provider being linked.
func (s *Server) mayLinkThrough(ctx context.Context, request *store.AuthRequest, provider string) bool {
	if request.LinkProven {
		return request.LinkPurpose == store.LinkIdentity && provider == request.LinkProvider
	}
	identities, err := s.store.Identities(ctx, request.LinkUserID)
	return err == nil && hasProvider(s.signInProviders(identities), provider)
}

// finishLink takes the provider's answer in a link window: before the proof, the identity must be one of the
// account's; after it, the identity is linked.
func (s *Server) finishLink(w http.ResponseWriter, r *http.Request, request *store.AuthRequest, provider *oidcProvider, idToken *oidc.IDToken, claims map[string]any) {
	user, _, ok := s.linkAccount(w, r, request)
	if !ok {
		return
	}
	if !request.LinkProven {
		owner, err := s.store.UserByIdentity(r.Context(), idToken.Issuer, idToken.Subject)
		if err != nil || owner.ID != user.ID {
			s.log.Warn("link confirmation through a provider by someone else", "user", user.Name, "provider", provider.config.ID)
			s.endLink(w, r, request)
			s.message(w, http.StatusForbidden, "Not your account", "This "+provider.config.Name+" account does not sign in to "+user.Name+". Close this window.")
			return
		}
		s.proven(w, r, request, false)
		return
	}
	s.endLink(w, r, request)
	if request.LinkPurpose != store.LinkIdentity || provider.config.ID != request.LinkProvider {
		s.linkExpired(w)
		return
	}
	err := s.store.LinkIdentity(r.Context(), user.ID, idToken.Issuer, idToken.Subject)
	if errors.Is(err, store.ErrConflict) {
		s.message(w, http.StatusConflict, "Linked to another account",
			"This "+provider.config.Name+" account signs in to another account on this server already. Unlink it there first.")
		return
	}
	if err != nil {
		s.failStore(w, err)
		return
	}
	s.log.Info("identity linked", "user", user.Name, "provider", provider.config.ID)
	if err := s.followClaims(r.Context(), provider.config, user, claims); err != nil {
		s.failStore(w, err)
		return
	}
	s.message(w, http.StatusOK, "Linked", "You can now sign in with "+provider.config.Name+" too. Go back to the app.")
}

// setFirstPassword is the form of a link window that sets a password for an account that has none.
func (s *Server) setFirstPassword(w http.ResponseWriter, r *http.Request) {
	request := s.linkForm(w, r)
	if request == nil {
		return
	}
	user, _, ok := s.linkAccount(w, r, request)
	if !ok {
		return
	}
	if !request.LinkProven || request.LinkPurpose != store.LinkPassword || user.PasswordHash != "" || !s.cfg.Auth.Local.Enabled {
		s.endLink(w, r, request)
		s.linkExpired(w)
		return
	}
	again := func(problem string) {
		s.page(w, http.StatusBadRequest, "linkPassword", pageData{Title: "Set a password", Request: request.ID, Name: user.Name, Error: problem})
	}
	password := r.PostFormValue("password")
	if len(password) < 10 {
		again("The password needs at least 10 characters.")
		return
	}
	if password != r.PostFormValue("repeat") {
		again("The two passwords differ.")
		return
	}
	if err := s.store.SetPassword(r.Context(), user.ID, HashPassword(password)); err != nil {
		s.failStore(w, err)
		return
	}
	s.endLink(w, r, request)
	s.failures.forget(user.Name, user.Email)
	s.log.Info("password added", "user", user.Name, "address", s.clientIP(r))
	s.message(w, http.StatusOK, "Password set", "The account "+user.Name+" signs in with this password too. Go back to the app.")
}

// setPassword changes the account's password; the current one is needed, and the other devices are signed out. An
// account without a password gets one through a link (POST /api/v1/account/password/link).
func (s *Server) setPassword(w http.ResponseWriter, r *http.Request, user *store.User) {
	if !s.cfg.Auth.Local.Enabled {
		fail(w, http.StatusForbidden, "signing in with a password is switched off on this server")
		return
	}
	if user.PasswordHash == "" {
		fail(w, http.StatusConflict, "the account has no password: add one through POST /api/v1/account/password/link")
		return
	}
	data, ok := readBody(w, r, 4<<10)
	if !ok {
		return
	}
	var body struct {
		Current  string `json:"current"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		fail(w, http.StatusBadRequest, "the body must be JSON with the current and the new password")
		return
	}
	client := s.clientIP(r)
	if wait := s.failures.wait(user.Name, client); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		fail(w, http.StatusTooManyRequests, "too many wrong passwords")
		return
	}
	if !CheckPassword(user.PasswordHash, body.Current) {
		s.failures.add(user.Name, client)
		s.log.Warn("password change with a wrong password", "user", user.Name, "address", client)
		fail(w, http.StatusForbidden, "the current password is wrong")
		return
	}
	if len(body.Password) < 10 {
		fail(w, http.StatusBadRequest, "the password needs at least 10 characters")
		return
	}
	if err := s.store.SetPassword(r.Context(), user.ID, HashPassword(body.Password)); err != nil {
		s.failStore(w, err)
		return
	}
	session, _ := r.Context().Value(sessionKey{}).(string)
	if err := s.store.DeleteOtherSessions(r.Context(), user.ID, session); err != nil {
		s.failStore(w, err)
		return
	}
	s.failures.forget(user.Name, user.Email)
	s.log.Info("password changed; other devices signed out", "user", user.Name, "address", client)
	w.WriteHeader(http.StatusNoContent)
}
