package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// Linking a provider: a signed-in app asks for a link (POST /api/v1/account/identities/{provider}) and opens it in a
// window. The link's ticket works once; it starts a sign-in at the provider whose identity is then tied to the
// account instead of signing anyone in.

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

func (s *Server) startLink(w http.ResponseWriter, r *http.Request, user *store.User) {
	provider, ok := s.oidc[r.PathValue("provider")]
	if !ok {
		fail(w, http.StatusNotFound, "there is no such provider")
		return
	}
	ticket := randomToken()
	if err := s.store.CreateLinkRequest(r.Context(), hashToken(ticket), user.ID, provider.config.ID, linkTTL); err != nil {
		s.failStore(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"url": s.cfg.PublicURL + "/link?ticket=" + ticket})
}

func (s *Server) unlink(w http.ResponseWriter, r *http.Request, user *store.User) {
	identities, err := s.store.Identities(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	for _, i := range identities {
		if identityID(i) != r.PathValue("id") {
			continue
		}
		err := s.store.UnlinkIdentity(r.Context(), user.ID, i.Issuer, i.Subject)
		if errors.Is(err, store.ErrLastSignIn) {
			fail(w, http.StatusConflict, "this is the account's last way to sign in: add a password or link another provider first")
			return
		}
		if err != nil {
			s.failStore(w, err)
			return
		}
		s.log.Info("identity unlinked", "user", user.Name, "issuer", i.Issuer)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	fail(w, http.StatusNotFound, "not found")
}

// link is the page the app opens: it takes the ticket and sends the window on to the provider.
func (s *Server) link(w http.ResponseWriter, r *http.Request) {
	id := randomToken()
	request, err := s.store.ClaimLinkRequest(r.Context(), hashToken(r.URL.Query().Get("ticket")), id)
	if err != nil {
		s.message(w, http.StatusBadRequest, "This link no longer works", "It was used already or is too old. Start linking again from BrainSpace.")
		return
	}
	s.setAuthCookie(w, id)
	http.Redirect(w, r, "/oidc/"+request.Provider+"/start", http.StatusSeeOther)
}

// finishLink ties the identity the provider vouched for to the account that asked for the link.
func (s *Server) finishLink(w http.ResponseWriter, r *http.Request, request *store.AuthRequest, provider *oidcProvider, idToken *oidc.IDToken) {
	http.SetCookie(w, &http.Cookie{Name: authCookie, Path: "/", MaxAge: -1})
	_ = s.store.EndAuthRequest(r.Context(), request.ID)
	user, err := s.store.User(r.Context(), request.LinkUserID)
	if err != nil || user.Disabled {
		s.message(w, http.StatusForbidden, "Not possible", "This account cannot link a provider. Ask the server's administrator.")
		return
	}
	err = s.store.LinkIdentity(r.Context(), user.ID, idToken.Issuer, idToken.Subject)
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
	s.message(w, http.StatusOK, "Linked", "You can now sign in with "+provider.config.Name+" too. Go back to BrainSpace.")
}

// setPassword sets a password for the account, or changes it: then the current one is needed. The other devices are
// signed out.
func (s *Server) setPassword(w http.ResponseWriter, r *http.Request, user *store.User) {
	if !s.cfg.Auth.Local.Enabled {
		fail(w, http.StatusForbidden, "signing in with a password is switched off on this server")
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
		fail(w, http.StatusBadRequest, "the body must be JSON with the password")
		return
	}
	client := s.clientIP(r)
	if user.PasswordHash != "" {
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
		s.failures.clear(user.Name, client)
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
	s.log.Info("password set; other devices signed out", "user", user.Name, "address", client)
	w.WriteHeader(http.StatusNoContent)
}
