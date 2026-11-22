package server

import (
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// sessionID names a sign-in in the API; the id in tokens.session itself stays on the server.
func sessionID(session string) string { return hashToken("session\n" + session)[:22] }

// deviceName is the name an app gives its device at /token, when it is a plausible one. Control and format
// characters (bidi overrides, zero-width spaces) could make a name look like another one, so they make it unusable.
func deviceName(name string) string {
	if !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return ""
	}
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > 64 {
		name = strings.TrimSpace(string([]rune(name)[:64]))
	}
	return name
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request, user *store.User) {
	sessions, err := s.store.Sessions(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	current, _ := r.Context().Value(sessionKey{}).(string)
	type entry struct {
		ID         string     `json:"id"`
		Name       string     `json:"name"`
		CreatedAt  *time.Time `json:"createdAt"`
		LastUsedAt *time.Time `json:"lastUsedAt"`
		EndsAt     time.Time  `json:"endsAt"`
		Current    bool       `json:"current"`
	}
	known := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	out := []entry{}
	for _, x := range sessions {
		out = append(out, entry{ID: sessionID(x.ID), Name: x.Name, CreatedAt: known(x.CreatedAt), LastUsedAt: known(x.LastUsedAt),
			EndsAt: x.EndsAt, Current: x.ID == current})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) endSession(w http.ResponseWriter, r *http.Request, user *store.User) {
	sessions, err := s.store.Sessions(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	for _, x := range sessions {
		if sessionID(x.ID) == r.PathValue("id") {
			if err := s.store.DeleteSessionOf(r.Context(), user.ID, x.ID); err != nil {
				s.failStore(w, err)
				return
			}
			s.log.Info("signed out one device", "user", user.Name, "device", x.Name)
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	fail(w, http.StatusNotFound, "not found")
}
