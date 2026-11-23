package server

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

const (
	ticketLifetime = time.Minute
	// open tickets per sign-in; one is enough for an app that reconnects
	ticketsPerSession = 5
)

// tickets let a client that cannot set the Authorization header, like EventSource, open the event stream. They live
// in memory, as the stream does, and are keyed by their hash.
type tickets struct {
	mu   sync.Mutex
	open map[string]ticket
	now  func() time.Time
}

type ticket struct {
	accessHash string
	session    string
	expires    time.Time
}

func (t *tickets) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

// issue makes a ticket for the sign-in that holds the access token; false when the sign-in has too many open.
func (t *tickets) issue(accessHash, session string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock()
	if t.open == nil {
		t.open = map[string]ticket{}
	}
	ofSession := 0
	for hash, open := range t.open {
		switch {
		case !now.Before(open.expires):
			delete(t.open, hash)
		case open.session == session:
			ofSession++
		}
	}
	if ofSession >= ticketsPerSession {
		return "", false
	}
	value := randomToken()
	t.open[hashToken(value)] = ticket{accessHash: accessHash, session: session, expires: now.Add(ticketLifetime)}
	return value, true
}

// redeem takes the ticket, which works once, and returns the access token hash it was issued for.
func (t *tickets) redeem(value string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	hash := hashToken(value)
	open, ok := t.open[hash]
	delete(t.open, hash)
	if !ok || !t.clock().Before(open.expires) {
		return "", false
	}
	return open.accessHash, true
}

func (s *Server) eventsTicket(w http.ResponseWriter, r *http.Request, _ *store.User) {
	session, _ := r.Context().Value(sessionKey{}).(string)
	access, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	value, ok := s.tickets.issue(hashToken(access), session)
	if !ok {
		fail(w, http.StatusTooManyRequests, "too many open tickets; use one or wait a minute")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ticket": value, "expiresIn": int(ticketLifetime.Seconds())})
}

// withTicket lets a request to the event stream sign in with ?ticket= instead of the Authorization header. The
// access token the ticket was issued for must still be valid, so signing out or a blocked account stops it too.
func (s *Server) withTicket(next func(http.ResponseWriter, *http.Request, *store.User)) http.HandlerFunc {
	withHeader := s.authenticated(next)
	return func(w http.ResponseWriter, r *http.Request) {
		value := r.URL.Query().Get("ticket")
		if value == "" {
			withHeader(w, r)
			return
		}
		accessHash, ok := s.tickets.redeem(value)
		if !ok {
			fail(w, http.StatusUnauthorized, "the ticket is used or expired; get a new one")
			return
		}
		user, session, err := s.store.TokenUser(r.Context(), accessHash, "access")
		if err != nil {
			fail(w, http.StatusUnauthorized, "sign in again")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, session)), user)
	}
}
