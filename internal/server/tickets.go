package server

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

const (
	ticketLifetime = time.Minute
	// one is enough for an app that reconnects; the rest is room for a retry
	ticketsPerSession = 5
)

// tickets let a client that cannot set the Authorization header, like EventSource, open the event stream. They live
// in memory, as the stream does, keyed by their hash, and count for the sign-in they were issued to.
type tickets struct {
	mu        sync.Mutex
	open      map[string]ticket
	ofSession map[string][]time.Time
	pruned    time.Time
	now       func() time.Time
}

type ticket struct {
	session string
	expires time.Time
}

func (t *tickets) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

func (t *tickets) prune(now time.Time) {
	if t.open == nil {
		t.open, t.ofSession = map[string]ticket{}, map[string][]time.Time{}
	}
	if now.Sub(t.pruned) < pruneEvery {
		return
	}
	for hash, open := range t.open {
		if !now.Before(open.expires) {
			delete(t.open, hash)
		}
	}
	for session := range t.ofSession {
		t.dropExpired(session, now)
	}
	t.pruned = now
}

func (t *tickets) dropExpired(session string, now time.Time) {
	left := slices.DeleteFunc(t.ofSession[session], func(expires time.Time) bool { return !now.Before(expires) })
	if len(left) == 0 {
		delete(t.ofSession, session)
	} else {
		t.ofSession[session] = left
	}
}

// issue makes a ticket for the sign-in; when it has too many open, it tells how long until one expires.
func (t *tickets) issue(session string) (string, time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock()
	t.prune(now)
	t.dropExpired(session, now)
	if open := t.ofSession[session]; len(open) >= ticketsPerSession {
		return "", slices.MinFunc(open, func(a, b time.Time) int { return a.Compare(b) }).Sub(now)
	}
	value := randomToken()
	expires := now.Add(ticketLifetime)
	t.open[hashToken(value)] = ticket{session: session, expires: expires}
	t.ofSession[session] = append(t.ofSession[session], expires)
	return value, 0
}

// redeem takes the ticket, which works once, and returns the sign-in it was issued to.
func (t *tickets) redeem(value string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock()
	t.prune(now)
	hash := hashToken(value)
	open, ok := t.open[hash]
	if !ok || !now.Before(open.expires) {
		return "", false
	}
	delete(t.open, hash)
	if i := slices.Index(t.ofSession[open.session], open.expires); i >= 0 {
		t.ofSession[open.session] = slices.Delete(t.ofSession[open.session], i, i+1)
		t.dropExpired(open.session, now)
	}
	return open.session, true
}

func (s *Server) eventsTicket(w http.ResponseWriter, r *http.Request, _ *store.User) {
	session, _ := r.Context().Value(sessionKey{}).(string)
	value, wait := s.tickets.issue(session)
	if value == "" {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		fail(w, http.StatusTooManyRequests, "too many open tickets; use one or wait until one expires")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ticket": value, "expiresIn": int(ticketLifetime.Seconds())})
}

// withTicket lets a request to the event stream sign in with ?ticket= instead of the Authorization header.
func (s *Server) withTicket(next func(http.ResponseWriter, *http.Request, *store.User)) http.HandlerFunc {
	withHeader := s.authenticated(next)
	return func(w http.ResponseWriter, r *http.Request) {
		value := r.URL.Query().Get("ticket")
		if value == "" {
			withHeader(w, r)
			return
		}
		session, ok := s.tickets.redeem(value)
		if !ok {
			fail(w, http.StatusUnauthorized, "the ticket is used or expired; get a new one")
			return
		}
		user, err := s.store.SessionUser(r.Context(), session)
		if errors.Is(err, store.ErrNotFound) {
			fail(w, http.StatusUnauthorized, "sign in again")
			return
		}
		if err != nil {
			s.failStore(w, err)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, session)), user)
	}
}
