// Package server is the sync server's HTTP side: signing in, and the API the apps sync through.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// Version is the server's version, set when it is built.
var Version = "dev"

// APIVersion is the version of the HTTP API under /api/v1. It changes only with a change old apps cannot work
// with; a new ability is added to Features instead.
const APIVersion = 1

// Features names the optional abilities of this server, which /api/v1/info lists. An app uses one only when the
// server lists it; openapi.yaml says what each one means.
var Features = []string{"share", "events", "snapshot-owner", "oidc-pkce", "write-limits"}

// Server serves the sign-in pages and the API.
type Server struct {
	cfg   *config.Config
	store *store.Store
	log   *slog.Logger
	oidc  map[string]*oidcProvider
	hub   *hub
	// wrong passwords by user name and address, to slow guessing down
	failures failures
	// requests to the sign-in routes by address; nil without a limit
	limiter *limiter
	// writes and uploaded bytes of members into documents of others, by owner and member; nil without a limit
	memberWrites, memberBytes *limiter
	// mail sends the links that confirm an address and reset a password; nil when the server has no SMTP host
	mail Mailer
	// when a mail of a kind last went to an address
	mailed recent
}

// New makes a server; it looks the OIDC providers up, so they must be reachable.
func New(ctx context.Context, cfg *config.Config, st *store.Store, log *slog.Logger) (*Server, error) {
	s := &Server{cfg: cfg, store: st, log: log, hub: newHub()}
	if cfg.RateLimit > 0 {
		s.limiter = newLimiter(int64(cfg.RateLimit), time.Minute)
	}
	if cfg.MemberWritesPerMinute > 0 {
		s.memberWrites = newLimiter(int64(cfg.MemberWritesPerMinute), time.Minute)
	}
	if cfg.MemberBytesPerDay > 0 {
		s.memberBytes = newLimiter(cfg.MemberBytesPerDay, 24*time.Hour)
	}
	if cfg.Mail.Enabled() {
		s.mail = smtpMailer{cfg: cfg.Mail}
	}
	if err := s.setupOIDC(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Handler is the server's routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })

	// signing in: the app sends the user here and gets a code back, which it exchanges for tokens
	mux.HandleFunc("GET /authorize", s.limited(s.authorize))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.limited(s.login))
	mux.HandleFunc("GET /register", s.registerPage)
	mux.HandleFunc("POST /register", s.limited(s.register))
	mux.HandleFunc("POST /verify/resend", s.limited(s.resendVerification))
	mux.HandleFunc("GET /verify", s.verify)
	mux.HandleFunc("GET /forgot", s.forgotPage)
	mux.HandleFunc("POST /forgot", s.limited(s.forgot))
	mux.HandleFunc("GET /reset", s.resetPage)
	mux.HandleFunc("POST /reset", s.limited(s.reset))
	mux.HandleFunc("GET /assets/{name}", s.asset)
	mux.HandleFunc("GET /oidc/{provider}/start", s.oidcStart)
	mux.HandleFunc("GET /oidc/{provider}/callback", s.oidcCallback)
	mux.HandleFunc("POST /token", s.limited(s.token))

	mux.HandleFunc("GET /api/v1/info", s.info)
	api := func(pattern string, h func(http.ResponseWriter, *http.Request, *store.User)) {
		mux.HandleFunc(pattern, s.authenticated(h))
	}
	upload := func(pattern string, h func(http.ResponseWriter, *http.Request, *store.User)) {
		api(pattern, s.drainedOnRefusal(h))
	}
	api("GET /api/v1/me", s.me)
	api("POST /api/v1/logout", s.logout)
	api("GET /api/v1/keys", s.getKeys)
	api("PUT /api/v1/keys", s.putKeys)
	api("GET /api/v1/users/{name}/key", s.userKey)
	api("GET /api/v1/events", s.events)
	api("GET /api/v1/docs", s.listDocs)
	api("GET /api/v1/docs/{doc}/updates", s.getUpdates)
	upload("POST /api/v1/docs/{doc}/updates", s.postUpdate)
	api("DELETE /api/v1/docs/{doc}/updates/{seq}", s.deleteUpdate)
	upload("PUT /api/v1/docs/{doc}/snapshot", s.putSnapshot)
	api("POST /api/v1/docs/{doc}/media/query", s.queryMedia)
	api("GET /api/v1/docs/{doc}/media/{id}", s.getMedia)
	upload("PUT /api/v1/docs/{doc}/media/{id}", s.putMedia)
	api("GET /api/v1/docs/{doc}/keys", s.getDocKeys)
	api("PUT /api/v1/docs/{doc}/keys/{key}", s.putDocKey)
	api("GET /api/v1/docs/{doc}/members", s.getMembers)
	api("PUT /api/v1/docs/{doc}/members/{name}", s.putMember)
	api("DELETE /api/v1/docs/{doc}/members/{name}", s.deleteMember)
	return s.secure(mux)
}

// secure sets headers every answer gets.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(s.cfg.PublicURL, "https://") {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// --- small helpers ---

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

type apiError struct {
	Error string `json:"error"`
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, apiError{Error: message})
}

// failStore answers for an error of the store.
func (s *Server) failStore(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrConflict):
		fail(w, http.StatusConflict, "exists already")
	case errors.Is(err, store.ErrQuota):
		storageFull(w)
	default:
		s.log.Error("request failed", "error", err)
		fail(w, http.StatusInternalServerError, "the server could not do that")
	}
}

// drainedOnRefusal reads the rest of an upload's body before a refusal is sent. Unread, a large body makes the server
// close the connection while the app still sends, and browsers then report a network error instead of the answer.
func (s *Server) drainedOnRefusal(next func(http.ResponseWriter, *http.Request, *store.User)) func(http.ResponseWriter, *http.Request, *store.User) {
	return func(w http.ResponseWriter, r *http.Request, user *store.User) {
		next(&drainingWriter{ResponseWriter: w, body: r.Body, limit: s.cfg.MaxUploadBytes}, r, user)
	}
}

type drainingWriter struct {
	http.ResponseWriter
	body  io.Reader
	limit int64
}

func (d *drainingWriter) WriteHeader(status int) {
	if status >= 400 && status != http.StatusRequestEntityTooLarge {
		_, _ = io.CopyN(io.Discard, d.body, d.limit)
	}
	d.ResponseWriter.WriteHeader(status)
}

func (d *drainingWriter) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// readBody reads a body of at most limit bytes; it answers itself when the body is too large.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, http.StatusRequestEntityTooLarge, "too large")
		} else {
			fail(w, http.StatusBadRequest, "the request could not be read")
		}
		return nil, false
	}
	return data, true
}

// authenticated checks the access token and passes the account on.
func (s *Server) authenticated(next func(http.ResponseWriter, *http.Request, *store.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			fail(w, http.StatusUnauthorized, "sign in first")
			return
		}
		user, session, err := s.store.TokenUser(r.Context(), hashToken(token), "access")
		if err != nil {
			fail(w, http.StatusUnauthorized, "sign in again")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, session)), user)
	}
}

type sessionKey struct{}

// --- telling apps that a document changed ---

type hub struct {
	mu        sync.Mutex
	listeners map[int64]map[chan string]bool
}

func newHub() *hub { return &hub{listeners: map[int64]map[chan string]bool{}} }

func (h *hub) listen(userID int64) (chan string, func()) {
	ch := make(chan string, 16)
	h.mu.Lock()
	if h.listeners[userID] == nil {
		h.listeners[userID] = map[chan string]bool{}
	}
	h.listeners[userID][ch] = true
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.listeners[userID], ch)
		h.mu.Unlock()
	}
}

// tell tells the users' apps that the document changed. A listener that is behind misses nothing: it syncs anyway.
func (h *hub) tell(userIDs []int64, docID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, id := range userIDs {
		for ch := range h.listeners[id] {
			select {
			case ch <- docID:
			default:
			}
		}
	}
}

func (s *Server) events(w http.ResponseWriter, r *http.Request, user *store.User) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		fail(w, http.StatusInternalServerError, "streaming is not possible here")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, stop := s.hub.listen(user.ID)
	defer stop()
	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case doc := <-ch:
			_, _ = io.WriteString(w, "event: doc\ndata: "+doc+"\n\n")
		case <-ping.C:
			_, _ = io.WriteString(w, ": ping\n\n")
		}
		flusher.Flush()
	}
}
