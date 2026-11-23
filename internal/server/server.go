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
	"net/url"
	"slices"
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
var Features = []string{"share", "events", "snapshot-owner", "oidc-pkce", "clients"}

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
	// mail sends the links that confirm an address and reset a password; nil when the server has no SMTP host
	mail Mailer
	// when a mail of a kind last went to an address
	mailed     recent
	formAction string
	// corsOrigins are the registered clients' origins, which may call /token and the API from a browser
	corsOrigins []string
}

// New makes a server; it looks the OIDC providers up, so they must be reachable.
func New(ctx context.Context, cfg *config.Config, st *store.Store, log *slog.Logger) (*Server, error) {
	s := &Server{cfg: cfg, store: st, log: log, hub: newHub(), formAction: formAction(cfg.Clients), corsOrigins: clientOrigins(cfg.Clients)}
	if n, err := st.DeleteTokensOfOtherClients(ctx, clientIDs(cfg.Clients)); err != nil {
		return nil, err
	} else if n > 0 {
		log.Info("signed out the clients no longer in the configuration", "tokens", n)
	}
	if cfg.RateLimit > 0 {
		s.limiter = newLimiter(cfg.RateLimit)
	}
	if cfg.Mail.Enabled() {
		s.mail = smtpMailer{cfg: cfg.Mail}
	}
	if err := s.setupOIDC(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// formAction lists where the pages' forms may send the window: the server itself, the BrainSpace apps' redirects,
// and the origins of the registered clients' redirects.
func formAction(clients []config.Client) string {
	return strings.Join(append([]string{"'self'", "http://127.0.0.1:*", "http://localhost:*", "brainspace:"}, clientOrigins(clients)...), " ")
}

func clientOrigins(clients []config.Client) []string {
	var origins []string
	for _, c := range clients {
		for _, raw := range c.RedirectURIs {
			if u, err := url.Parse(raw); err == nil {
				if origin := webOrigin(u); !slices.Contains(origins, origin) {
					origins = append(origins, origin)
				}
			}
		}
	}
	return origins
}

// webOrigin writes the origin the way browsers send it in the Origin header: lower case, without a default port.
func webOrigin(u *url.URL) string {
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

func clientIDs(clients []config.Client) []string {
	ids := []string{config.BuiltInClient}
	for _, c := range clients {
		ids = append(ids, c.ID)
	}
	return ids
}

// cors lets a registered client's web page call /token and the API from another origin. Tokens travel in the
// Authorization header, never in cookies, so no credentials are allowed.
func (s *Server) cors(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || !slices.Contains(s.corsOrigins, origin) || (r.URL.Path != "/token" && !strings.HasPrefix(r.URL.Path, "/api/")) {
		return false
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Add("Vary", "Origin")
	h.Set("Access-Control-Expose-Headers", "ETag, Retry-After, X-More, X-Update-Count, X-Role")
	if r.Method != http.MethodOptions || r.Header.Get("Access-Control-Request-Method") == "" {
		return false
	}
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, If-Match")
	h.Set("Access-Control-Max-Age", "600")
	w.WriteHeader(http.StatusNoContent)
	return true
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
	api("GET /api/v1/me", s.me)
	api("POST /api/v1/logout", s.logout)
	api("GET /api/v1/keys", s.getKeys)
	api("PUT /api/v1/keys", s.putKeys)
	api("GET /api/v1/users/{name}/key", s.userKey)
	api("GET /api/v1/events", s.events)
	api("GET /api/v1/docs", s.listDocs)
	api("GET /api/v1/docs/{doc}/updates", s.getUpdates)
	api("POST /api/v1/docs/{doc}/updates", s.postUpdate)
	api("PUT /api/v1/docs/{doc}/snapshot", s.putSnapshot)
	api("POST /api/v1/docs/{doc}/media/query", s.queryMedia)
	api("GET /api/v1/docs/{doc}/media/{id}", s.getMedia)
	api("PUT /api/v1/docs/{doc}/media/{id}", s.putMedia)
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
		if s.cors(w, r) {
			return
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
	default:
		s.log.Error("request failed", "error", err)
		fail(w, http.StatusInternalServerError, "the server could not do that")
	}
}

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
