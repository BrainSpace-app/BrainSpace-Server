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
	"os"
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
var Features = []string{"share", "events", "snapshot-owner", "oidc-pkce", "logout-all", "clients", "events-ticket", "presence", "account", "sessions", "collab", "write-limits", "login-hint", "oidc-available", "identities", "roles", "transfer-ownership", "backchannel-logout", "account-data", "registration-mode", "display-name", "deletion-delay", "invitation-name", "media-delete"}

// WebAppFeature is the ability the web app at /app/ needs, listed in /api/v1/info only while the server serves it.
const WebAppFeature = "web"

// features is what /api/v1/info lists: Features, plus WebAppFeature while the web app is served.
func (s *Server) features() []string {
	if !s.cfg.ServesWebApp() {
		return Features
	}
	return append(slices.Clone(Features), WebAppFeature)
}

// Server serves the sign-in pages and the API.
type Server struct {
	cfg   *config.Config
	store *store.Store
	log   *slog.Logger
	// auditLines writes the audit log's events as JSON lines, on stdout
	auditLines *slog.Logger
	oidc       map[string]*oidcProvider
	hub        *hub
	// wrong passwords by user name and address, to slow guessing down
	failures failures
	// requests to the sign-in routes by address; nil without a limit
	limiter *limiter
	// writes and uploaded bytes of members into documents of others, by owner and member; nil without a limit
	memberWrites, memberBytes *limiter
	// requests that name another user, by account; nil without a limit
	lookups *limiter
	// invitations sent, by account; nil without a limit
	invites *limiter
	// presence messages by user and document, and by user over all documents
	presence        *limiter
	presenceSenders *limiter
	// mail sends the links that confirm an address and reset a password; nil when the server has no SMTP host
	mail Mailer
	// when a mail of a kind last went to an address
	mailed recent
	// when accounts that were never confirmed were last deleted
	swept       recent
	bodyTimeout time.Duration
	// deadlinesUnsupported is set once the server has warned that it cannot cut slow bodies
	deadlinesUnsupported sync.Once
	formAction           string
	// corsOrigins are the registered clients' origins, which may call /token and the API from a browser
	corsOrigins []string
	tickets     tickets
	// how often the event stream sends a ping and checks that its sign-in still works
	pingEvery time.Duration
	// when a sign-in was last noted as used, so not every request writes to the database
	touched recent
	// image paths an upload is moving into place
	placing pathLocks
	// invite links just made, for the administration page to show once
	newLinks shownOnce
}

type pathLocks struct {
	mu    sync.Mutex
	paths map[string]*pathLock
}

type pathLock struct {
	sync.Mutex
	waiting int
}

func (p *pathLocks) lock(path string) func() {
	p.mu.Lock()
	if p.paths == nil {
		p.paths = map[string]*pathLock{}
	}
	l := p.paths[path]
	if l == nil {
		l = &pathLock{}
		p.paths[path] = l
	}
	l.waiting++
	p.mu.Unlock()
	l.Lock()
	return func() {
		l.Unlock()
		p.mu.Lock()
		if l.waiting--; l.waiting == 0 {
			delete(p.paths, path)
		}
		p.mu.Unlock()
	}
}

// bodyTimeoutFor is how long a request may take to send its body: an upload of MAX_UPLOAD_MB at a slow connection's
// pace (10 minutes for 64 MB), not a connection held open for as long as the client likes.
func bodyTimeoutFor(maxUploadBytes int64) time.Duration {
	const base, forBytes = 10 * time.Minute, 64 << 20
	if maxUploadBytes <= forBytes {
		return base
	}
	return time.Duration(float64(base) * float64(maxUploadBytes) / forBytes)
}

// New makes a server. It looks the OIDC providers up; one that cannot be reached is tried again later,
// one that is set up wrong is an error.
func New(ctx context.Context, cfg *config.Config, st *store.Store, log *slog.Logger) (*Server, error) {
	s := &Server{cfg: cfg, store: st, log: log, auditLines: slog.New(slog.NewJSONHandler(os.Stdout, nil)), hub: newHub(), bodyTimeout: bodyTimeoutFor(cfg.MaxUploadBytes),
		formAction: formAction(cfg.Clients), corsOrigins: webAppOrigins(cfg, append(clientOrigins(cfg.Clients), cfg.CORSOrigins...)),
		pingEvery: 25 * time.Second, presence: newLimiter(int64(presencePerMinute), time.Minute),
		presenceSenders: newLimiter(int64(presencePerSenderMinute), time.Minute)}
	if cfg.ServesWebApp() {
		log.Info("serving the web app", "dir", cfg.WebAppDir, "at", "/app/")
	}
	if n, err := st.DeleteTokensOfOtherClients(ctx, clientIDs(cfg)); err != nil {
		return nil, err
	} else if n > 0 {
		log.Info("signed out the clients no longer in the configuration", "tokens", n)
	}
	if cfg.RateLimit > 0 {
		s.limiter = newLimiter(int64(cfg.RateLimit), time.Minute)
		s.lookups = newLimiter(int64(cfg.RateLimit), time.Minute)
	}
	if cfg.MemberWritesPerMinute > 0 {
		s.memberWrites = newLimiter(int64(cfg.MemberWritesPerMinute), time.Minute)
	}
	if cfg.MemberBytesPerDay > 0 {
		s.memberBytes = newLimiter(cfg.MemberBytesPerDay, 24*time.Hour)
	}
	if cfg.InviteLimit > 0 {
		s.invites = newHourlyLimiter(cfg.InviteLimit)
	}
	if cfg.Mail.Enabled() {
		s.mail = smtpMailer{cfg: cfg.Mail}
	} else if cfg.Auth.Local.Registration.InviteLinks() {
		log.Warn("people can create accounts but the server cannot send mail: an account keeps any email address it is given, unconfirmed; set SMTP_HOST")
	}
	// with AUDIT_DAYS lowered or 0, the events stored before go now, not only once another event comes
	s.swept.once("audit", time.Hour)
	if _, err := st.PruneAudit(ctx, s.auditSince()); err != nil {
		return nil, err
	}
	if err := s.setupOIDC(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// formTargets lists where the pages' forms may send the window: formAction, and the sign-out pages of the providers
// looked up so far, which signing out of the account page goes on to.
func (s *Server) formTargets() string {
	targets := strings.Fields(s.formAction)
	for _, p := range s.oidc {
		if u, err := url.Parse(p.signOutPage()); err == nil && u.Host != "" {
			if origin := webOrigin(u); !slices.Contains(targets, origin) {
				targets = append(targets, origin)
			}
		}
	}
	return strings.Join(targets, " ")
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

func clientIDs(cfg *config.Config) []string {
	ids := []string{config.BuiltInClient}
	if cfg.ServesWebApp() {
		ids = append(ids, config.BuiltInWebClient)
	}
	for _, c := range cfg.Clients {
		ids = append(ids, c.ID)
	}
	return ids
}

// webAppOrigins adds the server's own origin to the origins that may call /token and the API from a browser, so
// the web app's pages can, while it is served.
func webAppOrigins(cfg *config.Config, origins []string) []string {
	if !cfg.ServesWebApp() {
		return origins
	}
	if u, err := url.Parse(cfg.PublicURL); err == nil {
		if origin := webOrigin(u); origin != "" && !slices.Contains(origins, origin) {
			origins = append(origins, origin)
		}
	}
	return origins
}

// cors lets a web page of a registered client or of CORS_ORIGINS call /token and the API from another origin.
// Credentials are never allowed: tokens travel in the Authorization header, and the web app's refresh cookie is
// SameSite=Strict and scoped to /token, so another origin neither gets it nor may use it here.
func (s *Server) cors(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || (r.URL.Path != "/token" && !strings.HasPrefix(r.URL.Path, "/api/")) {
		return false
	}
	h := w.Header()
	h.Add("Vary", "Origin")
	if !slices.Contains(s.corsOrigins, strings.ToLower(origin)) {
		return false
	}
	h.Set("Access-Control-Allow-Origin", origin)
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
	mux.HandleFunc("GET /invite", s.limited(s.invitePage))
	mux.HandleFunc("POST /invite", s.limited(s.acceptInviteLink))
	mux.HandleFunc("POST /verify/resend", s.limited(s.resendVerification))
	mux.HandleFunc("GET /verify", s.verify)
	mux.HandleFunc("GET /forgot", s.forgotPage)
	mux.HandleFunc("POST /forgot", s.limited(s.forgot))
	mux.HandleFunc("GET /reset", s.resetPage)
	mux.HandleFunc("POST /reset", s.limited(s.reset))
	mux.HandleFunc("GET /assets/{name}", s.asset)
	mux.HandleFunc("GET /oidc/{provider}/start", s.oidcStart)
	mux.HandleFunc("GET /oidc/{provider}/callback", s.oidcCallback)
	mux.HandleFunc("POST /oidc/{provider}/logout", s.limited(s.oidcLogout))
	mux.HandleFunc("POST /token", s.limited(s.token))
	mux.HandleFunc("GET /account", s.limited(s.account))
	mux.HandleFunc("POST /account/name", s.accountName)
	mux.HandleFunc("POST /account/display-name", s.accountDisplayName)
	mux.HandleFunc("POST /account/email", s.limited(s.accountEmail))
	mux.HandleFunc("POST /account/password", s.limited(s.accountPassword))
	mux.HandleFunc("POST /account/logout", s.accountLogout)
	mux.HandleFunc("GET /account/export", s.limited(s.accountExportPage))
	mux.HandleFunc("GET /account/delete", s.limited(s.accountDeletePage))
	mux.HandleFunc("POST /account/delete", s.limited(s.accountDelete))
	mux.HandleFunc("POST /account/keep", s.accountKeep)
	mux.HandleFunc("GET /account/email/confirm", s.limited(s.confirmEmail))
	mux.HandleFunc("GET /account/signed-out", s.signedOut)
	mux.HandleFunc("GET /account/devices", s.limited(s.accountDevices))
	mux.HandleFunc("POST /account/devices/end", s.accountDeviceEnd)
	mux.HandleFunc("GET /account/methods", s.limited(s.accountMethods))
	mux.HandleFunc("POST /account/methods/link", s.limited(s.accountLink))
	mux.HandleFunc("POST /account/methods/unlink", s.limited(s.accountUnlink))
	mux.HandleFunc("POST /account/methods/password", s.limited(s.accountPasswordLink))
	mux.HandleFunc("GET /account/storage", s.limited(s.accountStorage))
	mux.HandleFunc("GET /account/decks", s.limited(s.accountDecks))
	mux.HandleFunc("POST /account/decks/leave", s.accountLeave)
	mux.HandleFunc("POST /account/decks/unshare", s.accountUnshareMember)
	mux.HandleFunc("GET /admin", s.limited(s.admin))
	mux.HandleFunc("POST /admin/disable", s.adminDisable)
	mux.HandleFunc("POST /admin/enable", s.adminEnable)
	mux.HandleFunc("POST /admin/quota", s.adminQuota)
	mux.HandleFunc("POST /admin/invite", s.adminInviteLink)
	mux.HandleFunc("POST /admin/invite/withdraw", s.adminWithdrawInviteLink)
	mux.HandleFunc("POST /admin/reject", s.adminReject)
	// the two that can send a mail to any address count toward the sign-in routes' limit
	mux.HandleFunc("POST /admin/password", s.limited(s.adminPassword))
	mux.HandleFunc("POST /admin/mail", s.limited(s.adminMail))
	mux.HandleFunc("POST /admin/approve", s.adminApprove)
	// they hash or check a password, so they count toward the sign-in routes' limit
	mux.HandleFunc("POST /admin/users", s.limited(s.adminAddUser))
	mux.HandleFunc("GET /admin/delete", s.limited(s.adminDeletePage))
	mux.HandleFunc("POST /admin/delete", s.limited(s.adminDelete))
	mux.HandleFunc("GET /link", s.limited(s.link))
	mux.HandleFunc("POST /link/prove", s.limited(s.proveWithPassword))
	mux.HandleFunc("POST /link/password", s.limited(s.setFirstPassword))

	// the web app, when WEB_APP_DIR points at its built files
	if s.cfg.ServesWebApp() {
		mux.HandleFunc("GET /app/", s.webApp)
		mux.HandleFunc("POST /app/callback", s.limited(s.webCallback))
	}

	mux.HandleFunc("GET /api/v1/info", s.info)
	api := func(pattern string, h func(http.ResponseWriter, *http.Request, *store.User)) {
		mux.HandleFunc(pattern, s.authenticated(h))
	}
	upload := func(pattern string, h func(http.ResponseWriter, *http.Request, *store.User)) {
		api(pattern, s.drainedOnRefusal(h))
	}
	api("GET /api/v1/me", s.me)
	api("PUT /api/v1/account/name", s.apiName)
	api("PUT /api/v1/account/display-name", s.apiDisplayName)
	api("GET /api/v1/account/storage", s.apiStorage)
	// it can send a mail, so it counts toward the sign-in routes' limit
	mux.HandleFunc("PUT /api/v1/account/email", s.limited(s.authenticated(s.apiEmail)))
	api("POST /api/v1/logout", s.logout)
	api("POST /api/v1/logout/all", s.logoutAll)
	api("GET /api/v1/sessions", s.listSessions)
	api("DELETE /api/v1/sessions/{id}", s.endSession)
	api("GET /api/v1/account/identities", s.listIdentities)
	// each one stores a link request, so they count toward the sign-in routes' limit
	mux.HandleFunc("POST /api/v1/account/identities/{provider}", s.limited(s.authenticated(s.startLink)))
	mux.HandleFunc("POST /api/v1/account/password/link", s.limited(s.authenticated(s.startPasswordLink)))
	mux.HandleFunc("DELETE /api/v1/account/identities/{id}", s.limited(s.authenticated(s.startUnlink)))
	api("PUT /api/v1/account/password", s.setPassword)
	api("GET /api/v1/account/export", s.accountExport)
	// it checks the account's password, so it counts toward the sign-in routes' limit
	mux.HandleFunc("DELETE /api/v1/account", s.limited(s.authenticated(s.apiDeleteAccount)))
	api("GET /api/v1/keys", s.getKeys)
	api("PUT /api/v1/keys", s.putKeys)
	api("GET /api/v1/users/{name}/key", s.userKey)
	api("POST /api/v1/events/ticket", s.eventsTicket)
	mux.HandleFunc("GET /api/v1/events", s.withTicket(s.events))
	api("GET /api/v1/docs", s.listDocs)
	api("GET /api/v1/docs/{doc}/updates", s.getUpdates)
	upload("POST /api/v1/docs/{doc}/updates", s.postUpdate)
	api("DELETE /api/v1/docs/{doc}/updates/{seq}", s.deleteUpdate)
	upload("PUT /api/v1/docs/{doc}/snapshot", s.putSnapshot)
	api("POST /api/v1/docs/{doc}/presence", s.postPresence)
	api("POST /api/v1/docs/{doc}/media/query", s.queryMedia)
	api("GET /api/v1/docs/{doc}/media/{id}", s.getMedia)
	upload("PUT /api/v1/docs/{doc}/media/{id}", s.putMedia)
	api("DELETE /api/v1/docs/{doc}/media/{id}", s.deleteMedia)
	api("GET /api/v1/docs/{doc}/keys", s.getDocKeys)
	api("PUT /api/v1/docs/{doc}/keys/{key}", s.putDocKey)
	api("GET /api/v1/docs/{doc}/members", s.getMembers)
	api("PUT /api/v1/docs/{doc}/members/{name}", s.putMember)
	api("DELETE /api/v1/docs/{doc}/members/{name}", s.deleteMember)
	api("POST /api/v1/docs/{doc}/owner", s.offerOwner)
	api("GET /api/v1/invitations", s.listInvitations)
	api("POST /api/v1/invitations/{owner}/{doc}/accept", s.acceptInvitation)
	api("POST /api/v1/invitations/{owner}/{doc}/decline", s.declineInvitation)
	api("GET /api/v1/users/me/blocked", s.listBlocked)
	api("PUT /api/v1/users/me/blocked/{name}", s.lookingUp(s.block))
	api("DELETE /api/v1/users/me/blocked/{name}", s.lookingUp(s.unblock))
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
		// per request and only for a body: a deadline for the whole connection would cut /api/v1/events
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.limitBodyTime(w, r)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) limitBodyTime(w http.ResponseWriter, r *http.Request) {
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(time.Now().Add(s.bodyTimeout)); err != nil {
		s.deadlinesUnsupported.Do(func() { s.log.Warn("request bodies cannot be given a time limit", "error", err) })
		return
	}
	r.Body = &deadlineBody{ReadCloser: r.Body, clear: func() { _ = controller.SetReadDeadline(time.Time{}) }}
}

// deadlineBody lifts the read deadline once the body has been read: after that the connection waits for the next
// request, and a deadline passing then would cancel the request that is still being handled.
type deadlineBody struct {
	io.ReadCloser
	clear func()
	done  bool
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && !b.done {
		b.done = true
		b.clear()
	}
	return n, err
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
		failBody(w, err)
		return nil, false
	}
	return data, true
}

// failBody answers a body that could not be read: too large, too slow (which may work when sent again), or broken.
func failBody(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		fail(w, http.StatusRequestEntityTooLarge, "too large")
	case errors.Is(err, os.ErrDeadlineExceeded):
		fail(w, http.StatusRequestTimeout, "the request took too long to arrive")
	default:
		fail(w, http.StatusBadRequest, "the request could not be read")
	}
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
		s.touch(r.Context(), session)
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, session)), user)
	}
}

type sessionKey struct{}

// touch notes that the sign-in is in use, at most every touchGap.
func (s *Server) touch(ctx context.Context, session string) {
	if !s.touched.once(session, touchGap) {
		return
	}
	if err := s.store.TouchSession(ctx, session); err != nil {
		s.log.Warn("noting a sign-in's use", "error", err)
	}
}

const touchGap = 5 * time.Minute

// sessionActive tells whether the request's sign-in was not ended since the request began.
func (s *Server) sessionActive(r *http.Request) bool {
	session, _ := r.Context().Value(sessionKey{}).(string)
	active, err := s.store.SessionActive(r.Context(), session)
	return err != nil || active
}

// --- telling apps that a document changed ---

// event is what an app's event stream gets: its kind names the SSE event, data is one line.
type event struct {
	kind string
	data string
}

// streamBuffer is how many events wait for a slow event stream before more are dropped.
const streamBuffer = 16

type hub struct {
	mu        sync.Mutex
	listeners map[int64]map[chan event]bool
}

func newHub() *hub { return &hub{listeners: map[int64]map[chan event]bool{}} }

func (h *hub) listen(userID int64) (chan event, func()) {
	ch := make(chan event, streamBuffer)
	h.mu.Lock()
	if h.listeners[userID] == nil {
		h.listeners[userID] = map[chan event]bool{}
	}
	h.listeners[userID][ch] = true
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.listeners[userID], ch)
		if len(h.listeners[userID]) == 0 {
			delete(h.listeners, userID)
		}
		h.mu.Unlock()
	}
}

// tell tells the users' apps that the document changed. A listener that is behind misses nothing: it syncs anyway.
func (h *hub) tell(userIDs []int64, docID string) {
	h.send(userIDs, event{kind: "doc", data: docID}, 0)
}

// invited tells the user's apps that their invitations changed.
func (h *hub) invited(userID int64) { h.send([]int64{userID}, event{kind: "invitations", data: ""}, 0) }

// relay passes presence on only to streams with half their buffer free, so presence never crowds out a doc event,
// which an app needs to sync soon.
func (h *hub) relay(userIDs []int64, e event) {
	h.send(userIDs, e, streamBuffer/2)
}

func (h *hub) send(userIDs []int64, e event, keepFree int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, id := range userIDs {
		for ch := range h.listeners[id] {
			if cap(ch)-len(ch) <= keepFree {
				continue
			}
			select {
			case ch <- e:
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
	session, _ := r.Context().Value(sessionKey{}).(string)
	ch, stop := s.hub.listen(user.ID)
	defer stop()
	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()
	ping := time.NewTicker(s.pingEvery)
	defer ping.Stop()
	// a refresh stores the new tokens just after it uses the old one, so a single check can find nothing
	missed := 0
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			_, _ = io.WriteString(w, "event: "+e.kind+"\ndata: "+e.data+"\n\n")
		case <-ping.C:
			if _, err := s.store.SessionUser(r.Context(), session); errors.Is(err, store.ErrNotFound) {
				if missed++; missed == 2 {
					return
				}
			} else {
				missed = 0
			}
			_, _ = io.WriteString(w, ": ping\n\n")
		}
		flusher.Flush()
	}
}
