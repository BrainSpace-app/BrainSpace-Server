package server

import (
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// The web app at /app/: a built static browser client in WEB_APP_DIR. It signs in as the built-in client "web"
// (auth.go), and its refresh token is kept in a cookie script in the page cannot read.

const (
	// webCallbackPath is the web app's redirect address: <PUBLIC_URL>/app/callback.
	webCallbackPath = "/app/callback"
	// webRefreshCookie holds the web app's refresh token; Path scopes it to /token, the only place it is sent to.
	webRefreshCookie = "bs_web_refresh"
)

// appCSP is the web app's own Content-Security-Policy, stricter than the sign-in pages': no inline script (a
// build may add its own hashes), and the app may load and send only to its own origin, with forms allowed only to
// the registered redirect. wasm is allowed for the password hash (hash-wasm); images the page decrypted come from
// blob URLs.
func (s *Server) appCSP() string {
	return "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob: data:; " +
		"media-src 'self' blob:; font-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; " +
		"base-uri 'none'; form-action " + s.webCallbackURL() + "; frame-ancestors 'none'; object-src 'none'"
}

// webApp serves the built web app from WEB_APP_DIR at /app/. A path that names no file gets index.html when the
// request accepts HTML, so the app's client-side routes work; directories are never listed.
func (s *Server) webApp(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/app/")
	if name == "" {
		s.appFile(w, r, "index.html")
		return
	}
	// cleaned against a leading slash first, so no ".." can leave WEB_APP_DIR
	name = strings.TrimPrefix(path.Clean("/"+name), "/")
	if info, err := os.Stat(filepath.Join(s.cfg.WebAppDir, name)); err == nil && !info.IsDir() {
		s.appFile(w, r, name)
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		s.appFile(w, r, "index.html")
		return
	}
	http.NotFound(w, r)
}

// appFile serves one file of the web app with the app's CSP; it answers 404 when there is none.
func (s *Server) appFile(w http.ResponseWriter, r *http.Request, name string) {
	data, err := os.ReadFile(filepath.Join(s.cfg.WebAppDir, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", appContentType(name))
	h.Set("Cache-Control", appCache(name))
	h.Set("Content-Security-Policy", s.appCSP())
	_, _ = w.Write(data)
}

var appTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".webmanifest": "application/manifest+json",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".jpg":         "image/jpeg",
	".ico":         "image/x-icon",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".wasm":        "application/wasm",
	".txt":         "text/plain; charset=utf-8",
}

func appContentType(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if t, ok := appTypes[ext]; ok {
		return t
	}
	if t := mime.TypeByExtension(ext); t != "" {
		return t
	}
	return "application/octet-stream"
}

// appCache keeps the app's shell, its service worker and its manifest fresh, so an update is picked up; the
// rest may sit in a cache for a few minutes.
func appCache(name string) string {
	switch {
	case name == "index.html", name == "sw.js", name == "service-worker.js", strings.HasSuffix(name, ".webmanifest"):
		return "no-cache"
	}
	return "public, max-age=300"
}

// webCallback completes the web app's authorization-code sign-in: after signing in at /authorize with
// client_id=web the browser lands on GET /app/callback?code=…, and the app's callback page posts the code and
// its PKCE verifier here. The refresh token is set in the HttpOnly cookie scoped to /token; the answer's body
// carries only the access token, for the app to keep in memory.
func (s *Server) webCallback(w http.ResponseWriter, r *http.Request) {
	response, grant, ok := s.exchangeCode(w, r, config.BuiltInWebClient, r.PostFormValue("code"), r.PostFormValue("code_verifier"), s.webCallbackURL())
	if !ok {
		return
	}
	w.Header().Set("Content-Security-Policy", s.appCSP())
	s.webTokens(w, response, grant)
}

// webTokens answers the web app's client: the refresh token goes into the cookie scoped to /token, never into a
// body script could read, and the body carries only the access token.
func (s *Server) webTokens(w http.ResponseWriter, response tokenResponse, grant store.Grant) {
	s.setWebCookie(w, response.RefreshToken)
	response.RefreshToken = ""
	issued(w, response, grant)
}

// setWebCookie hands the web app's refresh token to the browser in a cookie script cannot read: HttpOnly, Secure,
// SameSite=Strict, and sent only to /token.
func (s *Server) setWebCookie(w http.ResponseWriter, refresh string) {
	http.SetCookie(w, &http.Cookie{
		Name: webRefreshCookie, Value: refresh, Path: "/token", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: true, MaxAge: int(refreshTTL.Seconds()),
	})
}

// clearWebCookie takes the web app's refresh token cookie away, e.g. when the sign-in it belongs to is gone.
func (s *Server) clearWebCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: webRefreshCookie, Path: "/token", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: true, MaxAge: -1,
	})
}
