package server

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// pruneEvery is how often the in-memory tables drop what no longer matters.
const pruneEvery = time.Minute

// limiter is a token bucket per key: size tokens at once, refilled evenly over period.
type limiter struct {
	mu      sync.Mutex
	size    float64
	period  time.Duration
	buckets map[string]*bucket
	pruned  time.Time
	now     func() time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newLimiter(size int64, period time.Duration) *limiter {
	return &limiter{size: float64(size), period: period, buckets: map[string]*bucket{}, now: time.Now}
}

func newHourlyLimiter(perHour int) *limiter {
	return newLimiter(int64(perHour), time.Hour)
}

func (l *limiter) refill(b *bucket, now time.Time) {
	b.tokens = min(l.size, b.tokens+float64(now.Sub(b.at))/float64(l.period)*l.size)
	b.at = now
}

// allow takes a token for the key; when there is none, it tells how long until there is.
func (l *limiter) allow(key string) (bool, time.Duration) { return l.take(key, 1) }

// take takes n tokens for the key, or none when it has fewer; then it tells how long until it has n.
func (l *limiter) take(key string, n float64) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.pruned) > pruneEvery {
		for k, b := range l.buckets {
			if l.refill(b, now); b.tokens >= l.size {
				delete(l.buckets, k)
			}
		}
		l.pruned = now
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.size, at: now}
		l.buckets[key] = b
	}
	l.refill(b, now)
	if b.tokens < n {
		return false, time.Duration((n - b.tokens) / l.size * float64(l.period))
	}
	b.tokens -= n
	return true, 0
}

// giveBack returns n tokens that were taken for something that did not happen.
func (l *limiter) giveBack(key string, n float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.buckets[key]; ok {
		b.tokens = min(l.size, b.tokens+n)
	}
}

func tooMany(w http.ResponseWriter, wait time.Duration, message string) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	fail(w, http.StatusTooManyRequests, message)
}

// memberKey names the limits of a member who writes into a document of someone else, per owner; it is empty for the
// owner, whom a member's limits never slow down.
func memberKey(doc *store.Doc, user *store.User) string {
	if doc.Role == "owner" {
		return ""
	}
	return strconv.FormatInt(doc.OwnerID, 10) + " " + strconv.FormatInt(user.ID, 10)
}

// allowance is what one upload takes of a member's limits: a write, and its bytes for the day. release gives them
// back unless the upload was kept.
type allowance struct {
	writes, bytes *limiter
	key           string
	wrote         bool
	taken         int64
	kept          bool
}

func (s *Server) allowance(doc *store.Doc, user *store.User) *allowance {
	return &allowance{writes: s.memberWrites, bytes: s.memberBytes, key: memberKey(doc, user)}
}

// takeWrite counts the upload as one write; it answers 429 itself when the member wrote too often.
func (a *allowance) takeWrite(w http.ResponseWriter) bool {
	if a.writes == nil || a.key == "" {
		return true
	}
	ok, wait := a.writes.allow(a.key)
	if !ok {
		tooMany(w, wait, "too many changes to documents of this owner, try again later")
		return false
	}
	a.wrote = true
	return true
}

// takeUpTo takes what the upload needs beyond what it took already, so that it holds size; it answers 429 itself
// when the member has not that much left.
func (a *allowance) takeUpTo(w http.ResponseWriter, size int64) bool {
	more := size - a.taken
	if a.bytes == nil || a.key == "" || more <= 0 {
		return true
	}
	ok, wait := a.bytes.take(a.key, float64(more))
	if !ok {
		tooMany(w, wait, "too much uploaded to documents of this owner today, try again later")
		return false
	}
	a.taken = size
	return true
}

func (a *allowance) keep() { a.kept = true }

func (a *allowance) release() {
	if a.kept {
		return
	}
	if a.wrote {
		a.writes.giveBack(a.key, 1)
	}
	if a.taken > 0 {
		a.bytes.giveBack(a.key, float64(a.taken))
	}
}

// limited answers 429 to an address that sends too many requests to the sign-in routes.
func setRetryAfter(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
}

func (s *Server) limited(next http.HandlerFunc) http.HandlerFunc {
	if s.limiter == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		ok, wait := s.limiter.allow(s.clientIP(r).String())
		if ok {
			next(w, r)
			return
		}
		setRetryAfter(w, wait)
		// the machine-called routes answer JSON; the sign-in pages answer a page
		if r.URL.Path == "/token" || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/oidc/") {
			fail(w, http.StatusTooManyRequests, "too many requests")
			return
		}
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		s.message(w, http.StatusTooManyRequests, "Too many attempts", "Wait a minute, then try again.")
	}
}

func (s *Server) lookingUp(next func(http.ResponseWriter, *http.Request, *store.User)) func(http.ResponseWriter, *http.Request, *store.User) {
	return func(w http.ResponseWriter, r *http.Request, user *store.User) {
		if s.allowLookup(w, user) {
			next(w, r, user)
		}
	}
}

// allowLookup answers 429 to an account that names too many other users.
func (s *Server) allowLookup(w http.ResponseWriter, user *store.User) bool {
	if s.lookups == nil {
		return true
	}
	if ok, wait := s.lookups.allow(strconv.FormatInt(user.ID, 10)); !ok {
		setRetryAfter(w, wait)
		fail(w, http.StatusTooManyRequests, "too many requests")
		return false
	}
	return true
}

// clientIP is the address a request came from: the connection's, or, from a trusted proxy, the last address in
// X-Forwarded-For that is not one of the trusted proxies.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if !s.trusted(addr) {
		return addr
	}
	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(forwarded) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(forwarded[i]))
		if err != nil {
			return addr
		}
		addr = hop.Unmap()
		if !s.trusted(addr) {
			return addr
		}
	}
	return addr
}

func (s *Server) trusted(addr netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// failures counts wrong passwords per user name and address. After a few, that name from that address waits a
// while; the name stays open from anywhere else, so guessing someone's password cannot lock them out.
type failures struct {
	mu      sync.Mutex
	entries map[string]*failure
	pruned  time.Time
}

type failure struct {
	count int
	until time.Time
	last  time.Time
}

// failureMemory is how long a name and address are remembered after their last wrong password.
const failureMemory = 15 * time.Minute

func failureKey(name string, addr netip.Addr) string { return name + " " + addr.String() }

func (f *failures) wait(name string, addr netip.Addr) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e, ok := f.entries[failureKey(name, addr)]; ok {
		return time.Until(e.until)
	}
	return 0
}

func (f *failures) add(name string, addr netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if f.entries == nil {
		f.entries = map[string]*failure{}
	}
	if now.Sub(f.pruned) > pruneEvery {
		for key, e := range f.entries {
			if now.Sub(e.last) > failureMemory && now.After(e.until) {
				delete(f.entries, key)
			}
		}
		f.pruned = now
	}
	key := failureKey(name, addr)
	e, ok := f.entries[key]
	if !ok {
		e = &failure{}
		f.entries[key] = e
	}
	e.count++
	e.last = now
	if e.count >= 5 {
		// 2, 4, 8, … seconds, at most 5 minutes
		e.until = now.Add(min(time.Second<<min(e.count-4, 9), 5*time.Minute))
	}
}

// clear drops what was counted for the name from the address.
func (f *failures) clear(name string, addr netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.entries, failureKey(name, addr))
}

// forget drops what was counted for the names, from every address.
func (f *failures) forget(names ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key := range f.entries {
		for _, name := range names {
			if name != "" && strings.HasPrefix(key, name+" ") {
				delete(f.entries, key)
			}
		}
	}
}

// recent remembers when something last happened per key, for at most a while.
type recent struct {
	mu     sync.Mutex
	at     map[string]time.Time
	pruned time.Time
}

// forget drops what was noted for the key, so the next once for it is true.
func (r *recent) forget(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.at, key)
}

// once tells whether nothing happened for the key within gap, and notes that it happens now.
func (r *recent) once(key string, gap time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if r.at == nil {
		r.at = map[string]time.Time{}
	}
	if now.Sub(r.pruned) > pruneEvery {
		for k, t := range r.at {
			if now.Sub(t) >= gap {
				delete(r.at, k)
			}
		}
		r.pruned = now
	}
	if last, ok := r.at[key]; ok && now.Sub(last) < gap {
		return false
	}
	r.at[key] = now
	return true
}

// hashing caps how many Argon2 hashes run at once: each takes argonMemory, so many at once could exhaust memory.
var hashing = make(chan struct{}, 4)

func withHashSlot[T any](fn func() T) T {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return fn()
}
