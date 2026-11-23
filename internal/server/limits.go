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

// limiter is a token bucket per key: burst requests at once, then perMinute a minute.
type limiter struct {
	mu        sync.Mutex
	perMinute float64
	burst     float64
	buckets   map[string]*bucket
	pruned    time.Time
	now       func() time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newLimiter(perMinute int) *limiter {
	return &limiter{perMinute: float64(perMinute), burst: float64(perMinute), buckets: map[string]*bucket{}, now: time.Now}
}

func newHourlyLimiter(perHour int) *limiter {
	return &limiter{perMinute: float64(perHour) / 60, burst: float64(perHour), buckets: map[string]*bucket{}, now: time.Now}
}

func (l *limiter) refill(b *bucket, now time.Time) {
	b.tokens = min(l.burst, b.tokens+now.Sub(b.at).Minutes()*l.perMinute)
	b.at = now
}

// allow takes a token for the address; when there is none, it tells how long until there is.
func (l *limiter) allow(address string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.pruned) > pruneEvery {
		for key, b := range l.buckets {
			if l.refill(b, now); b.tokens >= l.burst {
				delete(l.buckets, key)
			}
		}
		l.pruned = now
	}
	b, ok := l.buckets[address]
	if !ok {
		b = &bucket{tokens: l.burst, at: now}
		l.buckets[address] = b
	}
	l.refill(b, now)
	if b.tokens < 1 {
		return false, time.Duration((1 - b.tokens) / l.perMinute * float64(time.Minute))
	}
	b.tokens--
	return true, 0
}

// giveBack returns a token taken for a request that did not count.
func (l *limiter) giveBack(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.buckets[key]; ok {
		b.tokens = min(l.burst, b.tokens+1)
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
		if r.URL.Path == "/token" || strings.HasPrefix(r.URL.Path, "/api/") {
			fail(w, http.StatusTooManyRequests, "too many requests")
			return
		}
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
