package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
)

func TestLimiter(t *testing.T) {
	clock := time.Unix(1000, 0)
	l := newLimiter(3, time.Minute)
	l.now = func() time.Time { return clock }
	for i := range 3 {
		if ok, _ := l.allow("a"); !ok {
			t.Fatalf("request %d refused", i+1)
		}
	}
	if ok, wait := l.allow("a"); ok || wait <= 0 || wait > 20*time.Second {
		t.Fatalf("the fourth request: %v, wait %v", ok, wait)
	}
	if ok, _ := l.allow("b"); !ok {
		t.Fatal("another address is refused")
	}
	clock = clock.Add(20 * time.Second)
	if ok, _ := l.allow("a"); !ok {
		t.Fatal("no request after the wait")
	}
	// addresses that have their whole allowance again are forgotten
	clock = clock.Add(time.Hour)
	l.allow("c")
	if len(l.buckets) != 1 {
		t.Fatalf("%d addresses remembered", len(l.buckets))
	}
}

func TestClientIP(t *testing.T) {
	s := &Server{cfg: &config.Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::1/128")}}}
	cases := []struct {
		remote, forwarded, want string
	}{
		{"203.0.113.9:4000", "198.51.100.1", "203.0.113.9"},
		{"10.1.2.3:4000", "198.51.100.1", "198.51.100.1"},
		{"10.1.2.3:4000", "6.6.6.6, 198.51.100.1, 10.9.9.9", "198.51.100.1"},
		{"[::1]:4000", "198.51.100.1", "198.51.100.1"},
		{"10.1.2.3:4000", "", "10.1.2.3"},
		{"10.1.2.3:4000", "nonsense, 198.51.100.1", "198.51.100.1"},
		{"10.1.2.3:4000", "198.51.100.1, nonsense", "10.1.2.3"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got := s.clientIP(r).String(); got != c.want {
			t.Errorf("%s with %q: %s, want %s", c.remote, c.forwarded, got, c.want)
		}
	}
}

func TestSignInRoutesAreLimitedPerAddress(t *testing.T) {
	f := start(t, "", func(c *config.Config) {
		c.RateLimit = 3
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	})
	from := func(address string) int {
		req, _ := http.NewRequest("POST", f.server.URL+"/token", nil)
		req.Header.Set("X-Forwarded-For", address)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for range 3 {
		if status := from("198.51.100.1"); status != 400 {
			t.Fatalf("a request within the limit: %d", status)
		}
	}
	if status := from("198.51.100.1"); status != 429 {
		t.Fatalf("a request over the limit: %d", status)
	}
	if status := from("198.51.100.2"); status != 400 {
		t.Fatalf("another address: %d", status)
	}
}

func TestWrongPasswordsDoNotLockTheNameOut(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")} })
	f.addUser("ada", "correct horse battery")
	login := func(address, password string) int {
		window, page, _ := f.authorize()
		form := url.Values{"request": {formValue(page, "request")}, "username": {"ada"}, "password": {password}}.Encode()
		req, _ := http.NewRequest("POST", f.server.URL+"/login", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", address)
		res, err := window.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for range 5 {
		if status := login("198.51.100.1", "wrong"); status != 401 {
			t.Fatalf("a wrong password: %d", status)
		}
	}
	if status := login("198.51.100.1", "correct horse battery"); status != 429 {
		t.Fatalf("the guessing address right after: %d", status)
	}
	if status := login("198.51.100.2", "correct horse battery"); status != 303 {
		t.Fatalf("the user from elsewhere: %d", status)
	}
}

func TestFailuresAndMailsAreForgotten(t *testing.T) {
	var f failures
	addr := netip.MustParseAddr("198.51.100.1")
	f.add("ada", addr)
	f.entries[failureKey("ada", addr)].last = time.Now().Add(-time.Hour)
	f.pruned = time.Time{}
	f.add("bob", addr)
	if _, ok := f.entries[failureKey("ada", addr)]; ok || len(f.entries) != 1 {
		t.Fatalf("failures: %v", f.entries)
	}
	f.forget("bob")
	if len(f.entries) != 0 {
		t.Fatalf("after forgetting: %v", f.entries)
	}

	var r recent
	if !r.once("a", time.Minute) || r.once("a", time.Minute) {
		t.Fatal("once")
	}
	r.at["a"] = time.Now().Add(-time.Hour)
	r.pruned = time.Time{}
	r.once("b", time.Minute)
	if len(r.at) != 1 {
		t.Fatalf("mails remembered: %v", r.at)
	}
}

func TestHashesWaitForAFreeSlot(t *testing.T) {
	for range cap(hashing) {
		hashing <- struct{}{}
	}
	done := make(chan string)
	go func() { done <- HashPassword("correct horse") }()
	select {
	case <-done:
		t.Fatal("a hash ran while all slots were taken")
	case <-time.After(100 * time.Millisecond):
	}
	<-hashing
	<-done
	for range cap(hashing) - 1 {
		<-hashing
	}
}

func TestLookingUpUsersIsLimitedPerAccount(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "password of ada")
	f.addUser("bob", "password of bob")
	ada, bob := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob")
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("card"))
	f.srv.lookups = newLimiter(3, time.Minute)
	for range 3 {
		ada.expect(404, "GET", "/users/someone/key", nil)
	}
	status, _, header := ada.call("GET", "/users/someone/key", nil)
	if status != 429 || header.Get("Retry-After") == "" {
		t.Fatalf("the fourth lookup in a minute: %d", status)
	}
	ada.expect(429, "DELETE", "/docs/"+deck+"/members/someone", nil)
	ada.expect(404, "DELETE", "/docs/"+deck+"/members/ada", nil)
	// another account is not slowed down, and nor are the other routes
	bob.expect(404, "GET", "/users/someone/key", nil)
	ada.expect(200, "GET", "/me", nil)
}
