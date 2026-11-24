package server

import (
	"context"
	"crypto/rsa"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
)

// postLogout POSTs a body to the provider's back-channel logout endpoint, as the provider does: no Authorization
// header.
func (f *fixture) postLogout(provider, body string) int {
	f.t.Helper()
	res, err := http.Post(f.server.URL+"/oidc/"+provider+"/logout", "application/x-www-form-urlencoded", strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

// backchannelLogout POSTs a logout token to the provider's endpoint and returns the status.
func (f *fixture) backchannelLogout(provider, token string) int {
	f.t.Helper()
	return f.postLogout(provider, url.Values{"logout_token": {token}}.Encode())
}

// signInThrough signs in through the provider, as an app does.
func (f *fixture) signInThrough(provider string) *session {
	f.t.Helper()
	res, verifier := f.throughProvider(provider)
	s := f.exchange(res, verifier)
	res.Body.Close()
	return s
}

func TestBackChannelLogoutBySID(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			f := start(t, database, withProvider(idp, nil))
			f.addUser("ada", "correct horse battery")

			// two sign-ins of one person at the provider, each with its own session id there, and one of another
			laptop := f.signInThrough("idp")
			phone := f.signInThrough("idp")
			idp.subject = "sub-2"
			other := f.signInThrough("idp")
			local := f.signIn("ada", "correct horse battery")
			if len(idp.sids) != 3 || idp.sids[0] == idp.sids[1] {
				t.Fatalf("the provider's session ids: %v", idp.sids)
			}
			laptop.expect(200, "GET", "/me", nil)
			phone.expect(200, "GET", "/me", nil)
			other.expect(200, "GET", "/me", nil)
			local.expect(200, "GET", "/me", nil)

			// a logout token with the first sid ends exactly that sign-in
			if status := f.backchannelLogout("idp", idp.logoutToken(idp.sids[0], "")); status != 204 {
				t.Fatalf("logout by sid: %d", status)
			}
			laptop.expect(401, "GET", "/me", nil)
			if _, status := f.refresh(laptop.refresh); status != 400 {
				t.Fatalf("refreshing the ended sign-in: %d", status)
			}
			phone.expect(200, "GET", "/me", nil)
			other.expect(200, "GET", "/me", nil)
			local.expect(200, "GET", "/me", nil)

			// an unknown sid ends nothing, and answers the same
			if status := f.backchannelLogout("idp", idp.logoutToken("sid-nobody", "")); status != 204 {
				t.Fatalf("logout with an unknown sid: %d", status)
			}
			phone.expect(200, "GET", "/me", nil)

			// the ended sign-in's event stream closes, like after signing out everywhere
			f.srv.pingEvery = 20 * time.Millisecond
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/api/v1/events", nil)
			req.Header.Set("Authorization", "Bearer "+phone.access)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if status := f.backchannelLogout("idp", idp.logoutToken(idp.sids[1], "")); status != 204 {
				t.Fatalf("logout by the second sid: %d", status)
			}
			if _, err := io.ReadAll(res.Body); err != nil {
				res.Body.Close()
				t.Fatalf("the stream did not end: %v", err)
			}
			res.Body.Close()
			phone.expect(401, "GET", "/me", nil)
			other.expect(200, "GET", "/me", nil)
			local.expect(200, "GET", "/me", nil)
		})
	}
}

func TestBackChannelLogoutBySub(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			f := start(t, database, withProvider(idp, nil))

			laptop := f.signInThrough("idp")
			phone := f.signInThrough("idp")
			idp.subject = "sub-2"
			other := f.signInThrough("idp")

			// a logout token with only the sub ends every sign-in of that identity, and no one else's
			if status := f.backchannelLogout("idp", idp.logoutToken("", "sub-1")); status != 204 {
				t.Fatalf("logout by sub: %d", status)
			}
			laptop.expect(401, "GET", "/me", nil)
			phone.expect(401, "GET", "/me", nil)
			if _, status := f.refresh(laptop.refresh); status != 400 {
				t.Fatalf("refreshing after the logout by sub: %d", status)
			}
			other.expect(200, "GET", "/me", nil)

			// an unknown sub ends nothing, and answers the same
			if status := f.backchannelLogout("idp", idp.logoutToken("", "sub-nobody")); status != 204 {
				t.Fatalf("logout with an unknown sub: %d", status)
			}
			other.expect(200, "GET", "/me", nil)

			// the person can sign in again
			idp.subject = "sub-1"
			f.signInThrough("idp").expect(200, "GET", "/me", nil)
		})
	}
}

func TestBackChannelLogoutRefused(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			other := newIssuer(t)
			f := start(t, database, withProvider(idp, nil))
			ada := f.signInThrough("idp")
			ada.expect(200, "GET", "/me", nil)

			valid := func() map[string]any {
				return map[string]any{"jti": randomToken(), "sid": idp.sids[0],
					"events": map[string]any{backchannelLogoutEvent: map[string]any{}}}
			}
			with := func(change func(map[string]any)) map[string]any {
				claims := valid()
				change(claims)
				return claims
			}
			cases := []struct {
				name   string
				claims map[string]any
				key    *rsa.PrivateKey
			}{
				{"a bad signature", valid(), other.key},
				{"another audience", with(func(c map[string]any) { c["aud"] = "other-client" }), nil},
				{"another issuer", with(func(c map[string]any) { c["iss"] = other.server.URL }), nil},
				{"expired", with(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }), nil},
				{"no events claim", with(func(c map[string]any) { delete(c, "events") }), nil},
				{"another event", with(func(c map[string]any) { c["events"] = map[string]any{"urn:example:other": map[string]any{}} }), nil},
				{"a nonce", with(func(c map[string]any) { c["nonce"] = "n" }), nil},
				{"neither sub nor sid", with(func(c map[string]any) { delete(c, "sid") }), nil},
				{"no jti", with(func(c map[string]any) { delete(c, "jti") }), nil},
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					if status := f.backchannelLogout("idp", idp.signToken(c.key, c.claims)); status != 400 {
						t.Fatalf("logout: %d, want 400", status)
					}
					ada.expect(200, "GET", "/me", nil)
				})
			}

			// no logout_token, an unknown provider, a body that is too large
			if status := f.postLogout("idp", ""); status != 400 {
				t.Fatalf("an empty body: %d", status)
			}
			if status := f.postLogout("idp", url.Values{"other": {"x"}}.Encode()); status != 400 {
				t.Fatalf("no logout_token: %d", status)
			}
			if status := f.backchannelLogout("no-such-provider", idp.logoutToken(idp.sids[0], "")); status != 404 {
				t.Fatalf("an unknown provider: %d", status)
			}
			if status := f.postLogout("idp", url.Values{"logout_token": {strings.Repeat("x", logoutBodyLimit)}}.Encode()); status != 413 {
				t.Fatalf("a body that is too large: %d", status)
			}
			ada.expect(200, "GET", "/me", nil)
		})
	}
}

func TestBackChannelLogoutWhileTheProviderIsDown(t *testing.T) {
	idp := newIssuer(t)
	idp.down.Store(true)
	f := start(t, "", withProvider(idp, nil))
	if status := f.backchannelLogout("idp", idp.logoutToken("sid-1", "")); status != 503 {
		t.Fatalf("a logout while the provider is down: %d", status)
	}
}

func TestBackChannelLogoutIsRateLimited(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", func(c *config.Config) {
		withProvider(idp, nil)(c)
		c.RateLimit = 2
	})
	// two logouts from one address go through, the next is refused for a minute, with a JSON answer
	if status := f.backchannelLogout("idp", idp.logoutToken("sid-nobody", "")); status != 204 {
		t.Fatalf("the first logout: %d", status)
	}
	if status := f.backchannelLogout("idp", idp.logoutToken("sid-nobody", "")); status != 204 {
		t.Fatalf("the second logout: %d", status)
	}
	res, err := http.Post(f.server.URL+"/oidc/idp/logout", "application/x-www-form-urlencoded",
		strings.NewReader(url.Values{"logout_token": {idp.logoutToken("sid-nobody", "")}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 429 || !strings.Contains(string(body), "too many requests") || res.Header.Get("Retry-After") == "" {
		t.Fatalf("the third logout: %d %s", res.StatusCode, body)
	}
}
