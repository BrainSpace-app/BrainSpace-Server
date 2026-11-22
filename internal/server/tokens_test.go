package server

import (
	"context"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
)

func TestTokensOnlyForTheApp(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	ada := f.signIn("ada", "correct horse battery")
	for _, client := range []string{"", "someone-else"} {
		res, status := f.tokens(url.Values{"client_id": {client}, "grant_type": {"refresh_token"}, "refresh_token": {ada.refresh}})
		if status != 400 || res.AccessToken != "" {
			t.Fatalf("client %q: %d", client, status)
		}
	}
	if _, status := f.refresh(ada.refresh); status != 200 {
		t.Fatalf("the app after the refused clients: %d", status)
	}
}

func (f *fixture) refresh(token string) (tokenResponse, int) {
	f.t.Helper()
	return f.tokens(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}})
}

func TestARefreshTokenUsedAgainEndsTheSession(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			ada := f.signIn("ada", "correct horse battery")
			other := f.signIn("ada", "correct horse battery")

			first, status := f.refresh(ada.refresh)
			if status != 200 {
				t.Fatalf("refresh: %d", status)
			}
			// the answer got lost: the same token once more, at once, gives new tokens in place of the first ones
			second, status := f.refresh(ada.refresh)
			if status != 200 || second.RefreshToken == first.RefreshToken {
				t.Fatalf("the retry within the grace period: %d", status)
			}
			(&session{f: f, access: first.AccessToken}).expect(401, "GET", "/me", nil)
			if _, status := f.refresh(first.RefreshToken); status != 400 {
				t.Fatalf("the tokens the retry replaced: %d", status)
			}
			(&session{f: f, access: second.AccessToken}).expect(200, "GET", "/me", nil)

			// a third use is someone with a copy: the sign-in ends, other sign-ins stay
			if _, status := f.refresh(ada.refresh); status != 400 {
				t.Fatalf("a refresh token used a third time: %d", status)
			}
			(&session{f: f, access: second.AccessToken}).expect(401, "GET", "/me", nil)
			if _, status := f.refresh(second.RefreshToken); status != 400 {
				t.Fatal("the session goes on after a reuse")
			}
			other.expect(200, "GET", "/me", nil)

			// after the grace period, a second use ends the session at once
			third, _ := f.refresh(other.refresh)
			if _, err := f.store.Exec(context.Background(), `UPDATE tokens SET used_at = used_at - ? WHERE used_at > 0`, (refreshGrace + time.Second).Milliseconds()); err != nil {
				t.Fatal(err)
			}
			if _, status := f.refresh(other.refresh); status != 400 {
				t.Fatalf("a reuse after the grace period: %d", status)
			}
			(&session{f: f, access: third.AccessToken}).expect(401, "GET", "/me", nil)
		})
	}
}

func TestASessionEndsAfterItsLifetime(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, func(c *config.Config) { c.SessionLifetime = 30 * time.Minute })
			f.addUser("ada", "correct horse battery")
			ada := f.signIn("ada", "correct horse battery")
			fresh, status := f.refresh(ada.refresh)
			if status != 200 || fresh.ExpiresIn > 1800 || fresh.ExpiresIn < 1790 {
				t.Fatalf("refresh: %d %+v", status, fresh)
			}

			f.cfg.SessionLifetime = time.Second
			short := f.signIn("ada", "correct horse battery")
			time.Sleep(1100 * time.Millisecond)
			// renewing does not carry a sign-in past its end
			if _, status := f.refresh(short.refresh); status != 400 {
				t.Fatalf("refreshing an ended sign-in: %d", status)
			}
			short.expect(401, "GET", "/me", nil)
		})
	}
}

func TestARefreshTokenUsedManyTimesAtOnce(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			for round := range 10 {
				ada := f.signIn("ada", "correct horse battery")
				answers := make(chan tokenResponse, 8)
				var wg sync.WaitGroup
				for range cap(answers) {
					wg.Go(func() {
						if fresh, status := f.refresh(ada.refresh); status == 200 {
							answers <- fresh
						}
					})
				}
				wg.Wait()
				close(answers)
				// the first use and its one retry may get tokens; the third use ends the sign-in, and nothing
				// that was handed out keeps working
				granted := 0
				for fresh := range answers {
					granted++
					if status, _, _ := (&session{f: f, access: fresh.AccessToken}).call("GET", "/me", nil); status != 401 {
						t.Fatalf("round %d: an access token handed out to a reused refresh token works: %d", round, status)
					}
					if _, status := f.refresh(fresh.RefreshToken); status != 400 {
						t.Fatalf("round %d: a refresh token handed out to a reused refresh token works: %d", round, status)
					}
				}
				if granted > 2 {
					t.Fatalf("round %d: %d uses got tokens", round, granted)
				}
			}
		})
	}
}
