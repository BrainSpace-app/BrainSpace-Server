package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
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

func TestARetryAfterTheNextRefreshEndsTheSession(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			ada := f.signIn("ada", "correct horse battery")
			first, _ := f.refresh(ada.refresh)
			next, status := f.refresh(first.RefreshToken)
			if status != 200 {
				t.Fatalf("refresh: %d", status)
			}
			if _, status := f.refresh(ada.refresh); status != 400 {
				t.Fatalf("a retry of a token whose answer was used: %d", status)
			}
			(&session{f: f, access: next.AccessToken}).expect(401, "GET", "/me", nil)
		})
	}
}

func TestExpiredTokensGoOnRefresh(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	ada := f.signIn("ada", "correct horse battery")
	ctx := context.Background()
	if _, err := f.store.Exec(ctx, `UPDATE tokens SET expires_at = 1 WHERE kind = 'access'`); err != nil {
		t.Fatal(err)
	}
	if _, status := f.refresh(ada.refresh); status != 200 {
		t.Fatalf("refresh: %d", status)
	}
	expired, err := f.store.Exec(ctx, `DELETE FROM tokens WHERE expires_at = 1`)
	if err != nil {
		t.Fatal(err)
	}
	if expired != 0 {
		t.Fatalf("%d expired tokens are left", expired)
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

// refreshFrom is a refresh that can run off the test's goroutine.
func refreshFrom(server, token string) (tokenResponse, int, error) {
	res, err := http.PostForm(server+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {"brainspace"}})
	if err != nil {
		return tokenResponse{}, 0, err
	}
	defer res.Body.Close()
	var out tokenResponse
	err = json.NewDecoder(res.Body).Decode(&out)
	return out, res.StatusCode, err
}

func TestARefreshTokenUsedManyTimesAtOnce(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			for round := range 10 {
				ada := f.signIn("ada", "correct horse battery")
				answers := make(chan tokenResponse, 8)
				failed := make(chan error, cap(answers))
				var wg sync.WaitGroup
				for range cap(answers) {
					wg.Go(func() {
						fresh, status, err := refreshFrom(f.server.URL, ada.refresh)
						switch {
						case err != nil:
							failed <- err
						case status == 200:
							answers <- fresh
						}
					})
				}
				wg.Wait()
				close(answers)
				close(failed)
				for err := range failed {
					t.Fatal(err)
				}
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

func TestSigningOutEverywhereEndsRefreshesAndCodes(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			ada := f.signIn("ada", "correct horse battery")
			user, _ := f.store.UserByName(ctx, "ada")

			if err := f.store.CreateAuthRequest(ctx, store.AuthRequest{ID: "pending", RedirectURI: "brainspace:/cb"}, time.Minute); err != nil {
				t.Fatal(err)
			}
			if err := f.store.CompleteAuthRequest(ctx, "pending", user.ID, "", "", "code", time.Minute); err != nil {
				t.Fatal(err)
			}
			if err := f.store.DeleteSessions(ctx, user.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := f.store.UseRefreshToken(ctx, "brainspace", hashToken(ada.refresh), refreshGrace, time.Now().Add(time.Hour), store.NewToken{Hash: "late", Kind: "access", TTL: time.Hour}); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a refresh after signing out: %v", err)
			}
			if _, err := f.store.TakeAuthCode(ctx, "code"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a code after signing out: %v", err)
			}
		})
	}
}

func TestARefreshDuringAPasswordChangeEndsToo(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := start(t, database, nil)
			f.addUser("ada", "correct horse battery")
			user, _ := f.store.UserByName(ctx, "ada")
			hash := user.PasswordHash
			for round := range 30 {
				laptop := f.signIn("ada", "correct horse battery")
				phone := f.signIn("ada", "correct horse battery")
				_, current, _ := f.store.TokenUser(ctx, hashToken(laptop.access), "access")
				fresh := store.NewToken{Hash: hashToken(fmt.Sprint("fresh ", round)), Kind: "refresh", TTL: time.Hour}
				var wg sync.WaitGroup
				wg.Go(func() {
					_, _ = f.store.UseRefreshToken(ctx, "brainspace", hashToken(phone.refresh), refreshGrace, time.Now().Add(time.Hour), fresh)
				})
				wg.Go(func() {
					if err := f.store.ChangePassword(ctx, user.ID, hash, current); err != nil {
						t.Error(err)
					}
				})
				wg.Wait()
				if _, err := f.store.UseRefreshToken(ctx, "brainspace", fresh.Hash, refreshGrace, time.Now().Add(time.Hour)); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("round %d: a refresh token issued during the password change works: %v", round, err)
				}
			}
		})
	}
}
