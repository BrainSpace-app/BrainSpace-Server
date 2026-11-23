package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

func TestQuotaPerAccount(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			for _, user := range []string{"ada", "bob"} {
				f.addUser(user, "password of "+user)
			}
			ada, bob := f.signIn("ada", "password of ada"), f.signIn("bob", "password of bob")
			adaID, bobID := f.userID("ada"), f.userID("bob")
			megabyte := bytes.Repeat([]byte("x"), 1<<20)

			small, none := int64(1<<20), int64(0)
			if err := f.store.SetQuota(ctx, adaID, &small); err != nil {
				t.Fatal(err)
			}
			if err := f.store.SetQuota(ctx, bobID, &none); err != nil {
				t.Fatal(err)
			}
			if me := string(ada.expect(200, "GET", "/me", nil)); !strings.Contains(me, `"quotaBytes":1048576`) || !strings.Contains(me, `"role":"user"`) {
				t.Fatalf("ada's /me: %s", me)
			}
			ada.expect(200, "POST", "/docs/"+deck+"/updates", megabyte)
			ada.expect(507, "POST", "/docs/"+deck+"/updates", []byte("one byte too many"))

			// what a member writes counts against the owner's quota, not the member's
			bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-public"}`))
			key := base64.StdEncoding.EncodeToString([]byte("key"))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", []byte(`{"role":"write","keys":[{"id":"aaaaaaaaaaaaaaaa","wrapped":"`+key+`"}]}`))
			bob.expect(507, "POST", "/docs/"+deck+"/updates", []byte("bob has no limit, ada has"))

			// no limit: more than the server's 4 MB
			for range 5 {
				bob.expect(200, "POST", "/docs/user/updates", megabyte)
			}
			if me := string(bob.expect(200, "GET", "/me", nil)); !strings.Contains(me, `"quotaBytes":0`) {
				t.Fatalf("bob's /me: %s", me)
			}

			// back to the server's default
			if err := f.store.SetQuota(ctx, adaID, nil); err != nil {
				t.Fatal(err)
			}
			ada.expect(200, "POST", "/docs/"+deck+"/updates", megabyte)
			if me := string(ada.expect(200, "GET", "/me", nil)); !strings.Contains(me, `"quotaBytes":4194304`) {
				t.Fatalf("ada's /me with the default: %s", me)
			}
		})
	}
}

func (f *fixture) userID(name string) int64 {
	f.t.Helper()
	u, err := f.store.UserByName(context.Background(), name)
	if err != nil {
		f.t.Fatal(err)
	}
	return u.ID
}

func TestClaimsSetRoleAndQuota(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			idp := newIssuer(t)
			f := start(t, database, withProvider(idp, func(p *config.OIDCProvider) {
				p.AdminClaim = &config.Claim{Name: "groups", Value: "admins"}
				p.QuotaClaim = "quota_mb"
			}))
			signIn := func(extra map[string]any) (*store.User, string) {
				t.Helper()
				idp.extra = extra
				res, verifier := f.throughProvider("idp")
				me := f.exchange(res, verifier).expect(200, "GET", "/me", nil)
				res.Body.Close()
				grace, err := f.store.UserByName(context.Background(), "grace")
				if err != nil {
					t.Fatal(err)
				}
				return grace, string(me)
			}

			grace, me := signIn(map[string]any{"groups": []string{"staff", "admins"}, "quota_mb": "100"})
			if grace.Role != store.RoleAdmin || grace.Quota == nil || *grace.Quota != 100<<20 {
				t.Fatalf("grace with the claims: %+v", grace)
			}
			if !strings.Contains(me, `"role":"admin"`) || !strings.Contains(me, `"quotaBytes":104857600`) {
				t.Fatalf("/me with the claims: %s", me)
			}
			if grace, _ = signIn(map[string]any{"groups": "admins", "quota_mb": 0}); grace.Role != store.RoleAdmin || grace.Quota == nil || *grace.Quota != 0 {
				t.Fatalf("grace with a quota of 0: %+v", grace)
			}
			// the provider takes both away again
			if grace, _ = signIn(map[string]any{"groups": []string{"staff"}}); grace.Role != store.RoleUser || grace.Quota != nil {
				t.Fatalf("grace without the claims: %+v", grace)
			}
			for _, bad := range []any{"plenty", "NaN", "Inf", "-1", -1.0, "-0", true} {
				if grace, _ = signIn(map[string]any{"quota_mb": bad}); grace.Quota != nil {
					t.Fatalf("grace with the quota %v: %+v", bad, grace)
				}
			}
			// a tiny quota stays a limit; 0 bytes would be none
			if grace, _ = signIn(map[string]any{"quota_mb": "0.0000001"}); grace.Quota == nil || *grace.Quota != 1 {
				t.Fatalf("grace with a tiny quota: %+v", grace)
			}
		})
	}
}

func TestWithoutClaimsTheRoleStays(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProvider(idp, nil))
	res, verifier := f.throughProvider("idp")
	f.exchange(res, verifier)
	res.Body.Close()
	ctx := context.Background()
	id := f.userID("grace")
	quota := int64(5 << 20)
	if err := f.store.SetRole(ctx, id, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetQuota(ctx, id, &quota); err != nil {
		t.Fatal(err)
	}
	idp.extra = map[string]any{"groups": []string{"staff"}, "quota_mb": "1"}
	res, verifier = f.throughProvider("idp")
	f.exchange(res, verifier)
	res.Body.Close()
	if grace, _ := f.store.UserByName(ctx, "grace"); grace.Role != store.RoleAdmin || grace.Quota == nil || *grace.Quota != quota {
		t.Fatalf("grace after signing in through a provider without claims: %+v", grace)
	}
}

func TestLinkingAnIdentityTakesItsClaims(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProvider(idp, func(p *config.OIDCProvider) {
		p.CreateUsers = nil
		p.QuotaClaim = "quota_mb"
	}))
	f.addUser("ada", "correct horse battery")
	idp.extra = map[string]any{"quota_mb": 500}
	window, page := f.openLink(f.signIn("ada", "correct horse battery").link("/account/identities/idp"))
	post(t, window, f.server.URL+"/link/prove", url.Values{"request": {formValue(page, "request")}, "password": {"correct horse battery"}})
	if status, page := get(t, window, f.server.URL+"/oidc/idp/start?link=1"); status != 200 || !strings.Contains(page, "Linked") {
		t.Fatalf("linking: %d", status)
	}
	if ada, _ := f.store.UserByName(context.Background(), "ada"); ada.Quota == nil || *ada.Quota != 500<<20 {
		t.Fatalf("ada after linking: %+v", ada)
	}
}
