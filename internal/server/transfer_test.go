package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// ownerOf returns the document's owner id and the roles of its members, as the store sees them.
func ownerOf(t *testing.T, p people, docID string) (int64, map[string]string) {
	t.Helper()
	ctx := context.Background()
	ada, err := p.f.store.UserByName(ctx, "ada")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := p.f.store.Doc(ctx, ada.ID, docID)
	if err != nil {
		t.Fatal(err)
	}
	members, err := p.f.store.Members(ctx, doc)
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]string{}
	for _, m := range members {
		roles[m.Name] = m.Role
	}
	return doc.OwnerID, roles
}

func TestTransferOwnership(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob := p.ada, p.bob
			ctx := context.Background()

			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			adaUser, _ := p.f.store.UserByName(ctx, "ada")
			bobUser, _ := p.f.store.UserByName(ctx, "bob")
			if err := DeleteAccount(ctx, p.f.store, p.f.cfg.DataDir, adaUser.ID); !errors.Is(err, store.ErrShared) {
				t.Fatalf("before the transfer ada's account is deletable: %v", err)
			}

			if got := string(ada.expect(202, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob"}`))); !strings.Contains(got, `"state":"invited"`) {
				t.Fatalf("an invitation: %s", got)
			}
			if got := string(ada.expect(200, "GET", "/docs/"+deck+"/members", nil)); !strings.Contains(got, `{"name":"bob","role":"owner","state":"invited"}`) {
				t.Fatalf("members with the offer: %s", got)
			}
			var invitations []map[string]any
			if err := json.Unmarshal(bob.expect(200, "GET", "/invitations", nil), &invitations); err != nil || len(invitations) != 1 ||
				invitations[0]["role"] != "owner" || invitations[0]["owner"] != "ada" {
				t.Fatalf("bob's invitations: %v %v", invitations, err)
			}
			if owner, roles := ownerOf(t, p, deck); owner != adaUser.ID || roles["bob"] != "write" {
				t.Fatalf("before accepting: owner %d roles %v", owner, roles)
			}

			bob.expect(204, "POST", "/invitations/ada/"+deck+"/accept", nil)
			owner, roles := ownerOf(t, p, deck)
			if owner != bobUser.ID || roles["bob"] != "owner" || roles["ada"] != "write" {
				t.Fatalf("after accepting: owner %d roles %v", owner, roles)
			}
			if got := bob.updates(deck, 0); got[1] != "one" {
				t.Fatalf("the new owner's updates: %v", got)
			}
			ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("from the old owner"))
			bob.expect(200, "POST", "/docs/"+deck+"/updates", []byte("from the new owner"))
			if got := string(bob.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("bob's invitations after accepting: %s", got)
			}

			// the old owner is a member with write now and can no longer offer the deck
			ada.expect(403, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"carol"}`))
			if err := DeleteAccount(ctx, p.f.store, p.f.cfg.DataDir, adaUser.ID); err != nil {
				t.Fatalf("after the transfer ada's account is not deletable: %v", err)
			}
		})
	}
}

func TestOfferingOwnershipToABlockedUser(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada := p.ada

			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			ada.expect(204, "PUT", "/users/me/blocked/bob", nil)
			ada.expect(404, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob"}`))
		})
	}
}

func TestOwnershipOfferLimit(t *testing.T) {
	p := collaborators(t, "", func(c *config.Config) { c.InviteLimit = 1 })
	p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
	p.ada.expect(204, "PUT", "/docs/"+deck+"/members/carol", shareBody("write", keyID))
	p.ada.expect(202, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob"}`))
	status, _, headers := p.ada.call("POST", "/docs/"+deck+"/owner", []byte(`{"name":"carol"}`))
	if status != 429 || headers.Get("Retry-After") == "" {
		t.Fatalf("one offer too many: %d %v", status, headers)
	}
}

func TestTransferOwnershipRefusals(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob := p.ada, p.bob

			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/carol", shareBody("read", keyID))

			bob.expect(403, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"carol"}`))
			ada.expect(404, "POST", "/docs/user/owner", []byte(`{"name":"bob"}`))
			ada.expect(400, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"ada"}`))
			ada.expect(400, "POST", "/docs/"+deck+"/owner", []byte(`not json`))
			ada.expect(404, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"dave"}`))
			ada.expect(409, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"carol"}`))
			if got := string(bob.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("no invitation after the refusals: %s", got)
			}
		})
	}
}

func TestDecliningATransferKeepsTheMembership(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob := p.ada, p.bob

			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			ada.expect(202, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob"}`))
			bob.expect(204, "POST", "/invitations/ada/"+deck+"/decline", nil)

			if got := string(bob.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("bob's invitations after declining: %s", got)
			}
			if n := p.keysOf("bob"); n != 1 {
				t.Fatalf("bob's keys after declining: %d", n)
			}
			if got := bob.updates(deck, 0); got[1] != "one" {
				t.Fatalf("bob's updates after declining: %v", got)
			}
			ctx := context.Background()
			adaUser, _ := p.f.store.UserByName(ctx, "ada")
			if owner, roles := ownerOf(t, p, deck); owner != adaUser.ID || roles["bob"] != "write" {
				t.Fatalf("after declining: owner %d roles %v", owner, roles)
			}
			bob.expect(404, "POST", "/invitations/ada/"+deck+"/accept", nil)
		})
	}
}

func TestEndingSharingCancelsATransfer(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob := p.ada, p.bob

			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			ada.expect(202, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob"}`))
			ada.expect(204, "DELETE", "/docs/"+deck+"/members/bob", nil)

			if got := string(bob.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("bob's invitations after being unshared: %s", got)
			}
			if n := p.keysOf("bob"); n != 0 {
				t.Fatalf("bob's keys after being unshared: %d", n)
			}
			bob.expect(404, "POST", "/invitations/ada/"+deck+"/accept", nil)
		})
	}
}

func TestSharingAgainCancelsATransfer(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob := p.ada, p.bob

			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			ada.expect(202, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob"}`))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("read", keyID))

			if got := string(bob.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("bob's invitations after the role change: %s", got)
			}
			if got := string(ada.expect(200, "GET", "/docs/"+deck+"/members", nil)); !strings.Contains(got, `{"name":"bob","role":"read","state":"member"}`) ||
				strings.Contains(got, `"state":"invited"`) {
				t.Fatalf("members after the role change: %s", got)
			}
		})
	}
}

func TestOnlyOneTransferOfferStaysOpen(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob, carol := p.ada, p.bob, p.carol
			ctx := context.Background()

			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			ada.expect(204, "PUT", "/docs/"+deck+"/members/carol", shareBody("write", keyID))
			ada.expect(202, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob"}`))
			ada.expect(202, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"carol"}`))

			bob.expect(204, "POST", "/invitations/ada/"+deck+"/accept", nil)
			if got := string(carol.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("carol's invitations after the transfer: %s", got)
			}
			carol.expect(404, "POST", "/invitations/ada/"+deck+"/accept", nil)
			bobUser, _ := p.f.store.UserByName(ctx, "bob")
			if owner, _ := ownerOf(t, p, deck); owner != bobUser.ID {
				t.Fatalf("owner after both offers: %d", owner)
			}
		})
	}
}

func TestATransferThatDoesNotFitIntoTheNewOwnersStorage(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob := p.ada, p.bob
			ctx := context.Background()

			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			ada.expect(202, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob"}`))
			bobUser, _ := p.f.store.UserByName(ctx, "bob")
			one := int64(1)
			if err := p.f.store.SetQuota(ctx, bobUser.ID, &one); err != nil {
				t.Fatal(err)
			}
			bob.expect(507, "POST", "/invitations/ada/"+deck+"/accept", nil)

			// the invitation is still there, and the transfer happens once the storage fits again
			adaUser, _ := p.f.store.UserByName(ctx, "ada")
			if owner, _ := ownerOf(t, p, deck); owner != adaUser.ID {
				t.Fatalf("owner after the refused transfer: %d", owner)
			}
			if err := p.f.store.SetQuota(ctx, bobUser.ID, nil); err != nil {
				t.Fatal(err)
			}
			bob.expect(204, "POST", "/invitations/ada/"+deck+"/accept", nil)
			if owner, roles := ownerOf(t, p, deck); owner != bobUser.ID || roles["ada"] != "write" {
				t.Fatalf("after accepting with enough storage: owner %d roles %v", owner, roles)
			}
		})
	}
}
