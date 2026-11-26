package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
)

type people struct {
	f                     *fixture
	ada, bob, carol, dave *session
}

// collaborators are four accounts with keys; ada owns a deck with one update.
func collaborators(t *testing.T, database string, change func(*config.Config)) people {
	f := start(t, database, change)
	p := people{f: f}
	for _, name := range []string{"ada", "bob", "carol", "dave"} {
		f.addUser(name, "password of "+name)
		s := f.signIn(name, "password of "+name)
		s.expect(204, "PUT", "/keys", []byte(`{"publicKey":"`+name+`-public"}`))
		switch name {
		case "ada":
			p.ada = s
		case "bob":
			p.bob = s
		case "carol":
			p.carol = s
		case "dave":
			p.dave = s
		}
	}
	p.ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("one"))
	return p
}

func shareBody(role, keyID string) []byte {
	return []byte(`{"role":"` + role + `","keys":[{"id":"` + keyID + `","wrapped":"` + base64.StdEncoding.EncodeToString([]byte("key for "+role)) + `"}]}`)
}

const keyID = "aaaaaaaaaaaaaaaa"

func (p people) keysOf(name string) int {
	p.f.t.Helper()
	ctx := context.Background()
	ada, _ := p.f.store.UserByName(ctx, "ada")
	doc, err := p.f.store.Doc(ctx, ada.ID, deck)
	if err != nil {
		p.f.t.Fatal(err)
	}
	user, _ := p.f.store.UserByName(ctx, name)
	keys, err := p.f.store.DocKeys(ctx, doc, user.ID)
	if err != nil {
		p.f.t.Fatal(err)
	}
	return len(keys)
}

func TestInvitations(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob := p.ada, p.bob

			if got := string(ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("write", keyID))); !strings.Contains(got, `"state":"invited"`) {
				t.Fatalf("an invitation: %s", got)
			}
			if got := string(ada.expect(200, "GET", "/docs/"+deck+"/members", nil)); !strings.Contains(got, `{"name":"bob","role":"write","state":"invited"}`) {
				t.Fatalf("members with an invitation: %s", got)
			}

			bob.expect(404, "GET", "/docs/"+deck+"/updates", nil)
			bob.expect(404, "GET", "/docs/"+deck+"/keys", nil)
			if got := string(bob.expect(200, "GET", "/docs", nil)); strings.Contains(got, deck) {
				t.Fatalf("bob's documents before accepting: %s", got)
			}
			var invitations []map[string]any
			if err := json.Unmarshal(bob.expect(200, "GET", "/invitations", nil), &invitations); err != nil || len(invitations) != 1 ||
				invitations[0]["doc"] != deck || invitations[0]["owner"] != "ada" || invitations[0]["role"] != "write" {
				t.Fatalf("bob's invitations: %v %v", invitations, err)
			}

			bob.expect(404, "POST", "/invitations/carol/"+deck+"/accept", nil)
			bob.expect(204, "POST", "/invitations/ada/"+deck+"/accept", nil)
			if got := bob.updates(deck, 0); got[1] != "one" {
				t.Fatalf("bob's updates after accepting: %v", got)
			}
			if got := string(bob.expect(200, "GET", "/docs/"+deck+"/keys", nil)); !strings.Contains(got, keyID) {
				t.Fatalf("bob's keys after accepting: %s", got)
			}
			bob.expect(200, "POST", "/docs/"+deck+"/updates", []byte("two"))
			if got := string(bob.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("bob's invitations after accepting: %s", got)
			}
			bob.expect(404, "POST", "/invitations/ada/"+deck+"/accept", nil)
			ada.expect(204, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))
			if got := string(ada.expect(200, "GET", "/docs/"+deck+"/members", nil)); !strings.Contains(got, `{"name":"bob","role":"read","state":"member"}`) {
				t.Fatalf("members after the role change: %s", got)
			}
		})
	}
}

func TestInvitationDeckName(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob := p.ada, p.bob
			wrapped := base64.StdEncoding.EncodeToString([]byte("the deck's name, wrapped for the invited user"))
			body := []byte(`{"role":"read","deckName":"` + wrapped + `","keys":[{"id":"` + keyID + `","wrapped":"` +
				base64.StdEncoding.EncodeToString([]byte("key for bob")) + `"}]}`)

			ada.expect(400, "PUT", "/docs/"+deck+"/members/bob?invite=1", []byte(`{"role":"write","deckName":"not base64!","keys":[]}`))
			ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", body)
			var invitations []map[string]any
			if err := json.Unmarshal(bob.expect(200, "GET", "/invitations", nil), &invitations); err != nil || len(invitations) != 1 ||
				invitations[0]["deckName"] != wrapped {
				t.Fatalf("bob's invitations: %v %v", invitations, err)
			}

			// inviting again without a name keeps the one stored before, and changes the role
			ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("write", keyID))
			if err := json.Unmarshal(bob.expect(200, "GET", "/invitations", nil), &invitations); err != nil || len(invitations) != 1 ||
				invitations[0]["deckName"] != wrapped || invitations[0]["role"] != "write" {
				t.Fatalf("bob's invitations after inviting again: %v %v", invitations, err)
			}

			// an offer to take the deck over carries a name too, and refuses one that is not valid
			bob.expect(204, "POST", "/invitations/ada/"+deck+"/accept", nil)
			ada.expect(400, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob","deckName":"not base64!"}`))
			ada.expect(202, "POST", "/docs/"+deck+"/owner", []byte(`{"name":"bob","deckName":"`+wrapped+`"}`))
			if err := json.Unmarshal(bob.expect(200, "GET", "/invitations", nil), &invitations); err != nil || len(invitations) != 1 ||
				invitations[0]["deckName"] != wrapped || invitations[0]["role"] != "owner" {
				t.Fatalf("bob's invitations with the offer: %v %v", invitations, err)
			}
		})
	}
}

func TestDecliningAndTakingBack(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob, carol := p.ada, p.bob, p.carol

			ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))
			if n := p.keysOf("bob"); n != 1 {
				t.Fatalf("bob's keys while invited: %d", n)
			}
			bob.expect(204, "POST", "/invitations/ada/"+deck+"/decline", nil)
			bob.expect(404, "POST", "/invitations/ada/"+deck+"/accept", nil)
			if n := p.keysOf("bob"); n != 0 {
				t.Fatalf("bob's keys after declining: %d", n)
			}

			ada.expect(202, "PUT", "/docs/"+deck+"/members/carol?invite=1", shareBody("read", keyID))
			ada.expect(204, "DELETE", "/docs/"+deck+"/members/carol", nil)
			carol.expect(404, "POST", "/invitations/ada/"+deck+"/accept", nil)
			if n := p.keysOf("carol"); n != 0 {
				t.Fatalf("carol's keys after the invitation was taken back: %d", n)
			}
			if got := string(ada.expect(200, "GET", "/docs/"+deck+"/members", nil)); strings.Contains(got, "bob") || strings.Contains(got, "carol") {
				t.Fatalf("members: %s", got)
			}

			// a new key for the deck reaches someone invited, who gets it on accepting
			ada.expect(202, "PUT", "/docs/"+deck+"/members/carol?invite=1", shareBody("read", keyID))
			newKey, _ := json.Marshal(map[string]string{"ada": base64.StdEncoding.EncodeToString([]byte("k2")), "carol": base64.StdEncoding.EncodeToString([]byte("k2"))})
			ada.expect(204, "PUT", "/docs/"+deck+"/keys/bbbbbbbbbbbbbbbb", newKey)
			carol.expect(204, "POST", "/invitations/ada/"+deck+"/accept", nil)
			if n := p.keysOf("carol"); n != 2 {
				t.Fatalf("carol's keys: %d", n)
			}

			// an own deck of the same id stops accepting, and the invitation stays
			ada.expect(202, "PUT", "/docs/"+deck+"/members/dave?invite=1", shareBody("read", keyID))
			p.dave.expect(200, "POST", "/docs/"+deck+"/updates", []byte("dave's own"))
			p.dave.expect(409, "POST", "/invitations/ada/"+deck+"/accept", nil)
			if got := string(p.dave.expect(200, "GET", "/invitations", nil)); !strings.Contains(got, deck) {
				t.Fatalf("dave's invitations after the conflict: %s", got)
			}
			ada.expect(409, "PUT", "/docs/"+deck+"/members/dave?invite=1", shareBody("read", keyID))
		})
	}
}

func TestBlocking(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			ada, bob := p.ada, p.bob

			ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))
			bob.expect(204, "PUT", "/users/me/blocked/Ada", nil)
			if got := string(bob.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("bob's invitations after blocking ada: %s", got)
			}
			if n := p.keysOf("bob"); n != 0 {
				t.Fatalf("bob's keys after blocking ada: %d", n)
			}
			unknown := string(ada.expect(404, "GET", "/users/nobody/key", nil))
			if got := string(ada.expect(404, "GET", "/users/bob/key", nil)); got != unknown {
				t.Fatalf("a blocking user looks other than an unknown one: %s, %s", got, unknown)
			}
			if got := string(ada.expect(404, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))); got != unknown {
				t.Fatalf("inviting a blocking user: %s", got)
			}
			ada.expect(404, "PUT", "/docs/"+deck+"/members/bob", shareBody("read", keyID))
			bob.expect(200, "GET", "/users/ada/key", nil)

			bob.expect(204, "PUT", "/users/me/blocked/nobody", nil)
			bob.expect(400, "PUT", "/users/me/blocked/bob", nil)
			bob.expect(400, "PUT", "/users/me/blocked/not%20a%20name", nil)
			// a name without an account is listed like one with, so the list tells nothing either
			if got := string(bob.expect(200, "GET", "/users/me/blocked", nil)); strings.TrimSpace(got) != `["ada","nobody"]` {
				t.Fatalf("bob's blocks: %s", got)
			}
			bob.expect(204, "DELETE", "/users/me/blocked/ada", nil)
			bob.expect(204, "DELETE", "/users/me/blocked/nobody", nil)
			if got := string(bob.expect(200, "GET", "/users/me/blocked", nil)); strings.TrimSpace(got) != `[]` {
				t.Fatalf("bob's blocks after lifting them: %s", got)
			}
			ada.expect(200, "GET", "/users/bob/key", nil)
			ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))
		})
	}
}

func TestBlockingHoldsBesideAThirdPersonsDeck(t *testing.T) {
	p := collaborators(t, "", nil)
	const carolsDeck = "d-88888888-2222-4333-8444-555555555555"
	p.carol.expect(200, "POST", "/docs/"+carolsDeck+"/updates", []byte("carol's"))
	p.carol.expect(204, "PUT", "/docs/"+carolsDeck+"/members/ada", shareBody("read", keyID))
	p.carol.expect(204, "PUT", "/docs/"+carolsDeck+"/members/bob", shareBody("read", keyID))
	p.bob.expect(204, "PUT", "/users/me/blocked/ada", nil)
	p.ada.expect(404, "GET", "/users/bob/key", nil)
	p.ada.expect(404, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))
}

func TestBlockingKeepsWhatIsSharedAlready(t *testing.T) {
	p := collaborators(t, "", nil)
	p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("read", keyID))
	p.bob.expect(204, "PUT", "/users/me/blocked/ada", nil)
	p.ada.expect(200, "GET", "/users/bob/key", nil)
	p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
	const another = "d-77777777-2222-4333-8444-555555555555"
	p.ada.expect(200, "POST", "/docs/"+another+"/updates", []byte("two"))
	p.ada.expect(404, "PUT", "/docs/"+another+"/members/bob?invite=1", shareBody("read", keyID))
}

func TestInvitationLimit(t *testing.T) {
	p := collaborators(t, "", func(c *config.Config) { c.InviteLimit = 2 })
	p.ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))
	p.ada.expect(202, "PUT", "/docs/"+deck+"/members/carol?invite=1", shareBody("read", keyID))
	p.ada.expect(202, "PUT", "/docs/"+deck+"/members/carol?invite=1", shareBody("write", keyID))
	status, _, headers := p.ada.call("PUT", "/docs/"+deck+"/members/dave?invite=1", shareBody("read", keyID))
	if status != 429 || headers.Get("Retry-After") == "" {
		t.Fatalf("one invitation too many: %d %v", status, headers)
	}
	const bobsDeck = "d-99999999-2222-4333-8444-555555555555"
	p.bob.expect(200, "POST", "/docs/"+bobsDeck+"/updates", []byte("bob's"))
	p.bob.expect(202, "PUT", "/docs/"+bobsDeck+"/members/dave?invite=1", shareBody("read", keyID))
}

func TestAppsThatDoNotInvite(t *testing.T) {
	p := collaborators(t, "", nil)
	p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("read", keyID))
	p.bob.expect(200, "GET", "/docs/"+deck+"/updates", nil)
	p.ada.expect(202, "PUT", "/docs/"+deck+"/members/carol?invite=1", shareBody("read", keyID))
	p.ada.expect(202, "PUT", "/docs/"+deck+"/members/carol", shareBody("write", keyID))
	p.carol.expect(404, "GET", "/docs/"+deck+"/updates", nil)

	required := collaborators(t, "", func(c *config.Config) { c.InvitationsRequired = true })
	required.ada.expect(202, "PUT", "/docs/"+deck+"/members/bob", shareBody("read", keyID))
	required.bob.expect(404, "GET", "/docs/"+deck+"/updates", nil)
	required.bob.expect(204, "POST", "/invitations/ada/"+deck+"/accept", nil)
	required.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
}

func TestKeyVersion(t *testing.T) {
	p := collaborators(t, "", nil)
	version := func() int64 {
		var key struct {
			KeyVersion int64 `json:"keyVersion"`
		}
		_ = json.Unmarshal(p.ada.expect(200, "GET", "/users/bob/key", nil), &key)
		return key.KeyVersion
	}
	if v := version(); v != 1 {
		t.Fatalf("the first key's version: %d", v)
	}
	_, _, headers := p.bob.call("PUT", "/keys", []byte(`{"publicKey":"bob-public","vault":"rewrapped"}`), "If-Match", `"`+hashToken(`{"publicKey":"bob-public"}`)+`"`)
	if v := version(); v != 1 {
		t.Fatalf("the version after storing the same key: %d", v)
	}
	p.bob.expect(204, "PUT", "/keys", []byte(`{"publicKey":"bob-new"}`), "If-Match", headers.Get("ETag"))
	if v := version(); v != 2 {
		t.Fatalf("the version after a new key: %d", v)
	}
}

func TestInviteeIsTold(t *testing.T) {
	p := collaborators(t, "", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", p.f.server.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+p.bob.access)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buffer := make([]byte, 256)
	_, _ = res.Body.Read(buffer)
	p.ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))
	if n, _ := res.Body.Read(buffer); string(buffer[:n]) != "event: invitations\ndata: \n\n" {
		t.Fatalf("event: %q", buffer[:n])
	}
	p.bob.expect(204, "POST", "/invitations/ada/"+deck+"/accept", nil)
	if n, _ := res.Body.Read(buffer); !strings.HasPrefix(string(buffer[:n]), "event: doc\ndata: "+deck+"\n\n") {
		t.Fatalf("event after accepting: %q", buffer[:n])
	}
}

func TestABlockLeavesWhatIsShared(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("read", keyID))
			p.bob.expect(204, "PUT", "/users/me/blocked/ada", nil)
			p.ada.expect(200, "GET", "/users/bob/key", nil)
			p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
			p.bob.expect(204, "DELETE", "/docs/"+deck+"/members/bob", nil)
			p.ada.expect(404, "GET", "/users/bob/key", nil)
		})
	}
}

func TestInvitationsOfABlockedAccountAreGone(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			p.ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))
			ada, _ := p.f.store.UserByName(context.Background(), "ada")
			if err := p.f.store.SetDisabled(context.Background(), ada.ID, true); err != nil {
				t.Fatal(err)
			}
			if got := string(p.bob.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
				t.Fatalf("invitations of a blocked account: %s", got)
			}
			p.bob.expect(404, "POST", "/invitations/ada/"+deck+"/accept", nil)
		})
	}
}

func TestInvitingSomeoneWhoBecameAMember(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			p := collaborators(t, database, nil)
			p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("read", keyID))
			ctx := context.Background()
			ada, _ := p.f.store.UserByName(ctx, "ada")
			bob, _ := p.f.store.UserByName(ctx, "bob")
			doc, _ := p.f.store.Doc(ctx, ada.ID, deck)
			invited, err := p.f.store.Invite(ctx, doc, bob.ID, "write", nil, nil)
			if err != nil || invited {
				t.Fatalf("inviting a member: %v %v", invited, err)
			}
			if got := string(p.ada.expect(200, "GET", "/docs/"+deck+"/members", nil)); strings.Count(got, `"bob"`) != 1 || !strings.Contains(got, `{"name":"bob","role":"write","state":"member"}`) {
				t.Fatalf("members: %s", got)
			}
		})
	}
}

func TestOnlyTheOwnerSeesWhoIsInvited(t *testing.T) {
	p := collaborators(t, "", nil)
	p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("read", keyID))
	p.ada.expect(202, "PUT", "/docs/"+deck+"/members/carol?invite=1", shareBody("read", keyID))
	if got := string(p.bob.expect(200, "GET", "/docs/"+deck+"/members", nil)); strings.Contains(got, "carol") {
		t.Fatalf("a member sees who is invited: %s", got)
	}
}

func TestTheOwnerIsToldOfADecline(t *testing.T) {
	p := collaborators(t, "", nil)
	p.ada.expect(202, "PUT", "/docs/"+deck+"/members/bob?invite=1", shareBody("read", keyID))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", p.f.server.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+p.ada.access)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buffer := make([]byte, 256)
	_, _ = res.Body.Read(buffer)
	p.bob.expect(204, "POST", "/invitations/ada/"+deck+"/decline", nil)
	if n, _ := res.Body.Read(buffer); string(buffer[:n]) != "event: doc\ndata: "+deck+"\n\n" {
		t.Fatalf("the owner's event: %q", buffer[:n])
	}
}
