package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTheUniqueAddressMigrationKeepsOneAccountPerAddress(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	all := migrations
	defer func() { migrations = all }()
	// the schema before addresses were unique, with accounts that share one
	migrations = all[:1]
	s, err := Open(ctx, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users (name, email, password_hash, created_at) VALUES ('oidc', 'ada@example.org', '', 1)`,
		`INSERT INTO users (name, email, password_hash, created_at) VALUES ('ada', ' Ada@Example.org', 'hash', 2)`,
		`INSERT INTO users (name, email, password_hash, created_at) VALUES ('later', 'ada@example.org', 'hash', 3)`,
		`INSERT INTO users (name, email, password_hash, created_at) VALUES ('bob', 'bob@example.org', '', 4)`,
	} {
		if _, err := s.Exec(ctx, statement); err != nil {
			t.Fatal(statement, err)
		}
	}
	s.Close()
	migrations = all
	if s, err = Open(ctx, "", dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	want := map[string]string{"oidc": "", "ada": "ada@example.org", "later": "", "bob": "bob@example.org"}
	for name, email := range want {
		u, err := s.UserByName(ctx, name)
		if err != nil || u.Email != email {
			t.Errorf("%s: %+v %v, want the address %q", name, u, err, email)
		}
	}
}

func TestKeysFromBeforeVersionsStartAtOne(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	all := migrations
	defer func() { migrations = all }()
	migrations = all[:10] // without the key version and the snapshot column
	s, err := Open(ctx, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users (name, email, password_hash, created_at, public_key) VALUES ('ada', '', '', 1, 'ada-public')`,
		`INSERT INTO users (name, email, password_hash, created_at) VALUES ('bob', '', '', 2)`,
	} {
		if _, err := s.Exec(ctx, statement); err != nil {
			t.Fatal(statement, err)
		}
	}
	s.Close()
	migrations = all
	if s, err = Open(ctx, "", dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for name, want := range map[string]int64{"ada": 1, "bob": 0} {
		if u, err := s.UserByName(ctx, name); err != nil || u.KeyVersion != want {
			t.Errorf("%s: %+v %v, want the key version %d", name, u, err, want)
		}
	}
}

func TestTheSnapshotMigrationFindsTheSnapshots(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	all := migrations
	defer func() { migrations = all }()
	migrations = all[:11] // without the snapshot column
	s, err := Open(ctx, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users (id, name, created_at) VALUES (1, 'ada', 1)`,
		`INSERT INTO docs (pk, id, owner_id, last_seq, created_at) VALUES (1, 'snapshotted', 1, 4, 1), (2, 'plain', 1, 2, 1)`,
		`INSERT INTO doc_updates (doc_pk, seq, data, created_at) VALUES (1, 3, 'one+two+three', 1), (1, 4, 'four', 1), (2, 1, 'one', 1), (2, 2, 'two', 1)`,
	} {
		if _, err := s.Exec(ctx, statement); err != nil {
			t.Fatal(statement, err)
		}
	}
	s.Close()
	migrations = all
	if s, err = Open(ctx, "", dir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	snapshotted, plain := &Doc{PK: 1, OwnerID: 1}, &Doc{PK: 2, OwnerID: 1}
	if err := s.DeleteUpdate(ctx, snapshotted, 3); !errors.Is(err, ErrSnapshot) {
		t.Errorf("the snapshot: %v", err)
	}
	for doc, seq := range map[*Doc]int64{snapshotted: 4, plain: 1} {
		if err := s.DeleteUpdate(ctx, doc, seq); err != nil {
			t.Errorf("update %d of %d: %v", seq, doc.PK, err)
		}
	}
}

func TestANewAddressEndsTheLinksToTheOldOne(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ada, err := s.CreateUser(ctx, "ada", "ada@example.org", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddMailToken(ctx, "reset", ada.ID, "reset", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.AddEmailChange(ctx, "change", ada.ID, "new@example.org", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConfirmEmailChange(ctx, "change"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MailTokenUser(ctx, "reset", "reset"); err != ErrNotFound {
		t.Fatalf("the old address's reset link: %v", err)
	}
	if err := s.AddEmailChange(ctx, "again", ada.ID, "other@example.org", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDisabled(ctx, ada.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConfirmEmailChange(ctx, "again"); err != ErrNotFound {
		t.Fatalf("a blocked account's address changed: %v", err)
	}
}

func TestAnInviteLinkMakesOneAccount(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	admin, err := s.CreateUser(ctx, "admin", "", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, "taken", "", "hash"); err != nil {
		t.Fatal(err)
	}
	quota := int64(5 << 20)
	if err := s.AddInviteLink(ctx, "link", admin.ID, "for Ada", &quota, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.AddInviteLink(ctx, "old", admin.ID, "", nil, -time.Minute); err != nil {
		t.Fatal(err)
	}
	links, err := s.InviteLinks(ctx)
	if err != nil || len(links) != 1 || links[0].Note != "for Ada" || links[0].CreatedBy != "admin" || links[0].Quota == nil || *links[0].Quota != quota {
		t.Fatalf("the links: %+v %v", links, err)
	}
	if _, err := s.InviteLinkByHash(ctx, "old"); !errors.Is(err, ErrInviteLinkUsed) {
		t.Fatalf("an expired link: %v", err)
	}
	if _, err := s.Register(ctx, Registration{Name: "nobody", PasswordHash: "hash", InviteLink: "old"}); !errors.Is(err, ErrInviteLinkUsed) {
		t.Fatalf("an account through an expired link: %v", err)
	}
	// an account that cannot be made leaves the link working
	if _, err := s.Register(ctx, Registration{Name: "taken", PasswordHash: "hash", InviteLink: "link"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a taken name: %v", err)
	}
	ada, err := s.Register(ctx, Registration{Name: "ada", Email: "ada@example.org", PasswordHash: "hash", InviteLink: "link"})
	if err != nil || ada.Quota == nil || *ada.Quota != quota || ada.Disabled || ada.Pending {
		t.Fatalf("the invited account: %+v %v", ada, err)
	}
	if _, err := s.Register(ctx, Registration{Name: "bob", PasswordHash: "hash", InviteLink: "link"}); !errors.Is(err, ErrInviteLinkUsed) {
		t.Fatalf("a link used twice: %v", err)
	}
	// the invited account is kept while its address waits for confirming: the link is gone
	if n, err := s.DeleteUnconfirmed(ctx, time.Now().Add(time.Hour)); err != nil || n != 0 {
		t.Fatalf("deleting unconfirmed accounts: %d %v", n, err)
	}
	if _, err := s.Register(ctx, Registration{Name: "other", Email: "ada@example.org", PasswordHash: "hash", ReplaceUnconfirmed: true}); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("an account replacing the invited one: %v", err)
	}
	if links, _ := s.InviteLinks(ctx); len(links) != 0 {
		t.Fatalf("a used link is listed: %+v", links)
	}
	if err := s.AddInviteLink(ctx, "withdrawn", admin.ID, "", nil, time.Hour); err != nil {
		t.Fatal(err)
	}
	links, _ = s.InviteLinks(ctx)
	if err := s.DeleteInviteLink(ctx, links[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteInviteLink(ctx, links[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("withdrawing twice: %v", err)
	}
	if _, err := s.Register(ctx, Registration{Name: "carol", PasswordHash: "hash", InviteLink: "withdrawn"}); !errors.Is(err, ErrInviteLinkUsed) {
		t.Fatalf("a withdrawn link: %v", err)
	}
}

func TestAPendingAccountWaitsForApproval(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ada, err := s.Register(ctx, Registration{Name: "ada", PasswordHash: "hash", Pending: true})
	if err != nil || !ada.Pending || !ada.Disabled || ada.CreatedAt.IsZero() {
		t.Fatalf("the pending account: %+v %v", ada, err)
	}
	if err := s.Approve(ctx, ada.ID); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.User(ctx, ada.ID); u.Pending || u.Disabled {
		t.Fatalf("the approved account: %+v", u)
	}
	if err := s.Approve(ctx, ada.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approving twice: %v", err)
	}
	// unblocking a pending account approves it, and blocking it leaves it waiting
	bob, _ := s.Register(ctx, Registration{Name: "bob", PasswordHash: "hash", Pending: true})
	if err := s.SetDisabled(ctx, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.User(ctx, bob.ID); u.Pending || u.Disabled {
		t.Fatalf("the unblocked account: %+v", u)
	}
	carol, _ := s.Register(ctx, Registration{Name: "carol", PasswordHash: "hash", Pending: true})
	if err := s.SetDisabled(ctx, carol.ID, true); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.User(ctx, carol.ID); !u.Pending || !u.Disabled {
		t.Fatalf("the blocked account: %+v", u)
	}
}
