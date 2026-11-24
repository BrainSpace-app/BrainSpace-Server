package store

import (
	"context"
	"errors"
	"slices"
	"strings"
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
	// the schema from before the key version was kept
	cut := slices.IndexFunc(all, func(m string) bool { return strings.Contains(m, "key_version") })
	migrations = all[:cut]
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
	// the schema from before updates could be told snapshots apart
	cut := slices.IndexFunc(all, func(m string) bool { return strings.Contains(m, "ADD COLUMN snapshot") })
	migrations = all[:cut]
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

func TestDeckSizes(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ada, err := s.CreateUser(ctx, "ada", "", "hash")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := s.CreateUser(ctx, "bob", "", "hash")
	if err != nil {
		t.Fatal(err)
	}
	deck, err := s.EnsureDoc(ctx, ada.ID, "d-11111111-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUpdate(ctx, deck, make([]byte, 100), 0); err != nil {
		t.Fatal(err)
	}
	progress, err := s.EnsureDoc(ctx, ada.ID, "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUpdate(ctx, progress, make([]byte, 300), 0); err != nil {
		t.Fatal(err)
	}
	// a deck of ada's shared with bob counts for ada only
	if _, err := s.exec(ctx, s.db, `INSERT INTO doc_members (doc_pk, user_id, doc_id, role) VALUES (?, ?, ?, 'read')`, deck.PK, bob.ID, deck.ID); err != nil {
		t.Fatal(err)
	}
	own, err := s.EnsureDoc(ctx, bob.ID, "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUpdate(ctx, own, make([]byte, 9999), 0); err != nil {
		t.Fatal(err)
	}
	sizes, err := s.DeckSizes(ctx, ada.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sizes) != 2 || sizes[0].ID != "user" || sizes[0].Bytes != 300 || sizes[1].ID != deck.ID || sizes[1].Bytes != 100 {
		t.Fatalf("ada's deck sizes: %+v", sizes)
	}
	sizes, err = s.DeckSizes(ctx, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sizes) != 1 || sizes[0].ID != "user" || sizes[0].Bytes != 9999 {
		t.Fatalf("bob's deck sizes: %+v", sizes)
	}
}

func TestTheAuditLogListsNewestFirstAndPrunes(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	for i, event := range []string{"old", "first", "second", "third"} {
		at := now.Add(time.Duration(i) * time.Second)
		if event == "old" {
			at = now.Add(-48 * time.Hour)
		}
		if err := s.AddAudit(ctx, AuditEntry{At: at, Level: "INFO", Event: event, Details: []AuditDetail{{"user", "ada"}, {"n", event}}}); err != nil {
			t.Fatal(err)
		}
	}
	since := now.Add(-24 * time.Hour)
	page, err := s.Audit(ctx, since, 0, 2)
	if err != nil || len(page) != 2 || page[0].Event != "third" || page[1].Event != "second" {
		t.Fatalf("the newest two: %+v %v", page, err)
	}
	if d := page[0].Details; len(d) != 2 || d[0] != (AuditDetail{"user", "ada"}) || d[1] != (AuditDetail{"n", "third"}) {
		t.Fatalf("the details in their order: %+v", d)
	}
	older, err := s.Audit(ctx, since, page[1].ID, 10)
	if err != nil || len(older) != 1 || older[0].Event != "first" {
		t.Fatalf("older than the second, without the expired one: %+v %v", older, err)
	}
	if n, err := s.PruneAudit(ctx, since); err != nil || n != 1 {
		t.Fatalf("pruned %d %v, want the old one", n, err)
	}
	all, err := s.Audit(ctx, time.Time{}, 0, 10)
	if err != nil || len(all) != 3 {
		t.Fatalf("after pruning: %+v %v", all, err)
	}
}
