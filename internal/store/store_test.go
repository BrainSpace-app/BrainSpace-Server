package store

import (
	"context"
	"errors"
	"testing"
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

func TestTheSnapshotMigrationFindsTheSnapshots(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	all := migrations
	defer func() { migrations = all }()
	migrations = all[:len(all)-1]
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
