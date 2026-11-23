package store

import (
	"context"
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
	migrations = all[:len(all)-1]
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
