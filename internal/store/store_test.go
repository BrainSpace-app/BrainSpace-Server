package store

import (
	"context"
	"testing"
)

func TestTheUniqueAddressMigrationKeepsOneAccountPerAddress(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	// back to the schema before addresses were unique, with accounts that share one
	for _, statement := range []string{
		`DROP INDEX users_email`,
		`DELETE FROM schema_version WHERE version > 1`,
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
