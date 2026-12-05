// Package store keeps the server's data: accounts, tokens, who may use which document, and the documents' updates.
// The content itself is encrypted by the apps; to the server it is bytes.
//
// The same code runs on SQLite (built in, the default) and Postgres. The SQL is written for both: `?` placeholders
// are rewritten for Postgres, and the migrations name the few types that differ.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a row does not exist, or is not the caller's to see.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when something exists already.
var ErrConflict = errors.New("exists already")

// ErrEmailTaken is returned when another account has the email address.
var ErrEmailTaken = fmt.Errorf("%w: another account has this email address", ErrConflict)

// uniqueViolation names the constraint or index a statement broke, or is empty when it broke none.
func uniqueViolation(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		if pg.Code == "23505" {
			return pg.ConstraintName
		}
		return ""
	}
	if _, target, ok := strings.Cut(err.Error(), "UNIQUE constraint failed: "); ok {
		return target
	}
	return ""
}

// userConflict turns a broken uniqueness of a user's name or address into ErrConflict or ErrEmailTaken.
func userConflict(err error) error {
	if err == nil {
		return nil
	}
	switch target := uniqueViolation(err); {
	case strings.Contains(target, "email"):
		return ErrEmailTaken
	case target != "":
		return ErrConflict
	}
	return err
}

// Store is the database.
type Store struct {
	db       *sql.DB
	postgres bool
}

// Open opens the database: SQLite in dataDir when url is empty, else Postgres at url. It runs the migrations.
func Open(ctx context.Context, url, dataDir string) (*Store, error) {
	s := &Store{postgres: url != ""}
	var err error
	if s.postgres {
		s.db, err = sql.Open("pgx", url)
	} else {
		file := filepath.Join(dataDir, "brainspace-sync.db")
		s.db, err = sql.Open("sqlite", "file:"+file+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate")
		// SQLite has one writer; one connection keeps writers from failing on each other
		s.db.SetMaxOpenConns(1)
	}
	if err != nil {
		return nil, err
	}
	// Postgres may still be starting
	for wait := 0; ; wait++ {
		if err = s.db.PingContext(ctx); err == nil || wait >= 30 || !s.postgres {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the database cannot be reached: %w", err)
	}
	return s, s.migrate(ctx)
}

// Exec runs a statement; for the tests and one-off maintenance.
func (s *Store) Exec(ctx context.Context, query string, args ...any) (int64, error) {
	return s.exec(ctx, s.db, query, args...)
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// q rewrites `?` placeholders to $1, $2, … for Postgres.
func (s *Store) q(query string) string {
	if !s.postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

type queryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Store) exec(ctx context.Context, db queryer, query string, args ...any) (int64, error) {
	res, err := db.ExecContext(ctx, s.q(query), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) row(ctx context.Context, db queryer, query string, args ...any) *sql.Row {
	return db.QueryRowContext(ctx, s.q(query), args...)
}

func (s *Store) tx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// Each migration runs once, in order. {{id}} is an automatic integer key, {{blob}} a byte column. The statements
// are split at semicolons, so comments must not contain one.
var migrations = []string{`
CREATE TABLE users (
  id            {{id}},
  name          TEXT NOT NULL UNIQUE,   -- lower case
  email         TEXT NOT NULL DEFAULT '', -- lower case, with a password it also signs in and resets the password
  email_verified INTEGER NOT NULL DEFAULT 0,
  password_hash TEXT NOT NULL DEFAULT '', -- empty: signs in through OIDC only
  disabled      INTEGER NOT NULL DEFAULT 0,
  created_at    BIGINT NOT NULL,
  -- the user's own key material, encrypted by the app: the wrapped vault key and key pair (JSON)
  keys          TEXT NOT NULL DEFAULT '',
  public_key    TEXT NOT NULL DEFAULT ''  -- for others to share documents with this user
);
CREATE TABLE identities (
  issuer  TEXT NOT NULL,
  subject TEXT NOT NULL,
  user_id BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  PRIMARY KEY (issuer, subject)
);
-- a sign-in in progress: what the app asked for, kept while the user is at the sign-in page or the provider
CREATE TABLE auth_requests (
  id           TEXT PRIMARY KEY,
  redirect_uri TEXT NOT NULL,
  challenge    TEXT NOT NULL,
  state        TEXT NOT NULL,
  provider     TEXT NOT NULL DEFAULT '',
  nonce        TEXT NOT NULL DEFAULT '',
  -- set when the user has signed in: the code the app exchanges for tokens
  code_hash    TEXT NOT NULL DEFAULT '',
  user_id      BIGINT REFERENCES users (id) ON DELETE CASCADE,
  expires_at   BIGINT NOT NULL
);
CREATE INDEX auth_requests_code ON auth_requests (code_hash);
-- links sent by mail: to confirm an address, to set a new password
CREATE TABLE mail_tokens (
  hash       TEXT PRIMARY KEY,
  user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  kind       TEXT NOT NULL,   -- verify, reset
  expires_at BIGINT NOT NULL
);
CREATE TABLE tokens (
  hash       TEXT PRIMARY KEY,
  user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  kind       TEXT NOT NULL,   -- access, refresh
  session    TEXT NOT NULL,   -- the tokens of one sign-in share it, signing out removes them all
  expires_at BIGINT NOT NULL
);
CREATE INDEX tokens_session ON tokens (session);
CREATE TABLE docs (
  pk         {{id}},
  id         TEXT NOT NULL,   -- as the apps name it, the same id may exist once per owner
  owner_id   BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  last_seq   BIGINT NOT NULL DEFAULT 0,
  bytes      BIGINT NOT NULL DEFAULT 0, -- of its updates and images, for the owner's quota
  created_at BIGINT NOT NULL,
  UNIQUE (owner_id, id)
);
CREATE TABLE doc_members (
  doc_pk  BIGINT NOT NULL REFERENCES docs (pk) ON DELETE CASCADE,
  user_id BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  doc_id  TEXT NOT NULL,      -- the document's id again: a user has at most one document of an id
  role    TEXT NOT NULL,      -- owner, write, read
  PRIMARY KEY (doc_pk, user_id),
  UNIQUE (user_id, doc_id)
);
CREATE TABLE doc_updates (
  doc_pk     BIGINT NOT NULL REFERENCES docs (pk) ON DELETE CASCADE,
  seq        BIGINT NOT NULL,
  data       {{blob}} NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (doc_pk, seq)
);
-- a document's keys, each wrapped for one member
CREATE TABLE doc_keys (
  doc_pk     BIGINT NOT NULL REFERENCES docs (pk) ON DELETE CASCADE,
  user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  key_id     TEXT NOT NULL,
  wrapped    {{blob}} NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (doc_pk, user_id, key_id)
);
CREATE TABLE media (
  doc_pk BIGINT NOT NULL REFERENCES docs (pk) ON DELETE CASCADE,
  id     TEXT NOT NULL,
  bytes  BIGINT NOT NULL,
  PRIMARY KEY (doc_pk, id)
);
`, `
-- an address belongs to one account: of two with the same, the one with a password keeps it, else the older
UPDATE users SET email = lower(trim(email));
UPDATE users SET email = '' WHERE email <> '' AND EXISTS (
  SELECT 1 FROM users o WHERE o.email = users.email AND o.id <> users.id
    AND ((o.password_hash <> '' AND users.password_hash = '') OR ((o.password_hash <> '') = (users.password_hash <> '') AND o.id < users.id))
);
CREATE UNIQUE INDEX users_email ON users (lower(email)) WHERE email <> '';
`, `
-- a used refresh token is kept until it expires, so its reuse can end the session
ALTER TABLE tokens ADD COLUMN used_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tokens ADD COLUMN regranted INTEGER NOT NULL DEFAULT 0;
-- the hash of the refresh token whose use issued this one
ALTER TABLE tokens ADD COLUMN parent TEXT NOT NULL DEFAULT '';
-- when the sign-in ends however often it is renewed, 0 for one from before this was kept
ALTER TABLE tokens ADD COLUMN session_ends BIGINT NOT NULL DEFAULT 0;
CREATE INDEX tokens_parent ON tokens (parent);
`, `
-- the PKCE verifier of the request to the OIDC provider
ALTER TABLE auth_requests ADD COLUMN provider_verifier TEXT NOT NULL DEFAULT '';
`, `
-- the client a sign-in is for, and the one its tokens were issued to
ALTER TABLE auth_requests ADD COLUMN client_id TEXT NOT NULL DEFAULT 'brainspace';
ALTER TABLE tokens ADD COLUMN client_id TEXT NOT NULL DEFAULT 'brainspace';
`, `
-- a sign-in to the account page in the browser instead of for an app
ALTER TABLE auth_requests ADD COLUMN for_account INTEGER NOT NULL DEFAULT 0;
-- for a browser session through a provider: which one and its identity token, to sign out there too
ALTER TABLE tokens ADD COLUMN provider TEXT NOT NULL DEFAULT '';
ALTER TABLE tokens ADD COLUMN id_token TEXT NOT NULL DEFAULT '';
-- the new address a link confirms
ALTER TABLE mail_tokens ADD COLUMN email TEXT NOT NULL DEFAULT '';
`, `
-- the account the app asked to sign in, to fill in and to pass to the provider
ALTER TABLE auth_requests ADD COLUMN login_hint TEXT NOT NULL DEFAULT '';
`, `
-- a request of a signed-in app, done in a browser window instead of signing in: link a provider's identity to the
-- account, or set its first password
ALTER TABLE auth_requests ADD COLUMN link_user_id BIGINT NOT NULL DEFAULT 0;
ALTER TABLE auth_requests ADD COLUMN link_purpose TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_requests ADD COLUMN link_provider TEXT NOT NULL DEFAULT '';
-- set once the person in the window has shown to be the account's owner
ALTER TABLE auth_requests ADD COLUMN link_proven INTEGER NOT NULL DEFAULT 0;
`, `
-- user or admin
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user';
-- what the account's documents may hold, NULL for the server's QUOTA_MB and 0 for no limit
ALTER TABLE users ADD COLUMN quota_bytes BIGINT;
`, `
--- what is known of a sign-in (tokens.session): the device's name and when it began and was last used. A sign-in
--- from before this table has no row and shows without them.
CREATE TABLE sessions (
  id           TEXT PRIMARY KEY,
  user_id      BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  name         TEXT NOT NULL DEFAULT '',
  created_at   BIGINT NOT NULL,
  last_used_at BIGINT NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);
`, `
--- a deck shared with someone who has not accepted yet, whose copies of its keys wait in doc_keys
CREATE TABLE doc_invitations (
  doc_pk     BIGINT NOT NULL REFERENCES docs (pk) ON DELETE CASCADE,
  user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  role       TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (doc_pk, user_id)
);
CREATE INDEX doc_invitations_user ON doc_invitations (user_id);
--- user_id does not want to hear from the account blocked_id, or, for a name without an account, from whoever takes
--- the name later. The name is kept either way, so the list of blocks looks the same for both.
CREATE TABLE user_blocks (
  user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  blocked_id BIGINT REFERENCES users (id) ON DELETE SET NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, name)
);
CREATE INDEX user_blocks_blocked ON user_blocks (blocked_id);
--- counts up whenever the public key changes, so apps notice a new one
ALTER TABLE users ADD COLUMN key_version BIGINT NOT NULL DEFAULT 0;
UPDATE users SET key_version = 1 WHERE public_key <> '';
`, `
-- a snapshot stands for every update up to its number, so it is not deleted as one update
ALTER TABLE doc_updates ADD COLUMN snapshot INTEGER NOT NULL DEFAULT 0;
-- before updates could be deleted one by one, a first update after a gap could only be a snapshot
UPDATE doc_updates SET snapshot = 1 WHERE seq > 1 AND seq = (SELECT MIN(u.seq) FROM doc_updates u WHERE u.doc_pk = doc_updates.doc_pk);
`, `
-- the session id the provider gave a sign-in through it, so its back-channel logout can end that sign-in
ALTER TABLE auth_requests ADD COLUMN sid TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN sid TEXT NOT NULL DEFAULT '';
CREATE INDEX sessions_sid ON sessions (sid) WHERE sid <> '';
`, `
-- the image folder of a document deleted with its owner's account, kept until the folder is gone from the disk
CREATE TABLE media_cleanup (
  doc_pk     BIGINT PRIMARY KEY,
  owner      TEXT NOT NULL,
  deleted_at BIGINT NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT ''
);
`, `
--- the audit log: sign-ins, changes to accounts and sharing, kept for AUDIT_DAYS. details is a JSON list of
--- key and value pairs, in the order they were logged.
CREATE TABLE audit (
  id      {{id}},
  at      BIGINT NOT NULL,
  level   TEXT NOT NULL,
  event   TEXT NOT NULL,
  details TEXT NOT NULL
);
CREATE INDEX audit_at ON audit (at);
`, `
-- a link an administrator made on /admin that creates one account until it expires, with the quota it gives
-- (NULL for the server's). Using it deletes it.
CREATE TABLE invite_links (
  id          {{id}},
  hash        TEXT NOT NULL UNIQUE,
  note        TEXT NOT NULL DEFAULT '',
  created_by  BIGINT REFERENCES users (id) ON DELETE SET NULL,
  quota_bytes BIGINT,
  created_at  BIGINT NOT NULL,
  expires_at  BIGINT NOT NULL
);
-- an account made while registration needs approval and not approved yet. It is disabled too, so whatever checks
-- that keeps it out.
ALTER TABLE users ADD COLUMN pending INTEGER NOT NULL DEFAULT 0;
-- an account made with an invite link, which used the link up: it is kept while its address is unconfirmed
ALTER TABLE users ADD COLUMN invited INTEGER NOT NULL DEFAULT 0;
`, `
-- a name the account shows besides its user name, empty for none
ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
-- when an account its owner deleted is deleted for good, 0 while it is not to be deleted. Until then it cannot
-- sign in to the apps, and its owner can keep it on the account page.
ALTER TABLE users ADD COLUMN delete_at BIGINT NOT NULL DEFAULT 0;
-- when the account last signed in on a device or the account page, 0 for not since this was noted
ALTER TABLE users ADD COLUMN last_sign_in_at BIGINT NOT NULL DEFAULT 0;
UPDATE users SET last_sign_in_at = COALESCE((SELECT MAX(s.created_at) FROM sessions s WHERE s.user_id = users.id), 0);
`, `
-- the deck's name, wrapped by the inviting app for the invited user's public key: handed out with the invitation,
-- unreadable for the server
ALTER TABLE doc_invitations ADD COLUMN deck_name {{blob}};
`}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)`); err != nil {
		return err
	}
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&version); err != nil {
		return err
	}
	id, blob := "INTEGER PRIMARY KEY AUTOINCREMENT", "BLOB"
	if s.postgres {
		id, blob = "BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY", "BYTEA"
	}
	for i := version; i < len(migrations); i++ {
		script := strings.NewReplacer("{{id}}", id, "{{blob}}", blob).Replace(migrations[i])
		err := s.tx(ctx, func(tx *sql.Tx) error {
			// one statement at a time: not every driver takes several in one call
			for _, statement := range strings.Split(script, ";") {
				if strings.TrimSpace(statement) == "" {
					continue
				}
				if _, err := tx.ExecContext(ctx, statement); err != nil {
					return err
				}
			}
			_, err := s.exec(ctx, tx, `INSERT INTO schema_version (version) VALUES (?)`, i+1)
			return err
		})
		if err != nil {
			return fmt.Errorf("database migration %d: %w", i+1, err)
		}
	}
	return nil
}

func now() int64 { return time.Now().UnixMilli() }

// --- users ---

// User is an account.
type User struct {
	ID           int64
	Name         string
	Email        string
	PasswordHash string
	Disabled     bool
	// EmailVerified tells that the user has opened the link sent to the address, or an administrator set it.
	EmailVerified bool
	Keys          string
	PublicKey     string
	KeyVersion    int64
	Role          string
	// Quota is what the account's documents may hold in bytes, 0 for no limit; nil for the server's default.
	Quota *int64
	// Pending tells that the account waits for an administrator's approval; it is Disabled until then.
	Pending bool
	// DisplayName is an optional name besides the user name, which others share with.
	DisplayName string
	// DeleteAt is when the account is deleted for good, zero while it is not to be deleted.
	DeleteAt time.Time
	// LastSignIn is when the account last signed in, zero when that is not known.
	LastSignIn time.Time
	CreatedAt  time.Time
}

// Deleting tells that the account is to be deleted: it cannot sign in to the apps until its owner keeps it.
func (u *User) Deleting() bool { return !u.DeleteAt.IsZero() }

const (
	RoleUser  = "user"
	RoleAdmin = "admin"
)

const userColumns = `id, name, email, password_hash, disabled, email_verified, keys, public_key, key_version, role, quota_bytes, pending, display_name, delete_at, last_sign_in_at, created_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var disabled, verified, pending int
	var quota sql.NullInt64
	var created, deleteAt, signedIn int64
	if err := row.Scan(&u.ID, &u.Name, &u.Email, &u.PasswordHash, &disabled, &verified, &u.Keys, &u.PublicKey, &u.KeyVersion, &u.Role, &quota, &pending,
		&u.DisplayName, &deleteAt, &signedIn, &created); err != nil {
		return nil, notFound(err)
	}
	if deleteAt != 0 {
		u.DeleteAt = time.UnixMilli(deleteAt)
	}
	if signedIn != 0 {
		u.LastSignIn = time.UnixMilli(signedIn)
	}
	u.Disabled = disabled != 0
	u.EmailVerified = verified != 0
	u.Pending = pending != 0
	u.CreatedAt = time.UnixMilli(created)
	if quota.Valid {
		u.Quota = &quota.Int64
	}
	return &u, nil
}

// SetRole makes the account an administrator or a user.
func (s *Store) SetRole(ctx context.Context, id int64, role string) error {
	_, err := s.exec(ctx, s.db, `UPDATE users SET role = ? WHERE id = ?`, role, id)
	return err
}

// SetQuota sets what the account's documents may hold in bytes (0 for no limit), or nil for the server's default.
func (s *Store) SetQuota(ctx context.Context, id int64, quota *int64) error {
	var value any
	if quota != nil {
		value = *quota
	}
	_, err := s.exec(ctx, s.db, `UPDATE users SET quota_bytes = ? WHERE id = ?`, value, id)
	return err
}

// CleanName is a user name as it is stored and compared.
func CleanName(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// CreateUser adds an account; passwordHash is empty for one that signs in through OIDC only. It fails with
// ErrConflict when the name is taken and with ErrEmailTaken when another account has the address.
func (s *Store) CreateUser(ctx context.Context, name, email, passwordHash string) (*User, error) {
	var id int64
	err := s.row(ctx, s.db, `INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?) RETURNING id`, CleanName(name), CleanName(email), passwordHash, now()).Scan(&id)
	if err != nil {
		return nil, userConflict(err)
	}
	return s.User(ctx, id)
}

// CreateConfirmedUser adds an account whose address needs no confirming. The address is taken from an account that
// has it unconfirmed.
func (s *Store) CreateConfirmedUser(ctx context.Context, name, email, passwordHash string) (*User, error) {
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.releaseEmail(ctx, tx, email); err != nil {
			return err
		}
		return s.row(ctx, tx, `INSERT INTO users (name, email, email_verified, password_hash, created_at) VALUES (?, ?, 1, ?, ?) RETURNING id`,
			CleanName(name), CleanName(email), passwordHash, now()).Scan(&id)
	})
	if err != nil {
		return nil, userConflict(err)
	}
	return s.User(ctx, id)
}

// ErrInviteLinkUsed is returned for an invite link that was used, deleted or has expired.
var ErrInviteLinkUsed = errors.New("the invite link was used or has expired")

// Registration is an account someone makes themselves on the sign-in pages.
type Registration struct {
	Name, Email, PasswordHash string
	// ReplaceUnconfirmed deletes the unused account that has the address unconfirmed, only if the new one can be
	// made: whoever opens the link sent to the address confirms theirs.
	ReplaceUnconfirmed bool
	// Pending makes an account that waits for an administrator's approval.
	Pending bool
	// InviteLink is the hash of the invite link the account is made with: the link is used up, and its quota becomes
	// the account's.
	InviteLink string
}

// Register adds an account made through a form, all of it or nothing: ErrConflict when the name is taken,
// ErrEmailTaken when another account has the address, ErrInviteLinkUsed when the invite link no longer works.
func (s *Store) Register(ctx context.Context, r Registration) (*User, error) {
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var quota sql.NullInt64
		if r.InviteLink != "" {
			err := s.row(ctx, tx, `DELETE FROM invite_links WHERE hash = ? AND expires_at >= ? RETURNING quota_bytes`, r.InviteLink, now()).Scan(&quota)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInviteLinkUsed
			}
			if err != nil {
				return err
			}
		}
		if r.ReplaceUnconfirmed {
			if _, err := s.exec(ctx, tx, `DELETE FROM users WHERE lower(email) = ? AND `+unused, CleanName(r.Email)); err != nil {
				return err
			}
		}
		pending, invited := 0, 0
		if r.Pending {
			pending = 1
		}
		if r.InviteLink != "" {
			invited = 1
		}
		return s.row(ctx, tx, `INSERT INTO users (name, email, password_hash, quota_bytes, pending, disabled, invited, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
			CleanName(r.Name), CleanName(r.Email), r.PasswordHash, quota, pending, pending, invited, now()).Scan(&id)
	})
	if err != nil {
		return nil, userConflict(err)
	}
	return s.User(ctx, id)
}

// DeletePending deletes an account that waits for approval; ErrNotFound when it waits for none. Such an account
// never signed in, so it holds nothing.
func (s *Store) DeletePending(ctx context.Context, id int64) error {
	n, err := s.exec(ctx, s.db, `DELETE FROM users WHERE id = ? AND pending = 1`, id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// Approve lets an account that waits for approval sign in; ErrNotFound when it waits for none.
func (s *Store) Approve(ctx context.Context, id int64) error {
	n, err := s.exec(ctx, s.db, `UPDATE users SET pending = 0, disabled = 0 WHERE id = ? AND pending = 1`, id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// User finds an account by id.
func (s *Store) User(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.row(ctx, s.db, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
}

// UserByName finds an account by its name.
func (s *Store) UserByName(ctx context.Context, name string) (*User, error) {
	return scanUser(s.row(ctx, s.db, `SELECT `+userColumns+` FROM users WHERE name = ?`, CleanName(name)))
}

// UserByEmail finds the account with a password that has this email address. Accounts that only sign in through
// a provider are not found: their address comes from the provider and proves nothing here.
func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	if CleanName(email) == "" {
		return nil, ErrNotFound
	}
	return scanUser(s.row(ctx, s.db, `SELECT `+userColumns+` FROM users WHERE lower(email) = ? AND email <> '' AND password_hash <> ''`, CleanName(email)))
}

// UserByLogin finds an account by what was typed into the sign-in form: its email address or its name.
func (s *Store) UserByLogin(ctx context.Context, login string) (*User, error) {
	if strings.Contains(login, "@") {
		if u, err := s.UserByEmail(ctx, login); err == nil {
			return u, nil
		}
	}
	return s.UserByName(ctx, login)
}

// SetEmail sets the account's email address and whether it is confirmed; ErrEmailTaken when another account has it.
// A confirmed address is taken from an account that has it unconfirmed.
func (s *Store) SetEmail(ctx context.Context, id int64, email string, verified bool) error {
	v := 0
	if verified {
		v = 1
	}
	return userConflict(s.tx(ctx, func(tx *sql.Tx) error {
		if verified {
			if err := s.releaseEmail(ctx, tx, email); err != nil {
				return err
			}
		}
		_, err := s.exec(ctx, tx, `UPDATE users SET email = ?, email_verified = ? WHERE id = ?`, CleanName(email), v, id)
		return err
	}))
}

// releaseEmail takes the address from an account that has it but never confirmed it.
func (s *Store) releaseEmail(ctx context.Context, db queryer, email string) error {
	if CleanName(email) == "" {
		return nil
	}
	_, err := s.exec(ctx, db, `UPDATE users SET email = '' WHERE lower(email) = ? AND email_verified = 0`, CleanName(email))
	return err
}

// unused is an account made with a password whose address was never confirmed and that holds nothing yet: no keys,
// no documents, no identity, no sign-in. Accounts made while the server had no mail signed in at once, so they stay,
// and so do accounts made with an invite link, which cannot be used again.
const unused = `email <> '' AND email_verified = 0 AND password_hash <> '' AND public_key = '' AND keys = '' AND invited = 0
  AND NOT EXISTS (SELECT 1 FROM doc_members m WHERE m.user_id = users.id)
  AND NOT EXISTS (SELECT 1 FROM identities i WHERE i.user_id = users.id)
  AND NOT EXISTS (SELECT 1 FROM tokens t WHERE t.user_id = users.id)`

// DeleteUnconfirmed deletes the unused accounts made before a time whose confirmation links no longer work, so nobody
// holds a name or an address with an account they never confirmed.
func (s *Store) DeleteUnconfirmed(ctx context.Context, before time.Time) (int64, error) {
	return s.exec(ctx, s.db, `DELETE FROM users WHERE created_at < ? AND `+unused+`
  AND NOT EXISTS (SELECT 1 FROM mail_tokens v WHERE v.user_id = users.id AND v.kind = 'verify' AND v.expires_at >= ?)`,
		before.UnixMilli(), now())
}

// AddMailToken stores a link's token by its hash; it replaces the user's earlier ones of the kind.
func (s *Store) AddMailToken(ctx context.Context, hash string, userID int64, kind string, ttl time.Duration) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM mail_tokens WHERE (user_id = ? AND kind = ?) OR expires_at < ?`, userID, kind, now()); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `INSERT INTO mail_tokens (hash, user_id, kind, expires_at) VALUES (?, ?, ?, ?)`, hash, userID, kind, time.Now().Add(ttl).UnixMilli())
		return err
	})
}

// MailTokenUser returns the account a valid link of the kind belongs to.
func (s *Store) MailTokenUser(ctx context.Context, hash, kind string) (*User, error) {
	var userID int64
	if err := s.row(ctx, s.db, `SELECT user_id FROM mail_tokens WHERE hash = ? AND kind = ? AND expires_at >= ?`, hash, kind, now()).Scan(&userID); err != nil {
		return nil, notFound(err)
	}
	return s.User(ctx, userID)
}

// ConfirmEmail marks the address of the link's account as confirmed; the link works once.
func (s *Store) ConfirmEmail(ctx context.Context, hash string) (*User, error) {
	user, err := s.MailTokenUser(ctx, hash, "verify")
	if err != nil {
		return nil, err
	}
	return user, s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM mail_tokens WHERE hash = ?`, hash); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `UPDATE users SET email_verified = 1 WHERE id = ?`, user.ID)
		return err
	})
}

// ResetPassword sets the password of the link's account and signs it out everywhere; the link works once. Who
// got the link has the address, so it counts as confirmed.
func (s *Store) ResetPassword(ctx context.Context, hash, passwordHash string) (*User, error) {
	user, err := s.MailTokenUser(ctx, hash, "reset")
	if err != nil {
		return nil, err
	}
	return user, s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM mail_tokens WHERE user_id = ?`, user.ID); err != nil {
			return err
		}
		if err := s.signOut(ctx, tx, user.ID); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `UPDATE users SET password_hash = ?, email_verified = 1 WHERE id = ?`, passwordHash, user.ID)
		return err
	})
}

// SetName gives the account another user name; ErrConflict when another account has it.
func (s *Store) SetName(ctx context.Context, id int64, name string) error {
	_, err := s.exec(ctx, s.db, `UPDATE users SET name = ? WHERE id = ?`, CleanName(name), id)
	return userConflict(err)
}

// AddEmailChange stores the token of a link that gives the account a new address, replacing earlier ones.
func (s *Store) AddEmailChange(ctx context.Context, hash string, userID int64, email string, ttl time.Duration) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM mail_tokens WHERE (user_id = ? AND kind = 'email') OR expires_at < ?`, userID, now()); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `INSERT INTO mail_tokens (hash, user_id, kind, email, expires_at) VALUES (?, ?, 'email', ?, ?)`, hash, userID, CleanName(email), time.Now().Add(ttl).UnixMilli())
		return err
	})
}

// ConfirmEmailChange gives the link's account the address the link was sent to, confirmed; the link works once,
// and nothing changes when it fails. It returns the account as it was before and the new address; ErrEmailTaken
// when another account has the address meanwhile.
func (s *Store) ConfirmEmailChange(ctx context.Context, hash string) (*User, string, error) {
	var before *User
	var email string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var userID int64
		if err := s.row(ctx, tx, `SELECT user_id, email FROM mail_tokens WHERE hash = ? AND kind = 'email' AND expires_at >= ?`, hash, now()).Scan(&userID, &email); err != nil {
			return notFound(err)
		}
		u, err := scanUser(s.row(ctx, tx, `SELECT `+userColumns+` FROM users WHERE id = ?`, userID))
		if err != nil {
			return err
		}
		if u.Disabled {
			return ErrNotFound
		}
		before = u
		if n, err := s.exec(ctx, tx, `DELETE FROM mail_tokens WHERE hash = ?`, hash); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		// links mailed to the old address must not work for the account any more
		if _, err := s.exec(ctx, tx, `DELETE FROM mail_tokens WHERE user_id = ? AND kind IN ('reset', 'verify')`, userID); err != nil {
			return err
		}
		_, err = s.exec(ctx, tx, `UPDATE users SET email = ?, email_verified = 1 WHERE id = ?`, email, userID)
		return userConflict(err)
	})
	return before, email, err
}

// CancelEmailChange drops the account's links to a new address.
func (s *Store) CancelEmailChange(ctx context.Context, userID int64) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM mail_tokens WHERE user_id = ? AND kind = 'email'`, userID)
	return err
}

// ChangePassword sets the account's password and ends all its sign-ins but keep, codes not yet exchanged, and the
// links sent by mail.
func (s *Store) ChangePassword(ctx context.Context, userID int64, hash, keep string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.lockUser(ctx, tx, userID); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, userID); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM mail_tokens WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM auth_requests WHERE user_id = ?`, userID); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `DELETE FROM tokens WHERE user_id = ? AND session <> ?`, userID, keep)
		return err
	})
}

// Users lists all accounts.
func (s *Store) Users(ctx context.Context) ([]*User, error) {
	return s.users(ctx, `SELECT `+userColumns+` FROM users ORDER BY name`)
}

func (s *Store) users(ctx context.Context, query string, args ...any) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetDisplayName sets the name the account shows besides its user name; empty removes it.
func (s *Store) SetDisplayName(ctx context.Context, id int64, name string) error {
	_, err := s.exec(ctx, s.db, `UPDATE users SET display_name = ? WHERE id = ?`, name, id)
	return err
}

// MarkForDeletion signs the account out everywhere and notes that it is deleted at the given time; until then it
// cannot sign in to the apps.
func (s *Store) MarkForDeletion(ctx context.Context, id int64, at time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.signOut(ctx, tx, id); err != nil {
			return err
		}
		n, err := s.exec(ctx, tx, `UPDATE users SET delete_at = ? WHERE id = ?`, at.UnixMilli(), id)
		if err == nil && n == 0 {
			return ErrNotFound
		}
		return err
	})
}

// KeepAccount takes back the deletion of an account marked for it; ErrNotFound when it is not marked.
func (s *Store) KeepAccount(ctx context.Context, id int64) error {
	n, err := s.exec(ctx, s.db, `UPDATE users SET delete_at = 0 WHERE id = ? AND delete_at <> 0`, id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// DueForDeletion lists the accounts marked for deletion at or before the given time.
func (s *Store) DueForDeletion(ctx context.Context, at time.Time) ([]*User, error) {
	return s.users(ctx, `SELECT `+userColumns+` FROM users WHERE delete_at <> 0 AND delete_at <= ? ORDER BY id`, at.UnixMilli())
}

// SetPassword sets the account's password hash; reset links sent before stop working, so they cannot set it back.
func (s *Store) SetPassword(ctx context.Context, id int64, hash string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM mail_tokens WHERE user_id = ? AND kind = 'reset'`, id); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, id)
		return err
	})
}

// SetDisabled blocks or unblocks an account; blocking also signs it out everywhere. Unblocking an account that waits
// for approval approves it.
func (s *Store) SetDisabled(ctx context.Context, id int64, disabled bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		v := 0
		if disabled {
			v = 1
			if err := s.signOut(ctx, tx, id); err != nil {
				return err
			}
		}
		_, err := s.exec(ctx, tx, `UPDATE users SET disabled = ?, pending = pending * ? WHERE id = ?`, v, v, id)
		return err
	})
}

// DeletedDoc is a document that went with its owner's account: PK locates its images on disk, Members and Invited
// are the other accounts that had it or an invitation to it, whose apps are told it is gone.
type DeletedDoc struct {
	PK               int64
	ID               string
	Members, Invited []int64
}

// DeleteUser deletes an account with its documents, for every member of them, and returns the documents, whose
// images the caller removes.
func (s *Store) DeleteUser(ctx context.Context, id int64) ([]DeletedDoc, error) {
	return s.deleteUser(ctx, id, "", nil)
}

// DeleteDueUser deletes an account as DeleteUser does, but only while it is marked for deletion at or before the
// given time; ErrNotFound when it is not, e.g. because its owner kept it meanwhile.
func (s *Store) DeleteDueUser(ctx context.Context, id int64, at time.Time) ([]DeletedDoc, error) {
	return s.deleteUser(ctx, id, ` AND delete_at <> 0 AND delete_at <= ?`, []any{at.UnixMilli()})
}

func (s *Store) deleteUser(ctx context.Context, id int64, condition string, args []any) ([]DeletedDoc, error) {
	var docs []DeletedDoc
	err := s.tx(ctx, func(tx *sql.Tx) error {
		query := `SELECT pk, id FROM docs WHERE owner_id = ? ORDER BY pk`
		if s.postgres {
			// a share or transfer that starts now waits for the delete, so the members it tells are all of them
			query += ` FOR UPDATE`
		}
		rows, err := tx.QueryContext(ctx, s.q(query), id)
		if err != nil {
			return err
		}
		index := map[int64]int{}
		for rows.Next() {
			var d DeletedDoc
			if err := rows.Scan(&d.PK, &d.ID); err != nil {
				rows.Close()
				return err
			}
			index[d.PK] = len(docs)
			docs = append(docs, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		add := func(query string, to func(d *DeletedDoc, user int64)) error {
			rows, err := tx.QueryContext(ctx, s.q(query), id, id)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var pk, user int64
				if err := rows.Scan(&pk, &user); err != nil {
					return err
				}
				to(&docs[index[pk]], user)
			}
			return rows.Err()
		}
		if err := add(`SELECT m.doc_pk, m.user_id FROM doc_members m JOIN docs d ON d.pk = m.doc_pk WHERE d.owner_id = ? AND m.user_id <> ?`,
			func(d *DeletedDoc, user int64) { d.Members = append(d.Members, user) }); err != nil {
			return err
		}
		if err := add(`SELECT i.doc_pk, i.user_id FROM doc_invitations i JOIN docs d ON d.pk = i.doc_pk WHERE d.owner_id = ? AND i.user_id <> ?`,
			func(d *DeletedDoc, user int64) { d.Invited = append(d.Invited, user) }); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO media_cleanup (doc_pk, owner, deleted_at)
			SELECT d.pk, u.name, ? FROM docs d JOIN users u ON u.id = d.owner_id WHERE d.owner_id = ?`, now(), id); err != nil {
			return err
		}
		n, err := s.exec(ctx, tx, `DELETE FROM users WHERE id = ?`+condition, append([]any{id}, args...)...)
		if err == nil && n == 0 {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return docs, nil
}

// MediaCleanup is the image folder of a deleted document that is not removed from the disk yet.
type MediaCleanup struct {
	DocPK     int64
	Owner     string
	DeletedAt time.Time
	Attempts  int
	LastError string
}

// MediaCleanups lists the image folders of deleted documents that are still to be removed, the oldest first.
func (s *Store) MediaCleanups(ctx context.Context) ([]MediaCleanup, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT doc_pk, owner, deleted_at, attempts, last_error FROM media_cleanup ORDER BY deleted_at, doc_pk`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MediaCleanup
	for rows.Next() {
		var c MediaCleanup
		var at int64
		if err := rows.Scan(&c.DocPK, &c.Owner, &at, &c.Attempts, &c.LastError); err != nil {
			return nil, err
		}
		c.DeletedAt = time.UnixMilli(at)
		out = append(out, c)
	}
	return out, rows.Err()
}

// MediaCleaned notes that the document's image folder is gone from the disk.
func (s *Store) MediaCleaned(ctx context.Context, docPK int64) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM media_cleanup WHERE doc_pk = ?`, docPK)
	return err
}

// MediaCleanupFailed notes why the document's image folder could not be removed this time.
func (s *Store) MediaCleanupFailed(ctx context.Context, docPK int64, problem string) error {
	_, err := s.exec(ctx, s.db, `UPDATE media_cleanup SET attempts = attempts + 1, last_error = ? WHERE doc_pk = ?`, problem, docPK)
	return err
}

// ErrKeysChanged is returned when the user's keys are no longer the ones the caller replaces.
var ErrKeysChanged = fmt.Errorf("%w: the keys were changed meanwhile", ErrConflict)

// SetKeys stores the user's encrypted key material and the public key others share with, in place of the keys the
// caller last saw ("" for none). ErrKeysChanged when the stored keys are others by now, ErrNotFound when the user is
// gone.
func (s *Store) SetKeys(ctx context.Context, id int64, seen, keys, publicKey string) error {
	n, err := s.exec(ctx, s.db, `UPDATE users SET keys = ?, key_version = key_version + CASE WHEN public_key = ? THEN 0 ELSE 1 END, public_key = ? WHERE id = ? AND keys = ?`, keys, publicKey, publicKey, id, seen)
	if err != nil || n > 0 {
		return err
	}
	var exists int
	if err := s.row(ctx, s.db, `SELECT 1 FROM users WHERE id = ?`, id).Scan(&exists); err != nil {
		return notFound(err)
	}
	return ErrKeysChanged
}

// Identity is a provider's account that signs in to an account here.
type Identity struct {
	Issuer, Subject string
}

// Identities lists the identities that sign in to the account.
func (s *Store) Identities(ctx context.Context, userID int64) ([]Identity, error) {
	return identities(ctx, s, s.db, userID)
}

func identities(ctx context.Context, s *Store, db queryer, userID int64) ([]Identity, error) {
	rows, err := db.QueryContext(ctx, s.q(`SELECT issuer, subject FROM identities WHERE user_id = ? ORDER BY issuer, subject`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Identity{}
	for rows.Next() {
		var i Identity
		if err := rows.Scan(&i.Issuer, &i.Subject); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// AllIdentities lists the identities of every account, by account.
func (s *Store) AllIdentities(ctx context.Context) (map[int64][]Identity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, issuer, subject FROM identities ORDER BY user_id, issuer, subject`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]Identity{}
	for rows.Next() {
		var id int64
		var i Identity
		if err := rows.Scan(&id, &i.Issuer, &i.Subject); err != nil {
			return nil, err
		}
		out[id] = append(out[id], i)
	}
	return out, rows.Err()
}

// LinkIdentity lets the identity sign in to the account. ErrConflict when it signs in to another account already;
// linking it again to the same account changes nothing.
func (s *Store) LinkIdentity(ctx context.Context, userID int64, issuer, subject string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var owner int64
		err := s.row(ctx, tx, `SELECT user_id FROM identities WHERE issuer = ? AND subject = ?`, issuer, subject).Scan(&owner)
		switch {
		case err == nil && owner == userID:
			return nil
		case err == nil:
			return ErrConflict
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		_, err = s.exec(ctx, tx, `INSERT INTO identities (issuer, subject, user_id) VALUES (?, ?, ?)`, issuer, subject, userID)
		if err != nil && uniqueViolation(err) != "" {
			return ErrConflict
		}
		return err
	})
}

// ErrLastSignIn is returned when a change would leave an account with no way to sign in.
var ErrLastSignIn = errors.New("the account would have no way to sign in")

// UnlinkIdentity stops the identity from signing in to the account. canSignIn tells, from the identities left and
// whether the account has a password, whether it can still sign in; when not, nothing changes and the answer is
// ErrLastSignIn. The account's row stays locked meanwhile, so two unlinks at once cannot both take the last way.
func (s *Store) UnlinkIdentity(ctx context.Context, userID int64, issuer, subject string, canSignIn func(left []Identity, password bool) bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		lock := `SELECT password_hash FROM users WHERE id = ?`
		if s.postgres {
			lock += ` FOR UPDATE`
		}
		var passwordHash string
		if err := s.row(ctx, tx, lock, userID).Scan(&passwordHash); err != nil {
			return notFound(err)
		}
		n, err := s.exec(ctx, tx, `DELETE FROM identities WHERE user_id = ? AND issuer = ? AND subject = ?`, userID, issuer, subject)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		left, err := identities(ctx, s, tx, userID)
		if err != nil {
			return err
		}
		if !canSignIn(left, passwordHash != "") {
			return ErrLastSignIn
		}
		return nil
	})
}

// UserByIdentity finds the account an OIDC identity belongs to.
func (s *Store) UserByIdentity(ctx context.Context, issuer, subject string) (*User, error) {
	return scanUser(s.row(ctx, s.db, `SELECT `+userColumns+` FROM users WHERE id = (SELECT user_id FROM identities WHERE issuer = ? AND subject = ?)`, issuer, subject))
}

// CreateIdentityUser makes an account for an OIDC identity; a taken name gets a number. The provider has checked the
// address, so it is taken from an account that has it unconfirmed, and left out when a confirmed account has it.
func (s *Store) CreateIdentityUser(ctx context.Context, issuer, subject, name, email string) (*User, error) {
	base := CleanName(name)
	if base == "" {
		base = "user"
	}
	email = CleanName(email)
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.releaseEmail(ctx, tx, email); err != nil {
			return err
		}
		if taken, err := s.exists(ctx, tx, `SELECT 1 FROM users WHERE lower(email) = ? AND email <> ''`, email); err != nil {
			return err
		} else if taken {
			email = ""
		}
		candidate, err := s.freeName(ctx, tx, base)
		if err != nil {
			return err
		}
		verified := 0
		if email != "" {
			verified = 1
		}
		if err := s.row(ctx, tx, `INSERT INTO users (name, email, email_verified, password_hash, created_at) VALUES (?, ?, ?, '', ?) RETURNING id`,
			candidate, email, verified, now()).Scan(&id); err != nil {
			return err
		}
		_, err = s.exec(ctx, tx, `INSERT INTO identities (issuer, subject, user_id) VALUES (?, ?, ?)`, issuer, subject, id)
		return err
	})
	if err != nil {
		return nil, userConflict(err)
	}
	return s.User(ctx, id)
}

// freeName is base, or base with the first number that makes it a name no account has.
func (s *Store) freeName(ctx context.Context, db queryer, base string) (string, error) {
	for n := 1; n < 1000; n++ {
		candidate := base
		if n > 1 {
			candidate = base + strconv.Itoa(n)
		}
		taken, err := s.exists(ctx, db, `SELECT 1 FROM users WHERE name = ?`, candidate)
		if err != nil || !taken {
			return candidate, err
		}
	}
	return "", ErrConflict
}

func (s *Store) exists(ctx context.Context, db queryer, query string, args ...any) (bool, error) {
	var one int
	err := s.row(ctx, db, query, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// --- signing in ---

// AuthRequest is a sign-in in progress.
type AuthRequest struct {
	ID          string
	ClientID    string
	RedirectURI string
	Challenge   string
	State       string
	Provider    string
	Nonce       string
	// ProviderVerifier is the PKCE verifier of the request to the provider.
	ProviderVerifier string
	// LoginHint is the account the app asked to sign in, or empty.
	LoginHint string
	UserID    int64
	// LinkUserID is the account a link request is for; 0 for a sign-in.
	LinkUserID int64
	// LinkPurpose is what the link request does: LinkIdentity (LinkProvider is the provider), LinkUnlink
	// (LinkProvider is the identity's id in the API) or LinkPassword.
	LinkPurpose, LinkProvider string
	// LinkProven tells that the person in the window has shown to be the account's owner.
	LinkProven bool
	// ForAccount tells that the sign-in is for the account page in the browser, not for an app.
	ForAccount bool
	// SID is the session id the provider gave this sign-in through it, empty for a password or one from before it.
	SID string
}

// What a link request does.
const (
	LinkIdentity = "identity"
	LinkUnlink   = "unlink"
	LinkPassword = "password"
)

// CreateAuthRequest remembers what an app asked for when it sent the user to sign in.
func (s *Store) CreateAuthRequest(ctx context.Context, r AuthRequest, ttl time.Duration) error {
	_, _ = s.exec(ctx, s.db, `DELETE FROM auth_requests WHERE expires_at < ?`, now())
	forAccount := 0
	if r.ForAccount {
		forAccount = 1
	}
	_, err := s.exec(ctx, s.db, `INSERT INTO auth_requests (id, client_id, redirect_uri, challenge, state, login_hint, for_account, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.ClientID, r.RedirectURI, r.Challenge, r.State, r.LoginHint, forAccount, time.Now().Add(ttl).UnixMilli())
	return err
}

const authColumns = `id, client_id, redirect_uri, challenge, state, provider, nonce, provider_verifier, login_hint, COALESCE(user_id, 0), for_account, link_user_id, link_purpose, link_provider, link_proven, sid`

func scanAuth(row *sql.Row) (*AuthRequest, error) {
	var r AuthRequest
	var forAccount, proven int
	if err := row.Scan(&r.ID, &r.ClientID, &r.RedirectURI, &r.Challenge, &r.State, &r.Provider, &r.Nonce, &r.ProviderVerifier, &r.LoginHint, &r.UserID, &forAccount,
		&r.LinkUserID, &r.LinkPurpose, &r.LinkProvider, &proven, &r.SID); err != nil {
		return nil, notFound(err)
	}
	r.ForAccount = forAccount != 0
	r.LinkProven = proven != 0
	return &r, nil
}

// AuthRequest finds a sign-in in progress that has not been completed.
func (s *Store) AuthRequest(ctx context.Context, id string) (*AuthRequest, error) {
	return scanAuth(s.row(ctx, s.db, `SELECT `+authColumns+` FROM auth_requests WHERE id = ? AND code_hash = '' AND expires_at >= ?`, id, now()))
}

// SetAuthProvider notes which provider the user was sent to, the nonce its token must carry and the PKCE verifier
// that exchanges its code.
func (s *Store) SetAuthProvider(ctx context.Context, id, provider, nonce, verifier string) error {
	_, err := s.exec(ctx, s.db, `UPDATE auth_requests SET provider = ?, nonce = ?, provider_verifier = ? WHERE id = ?`, provider, nonce, verifier, id)
	return err
}

// CompleteAuthRequest notes who signed in, through which provider (empty for a password), the session id the provider
// gave the sign-in (empty for a password), and the code (hashed) the app will exchange.
func (s *Store) CompleteAuthRequest(ctx context.Context, id string, userID int64, provider, sid, codeHash string, ttl time.Duration) error {
	n, err := s.exec(ctx, s.db, `UPDATE auth_requests SET user_id = ?, provider = ?, sid = ?, code_hash = ?, expires_at = ? WHERE id = ? AND code_hash = ''`,
		userID, provider, sid, codeHash, time.Now().Add(ttl).UnixMilli(), id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// CreateLinkRequest remembers what the account asked to do in a browser window (purpose, and for LinkIdentity the
// provider); ticketHash is the hash of the one-time ticket in the link the app opens.
func (s *Store) CreateLinkRequest(ctx context.Context, ticketHash string, userID int64, purpose, provider string, ttl time.Duration) error {
	_, _ = s.exec(ctx, s.db, `DELETE FROM auth_requests WHERE expires_at < ?`, now())
	_, err := s.exec(ctx, s.db, `INSERT INTO auth_requests (id, redirect_uri, challenge, state, link_user_id, link_purpose, link_provider, expires_at) VALUES (?, '', '', '', ?, ?, ?, ?)`,
		ticketHash, userID, purpose, provider, time.Now().Add(ttl).UnixMilli())
	return err
}

// ProveLinkRequest notes that the person in the link request's window has shown to be the account's owner.
func (s *Store) ProveLinkRequest(ctx context.Context, id string) error {
	n, err := s.exec(ctx, s.db, `UPDATE auth_requests SET link_proven = 1 WHERE id = ? AND link_user_id <> 0 AND expires_at >= ?`, id, now())
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ClaimLinkRequest takes the link request of a ticket's hash and gives it the id the window keeps in its cookie
// from now on, so the ticket works once.
func (s *Store) ClaimLinkRequest(ctx context.Context, ticketHash, id string) (*AuthRequest, error) {
	n, err := s.exec(ctx, s.db, `UPDATE auth_requests SET id = ? WHERE id = ? AND link_user_id <> 0 AND code_hash = '' AND expires_at >= ?`, id, ticketHash, now())
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	return s.AuthRequest(ctx, id)
}

// EndAuthRequest removes a sign-in or link request that is done.
func (s *Store) EndAuthRequest(ctx context.Context, id string) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM auth_requests WHERE id = ?`, id)
	return err
}

// TakeAuthCode returns the sign-in a code belongs to and removes it: a code works once.
func (s *Store) TakeAuthCode(ctx context.Context, codeHash string) (*AuthRequest, error) {
	var out *AuthRequest
	err := s.tx(ctx, func(tx *sql.Tx) error {
		r, err := scanAuth(s.row(ctx, tx, `SELECT `+authColumns+` FROM auth_requests WHERE code_hash = ? AND code_hash <> '' AND expires_at >= ?`, codeHash, now()))
		if err != nil {
			return err
		}
		out = r
		_, err = s.exec(ctx, tx, `DELETE FROM auth_requests WHERE id = ?`, r.ID)
		return err
	})
	return out, err
}

// NewToken is a token to store: its hash, kind (access or refresh) and how long it works.
type NewToken struct {
	Hash string
	Kind string
	TTL  time.Duration
}

// Grant is what tokens are issued for: a sign-in (session) of a user, which ends at SessionEnds however often it is
// renewed, and the refresh token whose use issued them, if any. DeviceName, when not empty, names the device. SID is
// the session id the provider gave the sign-in, empty for one without a provider.
type Grant struct {
	ClientID    string
	UserID      int64
	Session     string
	SessionEnds time.Time
	Parent      string
	DeviceName  string
	SID         string
}

// AddTokens stores tokens of a grant by their hashes; none works past the end of the session. It notes the session
// as used now, with the device's name when the grant has one. It returns ErrNotFound when the refresh token that
// issued them was removed meanwhile, as signing out does.
func (s *Store) AddTokens(ctx context.Context, grant Grant, tokens ...NewToken) error {
	s.dropExpiredTokens(ctx)
	_, _ = s.exec(ctx, s.db, `DELETE FROM sessions WHERE NOT EXISTS (SELECT 1 FROM tokens t WHERE t.session = sessions.id) AND last_used_at < ?`, time.Now().Add(-time.Hour).UnixMilli())
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.lockUser(ctx, tx, grant.UserID); err != nil {
			return err
		}
		created := now()
		if grant.Parent != "" {
			var n int
			if err := s.row(ctx, tx, `SELECT COUNT(*) FROM tokens WHERE hash = ?`, grant.Parent).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return ErrNotFound
			}
			// a sign-in from before sessions were noted gets no made-up beginning
			created = 0
		} else {
			n, err := s.exec(ctx, tx, `UPDATE users SET last_sign_in_at = ? WHERE id = ? AND delete_at = 0`, created, grant.UserID)
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrNotFound
			}
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO sessions (id, user_id, name, sid, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET last_used_at = excluded.last_used_at,
			  name = CASE WHEN excluded.name <> '' THEN excluded.name ELSE sessions.name END`,
			grant.Session, grant.UserID, grant.DeviceName, grant.SID, created, now()); err != nil {
			return err
		}
		return s.addTokens(ctx, tx, grant, tokens)
	})
}

func (s *Store) dropExpiredTokens(ctx context.Context) {
	_, _ = s.exec(ctx, s.db, `DELETE FROM tokens WHERE expires_at < ?`, now())
}

func (s *Store) addTokens(ctx context.Context, db queryer, grant Grant, tokens []NewToken) error {
	for _, t := range tokens {
		expires := time.Now().Add(t.TTL)
		if expires.After(grant.SessionEnds) {
			expires = grant.SessionEnds
		}
		if _, err := s.exec(ctx, db, `INSERT INTO tokens (hash, client_id, user_id, kind, session, parent, session_ends, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			t.Hash, grant.ClientID, grant.UserID, t.Kind, grant.Session, grant.Parent, grant.SessionEnds.UnixMilli(), expires.UnixMilli()); err != nil {
			return err
		}
	}
	return nil
}

// ErrReused is returned for a refresh token that was used before: the session it belongs to has been ended.
var ErrReused = errors.New("the refresh token was used before")

// UseRefreshToken takes a refresh token, stores the next tokens in its place and returns the grant they were issued
// for. A token works once; within grace after that it works one more time, in place of the tokens its first use
// issued (whose answer may not have arrived). Any other reuse means someone else has a copy: it ends the session
// and returns ErrReused. sessionEnds is the end of a session that has none noted yet. All of it is one transaction,
// so tokens issued for a use cannot outlast a reuse that ends the session at the same time. A token issued to
// another client is not found, and stays as it is.
func (s *Store) UseRefreshToken(ctx context.Context, clientID, hash string, grace time.Duration, sessionEnds time.Time, tokens ...NewToken) (*Grant, error) {
	s.dropExpiredTokens(ctx)
	var grant *Grant
	reused := ""
	err := s.tx(ctx, func(tx *sql.Tx) error {
		grant, reused = nil, ""
		var userID, usedAt, ends int64
		var session string
		var regranted int
		query := `SELECT user_id, session, used_at, regranted, session_ends FROM tokens WHERE hash = ? AND kind = 'refresh' AND client_id = ? AND expires_at >= ?`
		if s.postgres {
			// the account first, as signing out locks it, then the token: two uses at once wait for each other
			if err := s.row(ctx, tx, `SELECT user_id FROM tokens WHERE hash = ?`, hash).Scan(&userID); err != nil {
				return notFound(err)
			}
			if err := s.lockUser(ctx, tx, userID); err != nil {
				return err
			}
			query += ` FOR UPDATE`
		}
		err := s.row(ctx, tx, query, hash, clientID, now()).Scan(&userID, &session, &usedAt, &regranted, &ends)
		if err != nil {
			return notFound(err)
		}
		if s.postgres {
			// a reuse deletes the whole session: tokens another use of it is adding must be committed by then
			if _, err := s.exec(ctx, tx, `SELECT pg_advisory_xact_lock(hashtext(?))`, session); err != nil {
				return err
			}
		}
		var usedChildren int
		if err := s.row(ctx, tx, `SELECT COUNT(*) FROM tokens WHERE parent = ? AND used_at <> 0`, hash).Scan(&usedChildren); err != nil {
			return err
		}
		switch {
		case usedAt == 0:
			if _, err := s.exec(ctx, tx, `UPDATE tokens SET used_at = ? WHERE hash = ?`, now(), hash); err != nil {
				return err
			}
		case regranted == 0 && usedChildren == 0 && now()-usedAt <= grace.Milliseconds():
			if _, err := s.exec(ctx, tx, `DELETE FROM tokens WHERE parent = ?`, hash); err != nil {
				return err
			}
			if _, err := s.exec(ctx, tx, `UPDATE tokens SET regranted = 1 WHERE hash = ?`, hash); err != nil {
				return err
			}
		default:
			reused = session
			if _, err := s.exec(ctx, tx, `DELETE FROM tokens WHERE session = ?`, session); err != nil {
				return err
			}
			_, err := s.exec(ctx, tx, `DELETE FROM sessions WHERE id = ?`, session)
			return err
		}
		grant = &Grant{ClientID: clientID, UserID: userID, Session: session, SessionEnds: sessionEnds, Parent: hash}
		if ends != 0 {
			grant.SessionEnds = time.UnixMilli(ends)
		}
		u, err := scanUser(s.row(ctx, tx, `SELECT `+userColumns+` FROM users WHERE id = ?`, userID))
		if err != nil {
			return notFound(err)
		}
		if u.Disabled || u.Deleting() {
			return ErrNotFound
		}
		return s.addTokens(ctx, tx, *grant, tokens)
	})
	if err != nil {
		return nil, err
	}
	if reused != "" {
		return nil, ErrReused
	}
	return grant, nil
}

// DeleteTokensOfOtherClients signs out every client not in the list, e.g. one removed from the configuration.
func (s *Store) DeleteTokensOfOtherClients(ctx context.Context, clientIDs []string) (int64, error) {
	marks := strings.TrimSuffix(strings.Repeat("?, ", len(clientIDs)), ", ")
	args := make([]any, len(clientIDs))
	for i, id := range clientIDs {
		args[i] = id
	}
	return s.exec(ctx, s.db, `DELETE FROM tokens WHERE client_id NOT IN (`+marks+`)`, args...)
}

// TokenUser returns the account and session of a valid token of the kind.
func (s *Store) TokenUser(ctx context.Context, hash, kind string) (*User, string, error) {
	var userID int64
	var session string
	err := s.row(ctx, s.db, `SELECT user_id, session FROM tokens WHERE hash = ? AND kind = ? AND used_at = 0 AND expires_at >= ?`, hash, kind, now()).Scan(&userID, &session)
	if err != nil {
		return nil, "", notFound(err)
	}
	u, err := s.User(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	// the account page stays open to an account marked for deletion, so its owner can keep it
	if u.Disabled || (kind != "browser" && u.Deleting()) {
		return nil, "", ErrNotFound
	}
	return u, session, nil
}

// Session is a sign-in of an account, as its owner sees it.
type Session struct {
	ID          string
	Name        string
	AccountPage bool
	// CreatedAt and LastUsedAt are zero for a sign-in from before they were noted.
	CreatedAt, LastUsedAt, EndsAt time.Time
}

// Sessions lists the account's sign-ins that still have a token, the most recently used first.
func (s *Store) Sessions(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT t.session, COALESCE(MAX(x.name), ''), COALESCE(MAX(x.created_at), 0), COALESCE(MAX(x.last_used_at), 0),
		  MAX(CASE WHEN t.session_ends > 0 THEN t.session_ends ELSE t.expires_at END), MAX(CASE WHEN t.kind = 'browser' THEN 1 ELSE 0 END)
		FROM tokens t LEFT JOIN sessions x ON x.id = t.session
		WHERE t.user_id = ? AND t.expires_at >= ? AND (t.kind IN ('refresh', 'browser') OR (t.kind = 'access' AND t.used_at = 0))
		GROUP BY t.session ORDER BY 4 DESC, 1`), userID, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	millis := func(ms int64) time.Time {
		if ms == 0 {
			return time.Time{}
		}
		return time.UnixMilli(ms)
	}
	for rows.Next() {
		var x Session
		var created, used, ends, accountPage int64
		if err := rows.Scan(&x.ID, &x.Name, &created, &used, &ends, &accountPage); err != nil {
			return nil, err
		}
		x.AccountPage = accountPage == 1
		x.CreatedAt, x.LastUsedAt, x.EndsAt = millis(created), millis(used), millis(ends)
		out = append(out, x)
	}
	return out, rows.Err()
}

// DeleteSessionOf ends one sign-in of the account; ErrNotFound when the account has no such sign-in.
func (s *Store) DeleteSessionOf(ctx context.Context, userID int64, session string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.lockUser(ctx, tx, userID); err != nil {
			return err
		}
		n, err := s.exec(ctx, tx, `DELETE FROM tokens WHERE user_id = ? AND session = ?`, userID, session)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		_, err = s.exec(ctx, tx, `DELETE FROM sessions WHERE id = ?`, session)
		return err
	})
}

// TouchSession notes that the sign-in was used now.
func (s *Store) TouchSession(ctx context.Context, session string) error {
	_, err := s.exec(ctx, s.db, `UPDATE sessions SET last_used_at = ? WHERE id = ?`, now(), session)
	return err
}

// DeleteSessions signs the account out everywhere: it removes its tokens and the codes of finished sign-ins that
// were not exchanged yet.
func (s *Store) DeleteSessions(ctx context.Context, userID int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return s.signOut(ctx, tx, userID) })
}

func (s *Store) signOut(ctx context.Context, tx *sql.Tx, userID int64) error {
	if err := s.lockUser(ctx, tx, userID); err != nil {
		return err
	}
	for _, query := range []string{`DELETE FROM tokens WHERE user_id = ?`, `DELETE FROM sessions WHERE user_id = ?`, `DELETE FROM auth_requests WHERE user_id = ?`} {
		if _, err := s.exec(ctx, tx, query, userID); err != nil {
			return err
		}
	}
	return nil
}

// lockUser makes issuing tokens and signing out of one account wait for each other on Postgres, where a delete
// does not see rows another transaction inserts meanwhile. SQLite runs one writing transaction at a time anyway.
func (s *Store) lockUser(ctx context.Context, tx *sql.Tx, userID int64) error {
	if !s.postgres {
		return nil
	}
	_, err := s.exec(ctx, tx, `SELECT id FROM users WHERE id = ? FOR NO KEY UPDATE`, userID)
	return err
}

// SessionActive tells whether the sign-in still has tokens.
func (s *Store) SessionActive(ctx context.Context, session string) (bool, error) {
	var n int
	err := s.row(ctx, s.db, `SELECT COUNT(*) FROM tokens WHERE session = ?`, session).Scan(&n)
	return n > 0, err
}

// SessionUser returns the account of a sign-in that has a token left that works.
func (s *Store) SessionUser(ctx context.Context, session string) (*User, error) {
	var userID int64
	at := now()
	err := s.row(ctx, s.db, `SELECT user_id FROM tokens WHERE session = ? AND used_at = 0 AND expires_at >= ? AND (session_ends = 0 OR session_ends >= ?) LIMIT 1`, session, at, at).Scan(&userID)
	if err != nil {
		return nil, notFound(err)
	}
	u, err := s.User(ctx, userID)
	if err != nil {
		return nil, err
	}
	if u.Disabled || u.Deleting() {
		return nil, ErrNotFound
	}
	return u, nil
}

// AddBrowserSession stores the token of a browser session on the account page, through the provider (empty for a
// password) with its identity token.
func (s *Store) AddBrowserSession(ctx context.Context, hash string, userID int64, provider, idToken string, ttl time.Duration) error {
	_, _ = s.exec(ctx, s.db, `DELETE FROM tokens WHERE expires_at < ?`, now())
	expires := time.Now().Add(ttl).UnixMilli()
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `UPDATE users SET last_sign_in_at = ? WHERE id = ?`, now(), userID); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `INSERT INTO tokens (hash, user_id, kind, session, session_ends, expires_at, provider, id_token) VALUES (?, ?, 'browser', ?, ?, ?, ?, ?)`,
			hash, userID, hash, expires, expires, provider, idToken)
		return err
	})
}

// BrowserSession returns the provider a valid browser session went through and its identity token.
func (s *Store) BrowserSession(ctx context.Context, hash string) (string, string, error) {
	var provider, idToken string
	err := s.row(ctx, s.db, `SELECT provider, id_token FROM tokens WHERE hash = ? AND kind = 'browser' AND expires_at >= ?`, hash, now()).Scan(&provider, &idToken)
	return provider, idToken, notFound(err)
}

// EndBrowserSession removes a browser session and returns the provider it went through and its identity token.
func (s *Store) EndBrowserSession(ctx context.Context, hash string) (string, string, error) {
	var provider, idToken string
	if err := s.row(ctx, s.db, `SELECT provider, id_token FROM tokens WHERE hash = ? AND kind = 'browser'`, hash).Scan(&provider, &idToken); err != nil {
		return "", "", notFound(err)
	}
	_, err := s.exec(ctx, s.db, `DELETE FROM tokens WHERE hash = ?`, hash)
	return provider, idToken, err
}

// DeleteSession removes all tokens of a sign-in.
func (s *Store) DeleteSession(ctx context.Context, session string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM tokens WHERE session = ?`, session); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `DELETE FROM sessions WHERE id = ?`, session)
		return err
	})
}

// EndSessionsBySID ends every sign-in the provider's session id names (an OIDC back-channel logout): their tokens
// stop working and their event streams close. It returns the accounts that had such a sign-in, for the log; an
// unknown sid ends nothing.
func (s *Store) EndSessionsBySID(ctx context.Context, sid string) ([]*User, error) {
	var users []*User
	err := s.tx(ctx, func(tx *sql.Tx) error {
		users = nil
		rows, err := tx.QueryContext(ctx, s.q(`SELECT DISTINCT user_id FROM sessions WHERE sid = ? ORDER BY user_id`), sid)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, id := range ids {
			// the accounts locked in id order, so two logouts whose sids share an account wait for each other
			if err := s.lockUser(ctx, tx, id); err != nil {
				return err
			}
			u, err := scanUser(s.row(ctx, tx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
			if err != nil {
				return err
			}
			users = append(users, u)
		}
		for _, query := range []string{
			`DELETE FROM tokens WHERE session IN (SELECT id FROM sessions WHERE sid = ?)`,
			`DELETE FROM sessions WHERE sid = ?`,
			`DELETE FROM auth_requests WHERE sid = ?`,
		} {
			if _, err := s.exec(ctx, tx, query, sid); err != nil {
				return err
			}
		}
		return nil
	})
	return users, err
}

// --- documents ---

// Doc is a document as one of its members sees it.
type Doc struct {
	PK      int64
	ID      string
	OwnerID int64
	Owner   string
	Role    string
	LastSeq int64
}

// CanWrite tells whether the member may change the document.
func (d *Doc) CanWrite() bool { return d.Role == "owner" || d.Role == "write" }

const docColumns = `d.pk, d.id, d.owner_id, (SELECT name FROM users WHERE id = d.owner_id), m.role, d.last_seq`

func scanDoc(row interface{ Scan(...any) error }) (*Doc, error) {
	var d Doc
	if err := row.Scan(&d.PK, &d.ID, &d.OwnerID, &d.Owner, &d.Role, &d.LastSeq); err != nil {
		return nil, notFound(err)
	}
	return &d, nil
}

// Doc finds the user's document of that id: their own, or one shared with them.
func (s *Store) DocExists(ctx context.Context, pk int64) (bool, error) {
	var n int
	err := s.row(ctx, s.db, `SELECT COUNT(*) FROM docs WHERE pk = ?`, pk).Scan(&n)
	return n > 0, err
}

func (s *Store) Doc(ctx context.Context, userID int64, id string) (*Doc, error) {
	return scanDoc(s.row(ctx, s.db, `SELECT `+docColumns+` FROM doc_members m JOIN docs d ON d.pk = m.doc_pk WHERE m.user_id = ? AND m.doc_id = ?`, userID, id))
}

// Docs lists the documents the user is a member of.
func (s *Store) Docs(ctx context.Context, userID int64) ([]*Doc, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+docColumns+` FROM doc_members m JOIN docs d ON d.pk = m.doc_pk WHERE m.user_id = ? ORDER BY d.id`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Doc
	for rows.Next() {
		d, err := scanDoc(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// EnsureDoc returns the user's document of that id, creating it as theirs when they have none.
func (s *Store) EnsureDoc(ctx context.Context, userID int64, id string) (*Doc, error) {
	if d, err := s.Doc(ctx, userID, id); !errors.Is(err, ErrNotFound) {
		return d, err
	}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var pk int64
		if err := s.row(ctx, tx, `INSERT INTO docs (id, owner_id, created_at) VALUES (?, ?, ?) RETURNING pk`, id, userID, now()).Scan(&pk); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `INSERT INTO doc_members (doc_pk, user_id, doc_id, role) VALUES (?, ?, ?, 'owner')`, pk, userID, id)
		return err
	})
	if err != nil {
		// made by another request of the same user meanwhile
		if d, again := s.Doc(ctx, userID, id); again == nil {
			return d, nil
		}
		return nil, err
	}
	return s.Doc(ctx, userID, id)
}

// QuotaAndUsage is the account's own quota (nil for the server's) and what its documents hold, in one query.
func (s *Store) QuotaAndUsage(ctx context.Context, userID int64) (*int64, int64, error) {
	var quota sql.NullInt64
	var used int64
	err := s.row(ctx, s.db, `SELECT quota_bytes, (SELECT COALESCE(SUM(bytes), 0) FROM docs WHERE owner_id = users.id) FROM users WHERE id = ?`, userID).Scan(&quota, &used)
	if err != nil {
		return nil, 0, notFound(err)
	}
	if !quota.Valid {
		return nil, used, nil
	}
	return &quota.Int64, used, nil
}

// Usage is how many bytes the user's own documents hold.
func (s *Store) Usage(ctx context.Context, userID int64) (int64, error) {
	var n int64
	err := s.row(ctx, s.db, `SELECT COALESCE(SUM(bytes), 0) FROM docs WHERE owner_id = ?`, userID).Scan(&n)
	return n, err
}

// DeckSize is one of the account's own documents and what it holds.
type DeckSize struct {
	ID    string
	Bytes int64
}

// DeckSizes lists what the account's own documents hold, the largest first. Documents shared with the account
// belong to their owner and are not listed.
func (s *Store) DeckSizes(ctx context.Context, userID int64) ([]DeckSize, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, bytes FROM docs WHERE owner_id = ? ORDER BY bytes DESC, id`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeckSize{}
	for rows.Next() {
		var d DeckSize
		if err := rows.Scan(&d.ID, &d.Bytes); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ErrQuota is returned when the document's owner may not store more.
var ErrQuota = errors.New("the owner's storage is full")

// ErrSnapshot is returned for deleting a snapshot as if it were one update.
var ErrSnapshot = errors.New("a snapshot")

// reserve checks, in the transaction that stores them, that the document's owner may store size more bytes; the
// owner's own quota (users.quota_bytes) takes the place of defaultQuota, 0 is no limit. The owner's row stays locked
// until the transaction ends, so two uploads cannot both take the last room.
func (s *Store) reserve(ctx context.Context, tx *sql.Tx, doc *Doc, size, defaultQuota int64) error {
	if err := s.lockOwner(ctx, tx, doc); err != nil {
		return err
	}
	return s.fits(ctx, tx, doc, size, defaultQuota)
}

// lockOwner makes writes to one owner's documents wait for each other on Postgres. NO KEY UPDATE, so sign-ins and
// other inserts that only refer to the owner's row do not wait.
func (s *Store) lockOwner(ctx context.Context, tx *sql.Tx, doc *Doc) error {
	if !s.postgres {
		return nil
	}
	_, err := s.exec(ctx, tx, `SELECT id FROM users WHERE id = ? FOR NO KEY UPDATE`, doc.OwnerID)
	return err
}

// fits tells in one query whether the owner may store size more: its own quota (NULL for the server's default) and
// what its documents hold.
func (s *Store) fits(ctx context.Context, tx *sql.Tx, doc *Doc, size, defaultQuota int64) error {
	var quota, used int64
	if err := s.row(ctx, tx, `SELECT COALESCE(quota_bytes, ?), (SELECT COALESCE(SUM(bytes), 0) FROM docs WHERE owner_id = users.id) FROM users WHERE id = ?`, defaultQuota, doc.OwnerID).Scan(&quota, &used); err != nil {
		return err
	}
	if quota != 0 && used+size > quota {
		return ErrQuota
	}
	return nil
}

// AddUpdate appends an update and returns its number; ErrQuota when it does not fit into the owner's quota (the server's default passed in).
func (s *Store) AddUpdate(ctx context.Context, doc *Doc, data []byte, defaultQuota int64) (int64, error) {
	var seq int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.reserve(ctx, tx, doc, int64(len(data)), defaultQuota); err != nil {
			return err
		}
		if err := s.row(ctx, tx, `UPDATE docs SET last_seq = last_seq + 1, bytes = bytes + ? WHERE pk = ? RETURNING last_seq`, len(data), doc.PK).Scan(&seq); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `INSERT INTO doc_updates (doc_pk, seq, data, created_at) VALUES (?, ?, ?, ?)`, doc.PK, seq, data, now())
		return err
	})
	return seq, err
}

// Update is one stored update.
type Update struct {
	Seq  int64
	Data []byte
}

// Updates returns the document's updates after a number, up to about maxBytes, how many it has in all, and whether
// more follow the ones returned.
func (s *Store) Updates(ctx context.Context, doc *Doc, after int64, maxBytes int) ([]Update, int, bool, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT seq, data FROM doc_updates WHERE doc_pk = ? AND seq > ? ORDER BY seq`), doc.PK, after)
	if err != nil {
		return nil, 0, false, err
	}
	var out []Update
	size, more := 0, false
	for rows.Next() {
		if size >= maxBytes && len(out) > 0 {
			more = true
			break
		}
		var u Update
		if err := rows.Scan(&u.Seq, &u.Data); err != nil {
			rows.Close()
			return nil, 0, false, err
		}
		size += len(u.Data)
		out = append(out, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, false, err
	}
	var count int
	err = s.row(ctx, s.db, `SELECT COUNT(*) FROM doc_updates WHERE doc_pk = ?`, doc.PK).Scan(&count)
	return out, count, more, err
}

// deleteUpdates deletes the updates up to a number and tells how many bytes and updates it deleted. The sizes come
// from the deleted rows themselves: an update deleted meanwhile by another transaction is not counted twice.
func (s *Store) deleteUpdates(ctx context.Context, tx *sql.Tx, doc *Doc, upto int64) (int64, int, error) {
	rows, err := tx.QueryContext(ctx, s.q(`DELETE FROM doc_updates WHERE doc_pk = ? AND seq <= ? RETURNING LENGTH(data)`), doc.PK, upto)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	var freed int64
	n := 0
	for rows.Next() {
		var size int64
		if err := rows.Scan(&size); err != nil {
			return 0, 0, err
		}
		freed += size
		n++
	}
	return freed, n, rows.Err()
}

func (s *Store) UpdatesSize(ctx context.Context, doc *Doc, upto int64) (int64, error) {
	var n int64
	err := s.row(ctx, s.db, `SELECT COALESCE(SUM(LENGTH(data)), 0) FROM doc_updates WHERE doc_pk = ? AND seq <= ?`, doc.PK, upto).Scan(&n)
	return n, err
}

// Snapshot replaces the updates up to a number by one that holds them all; ErrQuota when it holds more than they
// did and the difference does not fit into the owner's quota. One that holds less is always taken: it gives room back.
func (s *Store) Snapshot(ctx context.Context, doc *Doc, upto int64, data []byte, defaultQuota int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.lockOwner(ctx, tx, doc); err != nil {
			return err
		}
		freed, n, err := s.deleteUpdates(ctx, tx, doc, upto)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if growth := int64(len(data)) - freed; growth > 0 {
			if err := s.fits(ctx, tx, doc, growth, defaultQuota); err != nil {
				return err
			}
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO doc_updates (doc_pk, seq, data, created_at, snapshot) VALUES (?, ?, ?, ?, 1)`, doc.PK, upto, data, now()); err != nil {
			return err
		}
		_, err = s.exec(ctx, tx, `UPDATE docs SET bytes = bytes - ? + ? WHERE pk = ?`, freed, len(data), doc.PK)
		return err
	})
}

// DeleteUpdate removes one update; its bytes leave the owner's usage. ErrSnapshot when the number is a snapshot's.
func (s *Store) DeleteUpdate(ctx context.Context, doc *Doc, seq int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var snapshot bool
		if err := s.row(ctx, tx, `SELECT snapshot <> 0 FROM doc_updates WHERE doc_pk = ? AND seq = ?`, doc.PK, seq).Scan(&snapshot); err != nil {
			return notFound(err)
		}
		if snapshot {
			return ErrSnapshot
		}
		var size int64
		if err := s.row(ctx, tx, `DELETE FROM doc_updates WHERE doc_pk = ? AND seq = ? RETURNING LENGTH(data)`, doc.PK, seq).Scan(&size); err != nil {
			return notFound(err)
		}
		_, err := s.exec(ctx, tx, `UPDATE docs SET bytes = bytes - ? WHERE pk = ?`, size, doc.PK)
		return err
	})
}

// --- images ---

// MediaIDs lists the document's images.
func (s *Store) MediaIDs(ctx context.Context, doc *Doc) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT id FROM media WHERE doc_pk = ?`), doc.PK)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// AddMedia notes an image that was stored; false when it was there already, ErrQuota when it does not fit into the
// owner's quota.
func (s *Store) AddMedia(ctx context.Context, doc *Doc, id string, size, defaultQuota int64) (bool, error) {
	added := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := s.lockOwner(ctx, tx, doc); err != nil {
			return err
		}
		var n int
		if err := s.row(ctx, tx, `SELECT COUNT(*) FROM media WHERE doc_pk = ? AND id = ?`, doc.PK, id).Scan(&n); err != nil || n > 0 {
			return err
		}
		if err := s.fits(ctx, tx, doc, size, defaultQuota); err != nil {
			return err
		}
		added = true
		if _, err := s.exec(ctx, tx, `INSERT INTO media (doc_pk, id, bytes) VALUES (?, ?, ?)`, doc.PK, id, size); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `UPDATE docs SET bytes = bytes + ? WHERE pk = ?`, size, doc.PK)
		return err
	})
	return added, err
}

// DeleteMedia removes an image's note and frees its bytes in the owner's usage; false when it was not there.
func (s *Store) DeleteMedia(ctx context.Context, doc *Doc, id string) (bool, error) {
	deleted := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var size int64
		if err := s.row(ctx, tx, `DELETE FROM media WHERE doc_pk = ? AND id = ? RETURNING bytes`, doc.PK, id).Scan(&size); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		deleted = true
		_, err := s.exec(ctx, tx, `UPDATE docs SET bytes = bytes - ? WHERE pk = ?`, size, doc.PK)
		return err
	})
	return deleted, err
}

// --- keys and sharing ---

// DocKey is one of a document's keys as wrapped for one member.
type DocKey struct {
	ID      string
	Wrapped []byte
}

// DocKeys returns the member's copies of the document's keys, newest first: the first is the one to write with.
func (s *Store) DocKeys(ctx context.Context, doc *Doc, userID int64) ([]DocKey, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT key_id, wrapped FROM doc_keys WHERE doc_pk = ? AND user_id = ? ORDER BY created_at DESC, key_id`), doc.PK, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DocKey{}
	for rows.Next() {
		var k DocKey
		if err := rows.Scan(&k.ID, &k.Wrapped); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) putDocKey(ctx context.Context, db queryer, docPK, userID int64, keyID string, wrapped []byte, at int64) error {
	// the key's age is the same for every member, so all write with the same one
	var created int64
	if err := s.row(ctx, db, `SELECT COALESCE(MIN(created_at), ?) FROM doc_keys WHERE doc_pk = ? AND key_id = ?`, at, docPK, keyID).Scan(&created); err != nil {
		return err
	}
	if _, err := s.exec(ctx, db, `DELETE FROM doc_keys WHERE doc_pk = ? AND user_id = ? AND key_id = ?`, docPK, userID, keyID); err != nil {
		return err
	}
	_, err := s.exec(ctx, db, `INSERT INTO doc_keys (doc_pk, user_id, key_id, wrapped, created_at) VALUES (?, ?, ?, ?, ?)`, docPK, userID, keyID, wrapped, created)
	return err
}

// PutDocKeys stores copies of a document's keys, each wrapped for a member, by user id.
func (s *Store) PutDocKeys(ctx context.Context, doc *Doc, keyID string, wrapped map[int64][]byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		at := now()
		for userID, data := range wrapped {
			var member int
			if err := s.row(ctx, tx, `SELECT (SELECT COUNT(*) FROM doc_members WHERE doc_pk = ? AND user_id = ?) + (SELECT COUNT(*) FROM doc_invitations WHERE doc_pk = ? AND user_id = ?)`, doc.PK, userID, doc.PK, userID).Scan(&member); err != nil {
				return err
			}
			if member == 0 {
				return ErrNotFound
			}
			if err := s.putDocKey(ctx, tx, doc.PK, userID, keyID, data, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// Member is someone a document is shared with, or its owner.
type Member struct {
	UserID int64
	Name   string
	Role   string
}

// Members lists who has the document.
func (s *Store) Members(ctx context.Context, doc *Doc) ([]Member, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT u.id, u.name, m.role FROM doc_members m JOIN users u ON u.id = m.user_id WHERE m.doc_pk = ? ORDER BY m.role = 'owner' DESC, u.name`), doc.PK)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Member{}
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.UserID, &m.Name, &m.Role); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Share makes a user a member with a role and gives them their copies of the document's keys. ErrConflict when the
// user has a document of that id already, e.g. their own copy of the same deck.
func (s *Store) Share(ctx context.Context, doc *Doc, userID int64, role string, keys []DocKey) (added bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		added = false
		var other int64
		err := s.row(ctx, tx, `SELECT doc_pk FROM doc_members WHERE user_id = ? AND doc_id = ?`, userID, doc.ID).Scan(&other)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := s.exec(ctx, tx, `INSERT INTO doc_members (doc_pk, user_id, doc_id, role) VALUES (?, ?, ?, ?)`, doc.PK, userID, doc.ID, role); err != nil {
				return err
			}
			added = true
		case err != nil:
			return err
		case other != doc.PK:
			return ErrConflict
		default:
			if _, err := s.exec(ctx, tx, `UPDATE doc_members SET role = ? WHERE doc_pk = ? AND user_id = ? AND role <> 'owner'`, role, doc.PK, userID); err != nil {
				return err
			}
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM doc_invitations WHERE doc_pk = ? AND user_id = ?`, doc.PK, userID); err != nil {
			return err
		}
		return s.putDocKeys(ctx, tx, doc.PK, userID, keys)
	})
	return added, err
}

func (s *Store) putDocKeys(ctx context.Context, tx queryer, docPK, userID int64, keys []DocKey) error {
	at := now()
	for _, k := range keys {
		if err := s.putDocKey(ctx, tx, docPK, userID, k.ID, k.Wrapped, at); err != nil {
			return err
		}
	}
	return nil
}

// IsMember tells whether the user is a member of the document, its owner included.
func (s *Store) IsMember(ctx context.Context, doc *Doc, userID int64) (bool, error) {
	var n int
	err := s.row(ctx, s.db, `SELECT COUNT(*) FROM doc_members WHERE doc_pk = ? AND user_id = ?`, doc.PK, userID).Scan(&n)
	return n > 0, err
}

// Invite offers the document to a user with a role and stores their copies of its keys, which they get once they
// accept, and the deck's name wrapped for them. Inviting again changes the role and adds keys; a name that is nil
// keeps the one stored before. For someone who is a member by now it changes their role, and invited is false.
// ErrConflict when the user has another document of that id, as for Share.
func (s *Store) Invite(ctx context.Context, doc *Doc, userID int64, role string, keys []DocKey, deckName []byte) (invited bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var taken int
		if err := s.row(ctx, tx, `SELECT COUNT(*) FROM doc_members WHERE user_id = ? AND doc_id = ? AND doc_pk <> ?`, userID, doc.ID, doc.PK).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return ErrConflict
		}
		member, err := s.exec(ctx, tx, `UPDATE doc_members SET role = ? WHERE doc_pk = ? AND user_id = ? AND role <> 'owner'`, role, doc.PK, userID)
		if err != nil {
			return err
		}
		if member > 0 {
			// sharing again takes back an open invitation, also one to take over the document
			if _, err := s.exec(ctx, tx, `DELETE FROM doc_invitations WHERE doc_pk = ? AND user_id = ?`, doc.PK, userID); err != nil {
				return err
			}
			return s.putDocKeys(ctx, tx, doc.PK, userID, keys)
		}
		invited = true
		if _, err := s.exec(ctx, tx, `INSERT INTO doc_invitations (doc_pk, user_id, role, deck_name, created_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (doc_pk, user_id) DO UPDATE SET role = excluded.role, deck_name = COALESCE(excluded.deck_name, doc_invitations.deck_name)`, doc.PK, userID, role, deckName, now()); err != nil {
			return err
		}
		return s.putDocKeys(ctx, tx, doc.PK, userID, keys)
	})
	return invited, err
}

// IsInvited tells whether the user has an open invitation to the document.
func (s *Store) IsInvited(ctx context.Context, doc *Doc, userID int64) (bool, error) {
	var n int
	err := s.row(ctx, s.db, `SELECT COUNT(*) FROM doc_invitations WHERE doc_pk = ? AND user_id = ?`, doc.PK, userID).Scan(&n)
	return n > 0, err
}

// Invitation is a document offered to a user.
type Invitation struct {
	DocPK    int64
	DocID    string
	OwnerID  int64
	Owner    string
	Role     string
	At       int64
	DeckName []byte
}

// Invitations lists what is offered to the user, oldest first.
func (s *Store) Invitations(ctx context.Context, userID int64) ([]Invitation, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT d.pk, d.id, d.owner_id, u.name, i.role, i.created_at, i.deck_name FROM doc_invitations i
		JOIN docs d ON d.pk = i.doc_pk JOIN users u ON u.id = d.owner_id WHERE i.user_id = ? AND u.disabled = 0 ORDER BY i.created_at, d.pk`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Invitation{}
	for rows.Next() {
		var i Invitation
		if err := rows.Scan(&i.DocPK, &i.DocID, &i.OwnerID, &i.Owner, &i.Role, &i.At, &i.DeckName); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// Invitation finds what the owner offered the user under that document id.
func (s *Store) Invitation(ctx context.Context, userID int64, owner, docID string) (*Invitation, error) {
	var i Invitation
	err := s.row(ctx, s.db, `SELECT d.pk, d.id, d.owner_id, u.name, i.role, i.created_at, i.deck_name FROM doc_invitations i
		JOIN docs d ON d.pk = i.doc_pk JOIN users u ON u.id = d.owner_id WHERE i.user_id = ? AND u.name = ? AND d.id = ? AND u.disabled = 0`, userID, CleanName(owner), docID).
		Scan(&i.DocPK, &i.DocID, &i.OwnerID, &i.Owner, &i.Role, &i.At, &i.DeckName)
	if err != nil {
		return nil, notFound(err)
	}
	return &i, nil
}

// OfferOwner invites a member with write to take over the document as its owner; they become the owner when they
// accept the invitation, with the deck's name wrapped for them as they were invited. ErrNotFound when they are not
// a member, ErrConflict when their role is not write.
func (s *Store) OfferOwner(ctx context.Context, doc *Doc, userID int64, deckName []byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var role string
		err := s.row(ctx, tx, `SELECT role FROM doc_members WHERE doc_pk = ? AND user_id = ?`, doc.PK, userID).Scan(&role)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if role != "write" {
			return ErrConflict
		}
		_, err = s.exec(ctx, tx, `INSERT INTO doc_invitations (doc_pk, user_id, role, deck_name, created_at) VALUES (?, ?, 'owner', ?, ?)
			ON CONFLICT (doc_pk, user_id) DO UPDATE SET role = 'owner', deck_name = COALESCE(excluded.deck_name, doc_invitations.deck_name), created_at = excluded.created_at`, doc.PK, userID, deckName, now())
		return err
	})
}

// Accept makes the user a member with the role they were invited with. An invitation with the role owner transfers
// the document: the user becomes its owner and the old owner a member with write. ErrConflict when they have a
// document of that id already, ErrQuota when it does not fit into the new owner's storage.
func (s *Store) Accept(ctx context.Context, i *Invitation, userID int64, defaultQuota int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var taken int
		query := `SELECT COUNT(*) FROM doc_members WHERE user_id = ? AND doc_id = ?`
		args := []any{userID, i.DocID}
		if i.Role == "owner" {
			// the new owner may already be a member of this document
			query += ` AND doc_pk <> ?`
			args = append(args, i.DocPK)
		}
		if err := s.row(ctx, tx, query, args...).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return ErrConflict
		}
		n, err := s.exec(ctx, tx, `DELETE FROM doc_invitations WHERE doc_pk = ? AND user_id = ?`, i.DocPK, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if i.Role == "owner" {
			return s.transferOwner(ctx, tx, i, userID, defaultQuota)
		}
		_, err = s.exec(ctx, tx, `INSERT INTO doc_members (doc_pk, user_id, doc_id, role) VALUES (?, ?, ?, ?)`, i.DocPK, userID, i.DocID, i.Role)
		return err
	})
}

// transferOwner makes the invited user the document's owner, in the transaction that took their invitation; the old
// owner becomes a member with write. ErrQuota when the document does not fit into the new owner's storage.
func (s *Store) transferOwner(ctx context.Context, tx *sql.Tx, i *Invitation, userID int64, defaultQuota int64) error {
	if s.postgres {
		// writes to one user's documents wait for each other, so two transfers cannot overshoot the quota; the
		// document's row waits too, so an upload in flight cannot slip past the quota check
		if _, err := s.exec(ctx, tx, `SELECT id FROM users WHERE id = ? FOR NO KEY UPDATE`, userID); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `SELECT pk FROM docs WHERE pk = ? FOR NO KEY UPDATE`, i.DocPK); err != nil {
			return err
		}
	}
	var docBytes int64
	if err := s.row(ctx, tx, `SELECT bytes FROM docs WHERE pk = ?`, i.DocPK).Scan(&docBytes); err != nil {
		return err
	}
	var quota, used int64
	if err := s.row(ctx, tx, `SELECT COALESCE(quota_bytes, ?), (SELECT COALESCE(SUM(bytes), 0) FROM docs WHERE owner_id = ?) FROM users WHERE id = ?`, defaultQuota, userID, userID).Scan(&quota, &used); err != nil {
		return err
	}
	if quota != 0 && used+docBytes > quota {
		return ErrQuota
	}
	// only while the offerer is still the owner: a transfer that another accept finished first ends this one
	n0, err := s.exec(ctx, tx, `UPDATE docs SET owner_id = ? WHERE pk = ? AND owner_id = ?`, userID, i.DocPK, i.OwnerID)
	if err != nil {
		return err
	}
	if n0 == 0 {
		return ErrNotFound
	}
	n, err := s.exec(ctx, tx, `UPDATE doc_members SET role = 'owner' WHERE doc_pk = ? AND user_id = ?`, i.DocPK, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		if _, err := s.exec(ctx, tx, `INSERT INTO doc_members (doc_pk, user_id, doc_id, role) VALUES (?, ?, ?, 'owner')`, i.DocPK, userID, i.DocID); err != nil {
			return err
		}
	}
	if _, err := s.exec(ctx, tx, `UPDATE doc_members SET role = 'write' WHERE doc_pk = ? AND role = 'owner' AND user_id <> ?`, i.DocPK, userID); err != nil {
		return err
	}
	// the deck has a new owner now: no other offer to take it over stays open
	_, err = s.exec(ctx, tx, `DELETE FROM doc_invitations WHERE doc_pk = ? AND role = 'owner' AND user_id <> ?`, i.DocPK, userID)
	return err
}

// Uninvite takes an invitation back, or declines it, with the invitee's copies of the keys — unless they are a
// member already, whose keys stay.
func (s *Store) Uninvite(ctx context.Context, docPK, userID int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n, err := s.exec(ctx, tx, `DELETE FROM doc_invitations WHERE doc_pk = ? AND user_id = ?`, docPK, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		var member int
		if err := s.row(ctx, tx, `SELECT COUNT(*) FROM doc_members WHERE doc_pk = ? AND user_id = ?`, docPK, userID).Scan(&member); err != nil {
			return err
		}
		if member > 0 {
			return nil
		}
		_, err = s.exec(ctx, tx, `DELETE FROM doc_keys WHERE doc_pk = ? AND user_id = ?`, docPK, userID)
		return err
	})
}

// Invited lists who has an invitation to the document and has not answered yet.
func (s *Store) Invited(ctx context.Context, doc *Doc) ([]Member, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT u.id, u.name, i.role FROM doc_invitations i JOIN users u ON u.id = i.user_id WHERE i.doc_pk = ? ORDER BY u.name`), doc.PK)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Member{}
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.UserID, &m.Name, &m.Role); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Block keeps the named user from finding, inviting or sharing with the user, and drops their open invitations to
// the user, whose documents it returns. A name without an account is blocked for whoever takes it later.
func (s *Store) Block(ctx context.Context, userID int64, name string) ([]Invitation, error) {
	name = CleanName(name)
	var dropped []Invitation
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var blockedID sql.NullInt64
		if err := s.row(ctx, tx, `SELECT id FROM users WHERE name = ?`, name).Scan(&blockedID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM user_blocks WHERE user_id = ? AND name = ?`, userID, name); err != nil {
			return err
		}
		var blocked any
		if blockedID.Valid {
			blocked = blockedID.Int64
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO user_blocks (user_id, name, blocked_id, created_at) VALUES (?, ?, ?, ?)`, userID, name, blocked, now()); err != nil {
			return err
		}
		if !blockedID.Valid {
			return nil
		}
		rows, err := tx.QueryContext(ctx, s.q(`SELECT d.pk, d.id FROM doc_invitations i JOIN docs d ON d.pk = i.doc_pk WHERE i.user_id = ? AND d.owner_id = ?`), userID, blockedID.Int64)
		if err != nil {
			return err
		}
		for rows.Next() {
			i := Invitation{OwnerID: blockedID.Int64, Owner: name}
			if err := rows.Scan(&i.DocPK, &i.DocID); err != nil {
				rows.Close()
				return err
			}
			dropped = append(dropped, i)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, i := range dropped {
			if _, err := s.exec(ctx, tx, `DELETE FROM doc_invitations WHERE doc_pk = ? AND user_id = ?`, i.DocPK, userID); err != nil {
				return err
			}
			if _, err := s.exec(ctx, tx, `DELETE FROM doc_keys WHERE doc_pk = ? AND user_id = ?`, i.DocPK, userID); err != nil {
				return err
			}
		}
		return nil
	})
	return dropped, err
}

// Unblock lifts a block, of an account or a name.
func (s *Store) Unblock(ctx context.Context, userID int64, name string) error {
	name = CleanName(name)
	_, err := s.exec(ctx, s.db, `DELETE FROM user_blocks WHERE user_id = ? AND (name = ? OR blocked_id = (SELECT id FROM users WHERE name = ?))`, userID, name, name)
	return err
}

// Blocked lists what the user blocked: an account by its name now, a name without an account as it was given.
func (s *Store) Blocked(ctx context.Context, userID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT COALESCE(u.name, b.name) AS shown FROM user_blocks b LEFT JOIN users u ON u.id = b.blocked_id WHERE b.user_id = ? ORDER BY shown`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// Blocks tells whether the user blocked the other.
func (s *Store) Blocks(ctx context.Context, userID int64, other *User) (bool, error) {
	var n int
	err := s.row(ctx, s.db, `SELECT COUNT(*) FROM user_blocks WHERE user_id = ? AND (blocked_id = ? OR (blocked_id IS NULL AND name = ?))`,
		userID, other.ID, other.Name).Scan(&n)
	return n > 0, err
}

// HidesKey tells whether the user's block hides their key from the other. It does not while the user is a member
// of a deck the other owns, whose new keys the other still wraps for them.
func (s *Store) HidesKey(ctx context.Context, userID int64, other *User) (bool, error) {
	var n int
	err := s.row(ctx, s.db, `SELECT COUNT(*) FROM user_blocks WHERE user_id = ? AND (blocked_id = ? OR (blocked_id IS NULL AND name = ?))
		AND NOT EXISTS (SELECT 1 FROM doc_members m JOIN docs d ON d.pk = m.doc_pk WHERE m.user_id = ? AND d.owner_id = ?)`,
		userID, other.ID, other.Name, userID, other.ID).Scan(&n)
	return n > 0, err
}

// Unshare removes a member (never the owner), their copies of the keys and an open invitation, also one to take
// over the document.
func (s *Store) Unshare(ctx context.Context, doc *Doc, userID int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n, err := s.exec(ctx, tx, `DELETE FROM doc_members WHERE doc_pk = ? AND user_id = ? AND role <> 'owner'`, doc.PK, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM doc_invitations WHERE doc_pk = ? AND user_id = ?`, doc.PK, userID); err != nil {
			return err
		}
		_, err = s.exec(ctx, tx, `DELETE FROM doc_keys WHERE doc_pk = ? AND user_id = ?`, doc.PK, userID)
		return err
	})
}

// MemberIDs lists the ids of the document's members, to tell them about changes.
func (s *Store) MemberIDs(ctx context.Context, doc *Doc) ([]int64, error) {
	members, err := s.Members(ctx, doc)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, len(members))
	for i, m := range members {
		ids[i] = m.UserID
	}
	return ids, nil
}

// --- downloading and deleting the account's data ---

// SharedDocs lists the ids of the account's own documents that have members besides the account: the ones its
// deletion deletes for the others too.
func (s *Store) SharedDocs(ctx context.Context, userID int64) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT DISTINCT d.id FROM docs d JOIN doc_members m ON m.doc_pk = d.pk
		WHERE d.owner_id = ? AND m.user_id <> ? ORDER BY d.id`), userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// AccountData is everything the server holds for an account. The documents, keys and images in it are encrypted by
// the apps; the server cannot read them.
type AccountData struct {
	Name        string
	DisplayName string
	Email       string
	Keys        string
	Docs        []DocData
	Identities  []Identity
	Sessions    []Session
}

// DocData is one of the account's documents with everything the server holds of it. PK is the document's key in
// the database, which locates its images on disk.
type DocData struct {
	PK              int64
	ID, Owner, Role string
	LastSeq, Bytes  int64
	Updates         []Update
	Keys            []DocKey
	Media           []string
}

// Export returns everything the server holds for the account: its documents (its own and those shared with it) with
// all their updates, the keys wrapped for the account, the ids of their images, the identities that sign in to it
// and its sign-ins. It holds nothing the account could not read through the API itself.
func (s *Store) Export(ctx context.Context, userID int64) (*AccountData, error) {
	user, err := s.User(ctx, userID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT d.pk, d.id, (SELECT name FROM users WHERE id = d.owner_id), m.role, d.last_seq, d.bytes
		FROM doc_members m JOIN docs d ON d.pk = m.doc_pk WHERE m.user_id = ? ORDER BY d.id`), userID)
	if err != nil {
		return nil, err
	}
	type row struct {
		pk  int64
		doc DocData
	}
	var found []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.pk, &r.doc.ID, &r.doc.Owner, &r.doc.Role, &r.doc.LastSeq, &r.doc.Bytes); err != nil {
			rows.Close()
			return nil, err
		}
		found = append(found, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// the rows are closed before the documents' own queries: SQLite has one connection
	out := &AccountData{Name: user.Name, DisplayName: user.DisplayName, Email: user.Email, Keys: user.Keys, Docs: []DocData{}}
	for _, r := range found {
		r.doc.PK = r.pk
		doc := &Doc{PK: r.pk, ID: r.doc.ID}
		if r.doc.Updates, err = s.allUpdates(ctx, doc); err != nil {
			return nil, err
		}
		if r.doc.Keys, err = s.DocKeys(ctx, doc, userID); err != nil {
			return nil, err
		}
		media, err := s.MediaIDs(ctx, doc)
		if err != nil {
			return nil, err
		}
		for id := range media {
			r.doc.Media = append(r.doc.Media, id)
		}
		slices.Sort(r.doc.Media)
		out.Docs = append(out.Docs, r.doc)
	}
	if out.Identities, err = s.Identities(ctx, userID); err != nil {
		return nil, err
	}
	if out.Sessions, err = s.Sessions(ctx, userID); err != nil {
		return nil, err
	}
	return out, nil
}

// allUpdates returns every update of the document, oldest first.
func (s *Store) allUpdates(ctx context.Context, doc *Doc) ([]Update, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT seq, data FROM doc_updates WHERE doc_pk = ? ORDER BY seq`), doc.PK)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Update{}
	for rows.Next() {
		var u Update
		if err := rows.Scan(&u.Seq, &u.Data); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// --- audit ---

// AuditEntry is one event of the audit log.
type AuditEntry struct {
	ID      int64
	At      time.Time
	Level   string
	Event   string
	Details []AuditDetail
}

// AuditDetail is one key and value logged with an event.
type AuditDetail struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// AddAudit stores an event of the audit log.
func (s *Store) AddAudit(ctx context.Context, e AuditEntry) error {
	details, err := json.Marshal(e.Details)
	if err != nil {
		return err
	}
	_, err = s.exec(ctx, s.db, `INSERT INTO audit (at, level, event, details) VALUES (?, ?, ?, ?)`, e.At.UnixMilli(), e.Level, e.Event, string(details))
	return err
}

// Audit lists up to limit events of the audit log from since on, newest first; with before > 0 only those older than
// the event of that id.
func (s *Store) Audit(ctx context.Context, since time.Time, before int64, limit int) ([]AuditEntry, error) {
	query := `SELECT id, at, level, event, details FROM audit WHERE at >= ?`
	args := []any{since.UnixMilli()}
	if before > 0 {
		query += ` AND id < ?`
		args = append(args, before)
	}
	rows, err := s.db.QueryContext(ctx, s.q(query+` ORDER BY id DESC LIMIT ?`), append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		var details string
		if err := rows.Scan(&e.ID, &at, &e.Level, &e.Event, &details); err != nil {
			return nil, err
		}
		e.At = time.UnixMilli(at)
		if err := json.Unmarshal([]byte(details), &e.Details); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// PruneAudit deletes the events of the audit log from before a time.
func (s *Store) PruneAudit(ctx context.Context, before time.Time) (int64, error) {
	return s.exec(ctx, s.db, `DELETE FROM audit WHERE at < ?`, before.UnixMilli())
}

// --- invite links ---

// InviteLink is a link an administrator made that creates one account.
type InviteLink struct {
	ID   int64
	Note string
	// CreatedBy is the name of the administrator who made it, empty when the account is gone.
	CreatedBy            string
	CreatedAt, ExpiresAt time.Time
	// Quota is what the account's documents may hold in bytes, 0 for no limit; nil for the server's default.
	Quota *int64
}

// AddInviteLink stores an invite link by its token's hash; expired ones are dropped.
func (s *Store) AddInviteLink(ctx context.Context, hash string, createdBy int64, note string, quota *int64, ttl time.Duration) error {
	var value any
	if quota != nil {
		value = *quota
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM invite_links WHERE expires_at < ?`, now()); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `INSERT INTO invite_links (hash, note, created_by, quota_bytes, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
			hash, note, createdBy, value, now(), time.Now().Add(ttl).UnixMilli())
		return err
	})
}

const inviteLinkColumns = `l.id, l.note, COALESCE(u.name, ''), l.created_at, l.expires_at, l.quota_bytes FROM invite_links l LEFT JOIN users u ON u.id = l.created_by`

func scanInviteLink(row interface{ Scan(...any) error }) (*InviteLink, error) {
	var l InviteLink
	var created, expires int64
	var quota sql.NullInt64
	if err := row.Scan(&l.ID, &l.Note, &l.CreatedBy, &created, &expires, &quota); err != nil {
		return nil, notFound(err)
	}
	l.CreatedAt, l.ExpiresAt = time.UnixMilli(created), time.UnixMilli(expires)
	if quota.Valid {
		l.Quota = &quota.Int64
	}
	return &l, nil
}

// InviteLinks lists the invite links that still work, the newest first.
func (s *Store) InviteLinks(ctx context.Context) ([]InviteLink, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+inviteLinkColumns+` WHERE l.expires_at >= ? ORDER BY l.created_at DESC, l.id DESC`), now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InviteLink
	for rows.Next() {
		l, err := scanInviteLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

// InviteLinkByHash finds the invite link of a token while it works; ErrInviteLinkUsed when it does not.
func (s *Store) InviteLinkByHash(ctx context.Context, hash string) (*InviteLink, error) {
	l, err := scanInviteLink(s.row(ctx, s.db, `SELECT `+inviteLinkColumns+` WHERE l.hash = ? AND l.expires_at >= ?`, hash, now()))
	if errors.Is(err, ErrNotFound) {
		return nil, ErrInviteLinkUsed
	}
	return l, err
}

// DeleteInviteLink withdraws an invite link; ErrNotFound when it is gone already.
func (s *Store) DeleteInviteLink(ctx context.Context, id int64) error {
	n, err := s.exec(ctx, s.db, `DELETE FROM invite_links WHERE id = ?`, id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}
