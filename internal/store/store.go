// Package store keeps the server's data: accounts, tokens, who may use which document, and the documents' updates.
// The content itself is encrypted by the apps; to the server it is bytes.
//
// The same code runs on SQLite (built in, the default) and Postgres. The SQL is written for both: `?` placeholders
// are rewritten for Postgres, and the migrations name the few types that differ.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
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
-- a deck shared with someone who has not accepted yet, whose copies of its keys wait in doc_keys
CREATE TABLE doc_invitations (
  doc_pk     BIGINT NOT NULL REFERENCES docs (pk) ON DELETE CASCADE,
  user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  role       TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (doc_pk, user_id)
);
CREATE INDEX doc_invitations_user ON doc_invitations (user_id);
-- user_id does not want to hear from the account blocked_id, or, for a name without an account, from whoever takes
-- the name later. The name is kept either way, so the list of blocks looks the same for both.
CREATE TABLE user_blocks (
  user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  blocked_id BIGINT REFERENCES users (id) ON DELETE SET NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, name)
);
CREATE INDEX user_blocks_blocked ON user_blocks (blocked_id);
-- counts up whenever the public key changes, so apps notice a new one
ALTER TABLE users ADD COLUMN key_version BIGINT NOT NULL DEFAULT 0;
UPDATE users SET key_version = 1 WHERE public_key <> '';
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
}

const userColumns = `id, name, email, password_hash, disabled, email_verified, keys, public_key, key_version`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var disabled, verified int
	if err := row.Scan(&u.ID, &u.Name, &u.Email, &u.PasswordHash, &disabled, &verified, &u.Keys, &u.PublicKey, &u.KeyVersion); err != nil {
		return nil, notFound(err)
	}
	u.Disabled = disabled != 0
	u.EmailVerified = verified != 0
	return &u, nil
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
func (s *Store) SetEmail(ctx context.Context, id int64, email string, verified bool) error {
	v := 0
	if verified {
		v = 1
	}
	_, err := s.exec(ctx, s.db, `UPDATE users SET email = ?, email_verified = ? WHERE id = ?`, CleanName(email), v, id)
	return userConflict(err)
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
		for _, query := range []string{`DELETE FROM mail_tokens WHERE user_id = ?`, `DELETE FROM tokens WHERE user_id = ?`} {
			if _, err := s.exec(ctx, tx, query, user.ID); err != nil {
				return err
			}
		}
		_, err := s.exec(ctx, tx, `UPDATE users SET password_hash = ?, email_verified = 1 WHERE id = ?`, passwordHash, user.ID)
		return err
	})
}

// Users lists all accounts.
func (s *Store) Users(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM users ORDER BY name`)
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

// SetPassword sets the account's password hash.
func (s *Store) SetPassword(ctx context.Context, id int64, hash string) error {
	_, err := s.exec(ctx, s.db, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, id)
	return err
}

// SetDisabled blocks or unblocks an account; blocking also signs it out everywhere.
func (s *Store) SetDisabled(ctx context.Context, id int64, disabled bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		v := 0
		if disabled {
			v = 1
			if _, err := s.exec(ctx, tx, `DELETE FROM tokens WHERE user_id = ?`, id); err != nil {
				return err
			}
		}
		_, err := s.exec(ctx, tx, `UPDATE users SET disabled = ? WHERE id = ?`, v, id)
		return err
	})
}

// SetKeys stores the user's encrypted key material and the public key others share with.
func (s *Store) SetKeys(ctx context.Context, id int64, keys, publicKey string) error {
	_, err := s.exec(ctx, s.db, `UPDATE users SET keys = ?, key_version = key_version + CASE WHEN public_key = ? THEN 0 ELSE 1 END, public_key = ? WHERE id = ?`, keys, publicKey, publicKey, id)
	return err
}

// UserByIdentity finds the account an OIDC identity belongs to.
func (s *Store) UserByIdentity(ctx context.Context, issuer, subject string) (*User, error) {
	return scanUser(s.row(ctx, s.db, `SELECT `+userColumns+` FROM users WHERE id = (SELECT user_id FROM identities WHERE issuer = ? AND subject = ?)`, issuer, subject))
}

// CreateIdentityUser makes an account for an OIDC identity; a taken name gets a number, and an address another
// account has is left out.
func (s *Store) CreateIdentityUser(ctx context.Context, issuer, subject, name, email string) (*User, error) {
	base := CleanName(name)
	if base == "" {
		base = "user"
	}
	var user *User
	for n := 1; ; n++ {
		candidate := base
		if n > 1 {
			candidate = base + strconv.Itoa(n)
		}
		u, err := s.CreateUser(ctx, candidate, email, "")
		if errors.Is(err, ErrEmailTaken) && email != "" {
			email = ""
			n--
			continue
		}
		if errors.Is(err, ErrConflict) && n < 1000 {

			continue
		}
		if err != nil {
			return nil, err
		}
		user = u
		break
	}
	_, err := s.exec(ctx, s.db, `INSERT INTO identities (issuer, subject, user_id) VALUES (?, ?, ?)`, issuer, subject, user.ID)
	return user, err
}

// --- signing in ---

// AuthRequest is a sign-in in progress.
type AuthRequest struct {
	ID          string
	RedirectURI string
	Challenge   string
	State       string
	Provider    string
	Nonce       string
	// ProviderVerifier is the PKCE verifier of the request to the provider.
	ProviderVerifier string
	UserID           int64
}

// CreateAuthRequest remembers what an app asked for when it sent the user to sign in.
func (s *Store) CreateAuthRequest(ctx context.Context, r AuthRequest, ttl time.Duration) error {
	_, _ = s.exec(ctx, s.db, `DELETE FROM auth_requests WHERE expires_at < ?`, now())
	_, err := s.exec(ctx, s.db, `INSERT INTO auth_requests (id, redirect_uri, challenge, state, expires_at) VALUES (?, ?, ?, ?, ?)`,
		r.ID, r.RedirectURI, r.Challenge, r.State, time.Now().Add(ttl).UnixMilli())
	return err
}

const authColumns = `id, redirect_uri, challenge, state, provider, nonce, provider_verifier, COALESCE(user_id, 0)`

func scanAuth(row *sql.Row) (*AuthRequest, error) {
	var r AuthRequest
	if err := row.Scan(&r.ID, &r.RedirectURI, &r.Challenge, &r.State, &r.Provider, &r.Nonce, &r.ProviderVerifier, &r.UserID); err != nil {
		return nil, notFound(err)
	}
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

// CompleteAuthRequest notes who signed in and the code (hashed) the app will exchange.
func (s *Store) CompleteAuthRequest(ctx context.Context, id string, userID int64, codeHash string, ttl time.Duration) error {
	n, err := s.exec(ctx, s.db, `UPDATE auth_requests SET user_id = ?, code_hash = ?, expires_at = ? WHERE id = ? AND code_hash = ''`,
		userID, codeHash, time.Now().Add(ttl).UnixMilli(), id)
	if err == nil && n == 0 {
		return ErrNotFound
	}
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
// renewed, and the refresh token whose use issued them, if any.
type Grant struct {
	UserID      int64
	Session     string
	SessionEnds time.Time
	Parent      string
}

// AddTokens stores tokens of a grant by their hashes; none works past the end of the session.
func (s *Store) AddTokens(ctx context.Context, grant Grant, tokens ...NewToken) error {
	_, _ = s.exec(ctx, s.db, `DELETE FROM tokens WHERE expires_at < ?`, now())
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, t := range tokens {
			expires := time.Now().Add(t.TTL)
			if expires.After(grant.SessionEnds) {
				expires = grant.SessionEnds
			}
			if _, err := s.exec(ctx, tx, `INSERT INTO tokens (hash, user_id, kind, session, parent, session_ends, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				t.Hash, grant.UserID, t.Kind, grant.Session, grant.Parent, grant.SessionEnds.UnixMilli(), expires.UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	})
}

// ErrReused is returned for a refresh token that was used before: the session it belongs to has been ended.
var ErrReused = errors.New("the refresh token was used before")

// UseRefreshToken takes a refresh token and returns the grant to issue the next tokens for. A token works once;
// within grace after that it works one more time, in place of the tokens its first use issued (whose answer may
// not have arrived). Any other reuse means someone else has a copy: it ends the session and returns ErrReused.
// sessionEnds is the end of a session that has none noted yet.
func (s *Store) UseRefreshToken(ctx context.Context, hash string, grace time.Duration, sessionEnds time.Time) (*Grant, error) {
	var grant *Grant
	reused := ""
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var userID, usedAt, ends int64
		var session string
		var regranted int
		query := `SELECT user_id, session, used_at, regranted, session_ends FROM tokens WHERE hash = ? AND kind = 'refresh' AND expires_at >= ?`
		if s.postgres {
			// two uses at once: the second waits and sees the first
			query += ` FOR UPDATE`
		}
		err := s.row(ctx, tx, query, hash, now()).Scan(&userID, &session, &usedAt, &regranted, &ends)
		if err != nil {
			return notFound(err)
		}
		switch {
		case usedAt == 0:
			if _, err := s.exec(ctx, tx, `UPDATE tokens SET used_at = ? WHERE hash = ?`, now(), hash); err != nil {
				return err
			}
		case regranted == 0 && now()-usedAt <= grace.Milliseconds():
			if _, err := s.exec(ctx, tx, `DELETE FROM tokens WHERE parent = ?`, hash); err != nil {
				return err
			}
			if _, err := s.exec(ctx, tx, `UPDATE tokens SET regranted = 1 WHERE hash = ?`, hash); err != nil {
				return err
			}
		default:
			reused = session
			_, err := s.exec(ctx, tx, `DELETE FROM tokens WHERE session = ?`, session)
			return err
		}
		grant = &Grant{UserID: userID, Session: session, SessionEnds: sessionEnds, Parent: hash}
		if ends != 0 {
			grant.SessionEnds = time.UnixMilli(ends)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if reused != "" {
		return nil, ErrReused
	}
	if u, err := s.User(ctx, grant.UserID); err != nil || u.Disabled {
		return nil, ErrNotFound
	}
	return grant, nil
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
	if u.Disabled {
		return nil, "", ErrNotFound
	}
	return u, session, nil
}

// DeleteSession removes all tokens of a sign-in.
func (s *Store) DeleteSession(ctx context.Context, session string) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM tokens WHERE session = ?`, session)
	return err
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

// Usage is how many bytes the user's own documents hold.
func (s *Store) Usage(ctx context.Context, userID int64) (int64, error) {
	var n int64
	err := s.row(ctx, s.db, `SELECT COALESCE(SUM(bytes), 0) FROM docs WHERE owner_id = ?`, userID).Scan(&n)
	return n, err
}

// AddUpdate appends an update and returns its number.
func (s *Store) AddUpdate(ctx context.Context, doc *Doc, data []byte) (int64, error) {
	var seq int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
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

// Updates returns the document's updates after a number, up to about maxBytes, and how many it has in all.
func (s *Store) Updates(ctx context.Context, doc *Doc, after int64, maxBytes int) ([]Update, int, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT seq, data FROM doc_updates WHERE doc_pk = ? AND seq > ? ORDER BY seq`), doc.PK, after)
	if err != nil {
		return nil, 0, err
	}
	var out []Update
	size := 0
	for rows.Next() && (size < maxBytes || len(out) == 0) {
		var u Update
		if err := rows.Scan(&u.Seq, &u.Data); err != nil {
			rows.Close()
			return nil, 0, err
		}
		size += len(u.Data)
		out = append(out, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	var count int
	err = s.row(ctx, s.db, `SELECT COUNT(*) FROM doc_updates WHERE doc_pk = ?`, doc.PK).Scan(&count)
	return out, count, err
}

// Snapshot replaces the updates up to a number by one that holds them all.
func (s *Store) Snapshot(ctx context.Context, doc *Doc, upto int64, data []byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var freed int64
		if err := s.row(ctx, tx, `SELECT COALESCE(SUM(LENGTH(data)), 0) FROM doc_updates WHERE doc_pk = ? AND seq <= ?`, doc.PK, upto).Scan(&freed); err != nil {
			return err
		}
		if n, err := s.exec(ctx, tx, `DELETE FROM doc_updates WHERE doc_pk = ? AND seq <= ?`, doc.PK, upto); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO doc_updates (doc_pk, seq, data, created_at) VALUES (?, ?, ?, ?)`, doc.PK, upto, data, now()); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `UPDATE docs SET bytes = bytes - ? + ? WHERE pk = ?`, freed, len(data), doc.PK)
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

// AddMedia notes an image that was stored; false when it was there already.
func (s *Store) AddMedia(ctx context.Context, doc *Doc, id string, size int64) (bool, error) {
	added := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := s.row(ctx, tx, `SELECT COUNT(*) FROM media WHERE doc_pk = ? AND id = ?`, doc.PK, id).Scan(&n); err != nil || n > 0 {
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
func (s *Store) Share(ctx context.Context, doc *Doc, userID int64, role string, keys []DocKey) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var other int64
		err := s.row(ctx, tx, `SELECT doc_pk FROM doc_members WHERE user_id = ? AND doc_id = ?`, userID, doc.ID).Scan(&other)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := s.exec(ctx, tx, `INSERT INTO doc_members (doc_pk, user_id, doc_id, role) VALUES (?, ?, ?, ?)`, doc.PK, userID, doc.ID, role); err != nil {
				return err
			}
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
// accept. Inviting again changes the role and adds keys; for someone who is a member by now it changes their role,
// and invited is false. ErrConflict when the user has another document of that id, as for Share.
func (s *Store) Invite(ctx context.Context, doc *Doc, userID int64, role string, keys []DocKey) (invited bool, err error) {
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
			return s.putDocKeys(ctx, tx, doc.PK, userID, keys)
		}
		invited = true
		if _, err := s.exec(ctx, tx, `INSERT INTO doc_invitations (doc_pk, user_id, role, created_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (doc_pk, user_id) DO UPDATE SET role = excluded.role`, doc.PK, userID, role, now()); err != nil {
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
	DocPK   int64
	DocID   string
	OwnerID int64
	Owner   string
	Role    string
	At      int64
}

// Invitations lists what is offered to the user, oldest first.
func (s *Store) Invitations(ctx context.Context, userID int64) ([]Invitation, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT d.pk, d.id, d.owner_id, u.name, i.role, i.created_at FROM doc_invitations i
		JOIN docs d ON d.pk = i.doc_pk JOIN users u ON u.id = d.owner_id WHERE i.user_id = ? AND u.disabled = 0 ORDER BY i.created_at, d.pk`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Invitation{}
	for rows.Next() {
		var i Invitation
		if err := rows.Scan(&i.DocPK, &i.DocID, &i.OwnerID, &i.Owner, &i.Role, &i.At); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// Invitation finds what the owner offered the user under that document id.
func (s *Store) Invitation(ctx context.Context, userID int64, owner, docID string) (*Invitation, error) {
	var i Invitation
	err := s.row(ctx, s.db, `SELECT d.pk, d.id, d.owner_id, u.name, i.role, i.created_at FROM doc_invitations i
		JOIN docs d ON d.pk = i.doc_pk JOIN users u ON u.id = d.owner_id WHERE i.user_id = ? AND u.name = ? AND d.id = ? AND u.disabled = 0`, userID, CleanName(owner), docID).
		Scan(&i.DocPK, &i.DocID, &i.OwnerID, &i.Owner, &i.Role, &i.At)
	if err != nil {
		return nil, notFound(err)
	}
	return &i, nil
}

// Accept makes the user a member with the role they were invited with. ErrConflict when they have a document of
// that id already.
func (s *Store) Accept(ctx context.Context, i *Invitation, userID int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var taken int
		if err := s.row(ctx, tx, `SELECT COUNT(*) FROM doc_members WHERE user_id = ? AND doc_id = ?`, userID, i.DocID).Scan(&taken); err != nil {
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
		_, err = s.exec(ctx, tx, `INSERT INTO doc_members (doc_pk, user_id, doc_id, role) VALUES (?, ?, ?, ?)`, i.DocPK, userID, i.DocID, i.Role)
		return err
	})
}

// Uninvite takes an invitation back, or declines it, with the invitee's copies of the keys.
func (s *Store) Uninvite(ctx context.Context, docPK, userID int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n, err := s.exec(ctx, tx, `DELETE FROM doc_invitations WHERE doc_pk = ? AND user_id = ?`, docPK, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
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

// Unshare removes a member (never the owner) and their copies of the keys.
func (s *Store) Unshare(ctx context.Context, doc *Doc, userID int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n, err := s.exec(ctx, tx, `DELETE FROM doc_members WHERE doc_pk = ? AND user_id = ? AND role <> 'owner'`, doc.PK, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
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
