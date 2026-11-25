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

func TestAnAccountMarkedForDeletion(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ada, _ := s.CreateUser(ctx, "ada", "", "hash")
	bob, _ := s.CreateUser(ctx, "bob", "", "hash")
	grant := Grant{ClientID: "brainspace", UserID: ada.ID, Session: "s1", SessionEnds: time.Now().Add(time.Hour)}
	if err := s.AddTokens(ctx, grant, NewToken{Hash: "refresh1", Kind: "refresh", TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.User(ctx, ada.ID); u.LastSignIn.IsZero() || u.Deleting() {
		t.Fatalf("after signing in: %+v", u)
	}
	at := time.Now().Add(time.Hour)
	if err := s.MarkForDeletion(ctx, ada.ID, at); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.User(ctx, ada.ID); u.DeleteAt.UnixMilli() != at.UnixMilli() {
		t.Fatalf("the marked account: %+v", u)
	}
	if sessions, _ := s.Sessions(ctx, ada.ID); len(sessions) != 0 {
		t.Fatalf("the marked account is still signed in: %v", sessions)
	}
	// it signs in to the account page only
	grant.Session = "s2"
	if err := s.AddTokens(ctx, grant, NewToken{Hash: "refresh2", Kind: "refresh", TTL: time.Hour}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a sign-in of the marked account: %v", err)
	}
	if err := s.AddBrowserSession(ctx, "browser", ada.ID, "", "", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TokenUser(ctx, "browser", "browser"); err != nil {
		t.Fatalf("the account page of the marked account: %v", err)
	}
	if due, _ := s.DueForDeletion(ctx, time.Now()); len(due) != 0 {
		t.Fatalf("due before its time: %v", due)
	}
	if due, _ := s.DueForDeletion(ctx, at); len(due) != 1 || due[0].ID != ada.ID {
		t.Fatalf("due at its time: %v", due)
	}
	if err := s.KeepAccount(ctx, ada.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.KeepAccount(ctx, ada.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("keeping twice: %v", err)
	}
	if err := s.KeepAccount(ctx, bob.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("keeping an account not marked: %v", err)
	}
	if err := s.AddTokens(ctx, grant, NewToken{Hash: "refresh2", Kind: "refresh", TTL: time.Hour}); err != nil {
		t.Fatalf("a sign-in of the kept account: %v", err)
	}
	if err := s.SetDisplayName(ctx, ada.ID, "Ada Lovelace"); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.User(ctx, ada.ID); u.DisplayName != "Ada Lovelace" || u.Deleting() {
		t.Fatalf("the kept account: %+v", u)
	}
}

func TestTheLastSignInMigrationStartsFromTheSessions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	all := migrations
	defer func() { migrations = all }()
	cut := slices.IndexFunc(all, func(m string) bool { return strings.Contains(m, "last_sign_in_at") })
	migrations = all[:cut]
	s, err := Open(ctx, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO users (name, created_at) VALUES ('ada', 1)`,
		`INSERT INTO users (name, created_at) VALUES ('bob', 1)`,
		`INSERT INTO sessions (id, user_id, created_at, last_used_at) VALUES ('a', 1, 1000, 5000)`,
		`INSERT INTO sessions (id, user_id, created_at, last_used_at) VALUES ('b', 1, 3000, 4000)`,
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
	if ada, _ := s.UserByName(ctx, "ada"); ada.LastSignIn.UnixMilli() != 3000 {
		t.Fatalf("ada's last sign-in: %v", ada.LastSignIn)
	}
	if bob, _ := s.UserByName(ctx, "bob"); !bob.LastSignIn.IsZero() {
		t.Fatalf("bob's last sign-in: %v", bob.LastSignIn)
	}
}
