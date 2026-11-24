package server

import (
	"bufio"
	"context"
	"encoding/json"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// audited is the stored audit log, oldest first, one event a line: level, event and its details as key=value.
func (f *fixture) audited() string {
	f.t.Helper()
	entries, err := f.store.Audit(context.Background(), time.Time{}, 0, 1000)
	if err != nil {
		f.t.Fatal(err)
	}
	var b strings.Builder
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		b.WriteString(e.Level + " " + e.Event)
		for _, d := range e.Details {
			b.WriteString(" " + d.Key + "=" + d.Value)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// auditLines makes the server write its audit lines into the returned builder.
func (f *fixture) auditLines() *strings.Builder {
	var lines strings.Builder
	f.srv.auditLines = slog.New(slog.NewJSONHandler(&lines, nil))
	return &lines
}

func TestAuditEventsAreStoredAndWrittenAsJSONLines(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			lines := f.auditLines()
			f.addUser("ada", "password of ada")
			f.signIn("ada", "password of ada")
			if audited := f.audited(); !strings.Contains(audited, "INFO signed in user=ada with=password address=127.0.0.1") {
				t.Fatalf("not stored:\n%s", audited)
			}
			var line map[string]any
			scanner := bufio.NewScanner(strings.NewReader(lines.String()))
			for scanner.Scan() {
				if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
					t.Fatalf("not a JSON line: %s", scanner.Text())
				}
			}
			if line["msg"] != "signed in" || line["level"] != "INFO" || line["user"] != "ada" || line["with"] != "password" || line["time"] == nil {
				t.Fatalf("the last line: %v\n%s", line, lines.String())
			}
		})
	}
}

func TestNoAuditEventsAreStoredWithoutRetention(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.AuditRetention = 0 })
	lines := f.auditLines()
	f.addUser("ada", "password of ada")
	f.signIn("ada", "password of ada")
	if audited := f.audited(); audited != "" {
		t.Fatalf("stored with AUDIT_DAYS=0:\n%s", audited)
	}
	if !strings.Contains(lines.String(), `"msg":"signed in"`) {
		t.Fatalf("no JSON line: %s", lines.String())
	}
}

func TestOldAuditEventsArePruned(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, func(c *config.Config) { c.AuditRetention = 24 * time.Hour })
			ctx := context.Background()
			for _, e := range []store.AuditEntry{
				{At: time.Now().Add(-25 * time.Hour), Level: "INFO", Event: "too old"},
				{At: time.Now().Add(-23 * time.Hour), Level: "INFO", Event: "recent"},
			} {
				if err := f.store.AddAudit(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			// as if the server had run for an hour since its start pruned
			f.srv.swept.forget("audit")
			f.addUser("ada", "password of ada")
			f.signIn("ada", "password of ada")
			audited := f.audited()
			if strings.Contains(audited, "too old") || !strings.Contains(audited, "INFO recent") || !strings.Contains(audited, "INFO signed in user=ada") {
				t.Fatalf("after an event:\n%s", audited)
			}
		})
	}
}

func TestTheAdminPageListsTheAuditLog(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			f.addUser("ada", "correct horse battery")
			ada, _ := f.store.UserByName(ctx, "ada")
			if err := f.store.SetRole(ctx, ada.ID, store.RoleAdmin); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-time.Hour)
			for i := range auditPageSize + 5 {
				e := store.AuditEntry{At: old, Level: "INFO", Event: "event " + strconv.Itoa(i), Details: []store.AuditDetail{{Key: "user", Value: "<bob>"}}}
				if i == 0 {
					e.Level = "WARN"
				}
				if err := f.store.AddAudit(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			window, page := f.adminWindow("ada", "correct horse battery")
			for _, want := range []string{"Audit log", "signed in to the account page", `<span class="muted">user</span> &lt;bob&gt;`, "event 54", "Older"} {
				if !strings.Contains(page, want) {
					t.Errorf("the newest page has no %q\n%s", want, page)
				}
			}
			if strings.Contains(page, ">event 5<") || strings.Contains(page, ">Newest<") {
				t.Errorf("the newest page goes too far back\n%s", page)
			}
			older := regexp.MustCompile(`href="(/admin\?before=\d+)#audit">Older`).FindStringSubmatch(page)
			if older == nil {
				t.Fatalf("no link to older events\n%s", page)
			}
			status, page := get(t, window, f.server.URL+older[1])
			if status != 200 || !strings.Contains(page, `class="warning">event 0<`) || !strings.Contains(page, ">event 5<") ||
				strings.Contains(page, ">event 6<") || !strings.Contains(page, ">Newest<") || strings.Contains(page, ">Older<") {
				t.Fatalf("the older page: %d\n%s", status, page)
			}
		})
	}
}

func TestTheAdminPageSaysWhenNoAuditEventsAreKept(t *testing.T) {
	f := start(t, "", func(c *config.Config) { c.AuditRetention = 0 })
	f.addUser("ada", "correct horse battery")
	ada, _ := f.store.UserByName(context.Background(), "ada")
	if err := f.store.SetRole(context.Background(), ada.ID, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if _, page := f.adminWindow("ada", "correct horse battery"); !strings.Contains(page, "AUDIT_DAYS is 0") {
		t.Fatalf("no word on AUDIT_DAYS\n%s", page)
	}
}

func TestTheServerPrunesTheAuditLogAtStart(t *testing.T) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) {
			f := start(t, database, nil)
			ctx := context.Background()
			for _, e := range []store.AuditEntry{
				{At: time.Now().Add(-48 * time.Hour), Level: "INFO", Event: "two days ago"},
				{At: time.Now().Add(-time.Hour), Level: "INFO", Event: "an hour ago"},
			} {
				if err := f.store.AddAudit(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			f.cfg.AuditRetention = 24 * time.Hour
			if _, err := New(ctx, f.cfg, f.store, f.srv.log); err != nil {
				t.Fatal(err)
			}
			if audited := f.audited(); audited != "INFO an hour ago\n" {
				t.Fatalf("after a start with a day:\n%s", audited)
			}
			f.cfg.AuditRetention = 0
			if _, err := New(ctx, f.cfg, f.store, f.srv.log); err != nil {
				t.Fatal(err)
			}
			if audited := f.audited(); audited != "" {
				t.Fatalf("after a start with AUDIT_DAYS=0:\n%s", audited)
			}
		})
	}
}
