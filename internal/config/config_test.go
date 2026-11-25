package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, yaml string, env map[string]string) (*Config, error) {
	t.Helper()
	for _, name := range []string{"PORT", "PUBLIC_URL", "DATABASE_URL", "TLS_CERT", "TLS_KEY", "MAX_UPLOAD_MB", "QUOTA_MB", "SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "SMTP_TLS", "RATE_LIMIT", "TRUSTED_PROXY", "SESSION_MAX_DAYS", "MEMBER_WRITES_PER_MINUTE", "MEMBER_MB_PER_DAY", "WEB_APP_DIR", "WEB_APP"} {
		t.Setenv(name, "")
	}
	file := filepath.Join(t.TempDir(), "config.yaml")
	if yaml != "" {
		if err := os.WriteFile(file, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CONFIG_FILE", file)
	} else {
		t.Setenv("CONFIG_FILE", "")
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	return Load()
}

func TestDefaults(t *testing.T) {
	c, err := load(t, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Auth.Local.Enabled || c.Auth.Local.Registration != RegistrationClosed || len(c.Auth.OIDC.Providers) != 0 || c.Listen != ":8080" || c.DatabaseURL != "" || c.QuotaBytes != 2048<<20 || c.RateLimit != 30 || c.SessionLifetime != 365*24*time.Hour || len(c.TrustedProxies) != 0 ||
		c.MemberWritesPerMinute != 120 || c.MemberBytesPerDay != 512<<20 {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestProviders(t *testing.T) {
	yaml := `
auth:
  local: { enabled: false }
  oidc:
    enabled: true
    providers:
      - { id: one, issuer: https://one.example, client_id: a, client_secret_env: SECRET_ONE }
      - { id: two, name: Second, issuer: https://two.example, client_id: b, create_users: true, scopes: [openid], allowed_domains: ["@Example.org"], required_claim: { name: groups, value: brainspace } }
`
	c, err := load(t, yaml, map[string]string{"SECRET_ONE": "s3cret", "PUBLIC_URL": "https://sync.example.org/", "QUOTA_MB": "0"})
	if err != nil {
		t.Fatal(err)
	}
	p := c.Auth.OIDC.Providers
	if c.Auth.Local.Enabled || len(p) != 2 || p[0].ClientSecret != "s3cret" || p[0].Name != "one" || p[0].CreatesUsers() || len(p[0].Scopes) != 3 || !p[1].CreatesUsers() || p[1].Name != "Second" ||
		len(p[1].AllowedDomains) != 1 || p[1].AllowedDomains[0] != "example.org" || p[1].RequiredClaim.Name != "groups" {
		t.Fatalf("providers: %+v", p)
	}
	if c.PublicURL != "https://sync.example.org" || c.QuotaBytes != 0 {
		t.Fatalf("env: %+v", c)
	}
}

func TestRefused(t *testing.T) {
	cases := map[string]struct {
		yaml string
		env  map[string]string
		want string
	}{
		"nobody can sign in":                {"auth:\n  local: { enabled: false }\n", nil, "nobody could sign in"},
		"oidc off hides providers":          {"auth:\n  local: { enabled: false }\n  oidc:\n    enabled: false\n    providers:\n      - { id: a, issuer: https://x, client_id: c }\n", nil, "nobody could sign in"},
		"a secret that is not set":          {"auth:\n  oidc:\n    enabled: true\n    providers:\n      - { id: a, issuer: https://x, client_id: c, client_secret_env: NOT_SET_ANYWHERE }\n", nil, "NOT_SET_ANYWHERE is empty"},
		"two providers of one id":           {"auth:\n  oidc:\n    enabled: true\n    providers:\n      - { id: a, issuer: https://x, client_id: c }\n      - { id: a, issuer: https://y, client_id: c }\n", nil, "unique"},
		"a provider without issuer":         {"auth:\n  oidc:\n    enabled: true\n    providers:\n      - { id: a, client_id: c }\n", nil, "issuer and client_id"},
		"no address":                        {"", map[string]string{"PUBLIC_URL": "sync.example.org"}, "PUBLIC_URL"},
		"half of TLS":                       {"", map[string]string{"TLS_CERT": "/cert.pem"}, "TLS_CERT and TLS_KEY"},
		"a quota that is no number":         {"", map[string]string{"QUOTA_MB": "lots"}, "QUOTA_MB"},
		"mail without a sender":             {"", map[string]string{"SMTP_HOST": "smtp.example.org"}, "SMTP_FROM"},
		"mail with an unknown TLS":          {"", map[string]string{"SMTP_HOST": "smtp.example.org", "SMTP_FROM": "a@example.org", "SMTP_TLS": "maybe"}, "SMTP_TLS"},
		"a lifetime that is no number":      {"", map[string]string{"SESSION_MAX_DAYS": "-1"}, "SESSION_MAX_DAYS"},
		"a rate that is no number":          {"", map[string]string{"RATE_LIMIT": "many"}, "RATE_LIMIT"},
		"a proxy that is no address":        {"", map[string]string{"TRUSTED_PROXY": "10.0.0.1, proxy.local"}, "TRUSTED_PROXY"},
		"an origin with a path":             {"", map[string]string{"CORS_ORIGINS": "https://app.example.org/app"}, "CORS_ORIGINS"},
		"every origin":                      {"", map[string]string{"CORS_ORIGINS": "*"}, "CORS_ORIGINS"},
		"a wildcard origin":                 {"", map[string]string{"CORS_ORIGINS": "https://*.example.org"}, "CORS_ORIGINS"},
		"invitations neither way":           {"", map[string]string{"INVITATIONS": "sometimes"}, "INVITATIONS"},
		"an invitation limit below 0":       {"", map[string]string{"INVITE_LIMIT": "-1"}, "INVITE_LIMIT"},
		"audit days that are no number":     {"", map[string]string{"AUDIT_DAYS": "forever"}, "AUDIT_DAYS"},
		"audit days past a time.Duration":   {"", map[string]string{"AUDIT_DAYS": "999999"}, "AUDIT_DAYS"},
		"deletion days below 0":             {"", map[string]string{"ACCOUNT_DELETION_DAYS": "-1"}, "ACCOUNT_DELETION_DAYS"},
		"member writes that are no number":  {"", map[string]string{"MEMBER_WRITES_PER_MINUTE": "-5"}, "MEMBER_WRITES_PER_MINUTE"},
		"member bytes that are no number":   {"", map[string]string{"MEMBER_MB_PER_DAY": "a lot"}, "MEMBER_MB_PER_DAY"},
		"member bytes below one upload":     {"", map[string]string{"MEMBER_MB_PER_DAY": "10", "MAX_UPLOAD_MB": "64"}, "at least MAX_UPLOAD_MB"},
		"an allowed address, not a domain":  {"auth:\n  oidc:\n    enabled: true\n    providers:\n      - { id: a, issuer: https://x, client_id: c, allowed_domains: [ada@example.org] }\n", nil, "allowed_domains"},
		"a claim without a value":           {"auth:\n  oidc:\n    enabled: true\n    providers:\n      - { id: a, issuer: https://x, client_id: c, required_claim: { name: groups } }\n", nil, "required_claim"},
		"an admin claim without a value":    {"auth:\n  oidc:\n    enabled: true\n    providers:\n      - { id: a, issuer: https://x, client_id: c, admin_claim: { name: groups } }\n", nil, "admin_claim"},
		"two providers with an admin claim": {"auth:\n  oidc:\n    enabled: true\n    providers:\n      - { id: a, issuer: https://x, client_id: c, admin_claim: { name: g, value: v } }\n      - { id: b, issuer: https://y, client_id: c, admin_claim: { name: g, value: v } }\n", nil, "only one provider"},
		"two providers with a quota claim":  {"auth:\n  oidc:\n    enabled: true\n    providers:\n      - { id: a, issuer: https://x, client_id: c, quota_claim: q }\n      - { id: b, issuer: https://y, client_id: c, quota_claim: q }\n", nil, "only one provider"},
		"broken yaml":                       {"auth: [", nil, "config.yaml"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, c.yaml, c.env); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error with %q", err, c.want)
			}
		})
	}
}

func TestMail(t *testing.T) {
	c, err := load(t, "", nil)
	if err != nil || c.Mail.Enabled() {
		t.Fatalf("mail without a host: %+v %v", c.Mail, err)
	}
	c, err = load(t, "", map[string]string{"SMTP_HOST": "smtp.example.org", "SMTP_FROM": "BrainSpace <sync@example.org>"})
	if err != nil || !c.Mail.Enabled() || c.Mail.Port != "587" || c.Mail.TLS != "starttls" {
		t.Fatalf("mail defaults: %+v %v", c.Mail, err)
	}
	c, err = load(t, "", map[string]string{"SMTP_HOST": "smtp.example.org", "SMTP_FROM": "sync@example.org", "SMTP_TLS": "TLS"})
	if err != nil || c.Mail.Port != "465" {
		t.Fatalf("mail with TLS: %+v %v", c.Mail, err)
	}
}

func TestTrustedProxies(t *testing.T) {
	c, err := load(t, "", map[string]string{"TRUSTED_PROXY": "10.1.2.3/8, 192.168.1.2 ::1", "RATE_LIMIT": "0"})
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, p := range c.TrustedProxies {
		got = append(got, p.String())
	}
	if strings.Join(got, " ") != "10.0.0.0/8 192.168.1.2/32 ::1/128" || c.RateLimit != 0 {
		t.Fatalf("proxies %v, rate %d", got, c.RateLimit)
	}
}

func TestMemberLimits(t *testing.T) {
	c, err := load(t, "", map[string]string{"MEMBER_WRITES_PER_MINUTE": "0", "MEMBER_MB_PER_DAY": "0", "MAX_UPLOAD_MB": "64"})
	if err != nil || c.MemberWritesPerMinute != 0 || c.MemberBytesPerDay != 0 {
		t.Fatalf("no member limits: %+v %v", c, err)
	}
	c, err = load(t, "", map[string]string{"MEMBER_WRITES_PER_MINUTE": "10", "MEMBER_MB_PER_DAY": "64", "MAX_UPLOAD_MB": "64"})
	if err != nil || c.MemberWritesPerMinute != 10 || c.MemberBytesPerDay != 64<<20 {
		t.Fatalf("member limits: %+v %v", c, err)
	}
	c, err = load(t, "", map[string]string{"MAX_UPLOAD_MB": "1024"})
	if err != nil || c.MemberBytesPerDay != 1024<<20 {
		t.Fatalf("the default with large uploads: %+v %v", c, err)
	}
}
func TestInvitationSettings(t *testing.T) {
	c, err := load(t, "", nil)
	if err != nil || c.InvitationsRequired || c.InviteLimit != 30 {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	c, err = load(t, "", map[string]string{"INVITATIONS": "required", "INVITE_LIMIT": "0"})
	if err != nil || !c.InvitationsRequired || c.InviteLimit != 0 {
		t.Fatalf("set: %+v %v", c, err)
	}
}

func TestAuditRetention(t *testing.T) {
	c, err := load(t, "", nil)
	if err != nil || c.AuditRetention != 90*24*time.Hour {
		t.Fatalf("default: %+v %v", c, err)
	}
	c, err = load(t, "", map[string]string{"AUDIT_DAYS": "0"})
	if err != nil || c.AuditRetention != 0 {
		t.Fatalf("none: %+v %v", c, err)
	}
	if c.DeletionDelay != 7*24*time.Hour {
		t.Fatalf("the default deletion delay: %v", c.DeletionDelay)
	}
	c, err = load(t, "", map[string]string{"ACCOUNT_DELETION_DAYS": "0"})
	if err != nil || c.DeletionDelay != 0 {
		t.Fatalf("deleting at once: %+v %v", c, err)
	}
}

func TestClients(t *testing.T) {
	c, err := load(t, "clients:\n  - { id: myapp, redirect_uris: [\"https://sync.example.org/app/callback\", \"http://localhost:5173/callback\"] }\n", nil)
	if err != nil || len(c.Clients) != 1 || len(c.Clients[0].RedirectURIs) != 2 {
		t.Fatalf("clients: %+v %v", c, err)
	}
	for _, bad := range []string{
		`[{ id: brainspace, redirect_uris: ["https://a.example/cb"] }]`,
		`[{ id: web, redirect_uris: ["https://a.example/cb"] }]`,
		`[{ id: web, redirect_uris: ["https://a.example/cb"] }, { id: web, redirect_uris: ["https://b.example/cb"] }]`,
		`[{ id: Web, redirect_uris: ["https://a.example/cb"] }]`,
		`[{ id: web, redirect_uris: [] }]`,
		`[{ id: web, redirect_uris: ["https://a.example/cb#x"] }]`,
		`[{ id: web, redirect_uris: ["/relative"] }]`,
		`[{ id: web, redirect_uris: ["https://a.example;img-src:443/cb"] }]`,
		`[{ id: web, redirect_uris: ["https://a.example:99999/cb"] }]`,
		`[{ id: web, redirect_uris: ["https://[2001:db8::1]/cb"] }]`,
		`[{ id: web, redirect_uris: ["https://[fe80::1%25;img-src]/cb"] }]`,
	} {
		if _, err := load(t, "clients: "+bad+"\n", nil); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestProviderSessionAndPrompt(t *testing.T) {
	c, err := load(t, `
auth:
  oidc:
    enabled: true
    providers:
      - { id: one, issuer: https://one.example, client_id: a, session_days: 7 }
      - { id: two, issuer: https://two.example, client_id: b, prompt: "login consent" }
      - { id: three, issuer: https://three.example, client_id: c, prompt: "", admin_claim: { name: groups, value: admins }, quota_claim: quota_mb }
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := c.Auth.OIDC.Providers
	if p[0].SessionDays != 7 || p[0].PromptValue() != "select_account" || p[1].PromptValue() != "login consent" || p[2].PromptValue() != "" ||
		p[0].AdminClaim != nil || p[2].AdminClaim.Value != "admins" || p[2].QuotaClaim != "quota_mb" {
		t.Fatalf("providers: %+v", p)
	}
	for _, bad := range []string{"session_days: -1", `prompt: "always"`, `prompt: "none"`, `prompt: "none login"`} {
		if _, err := load(t, "auth:\n  oidc:\n    enabled: true\n    providers:\n      - { id: one, issuer: https://one.example, client_id: a, "+bad+" }\n", nil); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestCORSOrigins(t *testing.T) {
	c, err := load(t, "", map[string]string{"CORS_ORIGINS": "https://App.example.org:443/, capacitor://localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.CORSOrigins, " ") != "https://app.example.org capacitor://localhost" {
		t.Fatalf("origins: %v", c.CORSOrigins)
	}
}

func TestWebApp(t *testing.T) {
	// unset: no web app
	c, err := load(t, "", nil)
	if err != nil || c.ServesWebApp() || c.WebAppDir != "" || c.WebAppDisabled {
		t.Fatalf("default: %+v %v", c, err)
	}
	// a directory with an index.html: served
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = load(t, "", map[string]string{"WEB_APP_DIR": dir + "/"})
	if err != nil || !c.ServesWebApp() || c.WebAppDir != dir {
		t.Fatalf("WEB_APP_DIR: %+v %v", c, err)
	}
	// switched off
	c, err = load(t, "", map[string]string{"WEB_APP_DIR": dir, "WEB_APP": "false"})
	if err != nil || c.ServesWebApp() || !c.WebAppDisabled {
		t.Fatalf("WEB_APP=false: %+v %v", c, err)
	}
	c, err = load(t, "", map[string]string{"WEB_APP": "0"})
	if err != nil || c.ServesWebApp() {
		t.Fatalf("WEB_APP=0 without a dir: %+v %v", c, err)
	}
	// refused
	for name, c := range map[string]struct {
		yaml string
		env  map[string]string
		want string
	}{
		"a WEB_APP that is no boolean":        {"", map[string]string{"WEB_APP": "maybe"}, "WEB_APP"},
		"a WEB_APP_DIR that is no directory":  {"", map[string]string{"WEB_APP_DIR": filepath.Join(dir, "index.html")}, "no directory"},
		"a WEB_APP_DIR that is missing":       {"", map[string]string{"WEB_APP_DIR": filepath.Join(dir, "nowhere")}, "WEB_APP_DIR"},
		"a WEB_APP_DIR without an index.html": {"", map[string]string{"WEB_APP_DIR": t.TempDir()}, "index.html"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, c.yaml, c.env); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error with %q", err, c.want)
			}
		})
	}
}

func TestRegistrationModes(t *testing.T) {
	for value, want := range map[string]Registration{"false": RegistrationClosed, "true": RegistrationOpen, "invite": RegistrationInvite,
		"approval": RegistrationApproval, "closed": RegistrationClosed, "open": RegistrationOpen} {
		c, err := load(t, "auth:\n  local: { enabled: true, registration: "+value+" }\n", nil)
		if err != nil {
			t.Fatalf("registration: %s: %v", value, err)
		}
		if c.Auth.Local.Registration != want {
			t.Errorf("registration: %s is %q, want %q", value, c.Auth.Local.Registration, want)
		}
	}
	if _, err := load(t, "auth:\n  local: { enabled: true, registration: everyone }\n", nil); err == nil || !strings.Contains(err.Error(), "invite or approval") {
		t.Fatalf("an unknown mode: %v", err)
	}
	c, err := load(t, "auth:\n  local: { enabled: true }\n", nil)
	if err != nil || c.Auth.Local.Registration != RegistrationClosed {
		t.Fatalf("no mode: %q %v", c.Auth.Local.Registration, err)
	}
	c, err = load(t, "auth:\n  local: { enabled: false, registration: invite }\n  oidc:\n    enabled: true\n    providers: [{ id: one, issuer: https://one.example, client_id: a }]\n", nil)
	if err != nil || c.Auth.Local.Registration != RegistrationClosed {
		t.Fatalf("a mode without password sign-in: %q %v", c.Auth.Local.Registration, err)
	}
	if !RegistrationApproval.Form() || RegistrationInvite.Form() || !RegistrationInvite.InviteLinks() || RegistrationClosed.InviteLinks() || Registration("").InviteLinks() {
		t.Fatal("what the modes allow")
	}
}
