// Package config reads the server's settings: simple values from the environment (the .env file of the compose
// setup), and who may sign in from a YAML file.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// OIDCProvider is one OpenID Connect provider users can sign in with.
type OIDCProvider struct {
	// ID is part of the callback address: <public url>/oidc/<id>/callback.
	ID string `yaml:"id"`
	// Name is shown on the sign-in page.
	Name     string `yaml:"name"`
	Issuer   string `yaml:"issuer"`
	ClientID string `yaml:"client_id"`
	// ClientSecretEnv names the environment variable that holds the client secret, so it stays out of the file.
	ClientSecretEnv string   `yaml:"client_secret_env"`
	ClientSecret    string   `yaml:"client_secret"`
	Scopes          []string `yaml:"scopes"`
	// CreateUsers makes an account for someone who signs in for the first time. Default false: only identities that
	// have an account here already sign in.
	CreateUsers *bool `yaml:"create_users"`
	// AllowedDomains, when set, lets only people with a verified email address in one of the domains sign in.
	AllowedDomains []string `yaml:"allowed_domains"`
	// RequiredClaim, when set, lets only people whose identity token has the claim with the value sign in.
	RequiredClaim *Claim `yaml:"required_claim"`
	// SessionDays, when set, ends a sign-in through the provider after that many days, however often the app renews
	// it: then the person signs in at the provider again, which applies its decisions (a removed account, a lost
	// group). Shorter than SESSION_MAX_DAYS to take effect.
	SessionDays int `yaml:"session_days"`
	// Prompt is sent to the provider as prompt; nil for select_account, so a person with several accounts there
	// picks one instead of being signed in with the last.
	Prompt *string `yaml:"prompt"`
	// AdminClaim, when set, makes the people whose identity token has it administrators and everyone else signing in
	// through the provider users, at every sign-in.
	AdminClaim *Claim `yaml:"admin_claim"`
	// QuotaClaim, when set, names a claim with the person's quota in megabytes (0 for no limit), applied at every
	// sign-in; without the claim, the server's QUOTA_MB applies.
	QuotaClaim string `yaml:"quota_claim"`
}

// PromptValue is the prompt to send to the provider, or empty for none.
func (p OIDCProvider) PromptValue() string {
	if p.Prompt == nil {
		return "select_account"
	}
	return *p.Prompt
}

// Claim is a claim of an identity token and the value it must have; for a list (like groups), one of its items.
type Claim struct {
	Name  string `yaml:"name"`
	Value string `yaml:"value"`
}

// Auth says how users may sign in.
type Auth struct {
	Local struct {
		Enabled bool `yaml:"enabled"`
		// Registration is who may make an account with a password themselves. Closed, an administrator adds
		// users with `brainspace-sync user add`.
		Registration Registration `yaml:"registration"`
	} `yaml:"local"`
	OIDC struct {
		Enabled   bool           `yaml:"enabled"`
		Providers []OIDCProvider `yaml:"providers"`
	} `yaml:"oidc"`
}

// Registration is who may make an account with a password on the sign-in pages.
type Registration string

const (
	// RegistrationClosed: nobody; an administrator adds accounts.
	RegistrationClosed Registration = "closed"
	// RegistrationOpen: anyone who reaches the server.
	RegistrationOpen Registration = "open"
	// RegistrationInvite: only someone with an invite link from an administrator.
	RegistrationInvite Registration = "invite"
	// RegistrationApproval: anyone, but the account signs in only once an administrator approves it; an invite
	// link needs no approval.
	RegistrationApproval Registration = "approval"
)

// UnmarshalYAML reads true and false as before, or the name of a mode.
func (r *Registration) UnmarshalYAML(node *yaml.Node) error {
	var open bool
	if err := node.Decode(&open); err == nil {
		*r = RegistrationClosed
		if open {
			*r = RegistrationOpen
		}
		return nil
	}
	var mode string
	if err := node.Decode(&mode); err != nil {
		return err
	}
	switch value := Registration(mode); value {
	case RegistrationClosed, RegistrationOpen, RegistrationInvite, RegistrationApproval:
		*r = value
		return nil
	}
	return fmt.Errorf("auth.local.registration must be false, true, invite or approval, not %q", mode)
}

// String is the mode's name; an unset mode is closed.
func (r Registration) String() string {
	if r == "" {
		return string(RegistrationClosed)
	}
	return string(r)
}

// Form tells whether the sign-in page offers to create an account without an invite link.
func (r Registration) Form() bool { return r == RegistrationOpen || r == RegistrationApproval }

// InviteLinks tells whether an administrator's invite links make accounts.
func (r Registration) InviteLinks() bool {
	return r == RegistrationOpen || r == RegistrationInvite || r == RegistrationApproval
}

// Client is an app other than BrainSpace's own that signs in to the server, such as a web app hosted
// elsewhere: it may send people back only to its registered redirect addresses. The server's own web app at
// /app/ signs in as the built-in client BuiltInWebClient and needs no entry.
type Client struct {
	ID           string   `yaml:"id"`
	RedirectURIs []string `yaml:"redirect_uris"`
}

// BuiltInClient is the client id of the BrainSpace apps, which sign in through a port on the same computer or
// the brainspace: scheme and need no registration.
const BuiltInClient = "brainspace"

// BuiltInWebClient is the client id of the web app the server itself serves at /app/, whose only redirect
// address is <PUBLIC_URL>/app/callback. It needs no registration either.
const BuiltInWebClient = "web"

type file struct {
	Auth    Auth     `yaml:"auth"`
	Clients []Client `yaml:"clients"`
}

// Config is everything the server needs to run.
type Config struct {
	// Listen is the address to listen on, e.g. ":8080".
	Listen string
	// PublicURL is the address users reach the server at, e.g. https://sync.example.org.
	PublicURL string
	// DataDir holds the SQLite database (when used) and the media files.
	DataDir string
	// DatabaseURL is empty for SQLite in DataDir, or a postgres:// address.
	DatabaseURL string
	// TLSCert and TLSKey make the server serve HTTPS itself; empty behind a reverse proxy.
	TLSCert, TLSKey string
	// MaxUploadBytes limits one update, snapshot or image.
	MaxUploadBytes int64
	// QuotaBytes limits what one user's documents may hold; 0 for no limit.
	QuotaBytes int64
	// SessionLifetime is how long a sign-in lasts however often its tokens are renewed; 0 for no end.
	SessionLifetime time.Duration
	// RateLimit is how many requests one address may send to the sign-in routes per minute; 0 for no limit.
	RateLimit int
	// MemberWritesPerMinute is how many updates and images a member may send per minute into the documents of one
	// other owner; 0 for no limit. An owner's own writes are not limited.
	MemberWritesPerMinute int
	// MemberBytesPerDay is how much a member may upload per day into the documents of one other owner; 0 for no limit.
	MemberBytesPerDay int64
	// InvitationsRequired makes sharing with someone always an invitation they accept; otherwise only apps that ask
	// for one invite, and others share at once as before.
	InvitationsRequired bool
	// InviteLimit is how many invitations one account may send per hour; 0 for no limit.
	InviteLimit int
	// AuditRetention is how long the audit log keeps its events in the database; 0 keeps none there.
	AuditRetention time.Duration
	// DeletionDelay is how long an account its owner deleted waits before it is deleted for good, during which the
	// owner can keep it; 0 deletes it at once.
	DeletionDelay time.Duration
	// TrustedProxies are the reverse proxies whose X-Forwarded-For names the client's address.
	TrustedProxies []netip.Prefix
	// CORSOrigins are the web origins, like https://app.example.org, whose pages may call the API.
	CORSOrigins []string
	// WebAppDir is the directory with the built web app's static files, served at /app/; empty for none.
	WebAppDir string
	// WebAppDisabled is true when WEB_APP=false switches the web app off even with WEB_APP_DIR set.
	WebAppDisabled bool
	Auth           Auth
	Mail           Mail
	Clients        []Client
}

// ServesWebApp tells whether the server serves the web app at /app/: WEB_APP_DIR set, and WEB_APP not false.
func (c *Config) ServesWebApp() bool { return c.WebAppDir != "" && !c.WebAppDisabled }

// Mail is how the server sends mail: links to confirm an address and to set a new password. Without a host it
// sends none; accounts then cannot reset their password themselves.
type Mail struct {
	Host     string
	Port     string
	User     string
	Password string
	// From is the sender's address, e.g. "BrainSpace <sync@example.org>".
	From string
	// TLS is "starttls" (the default, port 587), "tls" (from the first byte, port 465) or "none".
	TLS string
}

// Enabled tells whether the server can send mail.
func (m Mail) Enabled() bool { return m.Host != "" }

func env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func envBytes(name string, fallback int64) (int64, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a number of megabytes, not %q", name, v)
	}
	return n << 20, nil
}

// prefixes reads a list of addresses and networks, e.g. "10.0.0.0/8, 192.168.1.2".
func prefixes(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXY: %q is no address or network", item)
		}
		out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
	}
	return out, nil
}

// origins reads a list of web origins, e.g. "https://app.example.org, capacitor://localhost".
func origins(list string) ([]string, error) {
	var out []string
	for _, item := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		u, err := url.Parse(item)
		if err != nil || u.Scheme == "" || u.Host == "" || strings.Contains(u.Host, "*") || strings.TrimSuffix(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return nil, fmt.Errorf("CORS_ORIGINS: %q is no origin like https://app.example.org", item)
		}
		scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
		if scheme == "https" {
			host = strings.TrimSuffix(host, ":443")
		} else if scheme == "http" {
			host = strings.TrimSuffix(host, ":80")
		}
		out = append(out, scheme+"://"+host)
	}
	return out, nil
}

// maxAuditDays is a hundred years, far below where the days would overflow a time.Duration.
const maxAuditDays = 36500

// Load reads the configuration. A missing config file means local accounts without registration.
func Load() (*Config, error) {
	c := &Config{
		Listen:      ":" + env("PORT", "8080"),
		PublicURL:   strings.TrimRight(env("PUBLIC_URL", "http://localhost:8080"), "/"),
		DataDir:     env("DATA_DIR", "/data"),
		DatabaseURL: env("DATABASE_URL", ""),
		TLSCert:     env("TLS_CERT", ""),
		TLSKey:      env("TLS_KEY", ""),
	}
	var err error
	if c.MaxUploadBytes, err = envBytes("MAX_UPLOAD_MB", 64<<20); err != nil {
		return nil, err
	}
	if c.QuotaBytes, err = envBytes("QUOTA_MB", 2048<<20); err != nil {
		return nil, err
	}
	days, err := strconv.Atoi(env("SESSION_MAX_DAYS", "365"))
	if err != nil || days < 0 {
		return nil, fmt.Errorf("SESSION_MAX_DAYS must be a number of days, not %q", os.Getenv("SESSION_MAX_DAYS"))
	}
	c.SessionLifetime = time.Duration(days) * 24 * time.Hour
	if c.RateLimit, err = strconv.Atoi(env("RATE_LIMIT", "30")); err != nil || c.RateLimit < 0 {
		return nil, fmt.Errorf("RATE_LIMIT must be a number of requests per minute, not %q", os.Getenv("RATE_LIMIT"))
	}
	if c.MemberWritesPerMinute, err = strconv.Atoi(env("MEMBER_WRITES_PER_MINUTE", "120")); err != nil || c.MemberWritesPerMinute < 0 {
		return nil, fmt.Errorf("MEMBER_WRITES_PER_MINUTE must be a number of writes per minute, not %q", os.Getenv("MEMBER_WRITES_PER_MINUTE"))
	}
	if c.MemberBytesPerDay, err = envBytes("MEMBER_MB_PER_DAY", max(512<<20, c.MaxUploadBytes)); err != nil {
		return nil, err
	}
	switch v := env("INVITATIONS", "optional"); v {
	case "optional":
	case "required":
		c.InvitationsRequired = true
	default:
		return nil, fmt.Errorf("INVITATIONS must be optional or required, not %q", v)
	}
	if c.InviteLimit, err = strconv.Atoi(env("INVITE_LIMIT", "30")); err != nil || c.InviteLimit < 0 {
		return nil, fmt.Errorf("INVITE_LIMIT must be a number of invitations per hour, not %q", os.Getenv("INVITE_LIMIT"))
	}
	auditDays, err := strconv.Atoi(env("AUDIT_DAYS", "90"))
	if err != nil || auditDays < 0 || auditDays > maxAuditDays {
		return nil, fmt.Errorf("AUDIT_DAYS must be a number of days up to %d, not %q", maxAuditDays, os.Getenv("AUDIT_DAYS"))
	}
	c.AuditRetention = time.Duration(auditDays) * 24 * time.Hour
	deletionDays, err := strconv.Atoi(env("ACCOUNT_DELETION_DAYS", "7"))
	if err != nil || deletionDays < 0 || deletionDays > maxAuditDays {
		return nil, fmt.Errorf("ACCOUNT_DELETION_DAYS must be a number of days up to %d, not %q", maxAuditDays, os.Getenv("ACCOUNT_DELETION_DAYS"))
	}
	c.DeletionDelay = time.Duration(deletionDays) * 24 * time.Hour
	if c.TrustedProxies, err = prefixes(env("TRUSTED_PROXY", "")); err != nil {
		return nil, err
	}
	if c.CORSOrigins, err = origins(env("CORS_ORIGINS", "")); err != nil {
		return nil, err
	}
	if c.WebAppDir = env("WEB_APP_DIR", ""); c.WebAppDir != "" {
		c.WebAppDir = strings.TrimRight(c.WebAppDir, "/")
	}
	enabled, err := strconv.ParseBool(env("WEB_APP", "true"))
	if err != nil {
		return nil, fmt.Errorf("WEB_APP must be true or false, not %q", os.Getenv("WEB_APP"))
	}
	c.WebAppDisabled = !enabled
	c.Auth.Local.Enabled = true
	c.Mail = Mail{Host: env("SMTP_HOST", ""), Port: env("SMTP_PORT", ""), User: env("SMTP_USER", ""), Password: os.Getenv("SMTP_PASSWORD"),
		From: env("SMTP_FROM", ""), TLS: strings.ToLower(env("SMTP_TLS", "starttls"))}

	path := env("CONFIG_FILE", "/config/config.yaml")
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		var f file
		f.Auth.Local.Enabled = true
		if err := yaml.Unmarshal(data, &f); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		c.Auth = f.Auth
		c.Clients = f.Clients
	case errors.Is(err, os.ErrNotExist) && os.Getenv("CONFIG_FILE") == "":
		// the defaults
	default:
		return nil, err
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	u, err := url.Parse(c.PublicURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("PUBLIC_URL must be the server's address, e.g. https://sync.example.org, not %q", c.PublicURL)
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("TLS_CERT and TLS_KEY must be set together")
	}
	if c.MemberBytesPerDay > 0 && c.MemberBytesPerDay < c.MaxUploadBytes {
		return errors.New("MEMBER_MB_PER_DAY must be at least MAX_UPLOAD_MB, or 0 for no limit")
	}
	if c.Mail.Enabled() {
		switch c.Mail.TLS {
		case "starttls", "tls", "none":
		default:
			return fmt.Errorf("SMTP_TLS must be starttls, tls or none, not %q", c.Mail.TLS)
		}
		if c.Mail.From == "" {
			return errors.New("SMTP_FROM, the sender's address, must be set with SMTP_HOST")
		}
		if c.Mail.Port == "" {
			c.Mail.Port = map[string]string{"starttls": "587", "tls": "465", "none": "25"}[c.Mail.TLS]
		}
	}
	if !c.Auth.OIDC.Enabled {
		c.Auth.OIDC.Providers = nil
	}
	seen := map[string]bool{}
	var adminClaims, quotaClaims int
	for i := range c.Auth.OIDC.Providers {
		p := &c.Auth.OIDC.Providers[i]
		if p.ID == "" || strings.ContainsAny(p.ID, "/?# ") || seen[p.ID] {
			return fmt.Errorf("auth.oidc.providers[%d]: id must be unique and without spaces or slashes", i)
		}
		seen[p.ID] = true
		if p.Issuer == "" || p.ClientID == "" {
			return fmt.Errorf("auth.oidc.providers[%s]: issuer and client_id are required", p.ID)
		}
		if p.ClientSecretEnv != "" {
			p.ClientSecret = os.Getenv(p.ClientSecretEnv)
			if p.ClientSecret == "" {
				return fmt.Errorf("auth.oidc.providers[%s]: the environment variable %s is empty", p.ID, p.ClientSecretEnv)
			}
		}
		if p.Name == "" {
			p.Name = p.ID
		}
		if len(p.Scopes) == 0 {
			p.Scopes = []string{"openid", "email", "profile"}
		}
		for j, domain := range p.AllowedDomains {
			p.AllowedDomains[j] = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "@"))
			if p.AllowedDomains[j] == "" || strings.Contains(p.AllowedDomains[j], "@") {
				return fmt.Errorf("auth.oidc.providers[%s]: allowed_domains must be domains like example.org, not %q", p.ID, domain)
			}
		}
		if c := p.RequiredClaim; c != nil && (c.Name == "" || c.Value == "") {
			return fmt.Errorf("auth.oidc.providers[%s]: required_claim needs a name and a value", p.ID)
		}
		if c := p.AdminClaim; c != nil && (c.Name == "" || c.Value == "") {
			return fmt.Errorf("auth.oidc.providers[%s]: admin_claim needs a name and a value", p.ID)
		}
		if p.AdminClaim != nil {
			adminClaims++
		}
		if p.QuotaClaim != "" {
			quotaClaims++
		}
		if p.SessionDays < 0 {
			return fmt.Errorf("auth.oidc.providers[%s]: session_days must be a number of days", p.ID)
		}
		values := strings.Fields(p.PromptValue())
		for _, value := range values {
			switch value {
			case "login", "consent", "select_account":
			case "none":
				return fmt.Errorf("auth.oidc.providers[%s]: prompt none would fail every sign-in of someone not signed in at the provider", p.ID)
			default:
				return fmt.Errorf("auth.oidc.providers[%s]: prompt may hold login, consent and select_account, not %q", p.ID, value)
			}
		}
	}
	// an account linked to two of them would get the role or quota of whichever it signed in through last
	if adminClaims > 1 || quotaClaims > 1 {
		return errors.New("auth.oidc.providers: only one provider may set admin_claim, and only one quota_claim")
	}
	if err := c.validateClients(); err != nil {
		return err
	}
	if c.ServesWebApp() {
		info, err := os.Stat(c.WebAppDir)
		switch {
		case err != nil:
			return fmt.Errorf("WEB_APP_DIR: %w", err)
		case !info.IsDir():
			return fmt.Errorf("WEB_APP_DIR %q is no directory", c.WebAppDir)
		}
		if _, err := os.Stat(filepath.Join(c.WebAppDir, "index.html")); err != nil {
			return fmt.Errorf("WEB_APP_DIR %q holds no index.html to serve at /app/: %w", c.WebAppDir, err)
		}
	}
	if !c.Auth.Local.Enabled && len(c.Auth.OIDC.Providers) == 0 {
		return errors.New("nobody could sign in: enable auth.local or auth.oidc with at least one provider")
	}
	if !c.Auth.Local.Enabled || c.Auth.Local.Registration == "" {
		c.Auth.Local.Registration = RegistrationClosed
	}
	return nil
}

// CreatesUsers tells whether a first sign-in through the provider makes an account.
func (p OIDCProvider) CreatesUsers() bool { return p.CreateUsers != nil && *p.CreateUsers }

var clientIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func (c *Config) validateClients() error {
	seen := map[string]bool{BuiltInClient: true, BuiltInWebClient: true}
	for i, client := range c.Clients {
		switch {
		case client.ID == BuiltInClient:
			return fmt.Errorf("clients[%d]: the id %q is the BrainSpace apps' own", i, client.ID)
		case client.ID == BuiltInWebClient:
			return fmt.Errorf("clients[%d]: the id %q is the web app's own, served at /app/", i, client.ID)
		case seen[client.ID]:
			return fmt.Errorf("clients[%d]: the id %q is used twice", i, client.ID)
		case !clientIDPattern.MatchString(client.ID):
			return fmt.Errorf("clients[%d]: the id %q must be lower-case letters, digits, dots, dashes and underscores", i, client.ID)
		}
		seen[client.ID] = true
		if len(client.RedirectURIs) == 0 {
			return fmt.Errorf("clients[%s]: redirect_uris must name at least one address", client.ID)
		}
		for _, raw := range client.RedirectURIs {
			if !RegistrableRedirect(raw) {
				return fmt.Errorf("clients[%s]: %q must be a full https:// address without a fragment (http:// only for localhost)", client.ID, raw)
			}
		}
	}
	return nil
}

// RegistrableRedirect tells whether a client may register the address to be sent back to: https, or http on this
// computer for trying a client out, with no fragment and no user in it.
func RegistrableRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil || strings.Contains(raw, "#") || !plainHost(u) {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		host := u.Hostname()
		return host == "localhost" || host == "127.0.0.1"
	}
	return false
}

var hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)

// plainHost tells whether the address's host is a plain name or IPv4 address with an optional port: the host goes
// into the pages' Content-Security-Policy, where other characters could change it, and which has no form for IPv6.
func plainHost(u *url.URL) bool {
	host, port := u.Hostname(), u.Port()
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is4() {
			return false
		}
	} else if !hostnamePattern.MatchString(host) {
		return false
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}
