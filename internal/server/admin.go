package server

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// The administration page: an administrator signs in to the account page as usual and opens /admin. Like the account
// page, it keeps its own browser session in a cookie, and every form carries the CSRF token of that session.

var _ = must(pages.Parse(`
{{define "admin"}}{{template "head" .}}
<h1>Administration</h1>
<p class="muted small host">{{.Host}}</p>
{{if .Error}}<p class="notice error" role="alert">{{.Error}}</p>{{end}}
{{if .Info}}<p class="notice info" role="status">{{.Info}}</p>{{end}}

<h2>Users</h2>
<table class="users">
<thead><tr><th>User</th><th>Email</th><th>Role</th><th>Quota</th><th>Used</th><th>State</th><th></th></tr></thead>
<tbody>
{{range .Admin.Users}}<tr>
<td>{{.Name}}</td>
<td>{{if .Email}}{{.Email}}{{else}}<span class="muted">—</span>{{end}}</td>
<td>{{.Role}}</td>
<td>{{.Quota}}</td>
<td>{{.Used}}</td>
<td>{{if .Disabled}}blocked{{else}}<span class="muted">—</span>{{end}}</td>
<td class="actions">
  {{if eq .ID $.Admin.Self}}<span class="muted small">you</span>
  {{else}}<form method="post" action="/admin/{{if .Disabled}}enable{{else}}disable{{end}}">
    <input type="hidden" name="csrf" value="{{$.Admin.CSRF}}"><input type="hidden" name="user" value="{{.ID}}">
    <button>{{if .Disabled}}Enable{{else}}Disable{{end}}</button>
  </form>{{end}}
  <form method="post" action="/admin/quota">
    <input type="hidden" name="csrf" value="{{$.Admin.CSRF}}"><input type="hidden" name="user" value="{{.ID}}">
    <input name="quota" value="{{.QuotaValue}}" placeholder="MB or default" autocapitalize="none" spellcheck="false">
    <button>Set quota</button>
  </form>
  <form method="post" action="/admin/password">
    <input type="hidden" name="csrf" value="{{$.Admin.CSRF}}"><input type="hidden" name="user" value="{{.ID}}">
    <button>Mail a reset link</button>
  </form>
</td>
</tr>{{end}}
</tbody>
</table>

<h2>Settings</h2>
<dl class="settings">
<dt>Public URL</dt><dd>{{.Admin.PublicURL}}</dd>
<dt>Password sign-in</dt><dd>{{if .Admin.Local}}on{{else}}off{{end}}</dd>
<dt>Registration</dt><dd>{{.Admin.Registration}}</dd>
<dt>Mail</dt><dd>{{if .Admin.Mail}}on ({{.Admin.MailHost}}){{else}}off{{end}}</dd>
{{range .Admin.Providers}}<dt>Provider {{.Name}}</dt><dd>{{if .Available}}reachable{{else}}not reached{{end}}</dd>{{end}}
<dt>Max upload</dt><dd>{{.Admin.MaxUpload}}</dd>
<dt>Default quota</dt><dd>{{.Admin.DefaultQuota}}</dd>
<dt>Sign-in rate limit</dt><dd>{{.Admin.RateLimit}}</dd>
<dt>Session lifetime</dt><dd>{{.Admin.Session}}</dd>
<dt>Member writes</dt><dd>{{.Admin.MemberWrites}}</dd>
<dt>Member bytes a day</dt><dd>{{.Admin.MemberBytes}}</dd>
<dt>Invitations</dt><dd>{{.Admin.Invitations}}</dd>
</dl>
<p class="muted small">These come from the server's configuration and cannot be changed on this page.</p>
<form method="post" action="/admin/mail" class="form-grid">
  <input type="hidden" name="csrf" value="{{.Admin.CSRF}}">
  <label><span>Send a test mail to</span><input name="email" type="email" autocomplete="email" value="{{.Admin.SelfEmail}}" placeholder="you@example.org"></label>
  <button>Send a test mail</button>
</form>
<p class="row small"><a href="/account">Your account</a></p>
{{template "foot" .}}{{end}}
`))

// adminUser is one row of the user list.
type adminUser struct {
	ID         int64
	Name       string
	Email      string
	Role       string
	Quota      string
	QuotaValue string
	Used       string
	Disabled   bool
}

type adminProvider struct {
	Name      string
	Available bool
}

// adminPage is what the administration page shows: the users and the read-only settings.
type adminPage struct {
	Users                                                                               []adminUser
	CSRF                                                                                string
	Self                                                                                int64
	SelfEmail                                                                           string
	PublicURL                                                                           string
	Local, Mail                                                                         bool
	Registration, MailHost                                                              string
	Providers                                                                           []adminProvider
	MaxUpload, DefaultQuota, RateLimit, Session, MemberWrites, MemberBytes, Invitations string
}

var adminNotices = map[string]string{
	"disable":  "The account is blocked and its sign-ins ended.",
	"enable":   "The account is unblocked.",
	"quota":    "The quota is changed.",
	"password": "Check your mail: we sent the account a link to set a new password. It works for an hour.",
	"mail":     "The test mail is on its way. It can take a minute; look in the spam folder too.",
}

// admin shows the administration page. A window without a browser session is sent to sign in first.
func (s *Server) admin(w http.ResponseWriter, r *http.Request) {
	user, cookie, ok := s.accountUser(r)
	if !ok {
		http.Redirect(w, r, "/account?next=/admin", http.StatusSeeOther)
		return
	}
	if user.Role != store.RoleAdmin {
		s.adminForbidden(w)
		return
	}
	s.showAdmin(w, r, http.StatusOK, user, cookie, r.URL.Query().Get("done"), "")
}

func (s *Server) adminForbidden(w http.ResponseWriter) {
	s.message(w, http.StatusForbidden, "Not an administrator", "This page is for the server's administrators. Ask one if you should have access.")
}

// adminForm is the account page's form check for the administration forms: it answers itself when the window has no
// browser session, the account is not an administrator, or the form's CSRF token is missing or wrong.
func (s *Server) adminForm(w http.ResponseWriter, r *http.Request) (*store.User, string) {
	user, cookie, ok := s.accountUser(r)
	if !ok {
		http.Redirect(w, r, "/account?next=/admin", http.StatusSeeOther)
		return nil, ""
	}
	if user.Role != store.RoleAdmin {
		s.adminForbidden(w)
		return nil, ""
	}
	if subtle.ConstantTimeCompare([]byte(csrfToken(cookie)), []byte(r.PostFormValue("csrf"))) != 1 {
		s.message(w, http.StatusForbidden, "Not sent from this page", "Open the administration page again and try once more.")
		return nil, ""
	}
	return user, cookie
}

// showAdmin renders the administration page; problem is shown as an error, done's notice as information.
func (s *Server) showAdmin(w http.ResponseWriter, r *http.Request, status int, user *store.User, cookie, done, problem string) {
	ctx := r.Context()
	users, err := s.store.Users(ctx)
	if err != nil {
		s.failStore(w, err)
		return
	}
	data := pageData{Title: "Administration", Wide: true, IsAdmin: true, Error: problem, Info: adminNotices[done],
		Admin: &adminPage{CSRF: csrfToken(cookie), Self: user.ID, SelfEmail: user.Email, PublicURL: s.cfg.PublicURL,
			Local: s.cfg.Auth.Local.Enabled, Registration: registrationText(s.cfg.Auth.Local.Registration), Mail: s.cfg.Mail.Enabled(), MailHost: s.cfg.Mail.Host}}
	for _, p := range s.cfg.Auth.OIDC.Providers {
		data.Admin.Providers = append(data.Admin.Providers, adminProvider{Name: p.Name, Available: s.oidc[p.ID].available()})
	}
	for _, u := range users {
		used, err := s.store.Usage(ctx, u.ID)
		if err != nil {
			s.failStore(w, err)
			return
		}
		row := adminUser{ID: u.ID, Name: u.Name, Email: u.Email, Role: u.Role, Used: humanBytes(used), Disabled: u.Disabled}
		switch {
		case u.Quota == nil:
			row.Quota = "default (" + quotaText(s.cfg.QuotaBytes) + ")"
			row.QuotaValue = "default"
		case *u.Quota == 0:
			row.Quota, row.QuotaValue = "no limit", "0"
		default:
			row.Quota = humanBytes(*u.Quota)
			row.QuotaValue = strconv.FormatInt((*u.Quota+1<<20-1)>>20, 10)
		}
		data.Admin.Users = append(data.Admin.Users, row)
	}
	settings := data.Admin
	settings.MaxUpload = quotaText(s.cfg.MaxUploadBytes)
	settings.DefaultQuota = quotaText(s.cfg.QuotaBytes)
	settings.RateLimit = perMinute(s.cfg.RateLimit)
	settings.Session = "no end"
	if s.cfg.SessionLifetime > 0 {
		settings.Session = strconv.Itoa(int(s.cfg.SessionLifetime.Hours()/24)) + " days"
	}
	settings.MemberWrites = perMinute(s.cfg.MemberWritesPerMinute)
	if s.cfg.MemberBytesPerDay == 0 {
		settings.MemberBytes = "none"
	} else {
		settings.MemberBytes = quotaText(s.cfg.MemberBytesPerDay) + " a day"
	}
	if s.cfg.InviteLimit == 0 {
		settings.Invitations = "optional, no limit an hour"
	} else if s.cfg.InvitationsRequired {
		settings.Invitations = fmt.Sprintf("required, at most %d an hour", s.cfg.InviteLimit)
	} else {
		settings.Invitations = fmt.Sprintf("optional, at most %d an hour", s.cfg.InviteLimit)
	}
	s.page(w, status, "admin", data)
}

// adminTarget finds the account a form of the administration page names by its id.
func (s *Server) adminTarget(r *http.Request) (*store.User, error) {
	id, err := strconv.ParseInt(r.PostFormValue("user"), 10, 64)
	if err != nil {
		return nil, store.ErrNotFound
	}
	return s.store.User(r.Context(), id)
}

func (s *Server) adminNoSuchAccount(w http.ResponseWriter) {
	s.message(w, http.StatusNotFound, "No such account", "Open the administration page again; the account may have been deleted.")
}

// adminSetDisabled blocks or unblocks an account; blocking also ends its sign-ins (store.SetDisabled).
func (s *Server) adminSetDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	target, err := s.adminTarget(r)
	if err != nil {
		s.adminNoSuchAccount(w)
		return
	}
	if disabled && target.ID == user.ID {
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", "Your own account cannot be blocked from this page.")
		return
	}
	if err := s.store.SetDisabled(r.Context(), target.ID, disabled); err != nil {
		s.failStore(w, err)
		return
	}
	if disabled {
		s.log.Info("account blocked on the administration page", "user", target.Name, "by", user.Name)
		http.Redirect(w, r, "/admin?done=disable", http.StatusSeeOther)
	} else {
		s.log.Info("account unblocked on the administration page", "user", target.Name, "by", user.Name)
		http.Redirect(w, r, "/admin?done=enable", http.StatusSeeOther)
	}
}

func (s *Server) adminDisable(w http.ResponseWriter, r *http.Request) { s.adminSetDisabled(w, r, true) }
func (s *Server) adminEnable(w http.ResponseWriter, r *http.Request)  { s.adminSetDisabled(w, r, false) }

// adminQuota sets an account's quota: a number of megabytes, 0 for no limit, or default for the server's.
func (s *Server) adminQuota(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	target, err := s.adminTarget(r)
	if err != nil {
		s.adminNoSuchAccount(w)
		return
	}
	value := strings.TrimSpace(r.PostFormValue("quota"))
	var quota *int64
	if value != "" && value != "default" {
		mb, err := strconv.ParseInt(value, 10, 64)
		if err != nil || mb < 0 || mb > 1<<40 {
			s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", "The quota is a number of megabytes (0 for no limit) or default, not “"+value+"”.")
			return
		}
		bytes := mb << 20
		quota = &bytes
	}
	if err := s.store.SetQuota(r.Context(), target.ID, quota); err != nil {
		s.failStore(w, err)
		return
	}
	s.log.Info("quota set on the administration page", "user", target.Name, "by", user.Name, "quota", value)
	http.Redirect(w, r, "/admin?done=quota", http.StatusSeeOther)
}

// adminPassword mails the account a link to set a new password, the same link "Forgot your password?" sends. It goes
// only to an address the account has confirmed: a link mailed anywhere else could give someone else a sign-in.
func (s *Server) adminPassword(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	target, err := s.adminTarget(r)
	if err != nil {
		s.adminNoSuchAccount(w)
		return
	}
	var problem string
	switch {
	case s.mail == nil:
		problem = "This server cannot send mail (no SMTP_HOST). Set a new password with `brainspace-sync user passwd` on the command line."
	case target.Disabled:
		problem = "The account is blocked; unblock it before mailing it a link."
	case target.Email == "":
		problem = "The account has no email address. Give it one with `brainspace-sync user email` first."
	case !target.EmailVerified:
		problem = "The account's email address is not confirmed, so no link is mailed there."
	}
	if problem != "" {
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", problem)
		return
	}
	s.mailTo(r.Context(), target, "reset", resetTTL, "Set a new password for BrainSpace sync",
		"the administrator of this BrainSpace sync server asked for a link to set a new password for your account. This link works for an hour:", "/reset")
	s.log.Info("password reset link mailed from the administration page", "user", target.Name, "by", user.Name)
	http.Redirect(w, r, "/admin?done=password", http.StatusSeeOther)
}

// adminMail sends a test mail through the configured mailer, to the address in the form or the administrator's own.
func (s *Server) adminMail(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	to := store.CleanName(r.PostFormValue("email"))
	if to == "" {
		to = user.Email
	}
	switch {
	case s.mail == nil:
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", "This server cannot send mail (no SMTP_HOST), so there is nothing to test.")
	case !validEmail(to):
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", "Enter one email address to send the test mail to.")
	case !s.mailed.once("test "+to, mailGap):
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", "A test mail went to "+to+" a moment ago already.")
	default:
		s.send(to, "A test mail from your BrainSpace sync server", "Hello,\n\nthis is a test mail from the BrainSpace sync server. Mail works.")
		s.log.Info("test mail sent from the administration page", "to", to, "by", user.Name)
		http.Redirect(w, r, "/admin?done=mail", http.StatusSeeOther)
	}
}

func registrationText(mode config.Registration) string {
	switch mode {
	case config.RegistrationOpen:
		return "open"
	case config.RegistrationInvite:
		return "with an invite link"
	case config.RegistrationApproval:
		return "open, approved by an administrator"
	}
	return "closed"
}

// humanBytes writes a byte count as people read it, e.g. "512 MB" or "1.5 KB".
func humanBytes(n int64) string {
	switch {
	case n <= 0:
		return "0"
	case n < 1<<10:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%d KB", (n+1<<10-1)>>10)
	default:
		return fmt.Sprintf("%g MB", float64(n)/(1<<20))
	}
}

// quotaText writes a limit of bytes, 0 for none.
func quotaText(n int64) string {
	if n == 0 {
		return "no limit"
	}
	return humanBytes(n)
}

func perMinute(n int) string {
	if n == 0 {
		return "none"
	}
	return fmt.Sprintf("%d a minute", n)
}
