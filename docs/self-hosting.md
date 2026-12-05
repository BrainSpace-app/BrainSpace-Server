# Running a BrainSpace sync server

The sync server lets your [BrainSpace](https://github.com/BrainSpace-app/BrainSpace) apps sync without a cloud folder (or next to one: an app can sync with a folder
or WebDAV and with the server at once), and lets you share decks with other people on the same server. It is a
small Go service, this repository. Everything it stores is encrypted by the apps with each user's sync
password: whoever runs the server can see accounts, how many decks and devices there are, sizes
and times, but no card, image or deck name.

You need a computer that your devices can reach, Docker with Compose, and an address with HTTPS.

## Start

```sh
git clone https://github.com/BrainSpace-app/BrainSpace-Server.git
cd BrainSpace-Server
cp .env.example .env          # set PUBLIC_URL to the address your devices use
docker compose up -d
docker compose exec server brainspace-sync user add ada ada@example.org   # asks for a password (at least 10 characters)
```

Then, in BrainSpace: Settings › Sync › BrainSpace server, enter the address, sign in, and choose a sync password.

This runs one container with the built-in database (SQLite). Accounts, documents and images are in the volume `data`.
The server runs its database migrations itself when it starts.

### With Postgres

```sh
# in .env: DB_PASSWORD=<a long random password>
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d
```

Accounts and documents then go to Postgres (volume `db`); images stay in `data`. The server waits for Postgres to be
ready. Use the same two `-f` options for every later `docker compose` command. SQLite is enough for a household, a
study group or a school; Postgres is for those who run it anyway.

Run one instance of the server, with either database. It keeps a few things in memory that several instances
behind a load balancer would not share: who is told about changes (`/api/v1/events`), the rate limits, the count
of wrong passwords and the pause between mails to one address.

## HTTPS

Apps refuse a server that is not `https://`, except on the same computer. Either put a reverse proxy in front, for
example [Caddy](https://caddyserver.com), which gets a certificate by itself:

```
sync.example.org {
    reverse_proxy localhost:8080 {
        flush_interval -1
    }
}
```

(`flush_interval -1` passes the server's change notifications on at once; with nginx use `proxy_buffering off`.)
A client that opens the notifications with a ticket has it in the address, so it can appear in the proxy's access
log; a ticket works once and for a minute only. Tickets and notifications live in the server's memory: run one
server process per database.

A web page served from another address than the server (a web app of your own, a web view) may call `/token` and the
API only when its origin is in `CORS_ORIGINS` in `.env`, for example `CORS_ORIGINS=https://app.example.org`. List
exact origins; `*` is refused. The origins of registered clients' `redirect_uris` (below) need no entry, and
neither does the desktop app, which sends its requests from its own process.
Behind a proxy, set `TRUSTED_PROXY` in `.env` to its address (for example `TRUSTED_PROXY=172.16.0.0/12` for a proxy
in another container, or `127.0.0.1` on the same host without Docker), so the server limits sign-ins per client and
not for all of them at once. Without it, the server ignores `X-Forwarded-For`. Or
let the server serve HTTPS itself: put the certificate and its key into `config/` next to `docker-compose.yml` and set
`TLS_CERT=/config/cert.pem` and `TLS_KEY=/config/key.pem` in `.env`.

The compose file publishes the port on `127.0.0.1` only, so nothing but a proxy on the same computer reaches the
plain HTTP port. When the server serves HTTPS itself, or the proxy runs on another machine, set `BIND_ADDRESS=0.0.0.0`
(or the one address of the host to listen on) in `.env`. A proxy in a container of its own can instead join the
compose network and reach `server:8080`.

## Who may sign in

Without a configuration file there are accounts with passwords, which you add with `user add`. People sign in with
their email address or their user name. For more, copy
[`config.example.yaml`](../config.example.yaml) to `config/config.yaml` and restart:

```yaml
auth:
  local:
    enabled: true          # accounts with an email address and a password on this server
    registration: false    # true: anyone can create an account on the sign-in page; invite, approval: see below
  oidc:
    enabled: true
    providers:
      - id: company
        name: Company account
        issuer: https://id.example.org/realms/main
        client_id: brainspace
        client_secret_env: OIDC_COMPANY_SECRET   # set it in .env
        scopes: [openid, email, profile]
        create_users: true                        # default false: only people who have an account here already
        allowed_domains: [example.org]            # optional: only verified addresses in these domains
        required_claim: { name: groups, value: brainspace }   # optional: only with this claim value
        session_days: 7                           # optional: sign in at the provider again after 7 days
        prompt: select_account                    # the default; "" sends none
        admin_claim: { name: groups, value: brainspace-admins }   # optional: who is an administrator
        quota_claim: brainspace_quota_mb                          # optional: each person's quota in MB
```

- `auth.local.enabled: false` removes the password form; `auth.oidc.enabled: false` removes all providers. At least
  one way must be enabled, or the server does not start.
- `auth.local.registration` says who may create an account with a password themselves:
  - `false` (the default): nobody; you add accounts with `user add`.
  - `true`: anyone who reaches the server, on the sign-in page.
  - `invite`: only someone with an invite link that an administrator made on the [administration
    page](#the-administration-page). The sign-in page offers no form to create an account.
  - `approval`: anyone, on the sign-in page, but the account signs in only once an administrator approves it on the
    administration page. Someone with an invite link needs no approval.

  Invite links work with `invite`, `approval` and `true`; with `true` they only set the quota. The mode applies to
  accounts with a password; accounts made through a provider follow its `create_users`. `/api/v1/info` names the mode
  in `auth.registrationMode`.
- Each provider gets a button on the sign-in page. At the provider, register a confidential client with the redirect
  address `<PUBLIC_URL>/oidc/<id>/callback`. The server signs in there with PKCE (S256) as well as the secret. To have
  the provider sign someone out here at once, also register `<PUBLIC_URL>/oidc/<id>/logout` as the client's
  `backchannel_logout_uri` (feature `backchannel-logout`): the provider then POSTs a signed `logout_token` there, and
  the sign-ins its `sid` names (or, with only `sub`, every sign-in of that identity) end.
- `create_users: true` lets anyone who can sign in at the provider get an account here. For a public provider
  (Google, GitHub, …) add `allowed_domains` (the address the provider has verified must be in one of them) and/or
  `required_claim` (the identity token must have the claim with the value, or a list holding it, like a group). Both
  apply to every sign-in through the provider, not just the first; someone who fails them sees a page that they may
  not use the server.
- With `create_users: true`, the first sign-in through a provider creates an account named after the provider's
  `preferred_username` (or the email's first part); a taken name gets a number. It keeps the email address only when
  the provider says it is verified and no other account has it. An account is tied to the provider's issuer and
  subject, never to an email address.
- On every later sign-in, an address the provider has verified replaces the account's address when it changed
  there, unless another account has it. The user name stays: others share decks with it. An address set with
  `user email` is replaced the same way at the account's next sign-in through the provider.
- A provider that leaves out `email_verified`, or sends it as false, gives no address: a new account gets none, an
  existing one keeps the address it has, and `allowed_domains` refuses the sign-in.

#### When the provider removes someone

The provider decides at sign-in. A device that is signed in renews its tokens with this server, not with the
provider, so a person removed at the provider (or who lost the group in `required_claim`) keeps their devices
signed in until the sign-in ends: after `session_days` of that provider, or `SESSION_MAX_DAYS` when that comes
first. Then the device has to sign in at the provider again, which refuses them. With `backchannel_logout_uri`
registered (see above), the provider can also end the person's sign-ins here at once. Otherwise, to lock someone
out at once, run `user disable <name>` as well. `session_days` counts for sign-ins made after it is set: one made
before keeps the end it got then.

#### Signing in to the right account

The server asks the provider to let the person pick the account (`prompt: select_account`), so someone with a
private and a work account there is not signed in with the last one silently. An app that renews or adds a
particular account sends `login_hint` to `/authorize`: the sign-in page shows it filled in, and the provider gets it
too when it is an email address. Set `prompt` to `login` to have the provider ask for the password every time, or to `""` to send nothing.
`none` is refused: it would fail for everyone not signed in at the provider already. A provider without an account
chooser may handle `select_account` like `login`; if people have to type their password there on every sign-in,
set `prompt: ""`.

#### Linking a provider to an account

An account is tied to a provider's identity only when it was made through the provider, or when the person links
it: signed in, the app asks for a link (`POST /api/v1/account/identities/<provider>`) and opens it in a browser
window. The window first shows that it is the account's owner, with the account's password or a sign-in through a
provider already linked to it, since a link can be sent to anyone. Then the person signs in at the new provider, and
that identity signs in to the account from then on. A person with a password account who later uses the company's
provider links it this way instead of getting a second, empty account. The server never links by email address.

An identity signs in to one account only. Unlinking one goes through a link and the same proof in a browser window
(`DELETE /api/v1/account/identities/<id>` answers with the link), so a token taken from a device cannot take a way
to sign in away; sign-ins made through it before stay. The last way to sign in cannot be unlinked; a password
counts only while `auth.local` is enabled, and an identity only while its provider is configured. An account made
through a provider gets a first password the same way, through a link (`POST /api/v1/account/password/link`), so a
token taken from a device cannot add one. Changing a password needs the current one and signs the other devices out. A password lets
the account sign in without its provider, so `session_days` and the provider's decisions no longer bind it; switch
`auth.local` off where only the provider should decide.

#### Roles and quotas from the provider

`admin_claim` makes everyone whose identity token has the claim with the value (or a list holding it) an
administrator, and everyone else who signs in through that provider a user. `quota_claim` names a claim holding the
person's quota in megabytes, as a number or a numeric string, 0 for no limit; without the claim, or with a value
that is no number, the account gets the server's `QUOTA_MB`. Both apply at every sign-in through the provider, and
when an account links an identity there, and replace what `user admin` and `user quota` set: with them, the provider decides. Without them, a sign-in leaves the
role and the quota as they are. When the role cannot be taken away, the sign-in fails. Like an allow list, a change at the provider counts from the next sign-in. Only one
provider may set `admin_claim` and only one `quota_claim`, so an account linked to several providers gets them from
one place.

#### Notes on providers

Not tested with each provider; from their documentation. Register a confidential client with the redirect address
`<PUBLIC_URL>/oidc/<id>/callback`, and the scopes `openid email profile`.

- **Keycloak**: `issuer: https://<host>/realms/<realm>`. Groups need a "Group Membership" mapper on the client
  (claim name `groups`, "Full group path" off) for `required_claim`.
- **Authentik**: `issuer: https://<host>/application/o/<application slug>/`. The `groups` claim comes with the
  `profile` scope.
- **Authelia**: `issuer: https://<host>`. Set `require_pkce: true` and `pkce_challenge_method: S256` on the client;
  groups come with the `groups` scope (add it to `scopes`).
- **Entra ID**: `issuer: https://login.microsoftonline.com/<tenant id>/v2.0`. Entra does not send `email_verified`
  in every tenant: without it, accounts get no address, so use `required_claim` (e.g. a group's object id in `groups`)
  instead of `allowed_domains`.
- **Google**: `issuer: https://accounts.google.com`. Google refuses to sign in inside an app window: "Sign in with
  the browser" in the app works. Anyone has a Google account, so with `create_users: true` set `allowed_domains`.

### Other clients

The BrainSpace apps sign in as the client `brainspace`, which may send the window back only to a port on the same
computer or to the mobile app (`brainspace:`). Another app, such as a web app hosted somewhere else, needs an entry
in `config.yaml`:

```yaml
clients:
  - id: myapp
    redirect_uris: [https://app.example.org/callback]
```

It may then sign in with `client_id: myapp` and be sent back to one of its `redirect_uris`, exactly. (The id `web`
is the web app the server itself can serve at `/app/` — see below — and is not free for an entry.) Codes and refresh
tokens belong to the client they were issued to: another client cannot use them. Clients have no secret, so they
sign in with PKCE like the apps. A redirect is `https://`, or `http://` to `localhost` or `127.0.0.1`; its host is a
name or an IPv4 address. A web page on the origin of one of the `redirect_uris` may call `/token` and the API
from the browser (CORS); the sign-in pages stay closed to other origins. Removing a client from `config.yaml` signs
it out everywhere at the next start, so every instance on one database needs the same `clients`, also during an
update.

### The web app in a browser

The server can serve a built web app itself, so a browser — a phone, a school computer, a friend's laptop — can
sign in at the server's address and study the decks that sync with it. Point `WEB_APP_DIR` in `.env` at the built
app's static files (a directory with an `index.html`, for example a copy of the app's `dist/`, bind-mounted into
the container), and the server serves them at `<PUBLIC_URL>/app/`:

```dotenv
WEB_APP_DIR=/webapp
# WEB_APP=false switches the web app off without removing WEB_APP_DIR
```

The server needs `PUBLIC_URL` to be the exact `https://` address people use (it already needs it for the provider
callbacks): the web app signs in as the built-in client `web`, whose only redirect address is
`<PUBLIC_URL>/app/callback`, and it needs no entry in `config.yaml`. `WEB_APP_DIR` set but no `index.html` in it,
or a `WEB_APP` that is neither true nor false, keeps the server from starting.

What the browser gets at `/app/`:

- Its own strict Content-Security-Policy: no inline script (a build may add the hashes of its own inline
  scripts), `connect-src 'self'`, `worker-src 'self'`, and forms may be sent only to the registered redirect
  `<PUBLIC_URL>/app/callback`. The shell, the service worker and the manifest are sent `no-cache`, so an update
  is picked up; other files may be cached for a few minutes.
- After signing in at `/authorize` as the client `web`, the browser lands on `/app/callback?code=…`, the app's
  page posts the code there, and the server sets the refresh token as an `HttpOnly`, `Secure`, `SameSite=Strict`
  cookie named `bs_web_refresh`, scoped to the path `/token` — script in the page cannot read it. The answer's body
  carries only the access token, which the app keeps in memory and renews at `/token` with the cookie. The event
  stream opens with a one-time ticket from `POST /api/v1/events/ticket`, because a browser stream cannot send the
  Authorization header.
- `/api/v1/info` lists the feature `web` while the web app is served.

A web page is the weakest place to type the sync password into: a compromised server could serve script that
steals it. The decks themselves are safe — everything is encrypted in the browser before it is sent — but prefer
signing in on your own devices, and on a shared computer use a read-only share, or "forget this browser" in the
app afterwards, which deletes the browser's data and the cookie.

### Mail: confirming addresses and forgotten passwords

Set the `SMTP_…` values in `.env` (see [`.env.example`](../.env.example)) and the server can send mail. Then:

- The sign-in page has "Forgot your password?": the server sends a link to the account's address that sets a new
  password. The link works once, for an hour; setting the password signs the account out on all devices. An account
  that has no password (it signs in only through a provider) gets no link, and a new address ends the links sent
  to the old one.
- Someone who creates an account themselves (with `registration: true`, `approval`, or an invite link) gets a link
  to confirm their address and can sign in after opening it. An address you give with `user add` or `user email` needs no confirming.
- An account that was never confirmed does not hold its address: someone else who creates an account with it
  replaces it, and whoever opens the newest link the address gets owns the account (the mail names it). Once its link
  no longer works (48 hours, longer when a new link was asked for), such an account is deleted the next time someone
  registers, and its name is free again. Only accounts that hold nothing yet and never signed in are deleted or
  replaced.
- The pages say the same whether or not an address has an account, and send at most one mail a minute to an address.

Without SMTP the server sends nothing: you set forgotten passwords with `user passwd`, and addresses are taken as
given, unconfirmed. With registration open, by approval or by invite link, set up mail: without it anyone who may
create an account can give it someone else's address, and the server says so in its log when it starts. An address that is confirmed later (by `user add`,
`user email`, or an OpenID Connect provider that has checked it) is taken from an account that has it unconfirmed.

The app shows the server's sign-in page in a window of its own. Some providers (Google, for one) refuse to work
inside an app window: "Sign in with the browser" in the app does the same in the system's browser.

## Accounts

Everyone can manage their own account at `<PUBLIC_URL>/account` in a browser, signed in with the same sign-in page
as the apps: change the user name, the email address (with the current password, confirmed by a link to the new
address, with a notice to the old one) and the password (which signs out the other devices and cancels links sent
by mail), and sign out, at the provider too where it supports that. The page keeps its own session in a cookie for 12 hours and checks a CSRF token on every form. To sign out at a
provider, register `<PUBLIC_URL>/account/signed-out` there as a redirect address after sign-out.

Under it, the same pages show more of the account, with the same functions as the API: `/account/devices` lists the
sign-ins (each app sign-in with its device name, when it began and was last used) and signs one of them out, as
`/api/v1/sessions` does; `/account/methods` lists the linked sign-in providers and unlinks them (after the password
or a linked provider proves the window), and sets a first password for an account that has none; `/account/storage`
shows what the account's own decks hold, deck by deck, against the quota (also as JSON at
`/api/v1/account/storage`); `/account/decks` lists the decks the account owns and the ones shared with it, with
their members, and leaves a deck or ends sharing with a member, as
`DELETE /api/v1/docs/{doc}/members/{name}` does. No JavaScript is needed anywhere.

For administrators, on the command line:

```sh
docker compose exec server brainspace-sync user list
docker compose exec server brainspace-sync user add [--admin] <name> [email]
docker compose exec server brainspace-sync user email <name> <email>   # the address to sign in and reset the password with
docker compose exec server brainspace-sync user passwd <name>
docker compose exec server brainspace-sync user disable <name>    # blocks the account and signs it out everywhere
docker compose exec server brainspace-sync user enable <name>     # unblocks the account, or approves one that waits for approval
docker compose exec server brainspace-sync user signout <name>    # signs the account out on every device, e.g. after a lost phone
docker compose exec server brainspace-sync user delete <name>     # asks for the name again, then deletes the account and its decks, shared ones for everyone
docker compose exec server brainspace-sync user admin <name> [off]   # make the account an administrator, or a user again
docker compose exec server brainspace-sync user quota <name> <MB>    # this account's quota, 0 for no limit
docker compose exec server brainspace-sync user quota <name> default # back to QUOTA_MB
```

An account is a user or an administrator. The role is stored and shown in `user list` and `/api/v1/me`; it opens the
administration page on the web (below), and the command line above keeps working.

## The administration page

An administrator signs in at `<PUBLIC_URL>/account` as usual and opens `<PUBLIC_URL>/admin` (the account page links
there). A window without a session is sent to sign in first, and an account that is not an administrator gets 403.
The pages need no JavaScript; every form carries a CSRF token of the browser session.

The user list shows each account's name (and display name), email address, role, quota, storage used, how it signs
in (a password, the providers of its linked identities) and when it last signed in, whether it is blocked or waits
to be deleted, and can:

- block or unblock an account, like `user disable` and `user enable`: blocking signs the account out on every device
  at once;
- set its quota in megabytes (`0` for no limit, `default` for the server's `QUOTA_MB`), like `user quota`;
- mail the account a link to set a new password, the same link "Forgot your password?" sends, only to an address the
  account has confirmed, so the link cannot go to someone else;
- send a test mail through the configured mailer, to the address in the form or the administrator's own.
- delete an account at once, like `user delete`: the page names the decks it deletes for others too and asks for the
  administrator's own password, counted like a wrong sign-in password (an administrator without a password uses the
  command line). The administrator's own account is deleted on the account page.

Under the list, "Add an account" adds one like `user add`: a user name, an optional address, which counts as
confirmed, a password of at least 10 characters and whether it is an administrator. With mail and an address, the
password can stay empty: the account is mailed a link to set one, which works for a day.

With `registration: approval`, accounts made on the sign-in page are listed under "Waiting for approval", with their
address, whether it is confirmed, and when they registered, and not in the user list. "Approve" lets the account sign
in, like `user enable`, and mails it so at a confirmed address. "Reject and delete" deletes the account; it never
signed in, so it holds nothing. Until then, signing in with the right password says that the account waits for
approval (after its address is confirmed, with mail), and a wrong password gets the usual answer. `user enable`
approves such an account too; `user disable` leaves it waiting. An account whose address is never confirmed is
deleted like any other (see Mail above), also while it waits. The server mails no administrator about new
registrations: look at the page.

Under "Invite links" (with `registration: invite`, `approval` or `true`), the page makes a link that creates one
account: it works for 1 to 90 days (default 7), gives the account a quota (megabytes, `0` for no limit, `default` for
`QUOTA_MB`), and can carry a note for you, such as whom it is for. The link, `<PUBLIC_URL>/invite?token=…`, is shown
once; the server keeps only a hash of it. Send it to the person yourself. It opens a form for the email address, user
name and password; the new account needs no approval, and with mail it confirms its address as usual. As the link
cannot be used again, the account is kept while its address is unconfirmed, and nobody else's registration replaces
it. Once used, the link no longer works and leaves the list; until then you can withdraw it. Links work only while
the registration mode allows them. Opening `/invite` counts toward `RATE_LIMIT`.

Below the list, the page shows the server's settings read-only: the public URL, whether password sign-in and
registration are on, mail, the OpenID Connect providers and whether they can be reached, and the limits
(`MAX_UPLOAD_MB`, `QUOTA_MB`, `RATE_LIMIT`, `SESSION_MAX_DAYS`, the member write limits, `INVITATIONS` and
`INVITE_LIMIT`). Those still come from `.env` or `config.yaml` and a restart. At the end, the page lists the audit log
(see [The log](#the-log)).

The account's password is not the sync password. A new account password, set by you or through the link in a mail,
lets the user sign in again; it does not open their data. If a user loses both their sync password and their recovery key, what the server holds for them
cannot be read by anyone. Their devices still have their data and can start anew.

## Limits

In `.env`: `MAX_UPLOAD_MB` (default 64) is the largest single upload, an image or one large change. `QUOTA_MB`
(default 2048, 0 for none) is what the decks a user owns may hold in all; shared decks count for their owner.
`user quota` or a provider's `quota_claim` gives one account a quota of its own.

A device stays signed in while it syncs at least every 90 days, for at most `SESSION_MAX_DAYS` (default 365, 0 for
no end); then the user signs in again. A refresh token that comes back after it was used (beyond a 30-second grace
period for a lost answer) signs that device out, since someone else may have a copy.

`RATE_LIMIT` (default 30, 0 for none) is how many requests one address may send per minute to the sign-in routes
(`/authorize`, `/login`, `/register`, `/forgot`, `/reset`, `/token`). After five wrong passwords for a name, further
tries for that name from the same address wait, up to five minutes; the name still signs in from anywhere else. The
same number limits how often a signed-in account may name other users per minute (looking up a user to share with,
adding or removing a member; naming yourself does not count). This slows down guessing which names have an account,
but the limit is per account: with open registration, more accounts give more lookups.

`INVITE_LIMIT` (default 30, 0 for none) is how many invitations one account may send per hour, offers to take over a
deck (`POST /api/v1/docs/{doc}/owner`) included.

Requests have 10 minutes to send their body, and longer when `MAX_UPLOAD_MB` is raised above 64 (10 minutes per
64 MB), so an upload of that size gets through a slow connection; a body that takes longer gets `408`. Idle
connections close after 2 minutes.

## Sharing and invitations

Apps that know invitations offer a deck to someone instead of sharing it at once: the other person sees the
invitation in their app and gets the deck's changes and keys only after accepting. Anyone can block a user, who then
cannot find, invite or share with them; decks they already share stay shared until one of them leaves or removes the
other. While the admin keeps an account disabled with `user disable`, its invitations are hidden and cannot be
accepted; they come back when it is enabled again. Older apps share at once, except with someone who is invited
already, who stays invited. With `INVITATIONS=required` in `.env`, every new share becomes an invitation, also from
older apps; set it once everyone uses an app that can accept invitations.

The other user must have connected an app and set a sync password first, since the app needs their public key; until
then, sharing or inviting them answers 404 like for an unknown name. Anyone with an account on the server, made by
the administrator, through open registration or through a provider, can put a deck on anyone whose user name they
know; open registration and provider accounts only widen who that is.

Presence (who else has a shared deck open, encrypted like everything else) is passed on to the other members and
never stored. Each member may send up to 120 a minute per deck and 600 requests a minute over all decks, refused ones
included; these limits are fixed and do not depend on `RATE_LIMIT`.

The owner of a deck can offer it to a member with the role `write` to take it over (`POST /api/v1/docs/{doc}/owner`,
feature `transfer-ownership`): the other person sees an invitation with the role `owner` and becomes the owner when
they accept, while the old owner stays a member with `write` and the deck's bytes count toward the new owner's quota
from then on. Until they accept, nothing changes; offering again replaces the open offer, and sharing with the
member again or ending the sharing with them takes it back. Once the old owner is not the owner anymore, their
account can be deleted even though the deck stays shared.

## Lost devices

`user signout <name>` signs an account out on every device without blocking it, and an app can do the same for its
own account (`POST /api/v1/logout/all`). An app also lists the account's sign-ins, each with the name the device gave
itself, when it began and when it was last used, and ends one of them (`/api/v1/sessions`): a lost phone is signed
out from the laptop. An event stream the lost device holds open closes within 25 seconds.

## Deleting an account

Deleting an account deletes every deck it owns, also for the others it is shared with: their apps are told, and the
deck is gone for them, as are open invitations to it. `user delete` and the deletion page name those decks first. To
keep a deck for the others, the owner offers it to a member with `write` beforehand and lets them take it over.

When the owner deletes the account themselves, on the account page or in an app, it waits `ACCOUNT_DELETION_DAYS`
(in `.env`, default 7, 0 for deleting at once) before it is deleted for good: it is signed out everywhere at once,
cannot sign in to the apps meanwhile, and a confirmed address gets a mail that says when it goes. Signing in on the
account page in that time shows the date and a button that keeps the account; the decks stay as they were. The
server deletes the accounts whose time is up within ten minutes, as it would have at once; `user list` shows the
waiting ones with their date. `user delete` and the administration page delete at once.

The images of the deleted decks are removed from `media/` right after. A folder that cannot be removed (for example
because of its permissions) does not stop the deletion: it is noted in the table `media_cleanup` with the number of
tries and the last error, logged as an error, and the server tries again when it starts and every hour, until the
folder is gone. `SELECT * FROM media_cleanup` shows what is left; the folders are `media/<doc_pk>`.

Every hour, too, the server removes from the folders of existing decks the image files the database does not list,
such as one whose deletion went through while the file could not be removed, and the temporary files of uploads that
are more than a day old. A file it cannot remove is logged as an error and tried again an hour later.

The account page at `/account` (sign in on the server's sign-in page) deletes the account too, at `/account/delete`
after the account's password, and downloads everything the server holds for it at `/account/export`. An app gets
both through the API (feature `account-data`): `DELETE /api/v1/account` with the account's password in the body
(the account's decks go for everyone they are shared with, and every sign-in of it ends) and `GET
/api/v1/account/export`, a zip archive of the account's documents with all their updates, the keys wrapped for it
and their images, still end-to-end encrypted, which the app can import.

## The log

The server logs sign-ins (with the way and the address), wrong passwords and the tries it refuses after them, refused
sign-ins through a provider, new accounts (registered, through an invite link, or made through a provider), approvals,
rejections and invite links made or withdrawn on the administration page, confirmed addresses, passwords set through a
mail, the start, role changes and end of sharing, offered and transferred ownership, and deleted accounts (with wrong
passwords for a deletion and the shared decks it deleted). It also logs the changes made on the account and
administration pages, linked and unlinked sign-in methods, devices signed out (also by a provider's back-channel logout,
and the logout tokens it refuses), and refresh tokens that came back after they were used. What `brainspace-sync`
changes from the command line is not in the server's log.

These events are the audit log. Each one is a JSON line on stdout, with `time`, `level` (`INFO`, or `WARN` for wrong
passwords and refused sign-ins), `msg` (what happened) and the details, for example
`{"time":"2026-11-24T10:00:00Z","level":"INFO","msg":"signed in","user":"ada","with":"password","address":"203.0.113.7"}`.
The server's other messages (start, errors) go to stderr as text. `docker compose logs` shows both; to collect the
audit log apart, read the container's stdout. A filter that read these events from stderr before, such as a fail2ban
jail on failed sign-ins, now reads stdout and matches the JSON line.

The server also keeps the events in its database for `AUDIT_DAYS` (default 90, at most 36500, 0 for not at all) and
deletes older ones at its start and, while events come in, at most once an hour. The administration page lists them, newest first, 50 at a time, with a link to older ones.
They are part of the database's backup; they name users and their addresses, so keep `AUDIT_DAYS` no longer than
needed.

A member who may write to a deck someone else shared with them fills that owner's quota, so their writes are limited,
per owner, across all of that owner's decks: `MEMBER_WRITES_PER_MINUTE` (default 120, 0 for none) updates and images per
minute, and `MEMBER_MB_PER_DAY` (default 512 or `MAX_UPLOAD_MB` if that is larger, 0 for none, else at least
`MAX_UPLOAD_MB`) megabytes per day. Both refill evenly over time, and an upload that stores nothing (refused, or an
image that is there already) does not count. The answer is 429 with `Retry-After`; an app from before the feature
`write-limits` shows it as a failed sync and goes on where it stopped at its next sync. An owner's own writes are never
limited; an owner can delete an update a member sent (`DELETE /api/v1/docs/{doc}/updates/{seq}`), which frees its bytes.

## Backup

Back up the volume `data` (the database file `brainspace-sync.db` and the folder `media/`), and with Postgres the
database too:

```sh
docker compose stop server
docker run --rm -v brainspace-server_data:/data -v "$PWD":/backup alpine tar czf /backup/brainspace-data.tar.gz -C /data .
docker compose -f docker-compose.yml -f docker-compose.postgres.yml exec db pg_dump -U brainspace brainspace > brainspace.sql   # with Postgres
docker compose start server
```

(The volume's name starts with the folder's name, here `brainspace-server_`; `docker volume ls` shows it.) A backup holds only
encrypted content. Every device also has its user's full data, so a lost server loses no cards: set a new one up and
connect the devices again.

## Update

```sh
git pull
docker compose build
docker compose up -d
```

An update keeps working with the apps you have: see [compatibility](../README.md#compatibility).

## What the server is made of

[`openapi.yaml`](../openapi.yaml) describes its API, and the app's
[sync format](https://github.com/BrainSpace-app/BrainSpace/blob/main/docs/sync-format.md) what the apps store through
it. It is AGPL-3.0-or-later like BrainSpace; the licenses of the libraries it is built from are in the image under
`/licenses`.
