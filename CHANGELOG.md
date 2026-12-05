# Changelog

## Unreleased

- The owner of a deck deletes a stored image (feature `media-delete`): `DELETE /api/v1/docs/{doc}/media/{id}` removes
  its file and frees its bytes in the owner's storage, so a rekey after removing a member can drop the images sealed
  under the old key. Members get 403; an image that is not there answers 204, so a retry is safe.

## 0.3.0 (2026-12-02)

- The pages under `/account` are laid out like the app's settings view, without JavaScript: a sidebar lists the
  sections of the account site (the current one marked, a horizontal list on narrow screens), each page is a card of
  its own with a header, and every setting a row of its label and description on the left and its control on the
  right, one column on narrow screens. The account page's stacked forms become rows in a section each: profile,
  password, your data and this browser. No API, feature or form changes.
- `modernc.org/sqlite` 1.63.0.

## 0.2.0 (2026-11-26)

- Invitations name the deck (feature `invitation-name`): `PUT /api/v1/docs/{doc}/members/{name}` and
  `POST /api/v1/docs/{doc}/owner` take an optional `deckName`, the deck's name wrapped for the invited user's public
  key as its app wraps a document key, so the server cannot read it. `GET /api/v1/invitations` hands it back; an
  invitation made again without one keeps the name it has.
- The sign-in, account and administration pages are built from the app's shadcn components (Card, Button, Input,
  Alert and Badge), whose CSS modules are copied from the app like `theme.css` and served as `/assets/components.css`.
  States such as blocked, admin or invited show as badges, and messages as the app's alerts.
- `POST /api/v1/docs/{doc}/owner` (feature `transfer-ownership`) offers a deck to a member with `write`; when they
  accept the invitation, they become its owner, the old owner a member with `write`, and the deck's bytes count toward
  the new owner's storage (refused with 507 when that is full). Until then nothing changes; sharing with the member
  again or ending the sharing takes the offer back, and accepting one offer takes the other open offers back. A deck
  handed over stays with its members when the old owner's account is deleted.
- An OpenID Connect provider can sign someone out on the server at once: register `<PUBLIC_URL>/oidc/<id>/logout` as
  the client's `backchannel_logout_uri`, and the provider's back-channel logout (feature `backchannel-logout`) ends
  the sign-ins the token's `sid` names, or with only `sub` every sign-in of that identity. The token is checked
  against the provider's keys, issuer, audience and the back-channel-logout event; an unknown `sid` or `sub` ends
  nothing. The endpoint counts toward `RATE_LIMIT`.
- The account pages under `/account` (feature `account`) go on from the profile page: `/account/devices` lists the
  sign-ins and signs one out (as `DELETE /api/v1/sessions/{id}`), `/account/methods` lists the linked providers and
  unlinks them or sets a first password, `/account/storage` shows the per-deck sizes against the quota (also as JSON
  at `GET /api/v1/account/storage`), and `/account/decks` lists the own and shared decks and leaves a deck or ends
  sharing with a member (as `DELETE /api/v1/docs/{doc}/members/{name}`). Every form carries a CSRF token.
- `GET /api/v1/account/export` (feature `account-data`) downloads everything the server holds for an account as a
  zip archive — its documents with all their updates, the keys wrapped for it and their images, still
  end-to-end encrypted — and the account page at `/account` serves the same download at `/account/export`.
- `DELETE /api/v1/account` (feature `account-data`) deletes the account after its password in the body, counted and
  waited on like a wrong sign-in password; it deletes the decks the account owns for everyone they are shared with
  too, tells their apps, and ends every sign-in of the account. The account page at `/account` has the same deletion
  at `/account/delete` and names the shared decks it deletes for others. Image folders of deleted decks that cannot
  be removed from the disk are noted in the new table `media_cleanup` and logged as errors; the server tries again at
  start and every hour.
- With `WEB_APP_DIR` (a directory of a built web app's static files, with an `index.html`) the server serves a web
  app at `<PUBLIC_URL>/app/`, and `WEB_APP=false` switches it off again (feature `web`). The app's answers carry
  their own strict Content-Security-Policy (no inline script unless hashed, `connect-src 'self'`, forms only to the
  registered redirect), and the shell, service worker and manifest are sent `no-cache`. The web app signs in as the
  built-in client `web`, whose only redirect address is `<PUBLIC_URL>/app/callback` (`web` is no longer a free id
  for a registered client): `POST /app/callback` completes the sign-in and sets the refresh token as an `HttpOnly`,
  `Secure`, `SameSite=Strict` cookie scoped to `/token`, so script in the page cannot read it; renewing at `/token`
  with `client_id=web` takes the refresh token only from that cookie and answers with the next one in the cookie,
  never in the body. The event stream opens with an `events-ticket` ticket, as a browser stream cannot send the
  Authorization header.
- `auth.local.registration` also takes `invite` and `approval`. With `invite`, only someone with an invite link
  creates an account; with `approval`, accounts made on the sign-in page sign in once an administrator approves them.
  The administration page makes invite links (single use, 1 to 90 days, a preset quota and a note), lists and
  withdraws them, and approves or rejects waiting registrations. `/api/v1/info` names the mode in
  `auth.registrationMode` (feature `registration-mode`). `user enable` approves an account too.
- An account has an optional display name besides its user name (feature `display-name`): `/api/v1/me` returns it
  as `displayName`, and `PUT /api/v1/account/display-name` and the account page at `/account` change it. The
  account's download names it too.
- An account its owner deletes, through `DELETE /api/v1/account` or on the account page, waits `ACCOUNT_DELETION_DAYS`
  (default 7, 0 for at once) before it is deleted for good (feature `deletion-delay`, `accountDeletionDays` in
  `/api/v1/info`). It is signed out everywhere at once and cannot sign in to the apps meanwhile; signing in on the
  account page offers to keep it, and a confirmed address is mailed the date. `user delete` still deletes at once, and
  `user list` shows the accounts that wait.
- The administration page adds accounts (a password, or a link mailed to set one) and deletes them at once after the
  administrator's own password, naming the shared decks it deletes for others. Its user list shows each account's
  display name, how it signs in (password, providers) and its last sign-in, which the server now notes.
- Stored password hashes whose parameters cost much more than the server's own (more than four times the memory
  times passes), or that are not written exactly in the usual format, are refused.
- Request bodies have 10 minutes to arrive (more with a `MAX_UPLOAD_MB` above 64) and get `408` after that, and idle
  connections close after 2 minutes.
- A refresh token used several times at once can no longer leave working tokens in a session its reuse ended, and
  a retry of a refresh token whose new token was already used ends the sign-in.
- A database error during a refresh answers 500, so the app tries again instead of signing out.
- `POST /api/v1/logout/all` (feature `logout-all`) and `user signout` sign an account out everywhere. A refresh
  under way at that moment gets no new tokens, sign-ins not yet exchanged for tokens are dropped, and open event
  streams of an ended sign-in close within a minute (also after `user disable` and a password reset).
- The API no longer tells which user names have an account: one answer for unknown, blocked and not set up, and a
  limit per account on looking users up. `GET /api/v1/users/{name}/key` answers 404 instead of 409 for a user who
  has not set up sync, and sharing with such a user answers 404 instead of 204.
- The quota is checked as an upload is stored, so parallel uploads cannot overshoot it. Parallel uploads of one
  image keep it, also when it fills the storage.
- The server starts while an OpenID Connect provider cannot be reached, and tries it again later. A provider that
  answers but is set up wrong, such as a mistyped issuer, still stops the start.
- An account whose address was never confirmed no longer holds it: with mail, a new account for the address replaces
  it, and such accounts are deleted at the next registration after their link stopped working. A confirmed address (`user add`, `user email`,
  a provider) is taken from an account that has it unconfirmed. Open registration without mail logs a warning.
- `user delete` deletes an account with its decks and images, also the decks it shares with others, for them too. It
  names those decks and asks for the name again first.
- Sign-ins, wrong passwords, refused sign-ins, new accounts, confirmed addresses, passwords set through a mail, and the
  start, role changes and end of sharing are logged.
- The audit log: sign-ins, changes to accounts and sharing are written to stdout as JSON lines instead of the text
  log on stderr, kept in the database for `AUDIT_DAYS` (default 90, 0 for not at all) and listed on the
  administration page, 50 at a time. A filter that read them from stderr reads stdout now.
- The docs say that shared decks need no accepting, that the server runs as one instance, and how media ids are
  checked.
- Clients besides the BrainSpace apps can be registered in `config.yaml` (`clients`), each with the exact addresses it
  may be sent back to (feature `clients`). Codes and refresh tokens are bound to the client they were issued to, a
  client's web page may call `/token` and the API from its origin, and a removed client is signed out at start.
  A redirect's host is a name or an IPv4 address.
- The event stream opens with a one-time ticket from `POST /api/v1/events/ticket` instead of the Authorization
  header, so `EventSource` in a browser or a web view can use it (feature `events-ticket`).
- `CORS_ORIGINS` lets web pages of the listed origins call `/token` and the API.
- Presence for shared decks (feature `presence`): `POST /api/v1/docs/{doc}/presence` passes up to 4 KiB of
  encrypted bytes from a member to the other members' event streams as `event: presence`, without storing them;
  each member may send up to 120 a minute per deck and 600 a minute over all decks.
- An account page at `/account`: change the user name, the email address (confirmed by mail) and the password, and
  sign out, at the provider too. The apps can change the name and address too (feature `account`). "Forgot your
  password?" sends no link to an account without a password.
- Sign-ins through an OpenID Connect provider can end after its `session_days`, so the provider's decisions apply by
  then. A verified address that changed at the provider is taken over at sign-in. The server asks the provider to
  let the person pick an account (`prompt`), passes an app's `login_hint` on when it is an email address (feature
  `login-hint`), and `/api/v1/info` says which providers can be reached (feature `oidc-available`).
- A signed-in account can link a provider's identity, unlink one (never its last way to sign in) and set or change
  its password (feature `identities`). Linking and unlinking go through a link the app opens in a browser window,
  which first shows that it is the account's owner. Setting a password, there or with `user passwd`, ends the reset
  links sent before. A rate-limited API request gets a JSON error.
- Accounts have a role (user or administrator) and can have a quota of their own: `user add --admin`, `user admin`
  and `user quota` set them, and a provider's `admin_claim` and `quota_claim` set them at every sign-in.
  `/api/v1/me` tells both (feature `roles`).
- An account's sign-ins have the device's name (`device_name` at `/token`), when they began and were last used, and
  can be listed and ended one by one (`/api/v1/sessions`, feature `sessions`).
- Invitations (feature `collab`): an app can offer a deck with `?invite=1`; the other person accepts or declines
  it, and gets no updates or keys before accepting. `INVITATIONS=required` makes every new share an invitation,
  `INVITE_LIMIT` limits them per hour. Users can block others, who then get the same answer as for an unknown name.
  A user's key has a `keyVersion` that counts up when it changes.
- A snapshot that carries `X-Seq`, the last update the app had read, is refused (409) when it would replace a later
  update.
- A member's writes into decks of someone else are limited per owner: `MEMBER_WRITES_PER_MINUTE` (default 120) and
  `MEMBER_MB_PER_DAY` (default 512, or `MAX_UPLOAD_MB` if larger), answered with 429 and `Retry-After`. An owner's own
  writes are not limited.
- An owner deletes a single update (`DELETE /api/v1/docs/{doc}/updates/{seq}`); its bytes leave the owner's usage.
  A snapshot is not deleted that way (409).
- `/api/v1/info` lists `write-limits` for the checked snapshots, the member limits and deleting an update.
- A snapshot counts against the owner's quota when it holds more than the updates it replaces (507). One that holds
  the same or less is always accepted, also over the quota.
- `PUT /api/v1/keys` replaces the keys only if they are still the ones the request saw, so two devices setting up at
  once no longer overwrite each other's keys (412). `GET /api/v1/keys` sends the `ETag` that `If-Match` needs.
- Changing the password through the API (`PUT /api/v1/account/password`) ends pending mailed links, such as one to
  change the address, as the account page does.
- A refresh at the moment of a password change no longer keeps its new tokens, and a sign-in whose code was not
  exchanged yet ends with the change.
- `GET /api/v1/sessions` names a sign-in on the account page "Account page" instead of leaving it unnamed.
- A failed image upload no longer removes the file of a parallel upload of the same image, or the folder another
  image is about to be written to, and a late second upload of an image no longer replaces the stored one.
- An administration page at `/admin`, for an administrator's browser session (signed in at `/account`): the user list
  with name, address, role, quota, storage used and blocked state, and to block or unblock an account (its sign-ins
  end at once), set its quota, mail it a link to set a new password, and send a test mail. The server's settings are
  shown read-only. Every form carries a CSRF token and the pages need no JavaScript.

## 0.1.0 (2026-11-21)

The first release of the sync server on its own, split out of the BrainSpace app repository.

- Syncs BrainSpace decks between a user's devices. Everything is encrypted by the apps; the server stores bytes and
  never sees a card, an image or a deck's name.
- Shares decks with other people on the same server, with roles. Only a deck's owner writes its snapshot.
- Tells apps about new changes as they come (server-sent events).
- Stores its data in SQLite (built in) or Postgres, and images on disk. Limits uploads and each user's storage.
- Sign-in for apps through OAuth 2.0 with PKCE. Accounts with a password, made by the admin or, if allowed, by
  anyone; OpenID Connect providers, with PKCE, allow lists and optional account creation.
- Mail to confirm addresses and to set a new password. Limits sign-in requests per address, and signs a device out
  when a used refresh token comes back.
- `/api/v1/info` names the API version and the server's features.
- A command line to manage accounts (`brainspace-sync user …`), a Docker image and Compose files.
