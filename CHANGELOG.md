# Changelog

## Unreleased

- The server starts while an OpenID Connect provider cannot be reached, and tries it again later. A provider that answers but is set up wrong, such as a mistyped issuer, still stops the start.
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
