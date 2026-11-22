# Changelog

## Unreleased

Fixes from the review of 0.1.0 (#12).

- An account whose address was never confirmed no longer holds it: with mail, a new account for the address replaces
  it, and such accounts are deleted after 48 hours. A confirmed address is taken from an account that has it
  unconfirmed. Open registration without mail logs a warning.
- The API no longer tells which user names have an account: one answer for unknown, blocked and not set up, and a
  limit per account on looking users up.
- The server starts while an OpenID Connect provider cannot be reached, and tries it again later.
- `user delete` deletes an account with its decks and images, never one that shares decks with others.
- `POST /api/v1/logout/all` (feature `logout-all`) and `user signout` sign an account out everywhere.
- A refresh token used several times at once can no longer leave working tokens in a session its reuse ended.
- The quota is checked as an upload is stored, so parallel uploads cannot overshoot it.
- Request bodies have 10 minutes, idle connections 2. Stored password hashes with parameters the server never makes
  are refused.
- Sign-ins, account changes and sharing are logged. The docs say that shared decks need no accepting, that the
  server runs as one instance, and how media ids are checked.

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
