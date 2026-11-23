# Changelog

## Unreleased

- An account whose address was never confirmed no longer holds it: with mail, a new account for the address replaces
  it, and such accounts are deleted once their link no longer works. A confirmed address (`user add`, `user email`,
  a provider) is taken from an account that has it unconfirmed. Open registration without mail logs a warning.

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
