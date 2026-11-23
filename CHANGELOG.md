# Changelog

## Unreleased

- The API no longer tells which user names have an account: one answer for unknown, blocked and not set up, and a
  limit per account on looking users up. `GET /api/v1/users/{name}/key` answers 404 instead of 409 for a user who
  has not set up sync, and sharing with such a user answers 404 instead of 204.
- Invitations (feature `collab`): an app can offer a deck with `?invite=1`; the other person accepts or declines
  it, and gets no updates or keys before accepting. `INVITATIONS=required` makes every new share an invitation,
  `INVITE_LIMIT` limits them per hour. Users can block others, who then get the same answer as for an unknown name.
  A user's key has a `keyVersion` that counts up when it changes.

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
