# Changelog

## Unreleased

- The quota is checked as an upload is stored, so parallel uploads cannot overshoot it. Parallel uploads of one
  image keep it, also when it fills the storage.
- A snapshot that carries `X-Seq`, the last update the app had read, is refused (409) when it would replace a later
  update.
- A member's writes into decks of someone else are limited per owner: `MEMBER_WRITES_PER_MINUTE` (default 120) and
  `MEMBER_MB_PER_DAY` (default 512, or `MAX_UPLOAD_MB` if larger), answered with 429 and `Retry-After`. An owner's own
  writes are not limited.
- An owner deletes a single update (`DELETE /api/v1/docs/{doc}/updates/{seq}`); its bytes leave the owner's usage.
  A snapshot is not deleted that way (409).
- `/api/v1/info` lists `write-limits` for the checked snapshots, the member limits and deleting an update.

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
