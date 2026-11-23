# Changelog

## Unreleased

- The event stream opens with a one-time ticket from `POST /api/v1/events/ticket` instead of the Authorization
  header, so `EventSource` in a browser or a web view can use it (feature `events-ticket`).
- `CORS_ORIGINS` lets web pages of the listed origins call `/token` and the API.
- An open event stream ends within a minute after its sign-in ends, by signing out or a blocked account.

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
