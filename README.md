# BrainSpace Server

The sync server for [BrainSpace](https://github.com/BrainSpace-app/BrainSpace), the flashcard app. It lets your
devices sync without a cloud folder, and lets you share decks with other people on the same server.

Everything it stores is encrypted end to end: the apps encrypt it with each user's sync password before they send it.
The server never sees a card, an image or a deck's name. Whoever runs it can see accounts, how many decks and
devices there are, sizes and times.

It is one Go program, `brainspace-sync`. It keeps its data in SQLite or Postgres, and people sign in with a password
or through OpenID Connect.

## Quick start

You need Docker with Compose and an address with HTTPS.

```sh
git clone https://github.com/BrainSpace-app/BrainSpace-Server.git
cd BrainSpace-Server
cp .env.example .env          # set PUBLIC_URL to the address your devices use
docker compose up -d
docker compose exec server brainspace-sync user add ada ada@example.org
```

Then, in BrainSpace: Settings › Sync › BrainSpace server, enter the address and sign in.

[docs/self-hosting.md](docs/self-hosting.md) explains HTTPS, Postgres, OpenID Connect, mail, limits, backups and
updates. [openapi.yaml](openapi.yaml) describes the API.

Each [release](https://github.com/BrainSpace-app/BrainSpace-Server/releases) also has the program for Linux (amd64 and
arm64), and the image is at `ghcr.io/brainspace-app/brainspace-server`.

## Build and test

You need Go (the version in [go.mod](go.mod)).

```sh
go build ./cmd/brainspace-sync
go vet ./...
go test ./...
```

The tests use SQLite. To run them against Postgres too, name a database that they may empty:

```sh
TEST_DATABASE_URL=postgres://brainspace:brainspace@localhost:5432/brainspace?sslmode=disable go test -p 1 ./...
```

`docker build -t brainspace-sync .` builds the image.

The sign-in pages look like the app: `internal/server/assets/theme.css`, `icon.svg` and the CSS modules of the app's
shadcn components (button, input, alert, badge, card) are copies of the app's files, at the app commit
`internal/server/assets/app.json` names. The server scopes the modules' classes as the app's bundler does and serves
them as `/assets/components.css`. `scripts/update-assets.sh <app-ref>` updates the copies; it needs `gh` with access
to the app repository.

## Compatibility

`GET /api/v1/info` tells an app which API the server speaks:

```json
{ "name": "brainspace-sync", "api": 1, "features": ["share", "events", "snapshot-owner", "oidc-pkce", "logout-all", "clients", "events-ticket", "presence", "account", "sessions", "collab", "write-limits", "login-hint", "oidc-available", "identities", "roles", "transfer-ownership"], ... }
```

- `api` changes only with an incompatible change. An app refuses a server whose `api` is newer than the one it
  knows.
- A new ability is added to `features`. An app enables a function only when the server lists it, and ignores names
  it does not know.

So an older app works with a newer server, and a newer app works with an older server, without the functions that
server lacks. [openapi.yaml](openapi.yaml) says what each feature means.

## License

[AGPL-3.0-or-later](LICENSE), like BrainSpace.
