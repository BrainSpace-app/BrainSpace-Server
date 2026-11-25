# Agent instructions

## Project

BrainSpace's sync server (Go): sync and sharing for the BrainSpace app (github.com/BrainSpace-app/BrainSpace),
end-to-end encrypted. See `README.md` and `docs/self-hosting.md`.

## Working on this repository

- Never commit to `main` directly. Every change goes on its own branch (e.g. `fix/token-reuse`) and into `main`
  through a pull request, squash-merged; the pull request's title becomes the commit message.
- `gofmt -l .` prints nothing, and `go vet ./...` and `go test ./...` pass before you finish a change, also against
  Postgres (`TEST_DATABASE_URL`, see `internal/server/server_test.go`). CI runs both.
- Commit often: one commit per small, working step (tests passing), each holding one logical change.
- Commit messages and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/),
  for example `fix(auth): end a session when a used refresh token comes back`. Types: `feat`, `fix`, `docs`, `style`,
  `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- Never put yourself in a commit message or pull request. Do not add attribution lines such as `Co-Authored-By: Claude …`
  or `🤖 Generated with …`, and do not use the 🤖 emoji in commits or pull requests.
- Keep comments rare. Use clear names and small functions so the code explains itself. Write a comment only for a
  reason the code cannot show, such as a workaround, a non-obvious constraint, or a link to an issue.

## Compatibility with the app

- The app tests against the server version named in its `server-version.json` and refuses a server whose `api`
  (`/api/v1/info`) differs from its own. Change `api` only for an incompatible change.
- A new ability is added to `features` in `/api/v1/info` and documented in `openapi.yaml`; the app uses it only when
  the server lists it. Keep what older apps rely on working.
- A change the app needs: merge it here first and tag a release, then raise `server-version.json` in the app.
- `internal/server/assets/theme.css`, `icon.svg` and the `*.module.css` of the app's shadcn components are copies of
  the app's files (`assets/app.json` names the app commit). Update them with `scripts/update-assets.sh <app-ref>`, not
  by hand.
- The pages build on the app's components as the app does: the template functions `button`, `input`, `alert`,
  `badge` and `card` (`internal/server/components.go`) give an element the attributes the app's component gives it.
  `pages.css` only lays the pages out; it does not restyle the components or set colors of its own.
- New dependencies must be MIT, BSD, ISC, Apache-2.0 or MPL-2.0 (the CI's license check).
