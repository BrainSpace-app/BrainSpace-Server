# Security

Please do not report a security problem in a public issue or pull request. Report it privately through GitHub instead:
[Report a vulnerability](https://github.com/BrainSpace-app/BrainSpace-Server/security/advisories/new). Say what is
affected, how to reproduce it and what it allows.

BrainSpace is a volunteer open source project, so there is no fixed response time; you get an answer as soon as
possible. A fix goes into a new release, and the advisory is published once the release is out.

## Supported versions

Only the latest release gets security fixes. Update to it as [docs/self-hosting.md](docs/self-hosting.md) describes.

## What counts

The server stores data the apps encrypt end to end, and it never sees a card, an image or a deck's name (see
[README.md](README.md)). Problems in its scope include, for example: a way to read or change another account's data,
to sign in as someone else, to get past roles, quotas or rate limits, or to learn more about the stored data than the
README says an operator can see.

A problem in the app itself belongs to [BrainSpace](https://github.com/BrainSpace-app/BrainSpace).
