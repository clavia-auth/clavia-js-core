# CLAUDE.md

Guidance for working in this repository: what it is for, the rules a change must keep, and how work
moves through the backlog.

This repository is the framework-free TypeScript core of the Clavia SDKs: the npm package `@clavia-auth/core`. It is one of the three Clavia SDKs
([core](https://github.com/clavia-auth/clavia-js-core), [Next.js](https://github.com/clavia-auth/clavia-js-next),
[Effect](https://github.com/clavia-auth/clavia-js-effect)) for applications that sign people in with
[Clavia](https://github.com/clavia-auth/clavia), an OAuth 2.1 / OpenID Connect authorization server.

**Status: planned.** The SDKs are designed in clavia#224 (`docs/design/sdks.md` in clavia). Until that design
is agreed, this repository holds its setup only; the toolchain (package, TypeScript, tests, CI) arrives with the
first slice.

## Working agreements

- **Work goes through the backlog and pull requests.** Claude takes an issue, works on a branch, commits,
  pushes and opens a pull request; the maintainer reviews and merges. Claude never merges, approves, or pushes
  to `main`. The steps are skills in `.claude/skills/`: `ticket-pick`, `ticket-work`, `ticket-review`,
  `ticket-triage`, `ticket-design`, `ticket-release`; `CONTRIBUTING.md` describes the board they move issues on.
- **No attribution trailer or signature** in commit messages or pull request bodies.
- The design in clavia's `docs/design/sdks.md` is the source of truth for the public surface; a change to it
  goes through that document first.

## What it covers

- **Discovery**: everything configured from the issuer's metadata (OpenID Connect Discovery, RFC 8414).
- **Sign-in for a backend**: the authorization code flow with PKCE, pushed authorization requests (RFC 9126), the ID token checked.
- **Sessions and refresh**: refresh tokens rotate with no grace period on Clavia, so refreshes are serialised; the session store and the lock are interfaces an application or an adapter provides.
- **Token checks for an API**: JWT access tokens (RFC 9068), introspection (RFC 7662), DPoP (RFC 9449).
- **Back-channel logout** (OpenID Connect Back-Channel Logout 1.0) and step-up (RFC 9470).
- **Errors** as a closed, typed set (a discriminated union on `_tag`), so adapters map them one to one.

## Rules

- **Standards only.** OpenID Connect Core and Discovery, RFC 9126 (PAR), RFC 9449 (DPoP), RFC 9068 (JWT access
  tokens), RFC 7662 (introspection), RFC 9470 (step-up), Back-Channel Logout 1.0. The SDK configures itself from
  the issuer and works with any conformant server; cite the section a non-obvious decision follows.
- **No framework, no runtime lock-in.** Plain TypeScript and Promises on Web standards (`fetch`, Web Crypto), built on `oauth4webapi` and `jose`. Nothing here imports Next.js, Effect or Node-only modules without a fallback.
- **Ports, not implementations**, for what an application owns: the session store, the lock serialising refreshes, the clock.
- **Clavia's security invariants hold on the client side too**: PKCE (S256) always; redirect URIs and issuers
  compared exactly; a refresh token used once; secrets and tokens never logged.
- **Depends on**: none of the other SDK repositories.
- Document every public export, with an example; a breaking change is a major version.

## Definition of done

1. The behaviour is covered by tests, including the refusals.
2. `npm run check` and `npm run build` are green.
3. Public exports are documented.
4. This file is updated when a rule or the scope changes.
