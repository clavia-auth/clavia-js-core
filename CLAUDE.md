# CLAUDE.md

Guidance for working in this repository: what it is for, the rules a change must keep, and how work
moves through the backlog.

This repository is the framework-free TypeScript core of the Clavia SDKs: the npm package `@clavia-auth/core`. It is one of the three Clavia SDKs
([core](https://github.com/clavia-auth/clavia-js-core), [Next.js](https://github.com/clavia-auth/clavia-js-next),
[Effect](https://github.com/clavia-auth/clavia-js-effect)) for applications that sign people in with
[Clavia](https://github.com/clavia-auth/clavia), an OAuth 2.1 / OpenID Connect authorization server.

**Status: first slice.** The SDKs are designed in clavia#224 (`docs/design/sdks.md` in clavia). The package, its
toolchain and `@clavia-auth/core/management` are here (slice 1); sign-in, token checks, back-channel logout, step-up
and DPoP follow in their own slices.

## Working agreements

- **Work goes through the backlog and pull requests.** Claude takes an issue, works on a branch, commits, pushes
  and opens a pull request, then merges it itself, squashed, once every required check is green, unless the
  maintainer said to wait for their review. Claude never approves, pushes to `main` or bypasses a ruleset
  (`--admin`); a design's pull request is the maintainer's to merge, and a release tag waits for their go. The
  steps are skills in `.claude/skills/`: `ticket-pick`, `ticket-work`, `ticket-review`, `ticket-triage`,
  `ticket-design`, `ticket-release`; `CONTRIBUTING.md` describes the board they move issues on.
- **No attribution trailer or signature** in commit messages or pull request bodies.
- The design in clavia's `docs/design/sdks.md` is the source of truth for the public surface; a change to it
  goes through that document first.

## What it covers

- **Discovery**: everything configured from the issuer's metadata (OpenID Connect Discovery, RFC 8414).
- **Sign-in for a backend**: the authorization code flow with PKCE, pushed authorization requests (RFC 9126), the ID token checked.
- **Client authentication**: a secret (`client_secret_basic`, `client_secret_post`) or a key (`private_key_jwt`, OpenID Connect Core §9); and several issuers from one process, the issuer chosen per request (`createClaviaPerIssuer`).
- **Sessions and refresh**: refresh tokens rotate with no grace period on Clavia, so refreshes are serialised; the session store and the lock are interfaces an application or an adapter provides.
- **Token checks for an API**: JWT access tokens (RFC 9068), introspection (RFC 7662), DPoP (RFC 9449).
- **Back-channel logout** (OpenID Connect Back-Channel Logout 1.0) and step-up (RFC 9470).
- **Errors** as a closed, typed set (a discriminated union on `_tag`), so adapters map them one to one.

## Layout

- `src/index.ts` is `@clavia-auth/core`; `src/management/index.ts` is `@clavia-auth/core/management`. A new entry
  point is a new key in `package.json`'s `exports`.
- `src/errors.ts` holds `ClaviaError`, the closed union of the SDK's errors: a new error class joins it, with its
  own `_tag`.
- `src/clock.ts` is the clock port. `src/session/` holds what sign-in stands on: the values (`values.ts`), the
  store ports (`ports.ts`: a store sees sealed records and handle digests only, and its `exclusively()` is the lock
  serialising refreshes), handles (`handle.ts`), sealing (`sealing.ts`, AES-256-GCM on Web Crypto, internal) and
  the in-memory stores (`memory.ts`, refused in production).
- `src/sign-in/` is sign-in as a backend for frontend: `createClavia` and `handle()` (`clavia.ts`), the options
  checked at start (`options.ts`; the core reads no environment, the adapters pass every option), the issuer on
  `oauth4webapi` (`provider.ts`: discovery cached, PAR, the code redeemed, the ID token's signature checked by
  its JWKS, userinfo, revocation, the end-session URL), sign-out (`sign-out.ts`: `POST` with the application's
  `Origin` only, the session ended before anything else), back-channel logout (`back-channel-logout.ts`, and
  `logout-token.ts`: the logout token checked as Back-Channel Logout §2.6 says, its signature with `jose` since
  oauth4webapi has no helper for it, its `jti` claimed once in the `ReplayCache` port), step-up (`step-up.ts`:
  `StepUpRequired` read from an API's RFC 9470 challenge), DPoP (`dpop.ts`: the session's ES256 key, made at
  sign-in and sealed with the session; proofs by oauth4webapi's DPoP handles, kept per key with the nonces their
  servers asked for; `clavia.fetch()` calls an API with them), sessions (`session.ts`: `session()`,
  `accessToken()` refreshing under the lock, `idToken()` refreshing nothing; an ID token a refresh returns is held
  to OIDC Core §12.2 in `provider.ts`, and one that fails ends the session and calls `onRefreshRefused`), cookies,
  return paths, and `SignInRefused`. Every
  failure of a sign-in is a `SignInRefused`, and the issuer's `error_description` is never kept. `client-key.ts`
  checks a client's private key (`private_key_jwt`), imports it once for oauth4webapi's `PrivateKeyJwt`, and publishes
  its public half (`clientPublicKeys`). `per-issuer.ts` is `createClaviaPerIssuer`: a `createClavia` per issuer, made
  on the first request for it and kept (at most a thousand), on shared stores; its session index keys `sid` and `sub`
  by the issuer (`Settings.indexed`), and every session is served only for the issuer its ID token names
  (`session.ts`).
- `src/api/` is `@clavia-auth/core/api`: access token checks for an API (`verifier.ts`: credentials from the
  `Authorization` header only, a JWT verified locally or any token introspected, then the DPoP binding, then the
  route's scopes and level), the issuer's discovery and keys (`issuer.ts`: a key used only with its own algorithm),
  DPoP proofs (`dpop.ts`: `htu` built by setting the request's path on a copy of the configured URL, never by
  resolving it as a reference), and `TokenRefused`, which renders its challenge (`refused.ts`).
- `src/urls.ts` holds what every entry point checks: https URLs (http to loopback only) and no browser.
- `src/testing/` is `@clavia-auth/core/testing`: the store contracts (`SessionStoreContract`,
  `AttemptStoreContract`, `ReplayCacheContract`), as cases any test runner runs, and `fakeProvider`, an OpenID Connect provider issuing
  real signed tokens and able to answer wrongly. Every store, the SDK's and an application's, passes the
  contracts. Every check of a sign-in is tested against the fake provider, its attack included.
- `src/redis/` is `@clavia-auth/core/redis`: the Redis stores. The client is typed structurally (`RedisClient`,
  `ioredis`'s `call()`) so no Node.js types reach the build; every multi-key write is a Lua script. Its tests
  (`test/redis`) need `CLAVIA_TEST_REDIS_URL` (a Redis of their own, never a development one) and are skipped without
  it; CI runs them against a Redis service.
- `contract/management-api.yaml` is the Management API document of the Clavia release `package.json` states
  (`clavia.release`). `src/management/generated/` is generated from it by `npm run contract`
  (`scripts/contract.mjs`) and committed; never edit it by hand. A newer release: set `clavia.release`, run
  `npm run contract -- --fetch`, and read the difference in `operations.ts` (a method gone or renamed is
  breaking).
- `test/` holds the unit tests (Vitest, against `test/support/fake-clavia.ts`); `test/e2e/` the end-to-end tests
  against clavia's stack (`test/e2e/README.md`), run by `npm run e2e`, not by `npm run check`.
- `conformance/` runs the OpenID Foundation's relying-party plans (Basic RP, Config RP, Back-Channel RP logout)
  with `createClavia` as the relying party and the suite as the issuer (`conformance/README.md`): `run.sh` builds
  and starts the suite, `harness.mjs` drives the core (from `dist/`, its public API only) through each module and
  compares every outcome with `baseline.json`. Nightly, and on a pull request touching it
  (`.github/workflows/conformance.yml`). A module whose outcome changes, either way, fails the run: update the
  baseline in the change that moved it (`conformance/run.sh --write-baseline`), and explain it in the README.
- `examples/core/` is an application on the core alone (Node.js's HTTP server, Redis), run with
  `node examples/core/server.ts` after `npm run build`. It imports the package by its name: `tsconfig.json`'s
  `paths` checks it against `src`, Node.js runs it against `dist`. It is not published; the e2e tests drive it. The
  stack is started with `test/e2e/compose.override.yaml` merged in, so Clavia's containers reach the example's
  back-channel logout URI on the host (`app.clavia.test`).
- `examples/api/` is an API on the core alone (`@clavia-auth/core/api`), run with `node examples/api/server.ts`; the
  e2e tests register its APIs and machine clients through the Management API and grant them from Clavia's shell
  (`clients:grant`, the only way a grant is written).
- Releasing is `docs/RELEASING.md`: a tag publishes on npm with provenance.

## Rules

- **Standards only.** OpenID Connect Core and Discovery, RFC 9126 (PAR), RFC 9449 (DPoP), RFC 9068 (JWT access
  tokens), RFC 7662 (introspection), RFC 9470 (step-up), Back-Channel Logout 1.0. The SDK configures itself from
  the issuer and works with any conformant server; cite the section a non-obvious decision follows.
- **No framework, no runtime lock-in.** Plain TypeScript and Promises on Web standards (`fetch`, Web Crypto), built on `oauth4webapi` and `jose`. Nothing here imports Next.js, Effect or Node-only modules without a fallback: `tsconfig.build.json` builds `src/` without Node.js types, so one fails the build.
- **Server-side only.** What holds a secret refuses to be made in a browser; every outbound call is https
  (plain http to loopback only, for development) and follows no redirect.
- **Ports, not implementations**, for what an application owns: the session store, the lock serialising refreshes, the clock.
- **Clavia's security invariants hold on the client side too**: PKCE (S256) always; redirect URIs and issuers
  compared exactly; a refresh token used once; secrets and tokens never logged.
- **Depends on**: none of the other SDK repositories.
- **Versions of its own.** `@clavia-auth/core` follows Semantic Versioning apart from Clavia and the other SDKs
  (`sdks.md` §2, _Versions_); each release states the Clavia release it is generated from and tested against. It
  is released when a slice another repository needs is merged, or when its issues of a milestone are closed
  (**ticket-release**); a milestone names a Clavia release, not this package's version.
- Document every public export, with an example; a breaking change is a minor version before 1.0, a major one
  after.

## Definition of done

1. The behaviour is covered by tests, including the refusals.
2. `npm run check` and `npm run build` are green.
3. Public exports are documented.
4. This file is updated when a rule or the scope changes.
