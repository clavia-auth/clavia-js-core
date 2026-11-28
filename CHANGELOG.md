# Changelog

All notable changes to `@clavia-auth/core` are written here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the package follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) with a version of its own. Each release states
the Clavia release it is generated from and tested against.

## [Unreleased]

### Added

- The ports sign-in stands on: `SessionStore` (with `exclusively()`, the lock that serialises refreshes) and
  `AttemptStore`, and the values they keep (`Session`, `TokenSet`, `Person`, `SignInAttempt`). A store sees
  sealed records and handle digests only.
- `memorySessionStore` and `memoryAttemptStore`, for tests and a single development process; refused in
  production.
- `@clavia-auth/core/testing`: `SessionStoreContract` and `AttemptStoreContract`, the cases an application's own
  store must pass, for any test runner.
- `@clavia-auth/core/redis`: `redisSessionStore` and `redisAttemptStore`, the stores to run in production, shared
  by every process: the lock serialising refreshes across them, and the `sid` and `sub` indexes. On `ioredis` (an
  optional peer dependency); a standalone Redis or Sentinel 7.0 or later.
- `createClavia` and its `handle(request)`: sign-in as a backend for frontend, on the Fetch API.
  `GET /auth/sign-in` sends the browser to the issuer: PKCE (S256), `state` and `nonce` always, and a pushed
  authorization request (RFC 9126) whenever the issuer offers one. `GET /auth/callback` completes it: the
  callback is honoured once, and only for the browser that started it. RFC 9207's `iss` is checked when
  advertised, the ID token by the issuer's keys (OpenID Connect Core §3.1.3.7), and userinfo's `sub` against
  it. The session is kept behind a new 256-bit handle in a `__Host-` cookie. A `return_to` that is not a local
  path is refused.
- `SignInRefused` (`unknown_attempt`, `access_denied`, `provider_error`, `unreachable`), in the `ClaviaError`
  union. The issuer's error description never reaches a page; `signInFailed` replaces the default page.
- `fakeProvider` in `@clavia-auth/core/testing`: an OpenID Connect provider for tests. It issues real signed
  tokens, and can be told to answer wrongly.
- `POST /auth/sign-out`: the session ended, its refresh token given back (RFC 7009, best effort), and the browser
  sent to the issuer to end its session there too (RP-Initiated Logout), then to `signedOutPath` (a new option,
  `/` by default, to register as a post-logout redirect URI). A request whose `Origin` is not the application's
  is refused and changes nothing; there is no `GET` sign-out. The fake provider serves revocation.
- `clavia.session(request)`: the person signed in, their scopes and the application's data, never a token. A
  session ends past its absolute lifetime or after its idle lifetime unused.
- `clavia.accessToken(request)`: the session's access token, refreshed first within a minute of its expiry.
  Refreshes are serialised under the session's lock and read the session again, so requests in parallel make
  one refresh and none presents a spent refresh token. A refused refresh token ends the session (`null`); any
  other failure throws and keeps it. `fakeProvider` grants refreshes, rotating refresh tokens, and counts them.

## [0.1.0] - 2026-11-28

The first release: the package, and a client for Clavia's Management API. Generated from the Management API
of Clavia 0.6.1, and tested against Clavia 0.6.1 and `edge`. Node.js 22.12 or later, or any runtime with
`fetch` (Bun, Deno, workers); server-side only.

### Added

- `@clavia-auth/core/management`: a typed client for the Management API of Clavia 0.6.1, one method per
  operation (`users.create`, `clients.rotateSecret`), generated from its OpenAPI document by
  `openapi-typescript` and `openapi-fetch`.
- The client's own access token, by the client credentials grant: kept until a minute before it expires,
  fetched once at a time, and renewed once when the API answers `401`.
- `ManagementError`, the API's RFC 9457 problem document (`status`, `type`, `title`, `detail`, `errors[]`),
  with `Retry-After` on a `429`; `ClaviaError`, the union of the SDK's errors.

### Security

- A path parameter that is empty or a dot-segment (`.`, `..`) is refused before anything is sent, so it
  cannot reach another resource than the one the method names.

[Unreleased]: https://github.com/clavia-auth/clavia-js-core/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/clavia-auth/clavia-js-core/releases/tag/v0.1.0
