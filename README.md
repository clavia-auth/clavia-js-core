# Clavia JS core

`@clavia-auth/core` · not published yet

**Status: planned.** This repository will hold the framework-free TypeScript core of the Clavia SDKs. Nothing is published yet: the SDKs are being designed in [clavia#224](https://github.com/clavia-auth/clavia/issues/224), and the design will live in clavia's `docs/design/sdks.md`.

## What it will do

- **Discovery**: everything configured from the issuer's metadata (OpenID Connect Discovery, RFC 8414).
- **Sign-in for a backend**: the authorization code flow with PKCE, pushed authorization requests (RFC 9126), the ID token checked.
- **Sessions and refresh**: refresh tokens rotate with no grace period on Clavia, so refreshes are serialised; the session store and the lock are interfaces an application or an adapter provides.
- **Token checks for an API**: JWT access tokens (RFC 9068), introspection (RFC 7662), DPoP (RFC 9449).
- **Back-channel logout** (OpenID Connect Back-Channel Logout 1.0) and step-up (RFC 9470).
- **Errors** as a closed, typed set (a discriminated union on `_tag`), so adapters map them one to one.

Every SDK follows the standards only, configures itself from the issuer, and depends on nothing specific to Clavia, so it can be certified with the OpenID Foundation's relying-party tests.

## The Clavia SDKs

| Repository                                                          | Package               | For                                                          |
| ------------------------------------------------------------------- | --------------------- | ------------------------------------------------------------ |
| [clavia-js-core](https://github.com/clavia-auth/clavia-js-core)     | `@clavia-auth/core`   | Any JavaScript or TypeScript backend; the base of the others |
| [clavia-js-next](https://github.com/clavia-auth/clavia-js-next)     | `@clavia-auth/next`   | Next.js App Router applications                              |
| [clavia-js-effect](https://github.com/clavia-auth/clavia-js-effect) | `@clavia-auth/effect` | Effect applications                                          |

[Clavia](https://github.com/clavia-auth/clavia) is an open-source OAuth 2.1 / OpenID Connect authorization server.

## Contributing

Work is planned on the [Clavia board](https://github.com/orgs/clavia-auth/projects/1). [CONTRIBUTING.md](CONTRIBUTING.md) explains how, and [SECURITY.md](SECURITY.md) how to report a vulnerability.

## Licence

BSD 3-Clause, see [LICENSE](LICENSE).
