# Clavia JS core

`@clavia-auth/core` · [npm](https://www.npmjs.com/package/@clavia-auth/core)

The framework-free TypeScript core of the Clavia SDKs, on the Fetch API, Web Crypto and Promises. The SDKs are designed in clavia's `docs/design/sdks.md` ([clavia#224](https://github.com/clavia-auth/clavia/issues/224)); the first entry point is here, the rest follows.

## The Management API

`@clavia-auth/core/management` is a typed client for Clavia's Management API, generated from the OpenAPI document of a stated Clavia release (0.6.1 today, `CONTRACT_RELEASE`), with its own access token by the client credentials grant.

```bash
npm install @clavia-auth/core
```

```ts
import { createManagementClient, ManagementError } from "@clavia-auth/core/management";

const clavia = createManagementClient({
  issuer: "https://auth.example.com",
  baseUrl: "https://management.example.com/api/v1",
  audience: "https://management.example.com/api/v1/",
  clientId: process.env.CLAVIA_MANAGEMENT_CLIENT_ID!,
  clientSecret: process.env.CLAVIA_MANAGEMENT_CLIENT_SECRET!,
});

const user = await clavia.users.create({ email: "ada@example.com", name: "Ada" });
const page = await clavia.users.list({ q: "ada", per_page: 20 });
await clavia.users.update(user.id, { name: "Ada Lovelace" });
```

- **Options.** `baseUrl` and `audience` are taken as given, never worked out from the issuer: an operator can rename the audience (`CLAVIA_MANAGEMENT_API_IDENTIFIER`). The client must be granted on the Management API; `scopes` narrows what it asks for, `clientAuthentication` is `client_secret_basic` (the default) or `client_secret_post`, as registered.
- **Operations.** One method per `operationId`, under its tag, without the tag's noun: `createUser` is `users.create`, `listUserSessions` is `users.listSessions`, `rotateClientSecret` is `clients.rotateSecret`. The arguments are the path parameters in the order of the path, then the body, then the query, then `{ signal }`. A JSON answer resolves as the contract types it, a `204` as `undefined`, bytes (a logo, an export) as a `Blob`. The contract's schemas are `ManagementSchemas["User"]`.
- **The token** is kept until a minute before it expires and fetched once at a time per client: make one client per process. A `401` takes a new token and sends the call again, once; nothing else is retried, and no redirect is followed.
- **Errors.** A refusal rejects with a `ManagementError`: the RFC 9457 problem document (`status`, `type`, `title`, `detail`, `errors[]` naming each field or parameter at fault), `retryAfter` (seconds) on a `429`, the `WWW-Authenticate` `challenge` of a refused token, and `_tag: "ManagementError"`. With no answer at all, `status` is `null`.
- **Server-side only**: the client holds a secret, and refuses to be made in a browser. It runs wherever `fetch` does: Node.js 22.12 and later, Bun, Deno, workers.

## What comes next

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
