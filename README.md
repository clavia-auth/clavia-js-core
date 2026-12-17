# Clavia JS core

`@clavia-auth/core` · [npm](https://www.npmjs.com/package/@clavia-auth/core)

The framework-free TypeScript core of the Clavia SDKs, on the Fetch API, Web Crypto and Promises: sign-in for a backend, with refreshes serialised across processes, back-channel logout, step-up and DPoP; access token checks for an API; and a typed Management API client. It runs wherever `fetch` does (Node.js 22.12 and later, Bun, Deno, workers), server-side only, and follows the standards only, configured from the issuer's discovery document. `@clavia-auth/next` and `@clavia-auth/effect` are built on it. The design is clavia's `docs/design/sdks.md`.

```bash
npm install @clavia-auth/core
```

**From install to a signed-in person:** [`examples/core`](examples/core/README.md) is an application on the core alone (Node.js's HTTP server, sessions in Redis): register a confidential client at your Clavia, set five variables, and run it.

## Sign people in

`createClavia` signs people in as a backend for frontend: the code flow with PKCE, a pushed authorization request whenever the issuer offers one, the ID token checked, the person read from userinfo. The session stays on the server, sealed, behind a 256-bit handle in one `__Host-` cookie; no token ever reaches the browser.

```ts
import { createClavia } from "@clavia-auth/core";
import { redisAttemptStore, redisReplayCache, redisSessionStore } from "@clavia-auth/core/redis";
import { Redis } from "ioredis";

const redis = new Redis(process.env.REDIS_URL!);
const clavia = createClavia({
  issuer: "https://auth.example.com",
  clientId: process.env.CLAVIA_CLIENT_ID!,
  clientSecret: process.env.CLAVIA_CLIENT_SECRET!,
  appUrl: "https://app.example.com",
  sessionKey: process.env.CLAVIA_SESSION_KEY!, // 32 bytes, base64url; a list rotates them
  sessions: redisSessionStore(redis),
  attempts: redisAttemptStore(redis),
  replayCache: redisReplayCache(redis),
});

// Any server speaking Request and Response:
if (new URL(request.url).pathname.startsWith("/auth/")) return clavia.handle(request);
const session = await clavia.session(request); // { person, scopes, data } | null, never a token
const token = await clavia.accessToken(request); // string | null, refreshed first when due
const idToken = await clavia.idToken(request); // string | null, refreshes nothing
const answer = await clavia.fetch(request, "https://reports.example.com/api"); // the token attached
```

- **Routes.** `handle()` serves `GET /auth/sign-in?return_to=/path` (a local path only), `GET /auth/callback`, `POST /auth/sign-out` (from the application's own pages: a foreign `Origin` is refused) and `POST /auth/backchannel-logout`. Register `{appUrl}/auth/callback` as a redirect URI and `{appUrl}/` as a post-logout redirect URI (`routes.base` and `signedOutPath` move them). `GET /auth/sign-in` also takes `login_hint=ada@example.com`, the address the issuer's page opens with filled in (OpenID Connect Core §3.1.2.1): a hint and nothing more, dropped when it is not an address of at most 254 characters, and never a reason to refuse the sign-in.
- **Refresh.** Clavia spends a refresh token on every use. `accessToken()` refreshes within a minute of expiry, under the session's lock, after reading the session again: requests in parallel, in any number of processes, make one refresh between them. A refresh token the issuer refuses ends the session (`null`); any other failure throws and keeps it. A refresh that returns an ID token is checked as at sign-in, but for `nonce`, and against the one it replaces (OpenID Connect Core §12.2: the same `iss`, `sub`, `aud`, `azp` and `auth_time`); one that fails ends the session too, gives the new refresh token back, and calls `onRefreshRefused(error)`, whose `code` names the check, for the logs.
- **The ID token.** `idToken()` returns the session's ID token, as the sign-in or the last refresh that brought one returned it, or `null` without a session. It reads the session as `session()` does and refreshes nothing: past its `exp`, it still records the sign-in. It proves the sign-in to this client and is not a credential for an API: call an API with `accessToken()` or `fetch()`. Server-side only, like the access token.
- **Stores.** `sessions`, `attempts` and `replayCache` are ports: `@clavia-auth/core/redis` for production (on `ioredis`, an optional peer dependency; Redis 7, standalone or Sentinel), `memorySessionStore`, `memoryAttemptStore` and `memoryReplayCache` for tests and one development process (refused with `production: true`), or an application's own, passing the contracts of `@clavia-auth/core/testing`.
- **Options.** `scopes` (`openid profile email` by default), `audience` (the one API the session's token is for), `session.absoluteLifetime` and `idleLifetime`, `onSignedIn(person, claims)` (returns the session's `data`, or `false` to refuse), `signInFailed` (the page of a refused sign-in), `idTokenSigningAlgorithm` (the algorithm the client is registered with, `id_token_signed_response_alg`: `RS256` by default, as Clavia signs; ID tokens and back-channel logout tokens signed with any other are refused), `hasSessionCookie(request)` for a proxy's early redirect. The core reads no environment: the application, or the adapter, passes every option.
- **Errors** are a closed set, each with a `_tag`: `SignInRefused`, `StepUpRequired`, `TokenRefused`, `ManagementError` (`ClaviaError`).

## Back-channel logout and step-up

- **Back-channel logout.** When a session ends at Clavia (an operator, a deactivation, a directory), Clavia posts a logout token to `{appUrl}/auth/backchannel-logout`, which ends every session of that `sid`, or of that person. Register it as the client's back-channel logout URI. The token is checked as Back-Channel Logout 1.0 §2.6 says, and accepted once through `replayCache`.
- **Step-up** (RFC 9470). An API asking for a stronger sign-in answers `401 insufficient_user_authentication`: `clavia.fetch()` throws a `StepUpRequired`, and `stepUpRequired(response)` reads one from any answer. Its `signInPath(returnTo)` sends the person to sign in again at the level asked for, and back:

  ```ts
  try {
    return await clavia.fetch(request, "https://reports.example.com/api");
  } catch (error) {
    if (error instanceof StepUpRequired)
      return Response.redirect(new URL(error.signInPath("/reports"), request.url), 303);
    throw error;
  }
  ```

## A key instead of a secret, and several issuers

- **`private_key_jwt`** (OpenID Connect Core §9, RFC 7523 §2.2). For a client registered with `private_key_jwt` and its public key (`jwks`, or `jwks_uri`), give `clientKey` instead of `clientSecret`: a private JWK (EC P-256, OKP Ed25519, or RSA of 2048 bits or more) with the `kid` its public half is published under. Every call to the issuer then carries a short assertion signed with it (`aud` the issuer, a fresh `jti`), and no secret exists. `clientPublicKeys(key)` gives the JWK Set to serve at the client's `jwks_uri`, with nothing private in it.
- **Several issuers** from one process. `createClaviaPerIssuer({ issuerFor, ... })` takes `createClavia`'s options but the issuer: `issuerFor(request)` names the issuer a request is for, the application's origin there and, if they differ, the client and the API (`audience`) (or `null`: `404`, no session). A multi-tenant application, served on each tenant's own host, gives the tenant's issuer. Stores, session keys and the client key are shared, and nothing crosses issuers: a session is served on the issuer it was made with alone, a back-channel logout ends only its issuer's sessions, and each assertion names the issuer it is for.

  ```ts
  const clavia = createClaviaPerIssuer({
    clientId: "clavia-dashboard",
    clientKey: JSON.parse(process.env.CLAVIA_CLIENT_KEY!),
    sessionKey: process.env.CLAVIA_SESSION_KEY!,
    sessions,
    attempts,
    replayCache,
    issuerFor: (request) => {
      const host = new URL(request.url).hostname; // management.{tenant}.example.com
      return /^management\.([a-z0-9-]+\.)?example\.com$/.test(host)
        ? { issuer: `https://${host.replace(/^management\./, "auth.")}`, appUrl: `https://${host}` }
        : null;
    },
  });
  ```

## DPoP

With `dpop: true`, for a client registered with `dpop_bound_access_tokens`, every session gets a key of its own, made at sign-in and sealed with it: token requests, userinfo and `clavia.fetch()` carry a proof made with it (RFC 9449), so a stolen access token is of no use without the key. A nonce the server asks for is handled.

## The Management API

`@clavia-auth/core/management` is a typed client for Clavia's Management API, generated from the OpenAPI document of a stated Clavia release (0.21.0 today, `CONTRACT_RELEASE`), acting as a machine with its own access token by the client credentials grant, or as the person signed in.

```ts
import { createManagementClient, ManagementError } from "@clavia-auth/core/management";

const management = createManagementClient({
  issuer: "https://auth.example.com",
  baseUrl: "https://management.example.com/api/v1",
  audience: "https://management.example.com/api/v1/",
  clientId: process.env.CLAVIA_MANAGEMENT_CLIENT_ID!,
  clientSecret: process.env.CLAVIA_MANAGEMENT_CLIENT_SECRET!,
});

const user = await management.users.create({ email: "ada@example.com", name: "Ada" });
const page = await management.users.list({ q: "ada", per_page: 20 });
await management.users.update(user.id, { name: "Ada Lovelace" });
```

- **Options.** `baseUrl` and `audience` are taken as given, never worked out from the issuer: an operator can rename the audience (`CLAVIA_MANAGEMENT_API_IDENTIFIER`). The client must be granted on the Management API; `scopes` narrows what it asks for, `clientAuthentication` is `client_secret_basic` (the default) or `client_secret_post`, as registered.
- **Operations.** One method per `operationId`, under its tag, without the tag's noun: `createUser` is `users.create`, `listUserSessions` is `users.listSessions`, `rotateClientSecret` is `clients.rotateSecret`. The arguments are the path parameters in the order of the path, then the body, then the query, then `{ signal }`. A JSON answer resolves as the contract types it, a `204` as `undefined`, bytes (a logo, an export) as a `Blob`. The contract's schemas are `ManagementSchemas["User"]`.
- **The token** is kept until a minute before it expires and fetched once at a time per client: make one client per process. A `401` takes a new token and sends the call again, once; nothing else is retried, and no redirect is followed.
- **As the person signed in.** Instead of client credentials, pass `accessToken`, a function returning a token the application holds, such as the signed-in person's for the Management API's audience: they then see only what their roles allow. It is asked before every call, and a `401` is not retried: it is the application's to handle (sign in again, or step up from the error's `challenge`).

  ```ts
  const asPerson = createManagementClient({
    baseUrl: "https://management.example.com/api/v1",
    accessToken: async () => (await clavia.accessToken(request)) ?? Promise.reject(new Error("Not signed in.")),
  });
  ```

- **Errors.** A refusal rejects with a `ManagementError`: the RFC 9457 problem document (`status`, `type`, `title`, `detail`, `errors[]` naming each field or parameter at fault), `retryAfter` (seconds) on a `429`, the `WWW-Authenticate` `challenge` of a refused token, and `_tag: "ManagementError"`. With no answer at all, `status` is `null`.
- **Server-side only**: the client holds a secret, and refuses to be made in a browser. It runs wherever `fetch` does: Node.js 22.12 and later, Bun, Deno, workers.

## Access token checks for an API

`@clavia-auth/core/api` checks the access tokens an API is sent, for any server that speaks the Fetch API's `Request` (Hono, Bun, Deno, a Next.js route handler).

```ts
import { createVerifier, TokenRefused } from "@clavia-auth/core/api";
import { redisReplayCache } from "@clavia-auth/core/redis";

const verifier = createVerifier({
  issuer: "https://auth.example.com",
  audience: "https://reports.example.com", // the API's identifier at Clavia
  url: "https://reports.example.com", // where callers reach it
  replayCache: redisReplayCache(redis),
  introspection: { clientId: "reports-api", clientSecret: process.env.REPORTS_API_SECRET! },
});

export async function GET(request: Request): Promise<Response> {
  try {
    const token = await verifier.verify(request, { scopes: ["read:reports"] });
    return Response.json(await reportsFor(token.sub));
  } catch (error) {
    if (error instanceof TokenRefused) return error.response();
    throw error;
  }
}
```

- **Tokens.** A JWT access token (RFC 9068) is verified locally: the issuer's key named by `kid`, used only with its own algorithm, `typ` `at+jwt`, `iss` exactly the issuer, `aud` this API, checked before any scope. Any other token (Clavia's are opaque unless the API takes JWTs) goes to introspection (RFC 7662), as the client `introspection` names; an answer is kept only with `cacheFor` (at most 60 s), since keeping it delays a revocation.
- **DPoP.** A token bound to a key needs `Authorization: DPoP` and a proof for this request (RFC 9449 §7), naming the API's configured `url`, never what the request's `Host` says; each proof is accepted once, through `replayCache`. A bound token sent as `Bearer` is refused. An Ed25519 key's proof is accepted under `Ed25519` (RFC 9864) and under `EdDSA`, the name RFC 9864 deprecates, with the same token, since the binding is the key's thumbprint; a key whose own `alg` names the other one is refused, and either name means an Ed25519 key, never Ed448.
- **Requirements.** `scopes` (refused with `403 insufficient_scope`), then `acr` and `maxAge` (refused with `401 insufficient_user_authentication`, RFC 9470, so the client sends the person through a step-up). A client acting as itself, whose `sub` is its `client_id` (`token.machine`), has no person to step up: `acr` and `maxAge` don't apply to it, and its scopes still do. A token with no `sub` is held to them.
- **Refusals.** `TokenRefused.response()` is the answer to send: its status, its `WWW-Authenticate` challenge naming the API's metadata, `Cache-Control: no-store`, never the token. `verifier.metadataRoute()` serves that metadata (RFC 9728).

## Testing an application

`@clavia-auth/core/testing` is for an application's or an adapter's own tests:

- `SessionStoreContract`, `AttemptStoreContract` and `ReplayCacheContract`: the cases an application's own store must pass, for any test runner (`for (const c of SessionStoreContract) it(c.name, () => c.run({ store, elapse }))`).
- `fakeProvider()`: an OpenID Connect provider answering through the `fetch` option, with real signed tokens, refreshes, revocation, DPoP and introspection, and told to answer wrongly once for the attack tests.
- `dpopProver()`: DPoP proofs, good and bad, for an API's tests; ES256 by default, `dpopProver({ algorithm: "Ed25519" })` for an Ed25519 key, whose proof `header: { alg: "EdDSA" }` names it the older way.
- `expireAccessToken({ sessions, sessionKey, handle })`: makes a session's access token due, so the next `accessToken()` refreshes against a real issuer. Tests only: it holds the session key.

## Conformance

The OpenID Foundation's relying-party plans run nightly against the core: Basic RP passes, Config RP passes but for one module whose design no relying party calling userinfo can pass, and Back-Channel RP logout waits on [#49](https://github.com/clavia-auth/clavia-js-core/issues/49). [conformance/README.md](conformance/README.md) gives every module and why.

## The Clavia SDKs

| Repository                                                          | Package                  | For                                                          |
| ------------------------------------------------------------------- | ------------------------ | ------------------------------------------------------------ |
| [clavia-js-core](https://github.com/clavia-auth/clavia-js-core)     | `@clavia-auth/core`      | Any JavaScript or TypeScript backend; the base of the others |
| [clavia-js-next](https://github.com/clavia-auth/clavia-js-next)     | `@clavia-auth/next`      | Next.js App Router applications                              |
| [clavia-js-effect](https://github.com/clavia-auth/clavia-js-effect) | `@clavia-auth/effect`    | Effect applications                                          |
| [clavia-php](https://github.com/clavia-auth/clavia-php)             | `clavia-auth/clavia-php` | PHP applications and APIs (PSR-7, PSR-15)                    |

[Clavia](https://github.com/clavia-auth/clavia) is an open-source OAuth 2.1 / OpenID Connect authorization server.

## Contributing

Work is planned on the [Clavia board](https://github.com/orgs/clavia-auth/projects/1). [CONTRIBUTING.md](CONTRIBUTING.md) explains how, and [SECURITY.md](SECURITY.md) how to report a vulnerability.

## Licence

BSD 3-Clause, see [LICENSE](LICENSE).
