# Signing in on the core alone

An application that signs people in with Clavia on `@clavia-auth/core` alone: no framework, Node.js's own HTTP
server, sessions in Redis. It is what the end-to-end tests drive (`test/e2e/`), and a starting point for an
application with no framework package.

- `/` says who is signed in, from `clavia.session()`, with a sign-in link or a sign-out form.
- `/token` takes the session's access token with `clavia.accessToken()`, refreshed first when it is due, and
  shows a fingerprint of it, never the token: the token stays on the server.
- `/api`, with `CLAVIA_EXAMPLE_API` set, calls that API on the server with `clavia.fetch()`: the session's access
  token as `Bearer`, or as `DPoP` with a proof when `CLAVIA_DPOP=1`. An API that asks for a stronger sign-in
  (RFC 9470) sends the person to sign in again at that level (`StepUpRequired`), and back to `/api`.
- Everything under `/auth/` is `clavia.handle()`: sign-in, the callback, sign-out, and back-channel logout, each
  logout token accepted once through the Redis replay cache.

## Run it

Node.js 22.18 or later (it runs TypeScript as it is), a Redis, and a Clavia with a confidential client for it:

- grant types `authorization_code` and `refresh_token`, authentication `client_secret_basic`;
- redirect URI `http://localhost:3000/auth/callback`, and post-logout redirect URI `http://localhost:3000/`;
- a connection its people sign in through.

```bash
npm ci && npm run build      # the example imports the package as built, by its name
CLAVIA_ISSUER=https://auth.example.com \
CLAVIA_CLIENT_ID=… \
CLAVIA_CLIENT_SECRET=… \
CLAVIA_APP_URL=http://localhost:3000 \
CLAVIA_SESSION_KEY="$(node -e 'console.log(require("node:crypto").randomBytes(32).toString("base64url"))')" \
REDIS_URL=redis://localhost:6379/0 \
node examples/core/server.ts
```

Then open <http://localhost:3000>.

Back-channel logout needs the issuer to reach the application over https: register
`https://<a name the issuer resolves to this machine>:<port>/auth/backchannel-logout` as the client's back-channel
logout URI, and set `CLAVIA_EXAMPLE_BACKCHANNEL_PORT` with a certificate for that name.

| Variable                                            | What                                                                                |
| --------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `CLAVIA_ISSUER`                                     | The issuer: every endpoint comes from its discovery document                        |
| `CLAVIA_CLIENT_ID`                                  | The client's id                                                                     |
| `CLAVIA_CLIENT_SECRET`                              | The client's secret                                                                 |
| `CLAVIA_CLIENT_KEY`                                 | Instead of the secret: the client's private JWK, as JSON, for `private_key_jwt`     |
| `CLAVIA_ISSUERS`                                    | Several issuers: `origin issuer client_id`, comma-separated, one per origin served  |
| `CLAVIA_APP_URL`                                    | The application's origin; plain http only on `localhost`                            |
| `CLAVIA_SESSION_KEY`                                | 32 bytes, base64url; a comma-separated list rotates them (the first seals)          |
| `REDIS_URL`                                         | Where sessions and sign-in attempts are kept, shared by every process               |
| `PORT`                                              | The port to listen on; `CLAVIA_APP_URL`'s by default                                |
| `CLAVIA_AUDIENCE`                                   | The one API the session's access token is for, if any                               |
| `CLAVIA_SCOPES`                                     | What to ask for, space-separated; `openid profile email` by default                 |
| `CLAVIA_EXAMPLE_API`                                | An API `/api` calls with the session's access token                                 |
| `CLAVIA_DPOP`                                       | `1` for DPoP: for a client registered with `dpop_bound_access_tokens`               |
| `CLAVIA_EXAMPLE_BACKCHANNEL_PORT`                   | Also serve `/auth/backchannel-logout` over https on this port, every interface      |
| `CLAVIA_EXAMPLE_TLS_CERT`, `CLAVIA_EXAMPLE_TLS_KEY` | The certificate and key of that https port                                          |
| `CLAVIA_EXAMPLE_CONNECT_TO`                         | Test only: `address:port` where the issuer's names are reached (Clavia's e2e stack) |
| `CLAVIA_EXAMPLE_CA`                                 | Test only: the CA trusted for those names                                           |

The core reads no environment: this application does, and passes every option to `createClavia`, as an adapter
(`@clavia-auth/next`, `@clavia-auth/effect`) will.
