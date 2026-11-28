# Signing in on the core alone

An application that signs people in with Clavia on `@clavia-auth/core` alone: no framework, Node.js's own HTTP
server, sessions in Redis. It is what the end-to-end tests drive (`test/e2e/sign-in.test.ts`), and a starting
point for an application with no framework package.

- `/` says who is signed in, from `clavia.session()`, with a sign-in link or a sign-out form.
- `/token` takes the session's access token with `clavia.accessToken()`, refreshed first when it is due, and
  shows a fingerprint of it, never the token: the token stays on the server.
- Everything under `/auth/` is `clavia.handle()`: sign-in, the callback, sign-out.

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

| Variable                    | What                                                                                |
| --------------------------- | ----------------------------------------------------------------------------------- |
| `CLAVIA_ISSUER`             | The issuer: every endpoint comes from its discovery document                        |
| `CLAVIA_CLIENT_ID`          | The client's id                                                                     |
| `CLAVIA_CLIENT_SECRET`      | The client's secret                                                                 |
| `CLAVIA_APP_URL`            | The application's origin; plain http only on `localhost`                            |
| `CLAVIA_SESSION_KEY`        | 32 bytes, base64url; a comma-separated list rotates them (the first seals)          |
| `REDIS_URL`                 | Where sessions and sign-in attempts are kept, shared by every process               |
| `PORT`                      | The port to listen on; `CLAVIA_APP_URL`'s by default                                |
| `CLAVIA_EXAMPLE_CONNECT_TO` | Test only: `address:port` where the issuer's names are reached (Clavia's e2e stack) |
| `CLAVIA_EXAMPLE_CA`         | Test only: the CA trusted for those names                                           |

The core reads no environment: this application does, and passes every option to `createClavia`, as an adapter
(`@clavia-auth/next`, `@clavia-auth/effect`) will.
