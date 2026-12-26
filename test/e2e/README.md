# End-to-end tests

`npm run e2e` runs `test/e2e/*.test.ts` against Clavia as it is deployed: the stack of clavia's
[`test/e2e`](https://github.com/clavia-auth/clavia/tree/main/test/e2e), started by its `up.sh`
(Caddy with the production Caddyfile and a test certificate, PHP-FPM, PostgreSQL, Redis, OpenFGA,
Mailpit). Nothing is faked. CI runs them against the release `package.json` states (`clavia.release`)
and against `edge` (`.github/workflows/e2e.yml`).

- `management.test.ts`: the Management API client creates and lists a user.
- `api.test.ts`: the example API of `examples/api`, run as its own processes, checks the tokens Clavia issues to
  machine clients: a JWT access token, an opaque one by introspection (and refused once revoked), a DPoP-bound one
  with its proof (and refused replayed, or sent as `Bearer`), a token for another API, a tampered one, a scope it
  lacks, and no credentials at all. Its APIs and clients are registered through the Management API, and granted
  from Clavia's shell (`docker compose … exec`, `CLAVIA_E2E_CONSOLE`), the only way a grant is written. Its DPoP checks
  run when the issuer's discovery names DPoP algorithms, and are skipped otherwise.
- `sign-in.test.ts`: the example application of `examples/core`, run as its own processes, driven by Chromium
  through Clavia's own pages. It signs in, refreshes an access token past its lifetime, makes one refresh for
  twenty calls at once across two processes (and the session survives), and signs out at Clavia.
- `tenants.test.ts`: the same example with `createClaviaPerIssuer`, served on two origins (`localhost` and
  `127.0.0.1`), one for the stack's system tenant and one for its tenant `acme`, its client in each registered with
  `private_key_jwt` and the same key (`CLAVIA_CLIENT_KEY`). It signs the same address in to each tenant on that
  tenant's own pages, and checks a session handle means nothing on the other origin. Skipped on a Clavia before 0.18,
  or a stack without `acme`.
- `dpop.test.ts`: the same example with `CLAVIA_DPOP=1`, for a client registered with `dpop_bound_access_tokens`
  (Clavia refuses its token requests without a proof). It signs in, calls userinfo through `clavia.fetch()` with
  the bound token, refreshes with a proof by the same key, and checks Clavia refuses the token as `Bearer`.

## On your machine

Docker and [mkcert](https://github.com/FiloSottile/mkcert), then clavia's stack, from a checkout
of clavia at the release under test, here beside this repository:

```bash
git clone --branch v0.11.0 --depth 1 https://github.com/clavia-auth/clavia.git
export CLAVIA_E2E_COMPOSE_OVERRIDE="$PWD/test/e2e/compose.override.yaml"   # read by up.sh and down.sh
CLAVIA_E2E_IMAGE=ghcr.io/clavia-auth/clavia:0.11.0 clavia/test/e2e/up.sh
docker run -d --rm --name clavia-js-core-e2e-redis -p 16379:6379 redis:7-alpine
npm run build && npx playwright install chromium
CLAVIA_E2E_REDIS_URL=redis://127.0.0.1:16379/15 npm run e2e
docker stop clavia-js-core-e2e-redis && clavia/test/e2e/down.sh
```

`test/e2e/compose.override.yaml` makes `app.clavia.test` this machine to Clavia's containers (`host-gateway`): the
back-channel logout test runs the example's back-channel logout URI there, over https with the stack's own
certificate, and Clavia posts its logout tokens to it. The step-up test sets the Management API's `mfa_policy` to
`optional`, then `required`, and puts it back; it enrols an authenticator app for a person of its own.

The sign-in tests need the package built (the example imports it by its name, as an application does),
Playwright's Chromium, and a Redis of its own at `CLAVIA_E2E_REDIS_URL`: without one it is skipped. Never point it
at a Redis that holds anything worth keeping.

The tests call the stack's names (`auth.clavia.test`, `management.clavia.test`) as they are, over a
connection to wherever Caddy is published, and trust the stack's own CA only: no `/etc/hosts` entry
is needed. What they read, with its default:

| Variable                | Default                       | What                                                 |
| ----------------------- | ----------------------------- | ---------------------------------------------------- |
| `CLAVIA_E2E_WORK`       | `clavia/test/e2e/.work`       | what `up.sh` leaves: the CA and the seed output      |
| `CLAVIA_E2E_ADDRESS`    | `127.0.0.1`                   | where Caddy is published                             |
| `CLAVIA_E2E_HTTPS_PORT` | `443`                         | its https port: set it with `up.sh`'s own when moved |
| `CLAVIA_E2E_CA`         | `$CLAVIA_E2E_WORK/rootCA.pem` | the CA of the stack's certificate                    |
| `CLAVIA_E2E_SEED`       | `$CLAVIA_E2E_WORK/seed.txt`   | `seed-dev`'s output, with the machine client         |
| `CLAVIA_E2E_REDIS_URL`  | none: the sign-in test skips  | the Redis the example keeps its sessions in          |
| `CLAVIA_E2E_CONSOLE`    | `php php bin/clavia`          | the stack's service, then Clavia's console command   |

With Clavia's development stack already on ports 80 and 443, move this one:
`CLAVIA_E2E_HTTP_PORT=18080 CLAVIA_E2E_HTTPS_PORT=18443 clavia/test/e2e/up.sh`, then
`CLAVIA_E2E_HTTPS_PORT=18443 npm run e2e`.

**The browser** is sent to `https://auth.clavia.test` (port 443) by the redirects. It goes through a small proxy
the test starts (`test/e2e/support/browser.ts`), which tunnels every connection to a stack name to
`CLAVIA_E2E_ADDRESS:CLAVIA_E2E_HTTPS_PORT`: so it works on moved ports too, with no `/etc/hosts` entry. The
example application, on `http://localhost`, is reached directly. Chromium trusts the stack's certificate by its
public key (`--ignore-certificate-errors-spki-list`), and nothing else that is not trusted already.

**Against clavia-server**, Clavia rebuilt in Go, the stack is its own `test/e2e` (`up.sh` alike), its console
`CLAVIA_E2E_CONSOLE="clavia /clavia"`. Its workflow runs the API checks and the Management API's client credentials
check here as one of its gates, the others as its milestones bring what they need (people, sign-in, DPoP).

The stack is shared by the whole run and never wiped: each test makes what it needs under a name no
other run uses.
