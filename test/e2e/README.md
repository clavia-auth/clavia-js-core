# End-to-end tests

`npm run e2e` runs `test/e2e/*.test.ts` against Clavia as it is deployed: the stack of clavia's
[`test/e2e`](https://github.com/clavia-auth/clavia/tree/main/test/e2e), started by its `up.sh`
(Caddy with the production Caddyfile and a test certificate, PHP-FPM, PostgreSQL, Redis, OpenFGA,
Mailpit). Nothing is faked. CI runs them against the release `package.json` states (`clavia.release`)
and against `edge` (`.github/workflows/e2e.yml`).

## On your machine

Docker and [mkcert](https://github.com/FiloSottile/mkcert), then clavia's stack, from a checkout
of clavia at the release under test, here beside this repository:

```bash
git clone --branch v0.6.1 --depth 1 https://github.com/clavia-auth/clavia.git
CLAVIA_E2E_IMAGE=ghcr.io/clavia-auth/clavia:0.6.1 clavia/test/e2e/up.sh
npm run e2e
clavia/test/e2e/down.sh
```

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

With Clavia's development stack already on ports 80 and 443, move this one:
`CLAVIA_E2E_HTTP_PORT=18080 CLAVIA_E2E_HTTPS_PORT=18443 clavia/test/e2e/up.sh`, then
`CLAVIA_E2E_HTTPS_PORT=18443 npm run e2e`.

The stack is shared by the whole run and never wiped: each test makes what it needs under a name no
other run uses.
