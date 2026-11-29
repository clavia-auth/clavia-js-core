# An API on `@clavia-auth/core` alone

An API checking Clavia's access tokens with `@clavia-auth/core/api`, on Node.js's own HTTP server, no framework.
`GET /reports` takes a token with `read:reports`, `POST /reports` one with `write:reports`; both answer who the
token acts for and how it was checked, never the token. `/.well-known/oauth-protected-resource` is its RFC 9728
metadata, which every refusal names.

It is not published: the end-to-end tests drive it (`test/e2e/api.test.ts`), and it shows the whole of an API's
side in one file.

## Run it

Register the API at Clavia (`POST /api/v1/resource-servers`, with the permissions `read:reports` and
`write:reports`), a machine client to call it, and grant the client on it from Clavia's shell:
`clavia clients:grant <client_id> --audience <identifier> --scope "read:reports"`. Then, from this repository:

```bash
npm run build
CLAVIA_ISSUER=https://auth.example.com \
CLAVIA_API_AUDIENCE=https://reports.example.com \
CLAVIA_API_URL=http://localhost:3001 \
CLAVIA_API_CLIENT_ID=… CLAVIA_API_CLIENT_SECRET=… \
node examples/api/server.ts
```

| Variable                                           | What                                                                                   |
| -------------------------------------------------- | -------------------------------------------------------------------------------------- |
| `CLAVIA_ISSUER`                                    | The issuer                                                                             |
| `CLAVIA_API_AUDIENCE`                              | The API's identifier at Clavia: a token for another API is refused                     |
| `CLAVIA_API_URL`                                   | Where callers reach the API: what a DPoP proof must name                               |
| `CLAVIA_API_CLIENT_ID`, `CLAVIA_API_CLIENT_SECRET` | Optional: a client with a secret, to introspect opaque tokens (Clavia's default)       |
| `REDIS_URL`                                        | Optional: where DPoP proofs are remembered, shared by every process; memory without it |
| `PORT`                                             | `3001` by default                                                                      |
| `CLAVIA_EXAMPLE_CONNECT_TO`, `CLAVIA_EXAMPLE_CA`   | For the end-to-end tests: Clavia's names reached at `address:port`, trusting this CA   |
