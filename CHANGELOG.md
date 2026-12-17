# Changelog

All notable changes to `@clavia-auth/core` are written here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the package follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) with a version of its own. Each release states
the Clavia release it is generated from and tested against.

## [Unreleased]

## [0.21.1] - 2026-12-17

A violation's line, for the stylesheet editor of Clavia's dashboard. Additive; generated from Clavia 0.21.0, as 0.21.0.

### Added

- **A violation's line**: `ProblemDetail.line`, counted from 1, where Clavia points a refusal at a line of a text it
  reads line by line: a tenant's stylesheet (`branding.setCustomCss`), each fault at `/css` with its line. It was left
  out before. Additive.

## [0.21.0] - 2026-12-17

The Management client is generated from Clavia 0.21.0 (was 0.17.1), for Clavia's dashboard: organizations, branding,
custom domains and a tenant's keys at the provider. One breaking change, below.

### Added

- **Organizations** (Clavia 0.19): `organizations` (list, create, get, update, delete; `listMembers`, `addMembers`,
  `removeMember`; `listMemberRoles`, `assignMemberRoles`, `unassignMemberRole`), and `users.listOrganizations`.
- **Branding** (Clavia 0.20): `branding` (`get`, `update`, `getLogo`, `setLogo`, `removeLogo`, `getCustomCss`,
  `setCustomCss`, `removeCustomCss`, and an organization's: `getOrganization`, `updateOrganization`,
  `getOrganizationLogo`, `setOrganizationLogo`, `removeOrganizationLogo`).
- **Custom domains** (Clavia 0.21): `customDomains` (list, create, get, delete, verify).
- **A tenant's keys at the provider** (Clavia 0.21): `tenants.getKeys`, `tenants.setKeys`.
- The scopes of these operations in `MANAGEMENT_SCOPES`, and every schema and field Clavia added from 0.18 to 0.21
  (`private_key_jwt` among a client's authentication methods, a client's `organization_usage`…).

### Changed

- **Breaking**: `users.listPermissions(userId, query, options)` takes the query (`organization`) before the options,
  as every list does.

## [0.20.1] - 2026-12-16

An API per issuer, for Clavia's dashboard: each tenant's sessions ask for that tenant's Management API. Additive; the
Management client is unchanged, generated from Clavia 0.17.1.

### Added

- **An API per issuer**: `createClaviaPerIssuer`'s `issuerFor` may name the `audience` for each issuer, when the API
  the session's token is for differs from one to another (a tenant's own Management API, for Clavia's dashboard);
  `audience` stays the one every issuer shares otherwise.

## [0.20.0] - 2026-12-16

Sign-in by key, and several issuers from one process: what Clavia's dashboard needs to serve every tenant on its own
host. The Management client is unchanged, generated from Clavia 0.17.1; tested against 0.17.1 and `edge`, where
`private_key_jwt` is (Clavia 0.18).

### Added

- **A key instead of a secret** (`private_key_jwt`, OpenID Connect Core §9, RFC 7523 §2.2; clavia-auth/clavia#509):
  `createClavia`'s `clientKey`, a private JWK (EC P-256, OKP Ed25519, or RSA of 2048 bits or more), for a client
  registered with `private_key_jwt`. Each call to the issuer (the pushed request, the code, a refresh, the refresh
  token given back) carries an assertion signed with it, naming the issuer as its audience, with a fresh `jti`.
  `clientSecret` is now optional, and one of the two is required. `clientPublicKeys(...keys)` makes the JWK Set to
  publish at the client's `jwks_uri`. Clavia takes it from 0.18.
- **Several issuers from one process** (clavia-auth/clavia#27, slice 12): `createClaviaPerIssuer`, whose
  `issuerFor(request)` chooses the issuer, the application's origin and the client for each request, every other
  option shared. A session is served on the issuer it was made with alone, and a back-channel logout ends only its
  own issuer's sessions. `fakeProvider` takes a `clientKey` and then holds the client to `private_key_jwt`.

### Changed

- **A session is served only for the issuer it was made with**, its ID token's `iss`: one carried to a `createClavia`
  configured with another issuer is no session there (and is left as it is).

## [0.19.0] - 2026-12-16

Tenants, in the Management client, generated from Clavia 0.17.1 and tested against it and `edge`. Nothing to change in
an application that doesn't list every audit event type or target type exhaustively.

### Added

- **Tenants** (clavia-auth/clavia#488), on the system tenant's management host only: `tenants.list()`, `get(id)`,
  `create(body)`, whose answer carries the bootstrap client's secret once and how the administrator's invitation went,
  `update(id, body)` to rename one, and `delete(id, { confirm: "delete" })`. Four scopes come with them:
  `read:tenants`, `create:tenants`, `update:tenants` and `delete:tenants`.
- **Audit events** `tenant.created`, `tenant.updated` and `tenant.deleted`, against a target of type `tenant`.

### Changed

- **Generated from Clavia 0.17.1** (`CONTRACT_RELEASE`), rather than 0.16.0. Additions only: no operation, member or
  scope is removed or renamed. An exhaustive `switch` on an audit event's type or target type meets the new values.

## [0.18.0] - 2026-12-15

What the dashboard needs to know, in the Management client, generated from Clavia 0.16.0 and tested against it and
`edge`. Nothing to change in an application that doesn't build a `Role` list item or an operator's decision by hand.

### Added

- **Three reads** (clavia-auth/clavia#431): `initialAccessTokens.getClientRegistration()`, how clients may register
  themselves and how long unused ones are kept; `signingKeys.previewRevocation(kid)`, how many live access tokens
  revoking a key would revoke, the exact and the estimated part apart; and `connections.getPasswordScreening()`, whether
  new passwords are checked against breached ones.
- **New filters on lists**, in each method's query:
  - `ids` on users, clients and roles: several at once, by id (clavia-auth/clavia#453);
  - `amr` on audit events, and `created_since` and `created_until` on users, which count the sign-ins completed by a
    second factor and the accounts created in a period with `per_page: 1` (clavia-auth/clavia#449);
  - `resource_server` on roles, and `state` on initial access tokens (clavia-auth/clavia#431).
- **New members**: `user_count` on a role, `retires_until` on a signing key, and `model_id` in the `context` of an
  operator's tried decision.

### Changed

- **Generated from Clavia 0.16.0** (`CONTRACT_RELEASE`), rather than 0.15.0. The items of a role list are now
  `ListedRole`, with `user_count` required, and an operator's tried decision always has a `context`: an answer built by
  hand needs both, hence a minor version. No operation is removed or renamed, and no scope changes.

## [0.17.0] - 2026-12-15

When a webhook was switched off, in the Management client, generated from Clavia 0.15.0 and tested against it and
`edge`. Nothing to change in an application that doesn't build a `Webhook` by hand.

### Added

- **When a webhook was switched off** (clavia-auth/clavia#448). `Webhook` and `WebhookWithSecret` carry `disabled_at`,
  a date-time, `null` while the webhook is on or when Clavia does not know.
- **`webhook.enabled`** among `AuditEvent`'s types: an operator switched a webhook on. An operator's switch-off is
  `webhook.disabled` with `reason: operator`, no longer `webhook.updated`.

### Changed

- **Generated from Clavia 0.15.0** (`CONTRACT_RELEASE`), rather than 0.14.0. The webhooks' new member is required in an
  answer, so a `Webhook` built by hand needs it, hence a minor version. No operation or scope changes.

### Fixed

- **The step-up end-to-end test runs against Clavia 0.15.0** (#98): it finds Clavia's sign-in pages by their forms
  rather than their words, which 0.15.0 changed, and works against 0.14.0 still.

## [0.16.0] - 2026-12-14

When an account's password was set, in the Management client, generated from Clavia 0.14.0 and tested against it and
`edge`. Nothing to change in an application that doesn't build a `User` by hand.

### Added

- **When an account's password was set** (#94; clavia-auth/clavia#416). `User` carries `password_changed_at`, a
  date-time, `null` when the account has no password or when Clavia does not know. No operation or scope changes.
- **The encryption keys in the audit trail's types** (clavia-auth/clavia#418). `AuditEvent`'s `type` takes
  `encryption_key.created` and `encryption_key.rotated`, and `AuditTargetType` takes `encryption_key`, which Clavia
  recorded before its document named them.

### Changed

- **Generated from Clavia 0.14.0** (`CONTRACT_RELEASE`), rather than 0.13.0. `User`'s new member is required in an
  answer: a `User` built by hand, in a test say, needs it.

## [0.15.0] - 2026-12-13

Encrypted authorization requests in the Management client, generated from Clavia 0.13.0 and tested against it and
`edge`: the server's encryption keys, and what an application encrypts its requests with. Nothing to change in an
application that doesn't build a `Client` by hand.

### Added

- **The encryption keys** (#92; Clavia's JWE request objects, RFC 9101 §6.1). `encryptionKeys.list()`
  (`read:signing_keys`), `encryptionKeys.rotate()` and `encryptionKeys.prepareNext()` (`create:signing_keys`), with
  `EncryptionKey` and `EncryptionKeyRotation`. Each answers `409` where the keys are held in a KMS.
- **What an application encrypts with.** `Client`, `ClientCreate` and `ClientUpdate` carry
  `request_object_encryption_alg` (`RequestObjectEncryptionAlg`: `RSA-OAEP-256`) and `request_object_encryption_enc`
  (`RequestObjectEncryptionEnc`: `A256GCM`, `A128GCM`, `A256CBC-HS512` or `A128CBC-HS256`), both nullable. No scope
  changes.

### Changed

- **Generated from Clavia 0.13.0** (`CONTRACT_RELEASE`), rather than 0.12.0. `Client`'s two new members are required in
  an answer: a `Client` built by hand, in a test say, needs them.

## [0.14.0] - 2026-12-13

Signed authorization requests in the Management client, generated from Clavia 0.12.0 and tested against it and `edge`:
an application's public keys, and whether it must sign its requests. Nothing to change in an application that doesn't
build a `Client` by hand.

### Added

- **An application's keys, for signed authorization requests** (#90; Clavia's JAR, RFC 9101). `Client`, `ClientCreate`
  and `ClientUpdate` carry `jwks` (`ClientJwks`, a set of `ClientJwk`: the public keys that verify what the client
  signs), `jwks_uri` (where it publishes them instead, never both), `request_object_signing_alg`
  (`RequestObjectSigningAlg`: ES256, Ed25519, EdDSA or RS256) and `require_signed_request_object`. No operation and no
  scope changes.

### Changed

- **Generated from Clavia 0.12.0** (`CONTRACT_RELEASE`), rather than 0.11.0. `Client`'s four new members are required
  in an answer: a `Client` built by hand, in a test say, needs them.

## [0.13.1] - 2026-12-13

An unknown `kid` refetches the issuer's key set after five seconds rather than a minute, so an application signs people
in again within seconds of a rotate and revoke in Clavia 0.11. Still generated from Clavia 0.11.0; nothing to change in
an application.

### Fixed

- **A key published seconds ago is fetched, not refused for a minute** (#87). A token naming a `kid` the cached keys
  lack fetches the issuer's keys again once they are more than five seconds old, rather than a minute
  (`UNKNOWN_KID_REFETCH_MS`; OpenID Connect Core 1.0 §10.1.1): for ID tokens at sign-in and refresh, logout tokens,
  and an API's access tokens. After Clavia's rotate and revoke, a fresh key signs before anyone has it, and every
  sign-in within a minute of the last fetch failed (`provider_error`), the operator's own included. A stream of tokens
  naming made-up `kid`s still costs at most one fetch every five seconds. `fakeProvider()` gains `rotateKeys()`, to
  test it.

## [0.13.0] - 2026-12-13

Signing key rotation in the Management client, generated from Clavia 0.11.0 and tested against it and `edge`: a next
key published before it signs, and revocation. **`signingKeys.rotate()` now takes its body first** (see Changed);
nothing else to change in an application that doesn't build a `SigningKey` by hand.

### Added

- **Signing key rotation in `@clavia-auth/core/management`** (#84), generated from **Clavia 0.11.0**
  (`clavia.release` moves from 0.10.0): a next key published before it signs, and revocation
  (clavia-auth/clavia `docs/design/signing-key-rotation.md`).
  - `signingKeys.prepareNext()` makes a next key for a server that has none (`409` when there is one).
  - `signingKeys.rotate({ revoke: true })` rotates and revokes: a fresh key signs, the active and next keys are revoked
    and listed in the answer's `revoked`. Without a body, the rotation promotes the next key as before.
  - `signingKeys.revoke(kid)` revokes a retired key (`404` unknown, `409` for the active or next key).
  - `SigningKey.status` gains `next` and `revoked`, and every key `activated_at` and `revoked_at`; the rotation's
    answer names the new `next` key.
  - The scope `delete:signing_keys` in `MANAGEMENT_SCOPES`, and the audit event type `signing_key.revoked`.

### Changed

- **Generated from Clavia 0.11.0.** No method is removed or renamed, but **`signingKeys.rotate()` takes a body
  first**: `rotate(body?, options?)`. A call that passed only options, `rotate({ signal })`, must now pass
  `rotate(undefined, { signal })`. `SigningKey` and `SigningKeyRotation` gain required fields, so code that builds one
  by hand has to name them. An application that asks for every scope must have `delete:signing_keys` registered on its
  Clavia (`management-api:register`).

## [0.12.0] - 2026-12-12

Signing keys' certificates in the Management client, generated from Clavia 0.10.0 and tested against it and `edge`.
Nothing to change in an application that doesn't read signing keys, unless it builds a `SigningKey` by hand (see
Changed).

### Added

- **Signing keys' certificates in `@clavia-auth/core/management`** (#81), generated from **Clavia 0.10.0**
  (`clavia.release` moves from 0.9.0): each token signing key's self-signed X.509 certificate (clavia-auth/clavia#364).
  - `certificate` (DER, base64), `certificate_sha1`, `certificate_sha256` (lower-case hex) and `certificate_valid_until`
    on every `SigningKey` that `signingKeys.list()` and `signingKeys.rotate()` return, null for a key retired before it
    was given one.

### Changed

- **Generated from Clavia 0.10.0.** No method is added, removed or renamed, and no scope is added. `SigningKey` gains
  four required (nullable) fields, so code that builds one by hand (a test's fixture) has to name them.

## [0.11.0] - 2026-12-12

User grants in the Management client, generated from Clavia 0.9.0 and tested against it and `edge`: which applications
may act for people on an API, and how far, read from either side and written by a person. Nothing to change in an
application that doesn't use them, unless it builds a `ClientGrant` or a `ResourceServer` by hand (see Changed).

### Added

- **User grants in `@clavia-auth/core/management`** (#78), generated from **Clavia 0.9.0** (`clavia.release` moves from
  0.8.0): which applications may act for people on an API, and how far.
  - `clients.listUserGrants(clientId)` lists an application's user grants, one per API.
  - `resourceServers.listUserGrants(resourceServerId)` lists the user grants on an API.
  - `clients.setUserGrant(clientId, resourceServerId, { scopes })` replaces a user grant, and
    `clients.removeUserGrant(clientId, resourceServerId)` removes it, with the client grants' rules: a person's token
    only, never a system API (`403` and `409`), and a client that uses the code or the device grant (`422`).
  - `subject_type` (`client` or `user`) on every `ClientGrant`.
  - `user_access` (`all` or `granted`) on `ResourceServer`, which `resourceServers.create()` and
    `resourceServers.update()` accept: whether only applications holding a user grant may act for people on the API.

### Changed

- **Generated from Clavia 0.9.0.** No method is removed or renamed, and no scope is added. `ClientGrant` and
  `ResourceServer` each gain a required field, so code that builds one by hand (a test's fixture) has to name it.

## [0.10.0] - 2026-12-12

Client grants in the Management client, generated from Clavia 0.8.0 and tested against it and `edge`: which machine
applications may call which APIs, read from either side and written by a person. Nothing to change in an application
that doesn't use them, unless it names every audit event type or asks for every scope (see Changed).

### Added

- **Client grants in `@clavia-auth/core/management`** (#75), generated from **Clavia 0.8.0** (`clavia.release` moves from
  0.7.0): which machine applications may call which APIs.
  - `clients.listGrants(clientId)` lists a client's grants, one per API.
  - `resourceServers.listGrants(resourceServerId)` lists the grants on an API.
  - `clients.setGrant(clientId, resourceServerId, { scopes })` replaces a grant, and
    `clients.removeGrant(clientId, resourceServerId)` removes it. Clavia accepts them from a person's token only, and
    never on a system API (`403` and `409`).
  - `read:client_grants` and `update:client_grants` in `MANAGEMENT_SCOPES`.
  - `client.grant_revoked` among the audit event types.

### Changed

- **Generated from Clavia 0.8.0.** No method is removed or renamed. A `switch` that names every audit event type has
  one more to handle, and an application that asks for every scope in `MANAGEMENT_SCOPES` is refused by a Clavia that
  has not registered the two new ones (`management-api:register` on 0.8.0).

## [0.9.0] - 2026-12-11

The session's ID token, for the SDKs built on the core (clavia-auth/clavia#333): `clavia.idToken(request)`, and an ID
token a refresh returns held to OpenID Connect Core §12.2. Generated from Clavia 0.7.0 and tested against it and
`edge`. Nothing to change in an application against Clavia, which returns no ID token at a refresh. Against another
issuer, a refreshed ID token that fails its checks now ends the session instead of throwing (see Changed).

### Added

- **`clavia.idToken(request)`** (#72): the session's compact ID token, or `null` without a session, for an
  application that shows a person their own sign-in or passes an `id_token_hint` on. It reads the session as
  `session()` does and refreshes nothing: an ID token past its `exp` is still returned. It is not a credential for
  an API, and never goes to the browser.
- **`onRefreshRefused(error)`** (#72): called when a refreshed ID token does not check out and the session ended,
  with a `provider_error` whose `code` names the check (`id_token_sub`, `id_token_signature`…), for the logs.
- **`fakeProvider({ idTokenOnRefresh: false })`** in `@clavia-auth/core/testing`: a refresh that returns no ID token,
  as Clavia's. A refresh's ID token now carries the sign-in's `auth_time`, as OpenID Connect Core §12.2 requires.

### Changed

- **A refreshed ID token is held to OpenID Connect Core §12.2** (#72): checked as at sign-in but for `nonce`, then
  against the one it replaces (the same `iss`, `sub`, `aud`, `azp`, and `auth_time` when the old one had one). One
  that passes replaces the session's ID token; a refresh that returns none keeps the old. One that fails now ends
  the session (`accessToken()` returns `null`) and gives the new refresh token back, best effort, where it used to
  throw and keep the session on tokens its refresh token had already paid for (clavia's `docs/design/sdks.md`
  §5.2, open question 7). Clavia returns no ID token at a refresh: nothing changes against it.

## [0.8.0] - 2026-12-06

The Management client follows Clavia 0.7.0: passkey policies, the passkey offer, and openly registered clients. An
API's DPoP check accepts `Ed25519` proofs, proved against Clavia, and the testing helper makes them. Generated from
Clavia 0.7.0 and tested against it and `edge`. Nothing to change in an application, unless a `switch` names every
`mfa_policy` value or audit event type (see Added).

### Added

- **The Management API of Clavia 0.7.0** (#65): `mfa_policy` takes `phishing_resistant` (only a sign-in with a
  passkey), on applications and APIs; `offer_passkeys` on a pool and on the `email` connection;
  `user.password_removed` among the audit event types; a client's `registration.access` (`protected` or `open`)
  and the clients list's `registration` filter; and an API's `allow_openly_registered_clients`. No method is
  removed or renamed. A `switch` over `mfa_policy` or an audit event type that names every value has one more
  to handle.

- **`dpopProver({ algorithm: "Ed25519" })`** in `@clavia-auth/core/testing` (#66): proofs by an Ed25519 key, named
  `Ed25519` (RFC 9864 §2.2), or `EdDSA` with `algorithm: "EdDSA"` or a proof's `header: { alg: "EdDSA" }`. ES256
  stays the default.

### Changed

- **The API's DPoP check holds an Ed25519 key to its name itself** (#66), beside `jose`'s own checks: a key in the
  proof's header that names an `alg` must name the header's (RFC 9864 §7), so a key declared `EdDSA` is refused
  under `Ed25519`, and the reverse; and both names mean an `OKP` key on `Ed25519`, never Ed448 or X25519. A proof
  under either name, from the same key, uses the same bound token. Proved end to end against Clavia 0.7.0, which accepts
  `Ed25519` proofs (clavia-auth/clavia#279). The challenge's `algs` lists `Ed25519` before `EdDSA`. The application's own key stays ES256.

## [0.7.0] - 2026-11-30

The sign-in route passes a `login_hint` on to the issuer, and the keys that check a back-channel logout token are
fetched again once they are an hour old. Generated from Clavia 0.6.1 and tested against it and `edge`. Nothing to
change in an application.

### Added

- **`GET /auth/sign-in?login_hint=ada@example.com`** passes the address on to the issuer, whose sign-in page opens
  with it filled in (OpenID Connect Core §3.1.2.1) (#61). It rides on the attempt, so it is sent whether the
  authorization request is pushed (RFC 9126) or not, and never reaches the address bar when it is pushed. It is a
  hint only: a value that is not an address of at most 254 characters is dropped and the sign-in goes on, and the
  issuer still decides who signs in. `SignInAttempt.loginHint` is optional; an attempt sealed before this version
  opens as it did. Clavia reads the parameter from its release after 0.6.1 (clavia-auth/clavia#298); 0.6.1
  ignores it.

### Security

- **Held keys check a back-channel logout token for an hour at most** (#58). Since 0.6.0 a logout token is checked
  against the keys the core already holds, and those were never fetched again while every `kid` was known: in a
  long-running process, a key the issuer withdrew kept verifying logout tokens. Keys fetched an hour ago or more are
  now fetched again first, unless an ID token's keys are younger. A logout token can only end sessions, never open
  one. The issuer may still be called while a logout token is checked, once an hour.

## [0.6.0] - 2026-11-30

Checking a back-channel logout token no longer calls the issuer, and ID and logout tokens are held to the
algorithm the client is registered with. The core now passes the OpenID Foundation's Basic RP plan and every
Back-Channel RP logout module, and Config RP but for one module whose test ends before a userinfo call
(`conformance/README.md`). Tested against Clavia 0.6.1 and `edge`. **Breaking** for an issuer that signs with
anything but RS256: set `idTokenSigningAlgorithm` (see Changed).

### Changed

- **ID tokens and back-channel logout tokens are held to the algorithm the client is registered with,**
  `idTokenSigningAlgorithm`, a new option of `createClavia`: RS256 by default, OpenID Connect Registration's own
  default for `id_token_signed_response_alg` (OIDC Core §3.1.3.7 step 7; Back-Channel Logout 1.0 §2.4). They were
  accepted with any algorithm discovery advertised, so a token signed with another of the issuer's keys and
  algorithms passed. An issuer that signs this client's tokens with anything but RS256 now needs the option set
  (`idTokenSigningAlgorithm: "ES256"`, as the client is registered there); a discovery document that does not
  advertise it refuses the first sign-in (`provider_error`). Clavia signs with RS256: nothing to do for it. Never
  `none` or `HS*`: refused at start.
- `fakeProvider` signs ID and logout tokens with RS256 by default, holds an ES256 key too and advertises both;
  `signingAlgorithm: "ES256"` switches, and `signedWith: "other-algorithm"` signs with the other one.

### Fixed

- Checking a back-channel logout token no longer calls the issuer once its keys are known. The issuer comes from
  the discovery document already read, and the keys from those that checked the ID tokens or that it kept; only a
  `kid` none of them has fetches the keys, at most once a minute, as before. An issuer that posts the token and
  waits for the answer before answering anything else (the OpenID Foundation suite does) no longer waits for ever
  on a call the core made back to it. The keys are no longer fetched again every five minutes for nothing.

### Security

- A back-channel logout token signed by the issuer's key with an algorithm the client didn't choose was accepted
  (the conformance suite's `rpinitlogout-wrong-alg`): it is now refused, held to `idTokenSigningAlgorithm` as an ID
  token is (see Changed).

## [0.5.0] - 2026-11-29

The Management API client can act as the person signed in, with a token the application supplies, besides acting
as a machine. Tested against Clavia 0.6.1 and `edge`. The client is unchanged otherwise, still generated from
Clavia 0.6.1.

### Added

- `createManagementClient({ baseUrl, accessToken })`: the Management API called with a token the application
  supplies, such as the signed-in person's, who then sees only what their roles allow. `accessToken` is asked
  before every call; no client credentials are taken, and a `401` is not retried. The machine-client shape is
  unchanged; the two are exclusive.

## [0.4.0] - 2026-11-29

A route's sign-in level and age no longer apply to a client acting as itself, which `AccessToken.machine` now
names; and a helper for tests that makes a session's access token due. Tested against Clavia 0.6.1 and `edge`.
The Management API client is unchanged, still generated from Clavia 0.6.1.

### Changed

- **A route's `acr` and `maxAge` no longer apply to a client acting as itself.** That is a token whose `sub` is its
  `client_id` (RFC 9068 §2.2), now `AccessToken.machine`. Such a token has no person to step up, so it was refused
  with a challenge it could never meet. Clavia's own Management API already lets it through
  (clavia-auth/clavia#268). Its audience and scopes are still checked, and a token with no `sub` is still held to
  the requirements. An API that wants a person on a route checks `token.sub !== null` itself.

### Added

- `expireAccessToken` in `@clavia-auth/core/testing`, for tests only: makes a session's access token due, so the
  next `accessToken()` refreshes it against the real issuer, which a test cannot ask for shorter-lived tokens. It
  opens the session with the session key, moves the token's expiry into the past, and changes nothing else.

## [0.3.0] - 2026-11-29

Sessions ended at Clavia end in the application too; an API asking for a stronger sign-in sends the person
through a step-up; tokens can be bound to a key (DPoP); and an API can check Clavia's access tokens with
`@clavia-auth/core/api`. Tested against Clavia 0.6.1 and `edge`, end to end: back-channel logout, step-up, DPoP
sign-in and refresh, and an example API accepting JWT, opaque and DPoP-bound tokens. The Management API client is
unchanged, still generated from Clavia 0.6.1.

### Changed

- **Breaking:** `createClavia` requires a `replayCache`, where back-channel logout tokens are remembered so each is
  accepted once, and refuses to start without one. Pass `replayCache: redisReplayCache(redis)` (from
  `@clavia-auth/core/redis`, on the Redis the sessions use), or `replayCache: memoryReplayCache({ production })` in
  development.

### Added

- **Back-channel logout** (OpenID Connect Back-Channel Logout 1.0): `POST /auth/backchannel-logout` ends every
  session of the `sid` a logout token names, or of its `sub`, when a session ends at Clavia (an operator, a
  deactivation, SCIM). The token is checked as §2.6 says, and accepted once. Register
  `{appUrl}/auth/backchannel-logout` as the client's back-channel logout URI.
- **Step-up** (RFC 9470): `stepUpRequired(response)` reads an API's `insufficient_user_authentication` challenge as
  a `StepUpRequired`, whose `signInPath()` sends the person to sign in again at the level the API asks for.
  `/auth/sign-in` takes `acr_values` (kept only when the issuer advertises every value) and `max_age`, and the new
  session replaces the old one.
- **DPoP** (RFC 9449), with `dpop: true`, for a client registered with `dpop_bound_access_tokens`: each session gets
  a key of its own, made at sign-in and sealed with it, and every token request and userinfo call carries a proof
  made with it, so a stolen access token is of no use without the key. A nonce the issuer asks for is handled.
- **`clavia.fetch(request, input, init)`** calls the application's APIs with the session's access token, refreshed
  first when due, with a DPoP proof when the session has a key. It follows no redirect, throws `StepUpRequired`
  when the API asks for a stronger sign-in, and is `null` without a session.
- **`@clavia-auth/core/api`**, access token checks for an API that speaks `Request` (Hono, Bun, Deno, a Next.js
  route handler): `createVerifier(…).verify(request, { scopes, acr, maxAge })`.
  - A JWT access token (RFC 9068) is checked locally: the issuer's key named by `kid` and that key's own algorithm,
    `typ` `at+jwt`, `iss` exact, `aud` before any scope. An opaque token (Clavia's default) is checked by
    introspection (RFC 7662), cached only with `cacheFor` (at most 60 seconds).
  - A DPoP-bound token needs a proof for the API's configured URL, never the request's `Host`, each proof accepted
    once through a `replayCache` (required).
  - A refusal is a `TokenRefused`, whose `response()` carries the status, the RFC 6750, RFC 9449 or RFC 9470
    challenge and `Cache-Control: no-store`. `verifier.metadataRoute()` serves the API's RFC 9728 metadata.
- **`ReplayCache`**, the port remembering what may be used once: `memoryReplayCache`, `redisReplayCache` and
  `ReplayCacheContract`.
- **`@clavia-auth/core/testing`**: `fakeProvider` mints logout tokens (good and bad), advertises
  `acr_values_supported`, checks DPoP proofs and binds tokens, issues API tokens (JWT or opaque) and answers
  introspection; `dpopProver()` makes DPoP proofs for an API's tests.

### Security

- A DPoP proof is checked against the API's own URL: a request path such as `//other.example/x` is never read as
  another host.
- A logout token is remembered only once every other check passed, so a forged one uses up nothing.

## [0.2.1] - 2026-11-29

One addition, for `@clavia-auth/next`'s proxy. Tested against Clavia 0.6.1 and `edge`; the Management API client is
unchanged, still generated from Clavia 0.6.1.

### Added

- `clavia.hasSessionCookie(request)`: whether a request carries a session cookie shaped like a handle, reading no
  store. A shortcut for a proxy that sends a browser without one to sign in early; `session()` still says
  whether the session exists.

## [0.2.0] - 2026-11-29

Sign-in for a backend, on the core alone: an application signs people in with Clavia, keeps their session on
the server, and refreshes its access token without ever presenting a refresh token twice, across every process
it runs. Tested against Clavia 0.6.1 and `edge`, with a real browser, by an example application running as two
processes. The Management API client is unchanged, still generated from Clavia 0.6.1.

### Added

- **Sign-in** (`createClavia`, and `handle(request)` on the Fetch API's `Request` and `Response`):
  - `GET /auth/sign-in` sends the browser to the issuer, with PKCE (S256), `state` and `nonce`, through a pushed
    authorization request (RFC 9126) whenever the issuer offers one. Only a local `return_to` is accepted.
  - `GET /auth/callback` completes it: honoured once, and only for the browser that started it. It checks RFC
    9207's `iss` when advertised, the ID token by the issuer's keys (OpenID Connect Core §3.1.3.7), and that
    userinfo names the same person.
  - `POST /auth/sign-out` ends the session, gives its refresh token back (RFC 7009, best effort), and sends the
    browser to the issuer to sign out there too, then to `signedOutPath` (a new option, `/` by default, to
    register at Clavia as a post-logout redirect URI).
- **The session** (`clavia.session(request)`): the person, their scopes and the application's own data, never a
  token. A session ends past its absolute lifetime, or after its idle lifetime unused.
- **The access token** (`clavia.accessToken(request)`), refreshed within a minute of its expiry, under the
  session's lock: requests in parallel make one refresh between them. A refresh token the issuer refuses ends
  the session (`null`); any other failure throws and keeps it.
- **Stores** for sessions and sign-in attempts, behind two ports (`SessionStore`, `AttemptStore`) an application
  can implement for its own database:
  - `@clavia-auth/core/redis`: `redisSessionStore` and `redisAttemptStore`, for production, on `ioredis` (an
    optional peer dependency), with a standalone Redis or Sentinel 7.0 or later;
  - `memorySessionStore` and `memoryAttemptStore`, for tests and a single development process.
- **Errors**: `SignInRefused` (`unknown_attempt`, `access_denied`, `provider_error`, `unreachable`) joins the
  `ClaviaError` union. `signInFailed` replaces the default failure page.
- **`@clavia-auth/core/testing`**, for applications and the framework packages:
  - `SessionStoreContract` and `AttemptStoreContract`, the cases an application's own store must pass, for any
    test runner;
  - `fakeProvider`, an OpenID Connect provider for tests: it issues real signed tokens, grants and counts
    refreshes, serves revocation, and can be told to answer wrongly.

### Security

- Sessions live on the server, sealed with AES-256-GCM. The browser holds only a 256-bit handle, in a `__Host-`
  cookie; the store keeps the handle's SHA-256, never the handle, so a leaked store opens no session.
- The issuer's error descriptions never reach a page. A sign-out from another origin is refused and changes
  nothing.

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

[Unreleased]: https://github.com/clavia-auth/clavia-js-core/compare/v0.21.1...HEAD
[0.21.1]: https://github.com/clavia-auth/clavia-js-core/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.20.1...v0.21.0
[0.20.1]: https://github.com/clavia-auth/clavia-js-core/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.13.1...v0.14.0
[0.13.1]: https://github.com/clavia-auth/clavia-js-core/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/clavia-auth/clavia-js-core/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/clavia-auth/clavia-js-core/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/clavia-auth/clavia-js-core/releases/tag/v0.1.0
