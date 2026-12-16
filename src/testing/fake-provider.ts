// A fake OpenID Connect provider, answering through the `fetch` port, for the tests of the core and of its
// adapters: discovery, pushed authorization requests, the authorization endpoint (as a browser would reach it,
// through `authorize()`), the token endpoint, userinfo, revocation and the JWKS, with an ES256 key it holds, and the
// logout tokens of a back-channel logout. It can be told to answer wrongly, so every check the core makes is tested
// against an attack. Web standards only.

import { decodeProtectedHeader, importJWK, jwtVerify } from "jose";

import { type Clock, systemClock } from "../clock.js";
import { toBase64Url, utf8 } from "../encoding.js";
import { checkProof } from "./dpop.js";

/** How the fake provider is set up. */
export interface FakeProviderOptions {
  /** `https://auth.example.test` by default. */
  readonly issuer?: string;
  readonly clientId?: string;
  readonly clientSecret?: string;
  /**
   * The public key of a client registered with `private_key_jwt` (OpenID Connect Core §9), as a public JWK: every
   * call that authenticates the client must then carry an assertion signed by its private half, as Clavia checks one
   * (`iss` and `sub` the client, `aud` the issuer as one string, not expired, its `jti` once), and a secret is
   * refused. `undefined` by default: the client proves itself with its secret.
   */
  readonly clientKey?: JsonWebKey;
  /** Whether discovery names a pushed authorization request endpoint (RFC 9126); `true` by default. */
  readonly par?: boolean;
  /** Whether the authorization response carries `iss` (RFC 9207), and discovery says so; `true` by default. */
  readonly issParameter?: boolean;
  /** Who signs in: `sub` and what userinfo says of them. */
  readonly person?: Readonly<Record<string, unknown>> & { readonly sub?: string };
  /** The `sid` of the ID token, or `null` for none; a fixed one by default. */
  readonly sid?: string | null;
  /** Seconds an access token lives (`expires_in`); 300 by default. */
  readonly accessTokenLifetime?: number;
  /**
   * Whether a refresh gives a new refresh token and spends the one used (rotation, as Clavia does); `true` by
   * default. A spent refresh token presented again is `invalid_grant`.
   */
  readonly rotateRefreshTokens?: boolean;
  /**
   * Whether a refresh returns an ID token (OpenID Connect Core §12.2), with the sign-in's `auth_time`; `true` by
   * default. Clavia returns none: `false` answers as it does.
   */
  readonly idTokenOnRefresh?: boolean;
  /** The time it issues tokens at; the system clock by default. Give the core's clock. */
  readonly clock?: Clock;
  /**
   * What discovery advertises in `acr_values_supported` (RFC 9470 step-up); `["urn:example:acr:mfa"]` by default.
   * An ID token issued for a request with `acr_values` carries the first of them as its `acr`.
   */
  readonly acrValuesSupported?: readonly string[];
  /**
   * Whether every token request must carry a DPoP proof (RFC 9449), as for a client registered with
   * `dpop_bound_access_tokens`: one without is `invalid_dpop_proof`. `false` by default, when a proof is welcome
   * and binds the access token, and none gives a `Bearer` token.
   */
  readonly requireDpop?: boolean;
  /**
   * The algorithm ID tokens and logout tokens are signed with: `"RS256"` by default, as Clavia does, or `"ES256"`.
   * The provider holds a key for each, publishes both and advertises both, so a token signed with the other one
   * (`signedWith: "other-algorithm"`) is a genuine signature by the issuer, with an algorithm the client didn't choose.
   */
  readonly signingAlgorithm?: "RS256" | "ES256";
}

/** One answer to tamper with: the next ID token, as issued. */
export interface IdTokenTampering {
  /** Claims replacing or adding to the ones issued (`nonce`, `aud`, `exp`…); `undefined` removes one. */
  readonly claims?: Readonly<Record<string, unknown>>;
  /** Header members replacing or adding to the ones issued (`alg`, `kid`…). */
  readonly header?: Readonly<Record<string, unknown>>;
  /**
   * Signed by the provider's key (by default), by its key for the other algorithm it advertises (`other-algorithm`),
   * by a key it never published, or not at all (`alg: none`).
   */
  readonly signedWith?: "issuer" | "other-algorithm" | "foreign" | "none";
}

/** The same tampering, for a logout token (Back-Channel Logout 1.0 §2.4): `claims`, `header`, `signedWith`. */
export type LogoutTokenTampering = IdTokenTampering;

/** An access token for an API, as the issuer would give a client (`apiToken()`). */
export interface ApiTokenOptions {
  /** A JWT access token (RFC 9068, `typ: at+jwt`, by default), or an opaque one the API introspects (RFC 7662). */
  readonly format?: "jwt" | "opaque";
  /** The API it is for (`aud`): `https://api.example.test` by default. */
  readonly audience?: string;
  /** The scopes it carries, space-separated: none by default. */
  readonly scope?: string;
  /** Who it acts for: the person who signs in by default; the client's id for a client acting as itself. */
  readonly sub?: string;
  /** The thumbprint of the DPoP key it is bound to (`cnf.jkt`, RFC 9449 §6), or none (a bearer token). */
  readonly jkt?: string;
  /** For an opaque token: what introspection says of it; `true` by default. */
  readonly active?: boolean;
  /** Claims replacing or adding to the ones issued (`acr`, `auth_time`, `exp`…); `undefined` removes one. */
  readonly claims?: Readonly<Record<string, unknown>>;
  /** For a JWT: header members replacing or adding to the ones issued (`typ`, `alg`, `kid`…). */
  readonly header?: Readonly<Record<string, unknown>>;
  /**
   * For a JWT: signed by the provider's key (by default), by a key it never published, not at all (`alg: none`),
   * or with HMAC under its public key as the secret (`hmac`, the classic algorithm confusion).
   */
  readonly signedWith?: "issuer" | "foreign" | "none" | "hmac";
}

/** A request the fake provider was sent. */
export interface FakeProviderRequest {
  readonly method: string;
  readonly url: URL;
  readonly headers: Headers;
  readonly form: URLSearchParams;
}

/** A fake provider: give its `fetch` to the code under test, and drive the browser's part with `authorize()`. */
export interface FakeProvider {
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string;
  /** Answers discovery, PAR, the token endpoint, userinfo and the JWKS. */
  readonly fetch: typeof fetch;
  /** Every request sent to `fetch`, in order. */
  readonly requests: readonly FakeProviderRequest[];
  /** The tokens given back at the revocation endpoint (RFC 7009), in order. */
  readonly revoked: readonly string[];
  /** How many refreshes it granted. */
  readonly refreshes: number;
  /** The parameters of every authorization request the browser brought, pushed ones resolved, in order. */
  readonly authorizations: readonly URLSearchParams[];
  /**
   * A logout token, as the issuer posts to a back-channel logout URI (Back-Channel Logout 1.0 §2.4): signed by the
   * provider's key, for this client, about the person who signs in and their `sid`, issued now, with a new `jti`.
   * `tampering` makes it wrong, to test a refusal; giving the same `jti` twice makes a replay.
   */
  logoutToken(tampering?: LogoutTokenTampering): Promise<string>;
  /**
   * An access token for an API, for the tests of `@clavia-auth/core/api`: a JWT signed by the provider's key, or
   * an opaque one its introspection endpoint answers for (asked as this client, with its secret). `options` makes
   * it a machine's, bound to a DPoP key, inactive or wrong, to test a refusal.
   */
  apiToken(options?: ApiTokenOptions): Promise<string>;
  /** How many times its introspection endpoint was asked. */
  readonly introspections: number;
  /**
   * Replaces its signing keys at once, as Clavia's rotate and revoke does: every token from now on is signed by new
   * keys with new `kid`s, and its JWKS publishes them instead of the old ones. A client holding the old key set
   * meets a `kid` it has never seen.
   *
   * @example
   * ```ts
   * await fake.rotateKeys();
   * // The next ID token names a kid the client's cached keys lack: it fetches them again (OIDC Core §10.1.1).
   * ```
   */
  rotateKeys(): Promise<void>;
  /**
   * The browser at the authorization endpoint: given where the sign-in sent it, the callback URL the provider
   * sends it back to, with a code, the `state` and (by default) `iss`. `error` answers with that error instead;
   * `iss` and `state` replace what is sent back.
   */
  authorize(location: string | URL, options?: { error?: string; iss?: string; state?: string }): Promise<URL>;
  /** One-shot tampering with the next answers; each is cleared once used. */
  readonly next: {
    idToken?: IdTokenTampering;
    /** Members replacing or adding to the next userinfo answer (`sub`…). */
    userinfo?: Readonly<Record<string, unknown>>;
    /** Members replacing or adding to the next discovery document (`issuer`, an `http` endpoint…). */
    discovery?: Readonly<Record<string, unknown>>;
    /** The next revocation answers with this status (a `503`…) and keeps the token. */
    revocation?: { readonly status: number };
    /** The next token endpoint answer, as an OAuth 2.0 error (`invalid_grant`, `server_error`…), 400 by default. */
    token?: { readonly error: string; readonly status?: number };
    /**
     * A DPoP nonce (RFC 9449 §8, §9): the next request with a proof is answered `use_dpop_nonce` with it, and
     * every proof from then on must carry it.
     */
    dpopNonce?: string;
  };
}

interface Grant {
  readonly parameters: URLSearchParams;
}

/**
 * A fake OpenID Connect provider for tests: it holds an RS256 and an ES256 key, issues real signed tokens (ID and
 * logout tokens with RS256 by default, API tokens with ES256), and checks what a real one would (client
 * authentication, PKCE S256, the redirect URI, codes used once).
 *
 * @example
 * ```ts
 * import { fakeProvider } from "@clavia-auth/core/testing";
 *
 * const provider = await fakeProvider({ person: { sub: "usr_1", name: "Ada" } });
 * const clavia = createClavia({ issuer: provider.issuer, clientId: provider.clientId,
 *   clientSecret: provider.clientSecret, fetch: provider.fetch, … });
 *
 * const started = await clavia.handle(new Request("https://app.example.test/auth/sign-in"));
 * const callback = await provider.authorize(started.headers.get("Location")!);
 * provider.next.idToken = { claims: { nonce: "another" } }; // the next ID token is refused
 * ```
 */
export async function fakeProvider(options: FakeProviderOptions = {}): Promise<FakeProvider> {
  const issuer = (options.issuer ?? "https://auth.example.test").replace(/\/+$/, "");
  const clientId = options.clientId ?? "app";
  const clientSecret = options.clientSecret ?? "app-secret";
  const par = options.par ?? true;
  const issParameter = options.issParameter ?? true;
  const clock = options.clock ?? systemClock;
  const person = {
    sub: "usr_fake",
    name: "Ada Lovelace",
    email: "ada@example.test",
    email_verified: true,
    ...options.person,
  };
  const sid = options.sid === undefined ? "sid_fake" : options.sid;
  const lifetime = options.accessTokenLifetime ?? 300;
  const acrValuesSupported = options.acrValuesSupported ?? ["urn:example:acr:mfa"];
  const authorizations: URLSearchParams[] = [];

  /** The EC key: API tokens, and ID and logout tokens when `signingAlgorithm` is ES256. */
  let signing = await keyPair("fake-key", "ES256");
  const foreign = await keyPair("fake-key", "ES256");
  /** The RSA key: ID and logout tokens by default. */
  let signingRsa = await keyPair("fake-rsa-key", "RS256");
  /** How many times `rotateKeys()` replaced the keys: the new keys' `kid`s say so. */
  let rotations = 0;
  const foreignRsa = await keyPair("fake-rsa-key", "RS256");
  const tokenAlgorithm = options.signingAlgorithm ?? "RS256";
  /** The key, and its foreign twin, an ID or logout token is signed with: as configured, or the other algorithm. */
  const tokenKeys = (signedWith: IdTokenTampering["signedWith"]) => {
    const algorithm =
      signedWith === "other-algorithm" ? (tokenAlgorithm === "RS256" ? "ES256" : "RS256") : tokenAlgorithm;

    return algorithm === "RS256" ? { own: signingRsa, foreign: foreignRsa } : { own: signing, foreign };
  };
  /** An ID or logout token, signed as `signedWith` says. */
  const signToken = (
    header: Record<string, unknown>,
    claims: Record<string, unknown>,
    signedWith: IdTokenTampering["signedWith"] = "issuer",
  ) => {
    const keys = tokenKeys(signedWith);
    const key = signedWith === "foreign" ? keys.foreign : keys.own;

    return jwt(
      { alg: signedWith === "none" ? "none" : key.alg, kid: key.kid, ...header },
      claims,
      signedWith === "none" ? null : key,
    );
  };
  const requests: FakeProviderRequest[] = [];
  const pushed = new Map<string, URLSearchParams>();
  const codes = new Map<string, Grant>();
  /** Live access tokens: whose, and the thumbprint of the DPoP key each is bound to (`cnf.jkt`), if any. */
  const accessTokens = new Map<string, { readonly sub: string; readonly jkt: string | null }>();
  const requireDpop = options.requireDpop ?? false;
  /** The DPoP proofs' `jti`s seen, each accepted once; and the nonce proofs must carry, once one was asked for. */
  const proofs = new Set<string>();
  let dpopNonce: string | undefined;
  const revoked: string[] = [];
  /** Live refresh tokens, with what they were granted for. */
  const refreshTokens = new Map<string, URLSearchParams>();
  const rotate = options.rotateRefreshTokens ?? true;
  const idTokenOnRefresh = options.idTokenOnRefresh ?? true;
  let refreshes = 0;
  /** Opaque API tokens, with what introspection says of them. */
  const opaqueTokens = new Map<string, Record<string, unknown>>();
  let introspections = 0;
  const next: FakeProvider["next"] = {};

  const endpoint = (path: string) => `${issuer}${path}`;
  const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers },
    });
  const oauthError = (error: string, status = 400) =>
    json({ error, error_description: `The fake provider: ${error}.` }, status);

  const assertions = new Set<string>();
  const clientKey = options.clientKey;
  /** A client assertion (`private_key_jwt`), checked as Clavia checks one; anything else of a client's credentials refused. */
  const assertionHolds = async (request: FakeProviderRequest, publicKey: JsonWebKey): Promise<boolean> => {
    const assertion = request.form.get("client_assertion");
    if (
      request.headers.has("Authorization") ||
      request.form.has("client_secret") ||
      request.form.get("client_assertion_type") !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
      assertion === null ||
      request.form.getAll("client_assertion").length !== 1
    ) {
      return false;
    }
    try {
      const { alg } = decodeProtectedHeader(assertion);
      const { payload } = await jwtVerify(assertion, await importJWK(publicKey, alg), {
        currentDate: new Date(clock.now()),
        clockTolerance: 5,
      });
      const named = request.form.get("client_id");
      if (
        payload.iss !== clientId ||
        payload.sub !== clientId ||
        payload.aud !== issuer ||
        typeof payload.exp !== "number" ||
        typeof payload.jti !== "string" ||
        (named !== null && named !== clientId) ||
        assertions.has(payload.jti)
      ) {
        return false;
      }
      assertions.add(payload.jti);

      return true;
    } catch {
      return false;
    }
  };

  const authenticated = async (request: FakeProviderRequest): Promise<boolean> => {
    if (clientKey !== undefined) {
      return assertionHolds(request, clientKey);
    }
    const basic = request.headers.get("Authorization");
    if (basic?.startsWith("Basic ") === true) {
      const decoded = atob(basic.slice(6));
      const at = decoded.indexOf(":");
      const [id, secret] = [decoded.slice(0, at), decoded.slice(at + 1)].map((part) =>
        decodeURIComponent(part.replace(/\+/g, " ")),
      );

      return id === clientId && secret === clientSecret;
    }

    return request.form.get("client_id") === clientId && request.form.get("client_secret") === clientSecret;
  };

  const issueIdToken = async (parameters: URLSearchParams): Promise<string> => {
    const now = Math.floor(clock.now() / 1000);
    const tampering = next.idToken ?? {};
    delete next.idToken;
    const claims: Record<string, unknown> = {
      iss: issuer,
      sub: person.sub,
      aud: clientId,
      iat: now,
      exp: now + 300,
      // A refresh's ID token tells of the sign-in it comes from, not of the refresh (OIDC Core §12.2).
      auth_time: Number(parameters.get("auth_time") ?? now),
      nonce: parameters.get("nonce") ?? undefined,
      ...(sid === null ? {} : { sid }),
      // A step-up asked for a level: the issuer says which one this sign-in reached.
      ...(parameters.has("acr_values") ? { acr: (parameters.get("acr_values") ?? "").split(" ")[0] } : {}),
      ...tampering.claims,
    };
    return signToken({ typ: "JWT", ...tampering.header }, claims, tampering.signedWith);
  };

  /**
   * A token response for what was granted: a new access token and ID token (none at a refresh with
   * `idTokenOnRefresh: false`), and a new refresh token unless `keep` is the one to keep (no rotation: the response
   * then names none).
   */
  const tokens = async (granted: URLSearchParams, keep: string | null, jkt: string | null, refreshing = false) => {
    const accessToken = `at_${random()}`;
    accessTokens.set(accessToken, { sub: person.sub, jkt });
    const refreshToken = keep ?? `rt_${random()}`;
    const authTime = granted.get("auth_time") ?? String(Math.floor(clock.now() / 1000));
    // What a refresh is granted for: the scope and when the person signed in, never the sign-in's nonce.
    refreshTokens.set(
      refreshToken,
      new URLSearchParams({ scope: granted.get("scope") ?? "openid", auth_time: authTime }),
    );

    return {
      access_token: accessToken,
      token_type: jkt === null ? "Bearer" : "DPoP",
      expires_in: lifetime,
      ...(keep === null ? { refresh_token: refreshToken } : {}),
      scope: granted.get("scope") ?? "openid",
      ...(refreshing && !idTokenOnRefresh
        ? {}
        : { id_token: await issueIdToken(new URLSearchParams([...granted, ["auth_time", authTime]])) }),
    };
  };

  /**
   * The request's DPoP proof checked (RFC 9449 §4.3): the thumbprint of its key, `null` with no proof, or the
   * refusal to answer with. A nonce asked for in `next.dpopNonce` is demanded here, from the next request with a
   * proof, as a token endpoint (`400`) or a resource (`401` and a challenge) asks for it.
   */
  const dpopProof = async (
    request: FakeProviderRequest,
    as: "token" | "resource",
    accessToken?: string,
  ): Promise<{ readonly jkt: string | null } | Response> => {
    const proof = request.headers.get("DPoP");
    if (proof === null) {
      return { jkt: null };
    }
    const refuse = (error: string, nonce?: string) => {
      const headers: Record<string, string> = nonce === undefined ? {} : { "DPoP-Nonce": nonce };
      if (as === "resource") {
        return json({ error }, 401, { ...headers, "WWW-Authenticate": `DPoP error="${error}", algs="ES256"` });
      }

      return json({ error, error_description: `The fake provider: ${error}.` }, 400, headers);
    };
    if (next.dpopNonce !== undefined) {
      dpopNonce = next.dpopNonce;
      delete next.dpopNonce;

      return refuse("use_dpop_nonce", dpopNonce);
    }
    const checked = await checkProof(
      proof,
      { method: request.method, url: request.url, now: Math.floor(clock.now() / 1000), nonce: dpopNonce, accessToken },
      proofs,
    );
    if ("refused" in checked) {
      return refuse(checked.refused === "nonce" ? "use_dpop_nonce" : "invalid_dpop_proof", dpopNonce);
    }

    return { jkt: checked.jkt };
  };

  const answer = async (request: FakeProviderRequest): Promise<Response> => {
    const path = request.url.href.startsWith(issuer) ? request.url.href.slice(issuer.length).split("?")[0] : null;
    switch (`${request.method} ${path ?? ""}`) {
      case "GET /.well-known/openid-configuration": {
        const extra = next.discovery ?? {};
        delete next.discovery;

        return json(
          {
            issuer,
            authorization_endpoint: endpoint("/authorize"),
            token_endpoint: endpoint("/oauth2/token"),
            userinfo_endpoint: endpoint("/userinfo"),
            jwks_uri: endpoint("/.well-known/jwks.json"),
            end_session_endpoint: endpoint("/logout"),
            revocation_endpoint: endpoint("/oauth2/revoke"),
            introspection_endpoint: endpoint("/oauth2/introspect"),
            introspection_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
            ...(par ? { pushed_authorization_request_endpoint: endpoint("/oauth2/par") } : {}),
            authorization_response_iss_parameter_supported: issParameter,
            response_types_supported: ["code"],
            subject_types_supported: ["public"],
            id_token_signing_alg_values_supported: ["RS256", "ES256"],
            code_challenge_methods_supported: ["S256"],
            token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
            acr_values_supported: acrValuesSupported,
            backchannel_logout_supported: true,
            backchannel_logout_session_supported: true,
            ...extra,
          },
          200,
          { "Cache-Control": "public, max-age=300" },
        );
      }
      case "GET /.well-known/jwks.json":
        return json({ keys: [signingRsa.publicJwk, signing.publicJwk] });
      case "POST /oauth2/par": {
        if (!par) {
          return oauthError("invalid_request", 404);
        }
        if (!(await authenticated(request))) {
          return oauthError("invalid_client", 401);
        }
        const proof = await dpopProof(request, "token");
        if (proof instanceof Response) {
          return proof;
        }
        const requestUri = `urn:ietf:params:oauth:request_uri:${random()}`;
        const parameters = new URLSearchParams(request.form);
        parameters.delete("client_secret");
        parameters.delete("client_assertion");
        parameters.delete("client_assertion_type");
        // A pushed request with a proof binds the code to its key (RFC 9449 §10.1).
        if (proof.jkt !== null) {
          parameters.set("dpop_jkt", proof.jkt);
        }
        pushed.set(requestUri, parameters);

        return json({ request_uri: requestUri, expires_in: 60 }, 201);
      }
      case "POST /oauth2/token": {
        if (!(await authenticated(request))) {
          return oauthError("invalid_client", 401);
        }
        if (next.token !== undefined) {
          const { error, status } = next.token;
          delete next.token;

          return oauthError(error, status ?? 400);
        }
        const proof = await dpopProof(request, "token");
        if (proof instanceof Response) {
          return proof;
        }
        if (requireDpop && proof.jkt === null) {
          return oauthError("invalid_dpop_proof");
        }
        const grantType = request.form.get("grant_type");
        if (grantType === "refresh_token") {
          const used = request.form.get("refresh_token") ?? "";
          const granted = refreshTokens.get(used);
          if (granted === undefined) {
            return oauthError("invalid_grant");
          }
          if (rotate) {
            refreshTokens.delete(used);
          }
          refreshes += 1;

          // A confidential client's refresh token is not bound (RFC 9449 §5); the new access token is, to the proof.
          return json(await tokens(granted, rotate ? null : used, proof.jkt, true));
        }
        if (grantType !== "authorization_code") {
          return oauthError("unsupported_grant_type");
        }
        const code = request.form.get("code") ?? "";
        const grant = codes.get(code);
        codes.delete(code);
        if (grant === undefined || request.form.get("redirect_uri") !== grant.parameters.get("redirect_uri")) {
          return oauthError("invalid_grant");
        }
        const challenge = await s256(request.form.get("code_verifier") ?? "");
        if (challenge !== grant.parameters.get("code_challenge")) {
          return oauthError("invalid_grant");
        }
        // A code bound to a key is redeemed with a proof by that key alone (RFC 9449 §10).
        const bound = grant.parameters.get("dpop_jkt");
        if (bound !== null && bound !== proof.jkt) {
          return oauthError("invalid_dpop_proof");
        }

        return json(await tokens(grant.parameters, null, proof.jkt));
      }
      case "POST /oauth2/revoke": {
        if (!(await authenticated(request))) {
          return oauthError("invalid_client", 401);
        }
        const failure = next.revocation;
        delete next.revocation;
        if (failure !== undefined) {
          return oauthError("temporarily_unavailable", failure.status);
        }
        // RFC 7009 §2.2: an unknown token is answered 200 as well.
        revoked.push(request.form.get("token") ?? "");
        // A revoked refresh token refreshes nothing more.
        refreshTokens.delete(request.form.get("token") ?? "");
        // A revoked API token is inactive from now on.
        opaqueTokens.delete(request.form.get("token") ?? "");

        return new Response(null, { status: 200 });
      }
      case "POST /oauth2/introspect": {
        // RFC 7662 §2.1: only a client with a secret may ask.
        if (!(await authenticated(request))) {
          return oauthError("invalid_client", 401);
        }
        introspections += 1;
        const claims = opaqueTokens.get(request.form.get("token") ?? "");
        const now = Math.floor(clock.now() / 1000);
        if (claims === undefined || (typeof claims.exp === "number" && claims.exp < now)) {
          return json({ active: false });
        }

        return json(claims);
      }
      case "GET /userinfo": {
        const [scheme = "", token = ""] = (request.headers.get("Authorization") ?? "").split(" ");
        const issued = accessTokens.get(token);
        const invalid = () =>
          json({ error: "invalid_token" }, 401, {
            "WWW-Authenticate": `${scheme === "DPoP" ? "DPoP" : "Bearer"} error="invalid_token"`,
          });
        if (issued === undefined || !["Bearer", "DPoP"].includes(scheme)) {
          return invalid();
        }
        // A token bound to a key: as DPoP, with a proof by that key naming it (RFC 9449 §7); never as Bearer.
        if (scheme === "DPoP" || issued.jkt !== null) {
          if (scheme !== "DPoP") {
            return invalid();
          }
          const proof = await dpopProof(request, "resource", token);
          if (proof instanceof Response) {
            return proof;
          }
          if (proof.jkt === null || (issued.jkt !== null && proof.jkt !== issued.jkt)) {
            return json({ error: "invalid_dpop_proof" }, 401, {
              "WWW-Authenticate": 'DPoP error="invalid_dpop_proof", algs="ES256"',
            });
          }
        }
        const extra = next.userinfo ?? {};
        delete next.userinfo;

        return json({ ...person, ...extra });
      }
      default:
        return json({ error: "not_found" }, 404);
    }
  };

  return {
    issuer,
    clientId,
    clientSecret,
    requests,
    revoked,
    get refreshes() {
      return refreshes;
    },
    get introspections() {
      return introspections;
    },
    async apiToken(tokenOptions = {}) {
      const now = Math.floor(clock.now() / 1000);
      const claims: Record<string, unknown> = {
        iss: issuer,
        sub: tokenOptions.sub ?? person.sub,
        aud: tokenOptions.audience ?? "https://api.example.test",
        client_id: clientId,
        iat: now,
        exp: now + lifetime,
        jti: random(),
        ...(tokenOptions.scope === undefined ? {} : { scope: tokenOptions.scope }),
        ...(tokenOptions.jkt === undefined ? {} : { cnf: { jkt: tokenOptions.jkt } }),
        ...tokenOptions.claims,
      };
      if (tokenOptions.format === "opaque") {
        const token = `opaque_${random()}`;
        if (tokenOptions.active !== false) {
          opaqueTokens.set(token, {
            active: true,
            token_type: tokenOptions.jkt === undefined ? "Bearer" : "DPoP",
            ...claims,
          });
        }

        return token;
      }
      const signedWith = tokenOptions.signedWith ?? "issuer";
      const header: Record<string, unknown> = {
        alg: signedWith === "none" ? "none" : signedWith === "hmac" ? "HS256" : "ES256",
        typ: "at+jwt",
        kid: signing.kid,
        ...tokenOptions.header,
      };
      if (signedWith === "hmac") {
        return hmacJwt(header, claims, utf8.encode(JSON.stringify(signing.publicJwk)));
      }

      return jwt(header, claims, signedWith === "none" ? null : signedWith === "foreign" ? foreign : signing);
    },
    authorizations,
    async rotateKeys() {
      rotations += 1;
      signing = await keyPair(`fake-key-${String(rotations)}`, "ES256");
      signingRsa = await keyPair(`fake-rsa-key-${String(rotations)}`, "RS256");
    },
    async logoutToken(tampering = {}) {
      const now = Math.floor(clock.now() / 1000);
      const claims: Record<string, unknown> = {
        iss: issuer,
        aud: clientId,
        iat: now,
        exp: now + 120,
        jti: random(),
        sub: person.sub,
        ...(sid === null ? {} : { sid }),
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
        ...tampering.claims,
      };
      return signToken({ typ: "logout+jwt", ...tampering.header }, claims, tampering.signedWith);
    },
    next,
    fetch: async (input, init) => {
      const request = new Request(input, init);
      const form = request.method === "POST" ? new URLSearchParams(await request.text()) : new URLSearchParams();
      const seen = { method: request.method, url: new URL(request.url), headers: request.headers, form };
      requests.push(seen);

      return answer(seen);
    },
    authorize(location, authorizeOptions = {}) {
      return Promise.resolve().then(() => authorizeNow(location, authorizeOptions));
    },
  };

  function authorizeNow(
    location: string | URL,
    authorizeOptions: { error?: string; iss?: string; state?: string },
  ): URL {
    const url = new URL(location);
    if (`${url.origin}${url.pathname}` !== endpoint("/authorize")) {
      throw new Error(
        `The sign-in sent the browser to ${url.origin}${url.pathname}, not to the authorization endpoint.`,
      );
    }
    let parameters = url.searchParams;
    const requestUri = parameters.get("request_uri");
    if (requestUri !== null) {
      const stored = pushed.get(requestUri);
      pushed.delete(requestUri);
      if (stored === undefined || parameters.get("client_id") !== clientId) {
        throw new Error("The authorization request names a request_uri the fake provider did not issue.");
      }
      parameters = stored;
    }
    if (
      parameters.get("client_id") !== clientId ||
      parameters.get("response_type") !== "code" ||
      parameters.get("code_challenge_method") !== "S256" ||
      (parameters.get("code_challenge") ?? "") === "" ||
      !parameters.has("redirect_uri")
    ) {
      throw new Error("The fake provider refuses the authorization request.");
    }
    authorizations.push(new URLSearchParams(parameters));
    const callback = new URL(parameters.get("redirect_uri") ?? "");
    callback.searchParams.set("state", authorizeOptions.state ?? parameters.get("state") ?? "");
    if (issParameter || authorizeOptions.iss !== undefined) {
      callback.searchParams.set("iss", authorizeOptions.iss ?? issuer);
    }
    if (authorizeOptions.error !== undefined) {
      callback.searchParams.set("error", authorizeOptions.error);
      callback.searchParams.set("error_description", "The fake provider says no.");

      return callback;
    }
    const code = `code_${random()}`;
    codes.set(code, { parameters: new URLSearchParams(parameters) });
    callback.searchParams.set("code", code);

    return callback;
  }
}

interface SigningKey {
  readonly kid: string;
  readonly alg: "RS256" | "ES256";
  readonly privateKey: CryptoKey;
  readonly publicJwk: JsonWebKey & { readonly kid: string };
}

async function keyPair(kid: string, alg: "RS256" | "ES256"): Promise<SigningKey> {
  const pair =
    alg === "ES256"
      ? await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
      : await crypto.subtle.generateKey(
          {
            name: "RSASSA-PKCS1-v1_5",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
          },
          true,
          ["sign", "verify"],
        );
  const publicJwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid, alg, use: "sig" };
  delete publicJwk.key_ops;
  delete publicJwk.ext;

  return { kid, alg, privateKey: pair.privateKey, publicJwk };
}

async function jwt(header: Record<string, unknown>, claims: Record<string, unknown>, key: SigningKey | null) {
  const encode = (value: unknown) => toBase64Url(utf8.encode(JSON.stringify(value)));
  const input = `${encode(header)}.${encode(claims)}`;
  if (key === null) {
    return `${input}.`;
  }
  const algorithm = key.alg === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : { name: "RSASSA-PKCS1-v1_5" };
  const signature = await crypto.subtle.sign(algorithm, key.privateKey, utf8.encode(input));

  return `${input}.${toBase64Url(new Uint8Array(signature))}`;
}

/** A JWT signed with HMAC-SHA256 under `secret`: what an algorithm-confusion attack sends. */
async function hmacJwt(header: Record<string, unknown>, claims: Record<string, unknown>, secret: Uint8Array) {
  const encode = (value: unknown) => toBase64Url(utf8.encode(JSON.stringify(value)));
  const input = `${encode(header)}.${encode(claims)}`;
  const key = await crypto.subtle.importKey("raw", new Uint8Array(secret), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  const signature = await crypto.subtle.sign("HMAC", key, utf8.encode(input));

  return `${input}.${toBase64Url(new Uint8Array(signature))}`;
}

async function s256(verifier: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(verifier))));
}

function random(): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
}
