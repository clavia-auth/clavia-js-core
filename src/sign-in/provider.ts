import { decodeJwt } from "jose";
import * as oauth from "oauth4webapi";

import { UNKNOWN_KID_REFETCH_MS } from "../key-refetch.js";
import { signingKey } from "./client-key.js";
import type { Person, Session, SignInAttempt } from "../session/values.js";
import { DpopHandles, withNonce } from "./dpop.js";
import type { Settings } from "./options.js";
import { SignInRefused } from "./refused.js";

/** Discovery is kept for its `max-age`, at most a day; an hour when the issuer gives none. */
const MOST_DISCOVERY_MS = 24 * 60 * 60 * 1000;
const DEFAULT_DISCOVERY_MS = 60 * 60 * 1000;
/** How long a sign-out waits for the issuer to take a refresh token back. */
const REVOCATION_TIMEOUT_MS = 5000;

/** What a redeemed code gives. */
export interface Redeemed {
  readonly accessToken: string;
  readonly expiresIn: number | null;
  readonly refreshToken: string | null;
  readonly idToken: string;
  readonly scope: string | null;
  readonly claims: Readonly<Record<string, unknown>>;
  readonly person: Person;
}

/** What a refresh gives: what the issuer did not send again is `null`, and the session keeps what it had. */
export interface Refreshed {
  readonly accessToken: string;
  readonly expiresIn: number | null;
  readonly refreshToken: string | null;
  readonly idToken: string | null;
  readonly scope: string | null;
}

/**
 * The issuer, as an OpenID Connect provider for a confidential client, on `oauth4webapi`: discovery, the
 * authorization request (pushed when the issuer offers it), the code redeemed and the ID token checked, userinfo.
 * Every failure is a {@link SignInRefused}.
 */
export class Provider {
  readonly #settings: Settings;
  #server: { readonly metadata: oauth.AuthorizationServer; readonly until: number } | null = null;
  #pending: Promise<oauth.AuthorizationServer> | null = null;
  /**
   * The issuer's keys: fetched again every five minutes (oauth4webapi), and on an unknown `kid` once they are more
   * than {@link UNKNOWN_KID_REFETCH_MS} old (here, since oauth4webapi waits a minute).
   */
  #jwks: oauth.JWKSCacheInput = {};
  /**
   * When the keys in `#jwks` were fetched, on the core's clock: oauth4webapi dates them (`uat`) by the system clock,
   * which the core's clock need not be, so the change of `uat` is what is watched.
   */
  #jwksFetched: { readonly uat: number; readonly at: number } | null = null;
  /** The sessions' DPoP handles, with the nonces their servers asked for. */
  readonly #dpop = new DpopHandles();
  /** The client's key, imported once, for a client registered with `private_key_jwt`. */
  #clientKey: Promise<{ readonly key: CryptoKey; readonly kid?: string }> | null = null;

  constructor(settings: Settings) {
    this.#settings = settings;
  }

  /** The discovery document, cached (OpenID Connect Discovery §4). */
  server(): Promise<oauth.AuthorizationServer> {
    const now = this.#settings.clock.now();
    if (this.#server !== null && now < this.#server.until) {
      return Promise.resolve(this.#server.metadata);
    }
    this.#pending ??= this.#discover().finally(() => {
      this.#pending = null;
    });

    return this.#pending;
  }

  /**
   * The discovery document last read, even past its `max-age`, or `null` before the first: what checking a
   * back-channel logout token reads, so it never waits on the issuer for what it already knows.
   */
  knownServer(): oauth.AuthorizationServer | null {
    return this.#server?.metadata ?? null;
  }

  /**
   * The issuer's keys as last fetched to check an ID token, and when they were fetched (milliseconds, the core's
   * clock), or `null` before the first.
   */
  knownKeys(): { readonly jwks: oauth.JWKS; readonly fetchedAt: number } | null {
    return "jwks" in this.#jwks && this.#jwksFetched !== null
      ? { jwks: this.#jwks.jwks, fetchedAt: this.#jwksFetched.at }
      : null;
  }

  /**
   * Checks the ID token's signature against the issuer's keys. A `kid` none of them has fetches the keys again
   * (OpenID Connect Core §10.1.1) when they are more than {@link UNKNOWN_KID_REFETCH_MS} old: oauth4webapi would wait
   * a minute, and a key signs before anyone has it after a rotate and revoke (#87).
   */
  async #validateSignature(server: oauth.AuthorizationServer, response: Response): Promise<void> {
    try {
      await this.#checkSignature(server, response);
    } catch (error) {
      const fetched = this.#jwksFetched;
      if (
        !(error instanceof oauth.OperationProcessingError) ||
        error.code !== oauth.KEY_SELECTION ||
        fetched === null ||
        this.#settings.clock.now() - fetched.at < UNKNOWN_KID_REFETCH_MS
      ) {
        throw error;
      }
      // oauth4webapi keeps the keys in this cache, and in a cache of its own keyed by the server's metadata: a copy
      // of the metadata, with this cache emptied, makes it fetch them. The copy is then the metadata kept, so the
      // next check finds the keys fetched now rather than the old ones under the old object.
      const copy = { ...server };
      if (this.#server?.metadata === server) {
        this.#server = { metadata: copy, until: this.#server.until };
      }
      this.#jwks = {};
      try {
        await this.#checkSignature(copy, response);
      } finally {
        // oauth4webapi dates keys in whole seconds of the system clock: a fetch within the same second as the last
        // leaves `uat` as it was, so the fetch is noted here, or the next unknown `kid` would fetch again at once.
        if ("uat" in this.#jwks) {
          this.#jwksFetched = { uat: this.#jwks.uat, at: this.#settings.clock.now() };
        }
      }
    }
  }

  /** Checks the ID token's signature against the issuer's keys, noting when they were fetched again. */
  async #checkSignature(server: oauth.AuthorizationServer, response: Response): Promise<void> {
    try {
      await oauth.validateApplicationLevelSignature(server, response, {
        ...this.#http(),
        [oauth.jwksCache]: this.#jwks,
      });
    } finally {
      const uat = "uat" in this.#jwks ? this.#jwks.uat : null;
      if (uat !== null && uat !== this.#jwksFetched?.uat) {
        this.#jwksFetched = { uat, at: this.#settings.clock.now() };
      }
    }
  }

  /** Where to send the browser for `attempt`: the authorization endpoint, with a pushed request when offered. */
  async authorizationUrl(attempt: SignInAttempt): Promise<URL> {
    const server = await this.server();
    const authorizationEndpoint = server.authorization_endpoint;
    if (authorizationEndpoint === undefined) {
      throw new SignInRefused("provider_error");
    }
    const parameters = new URLSearchParams({
      client_id: this.#settings.clientId,
      response_type: "code",
      redirect_uri: this.#settings.redirectUri,
      scope: this.#settings.scopes.join(" "),
      state: attempt.state,
      nonce: attempt.nonce,
      code_challenge: await oauth.calculatePKCECodeChallenge(attempt.codeVerifier),
      code_challenge_method: "S256",
    });
    if (this.#settings.audience !== null) {
      parameters.set("audience", this.#settings.audience);
    }
    // A step-up (RFC 9470 §4): the level the API asked for, and how recent the sign-in must be.
    if (attempt.acrValues !== null) {
      parameters.set("acr_values", attempt.acrValues);
    }
    if (typeof attempt.maxAge === "number") {
      parameters.set("max_age", String(attempt.maxAge));
    }
    // A hint for the issuer's sign-in page, which fills its address field with it (OpenID Connect Core §3.1.2.1).
    if (typeof attempt.loginHint === "string") {
      parameters.set("login_hint", attempt.loginHint);
    }
    const url = new URL(authorizationEndpoint);
    const dpop = await this.#handle(attempt.dpopKey);
    if (server.pushed_authorization_request_endpoint !== undefined) {
      // RFC 9126: the parameters never reach the address bar. With DPoP, the pushed request carries a proof, which
      // binds the code to the session's key (RFC 9449 §10.1).
      const pushed = await this.#call(() =>
        withNonce(dpop, async () => {
          const response = await oauth.pushedAuthorizationRequest(
            server,
            this.#client(),
            await this.#authentication(),
            parameters,
            this.#withProof(dpop),
          );

          return oauth.processPushedAuthorizationResponse(server, this.#client(), response);
        }),
      );
      url.searchParams.set("client_id", this.#settings.clientId);
      url.searchParams.set("request_uri", pushed.request_uri);
    } else {
      // Without a pushed request, the code is bound to the key by its thumbprint (RFC 9449 §10).
      if (dpop !== undefined) {
        parameters.set("dpop_jkt", await dpop.calculateThumbprint());
      }
      for (const [name, value] of parameters) {
        url.searchParams.set(name, value);
      }
    }

    return url;
  }

  /**
   * The callback checked against `attempt` and its code redeemed: `state`, RFC 9207's `iss` when the issuer
   * advertises it, the ID token (OpenID Connect Core §3.1.3.7: its signature by the issuer's keys, `iss`, `aud`,
   * `azp`, `exp`, `iat`, `nonce`), then userinfo, whose `sub` must be the ID token's (§5.3.2).
   */
  async redeem(callback: URL, attempt: SignInAttempt): Promise<Redeemed> {
    const server = await this.server();
    const client = this.#client();
    const parameters = this.#check(() => oauth.validateAuthResponse(server, client, callback, attempt.state));
    const dpop = await this.#handle(attempt.dpopKey);

    return this.#call(async () => {
      const { response, tokens } = await withNonce(dpop, async () => {
        const answer = await oauth.authorizationCodeGrantRequest(
          server,
          client,
          await this.#authentication(),
          parameters,
          this.#settings.redirectUri,
          attempt.codeVerifier,
          this.#withProof(dpop),
        );
        const processed = await oauth.processAuthorizationCodeResponse(server, client, answer, {
          expectedNonce: attempt.nonce,
          requireIdToken: true,
          // With max_age asked for, the ID token's auth_time must be that recent (OpenID Connect Core §3.1.3.7).
          ...(typeof attempt.maxAge === "number" ? { maxAge: attempt.maxAge } : {}),
        });

        return { response: answer, tokens: processed };
      });
      await this.#validateSignature(server, response);
      const claims = oauth.getValidatedIdTokenClaims(tokens);
      if (claims === undefined || tokens.id_token === undefined) {
        throw new SignInRefused("provider_error");
      }
      const userinfo = await withNonce(dpop, async () =>
        oauth.processUserInfoResponse(
          server,
          client,
          claims.sub,
          await oauth.userInfoRequest(server, client, tokens.access_token, this.#withProof(dpop)),
        ),
      );

      return {
        accessToken: tokens.access_token,
        expiresIn: typeof tokens.expires_in === "number" ? tokens.expires_in : null,
        refreshToken: tokens.refresh_token ?? null,
        idToken: tokens.id_token,
        scope: typeof tokens.scope === "string" ? tokens.scope : null,
        claims: { ...claims },
        person: {
          sub: userinfo.sub,
          name: typeof userinfo.name === "string" ? userinfo.name : null,
          email: typeof userinfo.email === "string" ? userinfo.email : null,
          email_verified: typeof userinfo.email_verified === "boolean" ? userinfo.email_verified : null,
          picture: typeof userinfo.picture === "string" ? userinfo.picture : null,
        },
      };
    });
  }

  /**
   * Gives a refresh token back (RFC 7009), best effort: whatever the issuer answers, or if it does not answer
   * within five seconds, the sign-out goes on. Nothing is logged, and the token never leaves this call.
   */
  async revoke(refreshToken: string): Promise<void> {
    try {
      const server = await this.server();
      if (server.revocation_endpoint === undefined) {
        return;
      }
      const response = await oauth.revocationRequest(
        server,
        this.#client(),
        await this.#authentication(),
        refreshToken,
        {
          ...this.#http(),
          additionalParameters: { token_type_hint: "refresh_token" },
          signal: AbortSignal.timeout(REVOCATION_TIMEOUT_MS),
        },
      );
      await oauth.processRevocationResponse(response);
    } catch {
      // Best effort: the session is already gone here, and the token dies with its family's lifetime.
    }
  }

  /**
   * Where to send the browser to end its session at the issuer too (OpenID Connect RP-Initiated Logout 1.0 §2),
   * or `null` when the issuer names no end-session endpoint or cannot be read.
   */
  async endSessionUrl(idToken: string, postLogoutRedirectUri: string, state: string): Promise<URL | null> {
    let server: oauth.AuthorizationServer;
    try {
      server = await this.server();
    } catch {
      return null;
    }
    if (server.end_session_endpoint === undefined) {
      return null;
    }
    const url = new URL(server.end_session_endpoint);
    url.searchParams.set("id_token_hint", idToken);
    url.searchParams.set("client_id", this.#settings.clientId);
    url.searchParams.set("post_logout_redirect_uri", postLogoutRedirectUri);
    url.searchParams.set("state", state);

    return url;
  }

  /**
   * New tokens for `session`, by its refresh token (RFC 6749 §6), or `null` when the issuer refuses it
   * (`invalid_grant`: spent, revoked, or expired), and the session must end.
   *
   * A new ID token is checked as at sign-in but for `nonce` (OpenID Connect Core §3.1.3.7: the issuer's keys, the
   * key's algorithm, `iss`, `aud`, `azp`, `exp`, `iat`), then against the one it replaces (§12.2: the same `iss`,
   * `sub`, `aud` and `azp`, and the same `auth_time` when the old one had one). One that fails is a
   * {@link SignInRefused} returned, not thrown, whose `code` names the check: the refresh token was spent, so the
   * session must end, and the new one is given back first, best effort (clavia's `docs/design/sdks.md` §5.2).
   *
   * Any other failure is a {@link SignInRefused} thrown, and the refresh token was not spent.
   */
  async refresh(session: Session): Promise<Refreshed | SignInRefused | null> {
    const refreshToken = session.tokens.refreshToken;
    if (refreshToken === null) {
      return null;
    }
    const server = await this.server();
    const client = this.#client();
    const dpop = await this.#handle(session.tokens.dpopKey);
    let answered: { readonly tokens: oauth.TokenEndpointResponse; readonly idToken: Response | null };
    try {
      answered = await this.#call(() =>
        withNonce(dpop, async () => {
          const answer = await oauth.refreshTokenGrantRequest(
            server,
            client,
            await this.#authentication(),
            refreshToken,
            this.#withProof(dpop),
          );
          // The ID token is checked apart from the rest of the answer: only its failure ends the session.
          const { rest, idToken } = await splitIdToken(answer);

          return { tokens: await oauth.processRefreshTokenResponse(server, client, rest), idToken };
        }),
      );
    } catch (error) {
      if (error instanceof SignInRefused && error.code === "invalid_grant") {
        return null;
      }
      throw error;
    }
    const { tokens, idToken } = answered;
    const refreshed: Refreshed = {
      accessToken: tokens.access_token,
      expiresIn: typeof tokens.expires_in === "number" ? tokens.expires_in : null,
      refreshToken: tokens.refresh_token ?? null,
      idToken: null,
      scope: typeof tokens.scope === "string" ? tokens.scope : null,
    };
    if (idToken === null) {
      return refreshed;
    }
    const refused = await this.#checkRefreshedIdToken(server, client, idToken, session.tokens.idToken);
    if (typeof refused !== "string") {
      // Whichever refresh token is still alive: the new one, or the old one when the issuer does not rotate.
      await this.revoke(refreshed.refreshToken ?? refreshToken);

      return refused;
    }

    return { ...refreshed, idToken: refused };
  }

  /**
   * The ID token a refresh returned (`response`, its answer reduced to it), checked as {@link Provider.refresh}
   * says: the compact token, or the refusal naming the check that failed.
   */
  async #checkRefreshedIdToken(
    server: oauth.AuthorizationServer,
    client: oauth.Client,
    response: Response,
    previous: string,
  ): Promise<string | SignInRefused> {
    let tokens: oauth.TokenEndpointResponse;
    try {
      tokens = await oauth.processRefreshTokenResponse(server, client, response);
    } catch (cause) {
      const checked = cause instanceof oauth.OperationProcessingError ? checkOf(cause) : null;

      return idTokenRefused(checked === null ? "id_token" : `id_token_${checked}`);
    }
    try {
      await this.#validateSignature(server, response);
    } catch {
      return idTokenRefused("id_token_signature");
    }
    const claims = oauth.getValidatedIdTokenClaims(tokens);
    const compact = tokens.id_token;
    if (claims === undefined || compact === undefined) {
      return idTokenRefused("id_token");
    }
    // The one it replaces was checked at sign-in, or at the refresh that brought it.
    const old = decodeJwt(previous);
    for (const name of ["iss", "sub", "aud", "azp"] as const) {
      if (!sameClaim(old[name], claims[name])) {
        return idTokenRefused(`id_token_${name}`);
      }
    }
    if (old.auth_time !== undefined && old.auth_time !== claims.auth_time) {
      return idTokenRefused("id_token_auth_time");
    }

    return compact;
  }

  /**
   * `request` sent to an API with `accessToken`: as `DPoP` with a fresh proof naming the token (`ath`) when the
   * session has a key, retried once with the API's nonce when it asks for one (RFC 9449 §9); as `Bearer` otherwise.
   * The API's answer comes back as it is, a refusal included. No redirect is followed, so the token never travels
   * to another address.
   */
  async callApi(accessToken: string, dpopKey: JsonWebKey | null, request: Request): Promise<Response> {
    const dpop = await this.#handle(dpopKey);
    if (dpop === undefined) {
      const headers = new Headers(request.headers);
      headers.set("Authorization", `Bearer ${accessToken}`);

      return this.#settings.fetch(new Request(request, { headers, redirect: "manual" }));
    }
    // Read once: a retry sends it again.
    const body = request.body === null ? undefined : await request.arrayBuffer();
    try {
      return await withNonce(dpop, () =>
        oauth.protectedResourceRequest(
          accessToken,
          request.method,
          new URL(request.url),
          new Headers(request.headers),
          body,
          {
            ...this.#withProof(dpop),
            // The body is what was read above, as fetch takes it.
            [oauth.customFetch]: (url, options) => this.#settings.fetch(url, options as RequestInit),
            signal: request.signal,
          },
        ),
      );
    } catch (error) {
      // oauth4webapi throws on any challenge; past the nonce retry, the API's refusal is the application's to read.
      if (error instanceof oauth.WWWAuthenticateChallengeError) {
        return error.response;
      }
      throw error;
    }
  }

  /** The DPoP handle of a session key, or `undefined` for a session without DPoP. */
  async #handle(jwk: JsonWebKey | null): Promise<oauth.DPoPHandle | undefined> {
    return jwk === null ? undefined : this.#dpop.handle(jwk, this.#client());
  }

  /** The HTTP options, with proofs made by `dpop` when there is one. */
  #withProof(dpop: oauth.DPoPHandle | undefined) {
    return { ...this.#http(), ...(dpop === undefined ? {} : { DPoP: dpop }) };
  }

  async #discover(): Promise<oauth.AuthorizationServer> {
    const { issuer, clock } = this.#settings;
    const { metadata, maxAge } = await this.#call(async () => {
      const response = await oauth.discoveryRequest(issuer, { algorithm: "oidc", ...this.#http() });
      const maxAge = /(?:^|,)\s*max-age=(\d+)/i.exec(response.headers.get("Cache-Control") ?? "")?.[1];

      // The document must name this issuer, exactly (Discovery §4.3).
      return { metadata: await oauth.processDiscoveryResponse(issuer, response), maxAge };
    });
    // Every endpoint over https, as the issuer is; plain http only from a loopback issuer, in development.
    for (const [name, value] of Object.entries(metadata)) {
      if ((name.endsWith("_endpoint") || name === "jwks_uri") && typeof value === "string") {
        const url = URL.canParse(value) ? new URL(value) : null;
        if (url === null || (url.protocol !== "https:" && !(url.protocol === "http:" && issuer.protocol === "http:"))) {
          throw new SignInRefused("provider_error");
        }
      }
    }
    // The issuer must sign with the algorithm the client is registered with: a configuration it cannot meet is
    // refused at the first sign-in, not discovered as tokens refused one by one.
    const advertised = metadata.id_token_signing_alg_values_supported;
    if (Array.isArray(advertised) && !advertised.includes(this.#settings.idTokenSigningAlgorithm)) {
      throw new SignInRefused("provider_error", { code: "id_token_signing_alg_not_supported" });
    }
    const keep = maxAge === undefined ? DEFAULT_DISCOVERY_MS : Math.min(Number(maxAge) * 1000, MOST_DISCOVERY_MS);
    this.#server = { metadata, until: clock.now() + keep };

    return metadata;
  }

  #client(): oauth.Client {
    // oauth4webapi reads the system clock: the skew makes it read this one, so `exp` and `iat` follow it.
    const skew = Math.floor(this.#settings.clock.now() / 1000) - Math.floor(Date.now() / 1000);

    // The algorithm the client is registered with (Registration §2): ID tokens are held to it, never to whatever
    // discovery advertises (OIDC Core §3.1.3.7 step 7).
    return {
      client_id: this.#settings.clientId,
      id_token_signed_response_alg: this.#settings.idTokenSigningAlgorithm,
      [oauth.clockSkew]: skew,
    };
  }

  /**
   * How the client proves itself at each call: its secret, or an assertion signed by its key (`private_key_jwt`,
   * OpenID Connect Core §9: `iss` and `sub` the client, `aud` the issuer, a fresh `jti`, a minute to live), made anew
   * for every request, a retry with a DPoP nonce included.
   */
  async #authentication(): Promise<oauth.ClientAuth> {
    const credential = this.#settings.credential;
    switch (credential.method) {
      case "client_secret_post":
        return oauth.ClientSecretPost(credential.secret);
      case "client_secret_basic":
        return oauth.ClientSecretBasic(credential.secret);
      case "private_key_jwt":
        this.#clientKey ??= signingKey(credential.key).catch((cause: unknown) => {
          this.#clientKey = null;
          throw cause;
        });

        return oauth.PrivateKeyJwt(await this.#clientKey);
    }
  }

  #http() {
    return {
      [oauth.customFetch]: this.#settings.fetch,
      // Plain http only to a loopback issuer, which createClavia has already checked: development.
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- deprecated to stand out, as it does here
      ...(this.#settings.issuer.protocol === "http:" ? { [oauth.allowInsecureRequests]: true } : {}),
    };
  }

  #check<T>(work: () => T): T {
    try {
      return work();
    } catch (cause) {
      throw refusal(cause);
    }
  }

  async #call<T>(work: () => Promise<T>): Promise<T> {
    try {
      return await work();
    } catch (cause) {
      throw refusal(cause);
    }
  }
}

/**
 * A token endpoint's answer split in two (OpenID Connect Core §12.2): `rest`, the answer without its ID token, and
 * `idToken`, the same answer reduced to the ID token and the two members oauth4webapi reads any token answer by
 * (`access_token`, `token_type`), or `null` when it carries none. An answer that is not a JSON object is
 * left whole, for oauth4webapi to refuse.
 */
async function splitIdToken(answer: Response): Promise<{ readonly rest: Response; readonly idToken: Response | null }> {
  if (answer.status !== 200) {
    return { rest: answer, idToken: null };
  }
  let body: unknown;
  try {
    body = await answer.clone().json();
  } catch {
    return { rest: answer, idToken: null };
  }
  if (typeof body !== "object" || body === null || Array.isArray(body) || !("id_token" in body)) {
    return { rest: answer, idToken: null };
  }
  const { id_token: idToken, ...rest } = body as Record<string, unknown>;
  // The headers kept (DPoP-Nonce among them), but those of the body it no longer is.
  const headers = new Headers(answer.headers);
  headers.delete("Content-Length");
  headers.delete("Content-Encoding");
  const copy = (json: unknown) => new Response(JSON.stringify(json), { status: answer.status, headers });

  return {
    rest: copy(rest),
    idToken: copy({ access_token: rest.access_token, token_type: rest.token_type, id_token: idToken }),
  };
}

/** The check an ID token failed, as oauth4webapi says it: the claim, `alg` for the header, or `null`. */
function checkOf(error: oauth.OperationProcessingError): string | null {
  const cause: unknown = error.cause;
  if (typeof cause === "object" && cause !== null) {
    if ("claim" in cause && typeof cause.claim === "string") {
      return cause.claim;
    }
    if ("header" in cause) {
      return "alg";
    }
  }
  // A claim missing, or of the wrong type: `JWT "exp" (expiration time) claim missing`.
  return /JWT "([a-z_]+)"/.exec(error.message)?.[1] ?? null;
}

/** Whether two ID tokens' values of a claim are the same; an audience the same set, a string or an array. */
function sameClaim(old: unknown, now: unknown): boolean {
  if (Array.isArray(old) || Array.isArray(now)) {
    const set = (value: unknown) => new Set<unknown>(Array.isArray(value) ? value : [value]);
    const [a, b] = [set(old), set(now)];

    return a.size === b.size && [...a].every((value) => b.has(value));
  }

  return old === now;
}

/**
 * The refusal of a refreshed ID token, named by its check and with no `cause`: oauth4webapi's errors carry the
 * answer's body or the token's claims, the access token among them, and this one goes to the application's logs.
 */
function idTokenRefused(check: string): SignInRefused {
  return new SignInRefused("provider_error", { code: check });
}

/** What went wrong, as a refusal: the issuer's `error` code kept, its description never. */
function refusal(cause: unknown): SignInRefused {
  if (cause instanceof SignInRefused) {
    return cause;
  }
  if (cause instanceof oauth.AuthorizationResponseError) {
    return new SignInRefused(cause.error === "access_denied" ? "access_denied" : "provider_error", {
      code: cause.error,
      cause,
    });
  }
  if (cause instanceof oauth.ResponseBodyError) {
    return new SignInRefused("provider_error", { code: cause.error, cause });
  }
  if (
    cause instanceof oauth.OperationProcessingError ||
    cause instanceof oauth.WWWAuthenticateChallengeError ||
    cause instanceof oauth.UnsupportedOperationError
  ) {
    return new SignInRefused("provider_error", { cause });
  }
  // fetch rejects with a TypeError when nothing answers; oauth4webapi with one for an argument it refuses.
  return new SignInRefused(isNetworkFailure(cause) ? "unreachable" : "provider_error", { cause });
}

function isNetworkFailure(cause: unknown): boolean {
  return (
    (cause instanceof TypeError &&
      !("code" in cause && typeof cause.code === "string" && cause.code.startsWith("ERR_"))) ||
    (cause instanceof DOMException && (cause.name === "AbortError" || cause.name === "TimeoutError"))
  );
}
