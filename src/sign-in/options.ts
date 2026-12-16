import { type Clock, systemClock } from "../clock.js";
import { fromBase64Url } from "../encoding.js";
import type { AttemptStore, ReplayCache, SessionStore } from "../session/ports.js";
import type { JsonValue, Person } from "../session/values.js";
import { isLoopback, secureUrl } from "../urls.js";
import { type ClientKey, clientKey } from "./client-key.js";
import type { SignInRefused } from "./refused.js";
import { isLocalPath } from "./return-to.js";

const MINUTE = 60;
const DAY = 24 * 60 * MINUTE;

/**
 * Everything `createClavia` is configured with (clavia's `docs/design/sdks.md` §3). The core reads no
 * environment: an adapter, or the application, passes each option, with the `CLAVIA_*` defaults of §2 read
 * there. Every lifetime is in seconds.
 */
export interface ClaviaOptions {
  /** The issuer, the single source of every endpoint: `https://auth.example.com`. */
  readonly issuer: string | URL;
  readonly clientId: string;
  /** The client's secret, for a client that proves itself with one; leave it out with `clientKey`. */
  readonly clientSecret?: string;
  /**
   * The client's private key, for a client registered with `private_key_jwt` (OpenID Connect Core §9, RFC 7523
   * §2.2): it proves itself with a short assertion signed by this key at every call to the issuer, and holds no
   * secret. A private JWK: EC P-256 (ES256), OKP Ed25519 or RSA of 2048 bits or more (RS256), with the `kid` its
   * public half is published under. Publish the public half at the URL the client is registered with (`jwks_uri`):
   * {@link clientPublicKeys} makes the set. One key may open the clients of several issuers
   * ({@link createClaviaPerIssuer}): each assertion names the issuer it is for (`aud`), so it counts there alone.
   *
   * @example
   * ```ts
   * createClavia({ …, clientId: "clavia-dashboard", clientKey: JSON.parse(process.env.CLAVIA_CLIENT_KEY!) });
   * ```
   */
  readonly clientKey?: JsonWebKey;
  /**
   * As the client is registered: `client_secret_basic` (the default with a secret), `client_secret_post`, or
   * `private_key_jwt` (the default with a key, and the only method a key goes with).
   */
  readonly clientAuthentication?: ClientAuthentication;
  /** The application's public origin: `https://reports.example.com`. https, but `http://localhost` in development. */
  readonly appUrl: string | URL;
  /**
   * The keys sessions are sealed with: 32 bytes, base64url. A list rotates them: the first seals, every one
   * opens.
   */
  readonly sessionKey: string | readonly string[];
  /** What to ask for; `openid profile email` by default, and `openid` always. */
  readonly scopes?: readonly string[];
  /** The one API the session's access token is for (its identifier), if any. */
  readonly audience?: string;
  readonly session?: {
    /** How long a session lasts at most: 7 days by default, 5 minutes to 90 days. */
    readonly absoluteLifetime?: number;
    /** How long it lasts unused: 1 day by default, 1 minute to `absoluteLifetime`. */
    readonly idleLifetime?: number;
  };
  readonly routes?: {
    /**
     * Where the routes are served: `/auth` by default (`/auth/sign-in`, `/auth/callback`, `/auth/sign-out`,
     * `/auth/backchannel-logout`).
     * A local path.
     */
    readonly base?: string;
  };
  /**
   * Where the browser lands once signed out: `/` by default, a local path. The issuer sends it back to
   * `appUrl` + this path, which must be registered as one of the client's post-logout redirect URIs.
   */
  readonly signedOutPath?: string;
  /** Where sessions are kept (`memorySessionStore` in development, a Redis store in production). */
  readonly sessions: SessionStore;
  /** Where sign-in attempts are kept, for ten minutes each. */
  readonly attempts: AttemptStore;
  /**
   * Where back-channel logout tokens are remembered, so each is accepted once (`memoryReplayCache` in
   * development, `redisReplayCache` in production): `POST {base}/backchannel-logout` is always served.
   */
  readonly replayCache: ReplayCache;
  /**
   * Called once a person has signed in, before the session is made: returns the session's `data`, or `false`
   * to refuse the sign-in (`access_denied`). Returning nothing keeps `data` at `null`.
   */
  readonly onSignedIn?: (
    person: Person,
    claims: Readonly<Record<string, unknown>>,
    // A hook that returns nothing keeps `data` at `null`.
    // eslint-disable-next-line @typescript-eslint/no-invalid-void-type
  ) => SignInDecision | void | Promise<SignInDecision | void>;
  /**
   * The page a refused sign-in answers with. By default, "Sign-in failed." and the refusal's status, nothing
   * more: the issuer's words never reach a page.
   */
  readonly signInFailed?: (error: SignInRefused, request: Request) => Response | Promise<Response>;
  /**
   * Called when a refresh came back with an ID token that did not check out (OpenID Connect Core §12.2: another
   * `iss`, `sub`, `aud`, `azp` or `auth_time` than the sign-in's, a bad signature, an expired token…): the session
   * has ended, its new refresh token was given back, and `accessToken()` returns `null`. `error` is a
   * `provider_error` whose `code` names the check that failed (`id_token_sub`, `id_token_signature`…), for the logs;
   * it carries no token. What it throws is ignored.
   *
   * @example
   * ```ts
   * createClavia({ …, onRefreshRefused: (error) => logger.warn({ reason: error.reason, code: error.code }) });
   * ```
   */
  readonly onRefreshRefused?: (error: SignInRefused) => void | Promise<void>;
  /**
   * DPoP (RFC 9449): `false` by default. With `true`, every session gets an ES256 key of its own, made at sign-in
   * and sealed with the session, and every token request, userinfo and `clavia.fetch()` carries a proof made with
   * it, so the access token is bound to that key: a copy of it is useless without the key. Turn it on for a client
   * registered with `dpop_bound_access_tokens`, which the issuer refuses without proofs (`invalid_dpop_proof`).
   */
  readonly dpop?: boolean;
  /**
   * The algorithm the issuer signs this client's ID tokens with, as the client is registered: OpenID Connect
   * Registration's `id_token_signed_response_alg`, `"RS256"` by default, as that specification's own default and
   * Clavia's. ID tokens are held to it (OIDC Core §3.1.3.7 step 7), and so are back-channel logout tokens, signed
   * as ID tokens are (Back-Channel Logout 1.0 §2.4); a token signed with another algorithm, even by the issuer's own
   * key, is refused. A key-pair algorithm only (`RS256`, `PS256`, `ES256`, `EdDSA`…): never `none`, never `HS*`, a
   * secret shared with the client. The issuer's discovery must advertise it in `id_token_signing_alg_values_supported`.
   *
   * @example
   * ```ts
   * createClavia({ …, idTokenSigningAlgorithm: "ES256" }); // an issuer registered to sign this client's tokens with ES256
   * ```
   */
  readonly idTokenSigningAlgorithm?: string;
  /** The Fetch API to call the issuer with, and `clavia.fetch()` the APIs; the global `fetch` by default. */
  readonly fetch?: typeof fetch;
  /** The time; the system clock by default. */
  readonly clock?: Clock;
}

/** How the client proves itself to the issuer, as it is registered (`token_endpoint_auth_method`). */
export type ClientAuthentication = "client_secret_basic" | "client_secret_post" | "private_key_jwt";

/** What `onSignedIn` decides: the session's `data`, nothing (`data` stays `null`), or `false` to refuse. */
export type SignInDecision = { readonly data: JsonValue } | false | undefined;

/** The options, checked and completed. */
export interface Settings {
  readonly issuer: URL;
  readonly clientId: string;
  /** The client's credential: its secret, or its key. */
  readonly credential:
    | { readonly method: "client_secret_basic" | "client_secret_post"; readonly secret: string }
    | { readonly method: "private_key_jwt"; readonly key: ClientKey };
  readonly appUrl: URL;
  /** Whether the cookies are `Secure` with the `__Host-` prefix: always, but over `http://localhost`. */
  readonly secureCookies: boolean;
  readonly sessionKeys: readonly string[];
  readonly scopes: readonly string[];
  readonly audience: string | null;
  readonly absoluteLifetime: number;
  readonly idleLifetime: number;
  readonly base: string;
  readonly redirectUri: string;
  /** Where the browser lands once signed out, absolute: `appUrl` + `signedOutPath`. */
  readonly signedOutUrl: URL;
  readonly sessions: SessionStore;
  readonly attempts: AttemptStore;
  readonly replayCache: ReplayCache;
  readonly onSignedIn: ClaviaOptions["onSignedIn"];
  readonly signInFailed: ClaviaOptions["signInFailed"];
  readonly onRefreshRefused: ClaviaOptions["onRefreshRefused"];
  readonly dpop: boolean;
  readonly idTokenSigningAlgorithm: string;
  readonly fetch: typeof fetch;
  readonly clock: Clock;
  /**
   * What the session index's `sid` and `sub` are kept under: the value itself for one issuer, or the issuer and the
   * value when one application signs in to several issuers with the same stores ({@link createClaviaPerIssuer}), so
   * a back-channel logout from one issuer never names a session of another's.
   */
  readonly indexed: (value: string) => string;
}

/** The algorithms an ID token or a logout token may be signed with: key pairs only, never `none` or `HS*`. */
export const TOKEN_SIGNING_ALGORITHMS: readonly string[] = [
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
  "ES256",
  "ES384",
  "ES512",
  "EdDSA",
  "Ed25519",
];

/**
 * Checks every option at start: a mistake is a `TypeError` or a `RangeError` now, not a failed sign-in later.
 * `perIssuer` keys the session index by the issuer too (see {@link Settings.indexed}).
 */
export function settings(options: ClaviaOptions, perIssuer = false): Settings {
  const issuer = secureUrl(options.issuer, "issuer");
  const appUrl = secureUrl(options.appUrl, "appUrl");
  if (appUrl.pathname !== "/" || appUrl.search !== "") {
    throw new TypeError(`appUrl is the application's origin, with no path or query: ${appUrl.href} is not.`);
  }
  if (typeof options.clientId !== "string" || options.clientId === "") {
    throw new TypeError("clientId is required.");
  }
  const credential = credentialOf(options);
  if (options.audience !== undefined && (typeof options.audience !== "string" || options.audience === "")) {
    throw new TypeError("audience, when given, is the API's identifier.");
  }
  const sessionKeys = typeof options.sessionKey === "string" ? [options.sessionKey] : [...options.sessionKey];
  if (sessionKeys.length === 0) {
    throw new TypeError("sessionKey is required: 32 bytes, base64url.");
  }
  sessionKeys.forEach((key, position) => {
    if (typeof key !== "string" || fromBase64Url(key)?.length !== 32) {
      throw new TypeError(`sessionKey ${String(position + 1)} is not 32 bytes of base64url.`);
    }
  });
  if (typeof options.sessions !== "object" || typeof options.attempts !== "object") {
    throw new TypeError("sessions and attempts are required: the stores sessions and sign-in attempts are kept in.");
  }
  // Checked at run time too: an application in JavaScript passes what it likes.
  const replayCache: unknown = options.replayCache;
  if (
    typeof replayCache !== "object" ||
    replayCache === null ||
    typeof (replayCache as ReplayCache).claim !== "function"
  ) {
    throw new TypeError(
      "replayCache is required: where back-channel logout tokens are remembered (redisReplayCache, or memoryReplayCache in development).",
    );
  }

  const absoluteLifetime = within(
    options.session?.absoluteLifetime ?? 7 * DAY,
    5 * MINUTE,
    90 * DAY,
    "session.absoluteLifetime",
  );
  const idleLifetime = within(options.session?.idleLifetime ?? DAY, MINUTE, absoluteLifetime, "session.idleLifetime");

  const base = (options.routes?.base ?? "/auth").replace(/\/+$/, "");
  if (base === "" || !isLocalPath(base) || base.includes("?") || base.includes("#")) {
    throw new TypeError(`routes.base is a local path, such as /auth: ${options.routes?.base ?? ""} is not.`);
  }

  const signedOutPath = options.signedOutPath ?? "/";
  if (typeof signedOutPath !== "string" || !isLocalPath(signedOutPath)) {
    throw new TypeError(`signedOutPath is a local path, such as /: ${String(options.signedOutPath)} is not.`);
  }

  const scopes = [...new Set(["openid", ...(options.scopes ?? ["openid", "profile", "email"])])];
  if (scopes.some((scope) => !/^[\x21\x23-\x5b\x5d-\x7e]+$/.test(scope))) {
    throw new TypeError("scopes are OAuth 2.0 scope tokens (RFC 6749 §3.3), with no space or quote.");
  }

  return {
    issuer,
    clientId: options.clientId,
    credential,
    appUrl,
    secureCookies: appUrl.protocol === "https:" || !isLoopback(appUrl),
    sessionKeys,
    scopes,
    audience: options.audience ?? null,
    absoluteLifetime,
    idleLifetime,
    base,
    redirectUri: new URL(`${base}/callback`, appUrl).href,
    signedOutUrl: new URL(signedOutPath, appUrl),
    sessions: options.sessions,
    attempts: options.attempts,
    replayCache: options.replayCache,
    onSignedIn: options.onSignedIn,
    signInFailed: options.signInFailed,
    onRefreshRefused: options.onRefreshRefused,
    dpop: dpop(options.dpop),
    idTokenSigningAlgorithm: idTokenSigningAlgorithm(options.idTokenSigningAlgorithm),
    fetch: options.fetch ?? globalThis.fetch.bind(globalThis),
    clock: options.clock ?? systemClock,
    indexed: perIssuer ? (value) => `${issuer.href} ${value}` : (value) => value,
  };
}

/** The client's credential: a secret with a secret method, a key with `private_key_jwt`, never both. */
function credentialOf(options: ClaviaOptions): Settings["credential"] {
  const { clientSecret, clientKey: key, clientAuthentication } = options;
  if (key !== undefined && clientSecret !== undefined) {
    throw new TypeError("clientSecret or clientKey: a client proves itself with one credential, not both.");
  }
  // Typed as a string: a caller in plain JavaScript may pass anything.
  const method: string = clientAuthentication ?? (key === undefined ? "client_secret_basic" : "private_key_jwt");
  if (method === "private_key_jwt") {
    if (key === undefined) {
      throw new TypeError("clientKey is required with private_key_jwt: the private JWK the client signs with.");
    }

    return { method, key: clientKey(key) };
  }
  if (method !== "client_secret_basic" && method !== "client_secret_post") {
    throw new TypeError("clientAuthentication is client_secret_basic, client_secret_post or private_key_jwt.");
  }
  if (typeof clientSecret !== "string" || clientSecret === "") {
    throw new TypeError(
      key === undefined
        ? "clientSecret is required, or clientKey for a client registered with private_key_jwt."
        : `clientKey goes with private_key_jwt, not ${method}.`,
    );
  }

  return { method, secret: clientSecret };
}

function idTokenSigningAlgorithm(value: unknown): string {
  if (value === undefined) {
    return "RS256";
  }
  if (typeof value !== "string" || !TOKEN_SIGNING_ALGORITHMS.includes(value)) {
    throw new TypeError(
      `idTokenSigningAlgorithm is one of ${TOKEN_SIGNING_ALGORITHMS.join(", ")}: never none, never HS*, a secret shared with the client.`,
    );
  }

  return value;
}

function dpop(value: unknown): boolean {
  if (value !== undefined && typeof value !== "boolean") {
    throw new TypeError("dpop is true or false.");
  }

  return value === true;
}

function within(value: number, least: number, most: number, name: string): number {
  if (!Number.isInteger(value) || value < least || value > most) {
    throw new RangeError(`${name} is ${String(value)} seconds; it is from ${String(least)} to ${String(most)}.`);
  }

  return value;
}
