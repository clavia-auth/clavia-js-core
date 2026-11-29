// Access token checks for an API that speaks the Fetch API's `Request` (clavia's docs/design/sdks.md §5.6): a JWT
// verified locally (RFC 9068), any other token by introspection (RFC 7662), the DPoP binding (RFC 9449 §7), then the
// route's scopes and sign-in level (RFC 9470), every refusal a TokenRefused that renders its challenge.

import { decodeProtectedHeader, jwtVerify } from "jose";
import * as oauth from "oauth4webapi";

import { type Clock, systemClock } from "../clock.js";
import type { ReplayCache } from "../session/ports.js";
import { refuseInBrowser, secureUrl } from "../urls.js";
import { proofHolds, sha256 } from "./dpop.js";
import { ALGORITHMS, Issuer, IssuerUnavailable } from "./issuer.js";
import { type ChallengeDetails, TokenRefused, type TokenRefusal } from "./refused.js";

/** RFC 6750 §2.1's `b64token`: what a token in an `Authorization` header is made of. */
const B64TOKEN = /^[A-Za-z0-9\-._~+/]+=*$/;
/** At most this many introspection answers are kept. */
const MOST_CACHED = 10_000;

/** How an API checks the access tokens it is sent. */
export interface VerifierOptions {
  /** The issuer, whose discovery document names its keys and its introspection endpoint. */
  readonly issuer: string | URL;
  /** The API's identifier at the issuer: a token whose `aud` does not name it is refused. */
  readonly audience: string;
  /**
   * The API's public URL, as its callers reach it (`https://reports.example.com`): what a DPoP proof's `htu` must
   * name, with the request's path, whatever the request's `Host` says; and where its metadata is (RFC 9728).
   */
  readonly url: string | URL;
  /**
   * Where DPoP proofs are remembered, so each is accepted once (RFC 9449 §11.1): `redisReplayCache(redis)` in
   * production, `memoryReplayCache(…)` in development. Required: any client registered for DPoP gets bound tokens.
   */
  readonly replayCache: ReplayCache;
  /**
   * To check tokens that are not JWTs (Clavia's are opaque unless the API takes JWTs) at the introspection
   * endpoint (RFC 7662), as a client of the issuer with a secret and a grant on this API. Without it, an opaque
   * token is refused.
   */
  readonly introspection?: IntrospectionOptions;
  /** Seconds of clock difference accepted on `exp`, `iat` and proofs: 30 by default, 0 to 120. */
  readonly leeway?: number;
  /** The Fetch API to call the issuer with; the global `fetch` by default. */
  readonly fetch?: typeof fetch;
  /** The time; the system clock by default. */
  readonly clock?: Clock;
}

/** The client introspection asks as, and how its answers are kept. */
export interface IntrospectionOptions {
  readonly clientId: string;
  readonly clientSecret: string;
  /** As the client is registered: `client_secret_basic` (the default) or `client_secret_post`. */
  readonly clientAuthentication?: "client_secret_basic" | "client_secret_post";
  /**
   * Seconds an active answer is kept: 0 by default, at most 60. Keeping it delays a revocation by as much, so it
   * is the API's explicit choice.
   */
  readonly cacheFor?: number;
  /** Introspect every token, JWTs included, so a revocation is seen at once; `false` by default. */
  readonly always?: boolean;
}

/** What a route requires of the token, beyond being good for this API. */
export interface VerifyOptions {
  /** Scopes the token must all carry; `403 insufficient_scope` names them otherwise. */
  readonly scopes?: readonly string[];
  /**
   * `acr` values one of which the sign-in must have reached (RFC 9470); `401 insufficient_user_authentication`
   * names them otherwise, and the client sends the person through a step-up. A client acting as itself
   * ({@link AccessToken.machine}) has no person to step up, and is not held to it.
   */
  readonly acr?: string | readonly string[];
  /**
   * How recent the sign-in must be, in seconds (`auth_time`, RFC 9470); refused the same way otherwise. A client
   * acting as itself is not held to it either.
   */
  readonly maxAge?: number;
}

/** A token the API accepted: who it acts for, and what it allows. */
export interface AccessToken {
  /** The person, or `null` for a client acting as itself (its `sub` is its `client_id`, RFC 9068 §2.2). */
  readonly sub: string | null;
  /** The client the token was issued to; `null` when an introspection answer does not say. */
  readonly clientId: string | null;
  /**
   * Whether the token is a client acting as itself: its `sub` is its `client_id` (RFC 9068 §2.2), both given. A
   * route's `acr` and `maxAge` concern a person's sign-in, so they don't apply to it (docs/design/sdks.md §2,
   * *Step-up and machine tokens*). A token with no `sub` is not one: its absence proves nothing (RFC 7662 §2.2).
   */
  readonly machine: boolean;
  readonly scopes: readonly string[];
  /** When the person signed in, in seconds since the epoch (`auth_time`), or `null`. */
  readonly authTime: number | null;
  /** The level of that sign-in (`acr`), or `null`. */
  readonly acr: string | null;
  /** The thumbprint of the key the token is bound to (`cnf.jkt`, RFC 9449 §6), or `null` for a bearer token. */
  readonly jkt: string | null;
  /** When the token expires, in milliseconds since the epoch, or `null`. */
  readonly expiresAt: number | null;
  /** How it was checked: verified locally (`jwt`), or by introspection (`introspection`). */
  readonly checkedBy: "jwt" | "introspection";
  /** Every claim as read, the ones above included. */
  readonly claims: Readonly<Record<string, unknown>>;
}

/** Checks the access tokens an API is sent. */
export interface Verifier {
  /**
   * The token `request` carries, checked for this API and for what the route requires; throws a
   * {@link TokenRefused} otherwise, whose `response()` is the answer to send. Credentials come from the
   * `Authorization` header only (RFC 6750 §2.1): `Bearer`, or `DPoP` with exactly one `DPoP` proof header.
   *
   * @example
   * ```ts
   * const token = await verifier.verify(request, { scopes: ["read:reports"], acr: "urn:example:mfa" });
   * ```
   */
  verify(request: Request, options?: VerifyOptions): Promise<AccessToken>;

  /**
   * The route answering the API's metadata (RFC 9728) at {@link Verifier.metadataUrl}: the resource, its issuer,
   * the header as the only way to send a token, and the DPoP algorithms accepted.
   *
   * @example
   * ```ts
   * // app/.well-known/oauth-protected-resource/route.ts
   * export const GET = verifier.metadataRoute();
   * ```
   */
  metadataRoute(): (request: Request) => Response;

  /** Where the metadata is: `/.well-known/oauth-protected-resource`, before the resource's path (RFC 9728 §3.1). */
  readonly metadataUrl: string;
}

/**
 * A verifier for an API's access tokens (clavia's `docs/design/sdks.md` §5.6), for any server that speaks `Request`:
 * Hono, Bun, Deno, a Next.js route handler.
 *
 * - A JWT is verified locally: the issuer's key by `kid`, the key's own algorithm (never the header's, never
 *   `none` or a shared secret), `typ` `at+jwt` (RFC 9068), `iss` exactly the issuer, `aud` this API, `exp` with
 *   the leeway.
 * - Any other token goes to introspection: `active`, then the same `iss` and `aud` checks. An answer is kept only
 *   with `cacheFor`.
 * - The audience is checked before any scope. Then the route's scopes (`403`), then its sign-in level (`401`,
 *   RFC 9470).
 * - A token bound to a key needs the `DPoP` scheme and a good proof (RFC 9449 §7); presented as `Bearer`, it is
 *   refused, and so is an unbound token presented as `DPoP`.
 *
 * Server-side only: it refuses to be made in a browser.
 *
 * @example
 * ```ts
 * import { createVerifier, TokenRefused } from "@clavia-auth/core/api";
 * import { redisReplayCache } from "@clavia-auth/core/redis";
 *
 * const verifier = createVerifier({
 *   issuer: "https://auth.example.com",
 *   audience: "https://reports.example.com",
 *   url: "https://reports.example.com",
 *   replayCache: redisReplayCache(redis),
 *   introspection: { clientId: "reports-api", clientSecret: process.env.REPORTS_API_SECRET! },
 * });
 *
 * export async function GET(request: Request): Promise<Response> {
 *   try {
 *     const token = await verifier.verify(request, { scopes: ["read:reports"] });
 *     return Response.json(await reportsFor(token.sub));
 *   } catch (error) {
 *     if (error instanceof TokenRefused) return error.response();
 *     throw error;
 *   }
 * }
 * ```
 */
export function createVerifier(options: VerifierOptions): Verifier {
  refuseInBrowser("createVerifier");
  const issuerUrl = secureUrl(options.issuer, "issuer");
  const url = secureUrl(options.url, "url");
  if (url.search !== "") {
    throw new TypeError("url must carry no query.");
  }
  if (typeof options.audience !== "string" || options.audience === "") {
    throw new TypeError("audience is required.");
  }
  if (typeof options.replayCache !== "object" || typeof options.replayCache.claim !== "function") {
    throw new TypeError("replayCache is required: redisReplayCache(redis), or memoryReplayCache(…) in development.");
  }
  const leeway = options.leeway ?? 30;
  if (!Number.isInteger(leeway) || leeway < 0 || leeway > 120) {
    throw new RangeError("leeway is a whole number of seconds, from 0 to 120.");
  }
  const introspection = options.introspection;
  if (introspection !== undefined) {
    if (introspection.clientId === "" || introspection.clientSecret === "") {
      throw new TypeError("introspection takes a clientId and a clientSecret.");
    }
    const cacheFor = introspection.cacheFor ?? 0;
    if (!Number.isInteger(cacheFor) || cacheFor < 0 || cacheFor > 60) {
      throw new RangeError("introspection.cacheFor is a whole number of seconds, from 0 to 60.");
    }
  }

  const clock = options.clock ?? systemClock;
  const issuer = new Issuer({ issuer: issuerUrl, fetch: options.fetch ?? globalThis.fetch.bind(globalThis), clock });
  const audience = options.audience;
  const resource = resourceIdentifier(audience, url);
  const metadataUrl = wellKnown(resource);
  const cache = new Map<string, { readonly token: AccessToken; readonly until: number }>();

  const refuse = (
    reason: TokenRefusal,
    scheme: ChallengeDetails["scheme"],
    extra: Partial<ChallengeDetails> = {},
    cause?: unknown,
  ) => new TokenRefused(reason, { scheme, resourceMetadata: metadataUrl, algs: ALGORITHMS, ...extra }, { cause });

  /** A JWT checked locally; `null` when it is not one this API accepts. */
  const verifyJwt = async (token: string): Promise<AccessToken | null> => {
    let header: ReturnType<typeof decodeProtectedHeader>;
    try {
      header = decodeProtectedHeader(token);
    } catch {
      return null;
    }
    if (typeof header.kid !== "string" || typeof header.alg !== "string") {
      return null;
    }
    const server = await issuer.server();
    const key = await issuer.key(header.kid, header.alg);
    if (key === null) {
      return null;
    }
    try {
      const { payload } = await jwtVerify(token, key, {
        algorithms: [header.alg],
        typ: "at+jwt",
        issuer: server.issuer,
        audience,
        clockTolerance: leeway,
        currentDate: new Date(clock.now()),
        requiredClaims: ["exp", "sub", "client_id"],
      });

      return accessToken(payload, "jwt");
    } catch {
      return null;
    }
  };

  /** A token checked at the introspection endpoint; `null` when it is inactive or not for this API. */
  const introspect = async (token: string, settings: IntrospectionOptions): Promise<AccessToken | null> => {
    const key = await sha256(token);
    const now = clock.now();
    const kept = cache.get(key);
    if (kept !== undefined && now < kept.until) {
      return kept.token;
    }
    cache.delete(key);
    const server = await issuer.server();
    let answer: oauth.IntrospectionResponse;
    try {
      const client: oauth.Client = { client_id: settings.clientId };
      const authentication =
        settings.clientAuthentication === "client_secret_post"
          ? oauth.ClientSecretPost(settings.clientSecret)
          : oauth.ClientSecretBasic(settings.clientSecret);
      const response = await oauth.introspectionRequest(server, client, authentication, token, issuer.httpOptions());
      answer = await oauth.processIntrospectionResponse(server, client, response);
    } catch (cause) {
      throw new IssuerUnavailable("The introspection endpoint could not check the token.", { cause });
    }
    const audiences = typeof answer.aud === "string" ? [answer.aud] : Array.isArray(answer.aud) ? answer.aud : [];
    if (
      !answer.active ||
      (answer.iss !== undefined && answer.iss !== server.issuer) ||
      !audiences.includes(audience) ||
      (typeof answer.exp === "number" && answer.exp + leeway < now / 1000)
    ) {
      return null;
    }
    const checked = accessToken(answer, "introspection");
    const cacheFor = settings.cacheFor ?? 0;
    if (cacheFor > 0) {
      const expires = checked.expiresAt ?? Number.POSITIVE_INFINITY;
      if (cache.size >= MOST_CACHED) {
        const oldest = cache.keys().next().value;
        if (oldest !== undefined) {
          cache.delete(oldest);
        }
      }
      cache.set(key, { token: checked, until: Math.min(now + cacheFor * 1000, expires) });
    }

    return checked;
  };

  return {
    metadataUrl,
    async verify(request, verifyOptions = {}) {
      const authorization = request.headers.get("Authorization");
      const space = authorization?.indexOf(" ") ?? -1;
      const scheme = authorization === null || space < 0 ? "" : authorization.slice(0, space).toLowerCase();
      if (scheme !== "bearer" && scheme !== "dpop") {
        // No credentials the API reads: no header, another scheme, or a token in the query or the body, never read.
        throw refuse("missing", "both");
      }
      const challengeScheme = scheme === "dpop" ? "DPoP" : "Bearer";
      const token = (authorization ?? "").slice(space + 1).trim();
      if (!B64TOKEN.test(token)) {
        throw refuse("invalid_request", challengeScheme);
      }

      let checked: AccessToken | null;
      try {
        const looksLikeJwt = token.split(".").length === 3;
        if (introspection !== undefined && (introspection.always === true || !looksLikeJwt)) {
          checked = await introspect(token, introspection);
        } else {
          checked = looksLikeJwt ? await verifyJwt(token) : null;
        }
      } catch (cause) {
        if (cause instanceof IssuerUnavailable) {
          throw refuse("unavailable", challengeScheme, {}, cause);
        }
        throw cause;
      }
      if (checked === null) {
        throw refuse("invalid_token", challengeScheme);
      }

      // The binding (RFC 9449 §7): a bound token needs its proof; a bearer token is never presented as DPoP.
      if (scheme === "bearer" && checked.jkt !== null) {
        throw refuse("invalid_token", "DPoP");
      }
      if (scheme === "dpop") {
        if (checked.jkt === null) {
          throw refuse("invalid_token", "DPoP");
        }
        const proof = request.headers.get("DPoP");
        if (proof === null || proof.includes(",") || proof.trim() === "") {
          throw refuse("invalid_dpop_proof", "DPoP");
        }
        const expected = proofUrl(url, request);
        if (expected === null) {
          throw refuse("invalid_dpop_proof", "DPoP");
        }
        const holds = await proofHolds({
          proof: proof.trim(),
          method: request.method,
          url: expected,
          accessToken: token,
          jkt: checked.jkt,
          leeway,
          clock,
          replays: options.replayCache,
        });
        if (!holds) {
          throw refuse("invalid_dpop_proof", "DPoP");
        }
      }

      const scopes = verifyOptions.scopes ?? [];
      if (!scopes.every((scope) => checked.scopes.includes(scope))) {
        throw refuse("insufficient_scope", challengeScheme, { scope: scopes });
      }
      // A level and a recent sign-in concern a person: a client acting as itself has none to step up.
      const acr = typeof verifyOptions.acr === "string" ? [verifyOptions.acr] : (verifyOptions.acr ?? []);
      const maxAge = verifyOptions.maxAge;
      const tooOld =
        maxAge !== undefined && (checked.authTime === null || checked.authTime + maxAge < clock.now() / 1000);
      const fallsShort = (acr.length > 0 && (checked.acr === null || !acr.includes(checked.acr))) || tooOld;
      if (!checked.machine && fallsShort) {
        throw refuse("insufficient_user_authentication", challengeScheme, {
          ...(acr.length > 0 ? { acrValues: acr } : {}),
          ...(maxAge !== undefined ? { maxAge } : {}),
        });
      }

      return checked;
    },
    metadataRoute() {
      const document = JSON.stringify({
        resource,
        authorization_servers: [issuerUrl.href.replace(/\/$/, "")],
        bearer_methods_supported: ["header"],
        dpop_signing_alg_values_supported: ALGORITHMS,
      });

      return () =>
        new Response(document, {
          headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=3600" },
        });
    },
  };
}

/**
 * The URL a DPoP proof must name (`htu`): the configured URL's origin, never what the request says it was sent to,
 * with the request's path. The path is set on a copy of the configured URL, never resolved as a reference against
 * it: a path such as `//evil.example/x` would otherwise be read as another host, and a proof made for another
 * service accepted here. `null` when the result is not on the configured origin, however that came about.
 */
function proofUrl(configured: URL, request: Request): URL | null {
  const expected = new URL(configured.origin);
  expected.pathname = new URL(request.url).pathname;

  return expected.origin === configured.origin ? expected : null;
}

function accessToken(claims: Record<string, unknown>, checkedBy: AccessToken["checkedBy"]): AccessToken {
  const clientId = typeof claims.client_id === "string" ? claims.client_id : null;
  const sub = typeof claims.sub === "string" && claims.sub !== "" && claims.sub !== clientId ? claims.sub : null;
  // On positive evidence only: both given, and equal. A token with no `sub` is held to a route's level.
  const machine = clientId !== null && clientId !== "" && claims.sub === clientId;
  const cnf = claims.cnf;
  const jkt =
    typeof cnf === "object" && cnf !== null && typeof (cnf as { jkt?: unknown }).jkt === "string"
      ? (cnf as { jkt: string }).jkt
      : null;

  return {
    sub,
    clientId,
    machine,
    scopes: typeof claims.scope === "string" ? claims.scope.split(" ").filter((scope) => scope !== "") : [],
    authTime: typeof claims.auth_time === "number" ? claims.auth_time : null,
    acr: typeof claims.acr === "string" ? claims.acr : null,
    jkt,
    expiresAt: typeof claims.exp === "number" ? claims.exp * 1000 : null,
    checkedBy,
    claims,
  };
}

/**
 * The resource's identifier (RFC 9728 §2): the audience when it is a URL on the API's own origin, as Clavia's API
 * identifiers usually are; the API's URL otherwise.
 */
function resourceIdentifier(audience: string, url: URL): string {
  try {
    const identifier = new URL(audience);
    if (identifier.origin === url.origin && identifier.hash === "") {
      return audience;
    }
  } catch {
    // Not a URL: the API's URL names the resource.
  }

  return url.href;
}

/** `/.well-known/oauth-protected-resource` between the resource's origin and its path (RFC 9728 §3.1). */
function wellKnown(resource: string): string {
  const url = new URL(resource);
  const path = url.pathname === "/" ? "" : url.pathname.replace(/\/$/, "");

  return `${url.origin}/.well-known/oauth-protected-resource${path}`;
}
