// How an API refuses a request (clavia's docs/design/sdks.md §5.6 step 5): RFC 6750 §3 for a bearer token, RFC
// 9449 §7.1 for a DPoP-bound one, RFC 9470 §3 for a sign-in that falls short, RFC 9728 §5.1 for where the resource's
// metadata is. A refusal renders itself, and never echoes the token.

/**
 * Why a request was refused:
 *
 * - `missing`: no credentials the API reads (no `Authorization` header, another scheme, a token in the query):
 *   a bare challenge (RFC 6750 §3.1), `401`.
 * - `invalid_request`: credentials that cannot be read, `400`.
 * - `invalid_token`: a token that is not this issuer's, not for this API, expired, revoked, of the wrong type, or
 *   presented under the wrong scheme, `401`.
 * - `invalid_dpop_proof`: a DPoP proof missing or wrong for this request (RFC 9449 §7.1), `401`.
 * - `insufficient_scope`: the token lacks a scope the route requires, `403`.
 * - `insufficient_user_authentication`: the person signed in at a lower level, or too long ago (RFC 9470 §3), `401`.
 * - `unavailable`: the issuer could not be reached to check the token, `503`. Not the caller's fault.
 */
export type TokenRefusal =
  | "missing"
  | "invalid_request"
  | "invalid_token"
  | "invalid_dpop_proof"
  | "insufficient_scope"
  | "insufficient_user_authentication"
  | "unavailable";

/** What a challenge says beyond its error. */
export interface ChallengeDetails {
  /** The scheme to challenge with: the one the request used, or both when it used none. */
  readonly scheme: "Bearer" | "DPoP" | "both";
  /** For `insufficient_scope`: the scopes the route requires. */
  readonly scope?: readonly string[];
  /** For `insufficient_user_authentication`: the `acr` values the route accepts. */
  readonly acrValues?: readonly string[];
  /** For `insufficient_user_authentication`: how recent the sign-in must be, in seconds. */
  readonly maxAge?: number;
  /** Where the resource's metadata is (RFC 9728 §5.1). */
  readonly resourceMetadata: string;
  /** The DPoP proof algorithms accepted (RFC 9449 §7.1). */
  readonly algs: readonly string[];
}

const STATUS: Record<TokenRefusal, number> = {
  missing: 401,
  invalid_request: 400,
  invalid_token: 401,
  invalid_dpop_proof: 401,
  insufficient_scope: 403,
  insufficient_user_authentication: 401,
  unavailable: 503,
};

/**
 * An API refused a request's credentials (clavia's `docs/design/sdks.md` §5.6). `response()` is the answer to
 * send: its status, its `WWW-Authenticate` challenge (`Bearer` or `DPoP`, with `error`, `scope`, `acr_values`,
 * `max_age`, `algs` and `resource_metadata` as they apply) and `Cache-Control: no-store`. It never carries the token.
 *
 * @example
 * ```ts
 * try {
 *   const token = await verifier.verify(request, { scopes: ["read:reports"] });
 *   return Response.json(await reportsFor(token.sub));
 * } catch (error) {
 *   if (error instanceof TokenRefused) {
 *     return error.response();
 *   }
 *   throw error;
 * }
 * ```
 */
export class TokenRefused extends Error {
  /** The tag of the error, for a `switch` over `ClaviaError`. */
  readonly _tag = "TokenRefused" as const;
  override readonly name = "TokenRefused";
  /** The HTTP status of the answer. */
  readonly status: number;

  constructor(
    readonly reason: TokenRefusal,
    readonly details: ChallengeDetails,
    options?: ErrorOptions,
  ) {
    super(`The request's credentials were refused: ${reason}.`, options);
    this.status = STATUS[reason];
  }

  /** The `WWW-Authenticate` header of the answer, or `null` for `unavailable`. */
  get challenge(): string | null {
    if (this.reason === "unavailable") {
      return null;
    }
    const { scheme } = this.details;
    const schemes: ("Bearer" | "DPoP")[] = scheme === "both" ? ["Bearer", "DPoP"] : [scheme];

    return schemes.map((name) => `${name} ${this.#params(name).join(", ")}`).join(", ");
  }

  /** The answer to send. */
  response(): Response {
    const headers = new Headers({ "Cache-Control": "no-store" });
    const challenge = this.challenge;
    if (challenge !== null) {
      headers.set("WWW-Authenticate", challenge);
    }
    const error = this.#error();
    if (error === null) {
      return new Response(null, { status: this.status, headers });
    }
    headers.set("Content-Type", "application/json");

    return new Response(JSON.stringify({ error }), { status: this.status, headers });
  }

  /** The `error` code of the challenge: none for a request with no credentials (RFC 6750 §3.1). */
  #error(): string | null {
    return this.reason === "missing" || this.reason === "unavailable" ? null : this.reason;
  }

  #params(scheme: "Bearer" | "DPoP"): string[] {
    const { scope, acrValues, maxAge, resourceMetadata, algs } = this.details;
    const params: string[] = [];
    const error = this.#error();
    if (error !== null) {
      params.push(`error="${error}"`);
    }
    if (this.reason === "insufficient_scope" && scope !== undefined && scope.length > 0) {
      params.push(`scope="${scope.join(" ")}"`);
    }
    if (this.reason === "insufficient_user_authentication") {
      if (acrValues !== undefined && acrValues.length > 0) {
        params.push(`acr_values="${acrValues.join(" ")}"`);
      }
      if (maxAge !== undefined) {
        params.push(`max_age=${String(maxAge)}`);
      }
    }
    if (scheme === "DPoP") {
      params.push(`algs="${algs.join(" ")}"`);
    }
    params.push(`resource_metadata="${resourceMetadata}"`);

    return params;
  }
}

/** Whether `value` is a {@link TokenRefused}. */
export function isTokenRefused(value: unknown): value is TokenRefused {
  return value instanceof TokenRefused;
}
