// Step-up (RFC 9470, clavia's docs/design/sdks.md §2 *Step-up*, §5.5): an API refuses a token from a sign-in that
// fell short of what it asks, and names the level to ask for; the person signs in again at that level, and the
// issuer raises their session with one more factor instead of asking for their password again.

/**
 * An API asked for a stronger sign-in (RFC 9470 §3): send the browser to sign in again with
 * {@link StepUpRequired.signInPath}, which asks the issuer for `acrValues` (and a sign-in at most `maxAge` seconds
 * old), and brings the person back to the page they were on.
 *
 * @example
 * ```ts
 * const token = await clavia.accessToken(request);
 * const answer = await fetch("https://reports.example.com/api/reports", {
 *   headers: { Authorization: `Bearer ${token}` },
 * });
 * const stepUp = stepUpRequired(answer);
 * if (stepUp !== null) {
 *   return Response.redirect(new URL(stepUp.signInPath("/reports"), request.url), 303);
 * }
 * ```
 */
export class StepUpRequired extends Error {
  /** The tag of the error, for a `switch` over `ClaviaError`. */
  readonly _tag = "StepUpRequired" as const;
  override readonly name = "StepUpRequired";

  constructor(
    /** The authentication context classes the API asks for, space-separated (`acr_values`), or `null`. */
    readonly acrValues: string | null,
    /** How recent the sign-in must be, in seconds (`max_age`), or `null`. */
    readonly maxAge: number | null = null,
  ) {
    super("The API asks for a stronger sign-in.");
  }

  /**
   * Where to send the browser: the sign-in route with `acr_values`, `max_age` and `return_to`. `base` is the
   * routes' base (`routes.base`), `/auth` by default.
   */
  signInPath(returnTo: string, base = "/auth"): string {
    const query = new URLSearchParams();
    if (this.acrValues !== null) {
      query.set("acr_values", this.acrValues);
    }
    if (this.maxAge !== null) {
      query.set("max_age", String(this.maxAge));
    }
    query.set("return_to", returnTo);

    return `${base.replace(/\/+$/, "")}/sign-in?${query.toString()}`;
  }
}

/** Whether `value` is a {@link StepUpRequired}. */
export function isStepUpRequired(value: unknown): value is StepUpRequired {
  return value instanceof StepUpRequired;
}

/**
 * The step-up an API's answer asks for, or `null`: a `401` whose `Bearer` (or `DPoP`) challenge has
 * `error="insufficient_user_authentication"` (RFC 9470 §3), with its `acr_values` and `max_age`. Any other answer,
 * another error included, is `null`: an expired or revoked token is not a step-up.
 *
 * @example
 * ```ts
 * const stepUp = stepUpRequired(await fetch(api, { headers: { Authorization: `Bearer ${token}` } }));
 * if (stepUp !== null) {
 *   throw stepUp; // a ClaviaError, for the page to send the person to stepUp.signInPath(…)
 * }
 * ```
 */
export function stepUpRequired(response: Response): StepUpRequired | null {
  if (response.status !== 401) {
    return null;
  }
  const header = response.headers.get("WWW-Authenticate");
  if (header === null) {
    return null;
  }
  for (const challenge of challenges(header)) {
    const scheme = challenge.scheme.toLowerCase();
    if (
      (scheme === "bearer" || scheme === "dpop") &&
      challenge.params.get("error") === "insufficient_user_authentication"
    ) {
      const acrValues = challenge.params.get("acr_values")?.trim() ?? "";
      const maxAge = challenge.params.get("max_age");

      return new StepUpRequired(
        acrValues === "" ? null : acrValues,
        maxAge !== undefined && /^\d+$/.test(maxAge) ? Number(maxAge) : null,
      );
    }
  }

  return null;
}

interface Challenge {
  readonly scheme: string;
  readonly params: ReadonlyMap<string, string>;
}

const TOKEN = /[!#$%&'*+.^_`|~0-9A-Za-z-]/;

/** The challenges of a `WWW-Authenticate` header (RFC 9110 §11.6.1): their schemes, and their auth-params. */
export function challenges(header: string): Challenge[] {
  const found: Challenge[] = [];
  let at = 0;
  const skip = (characters: string) => {
    while (at < header.length && characters.includes(header.charAt(at))) {
      at += 1;
    }
  };
  const token = (): string => {
    const start = at;
    while (at < header.length && TOKEN.test(header.charAt(at))) {
      at += 1;
    }

    return header.slice(start, at);
  };
  const quoted = (): string => {
    let value = "";
    at += 1;
    while (at < header.length && header.charAt(at) !== '"') {
      if (header.charAt(at) === "\\") {
        at += 1;
      }
      value += header.charAt(at);
      at += 1;
    }
    at += 1;

    return value;
  };

  while (at < header.length) {
    skip(" \t,");
    const scheme = token();
    if (scheme === "") {
      break;
    }
    const params = new Map<string, string>();
    for (;;) {
      skip(" \t");
      const start = at;
      const name = token();
      skip(" \t");
      if (name === "" || header.charAt(at) !== "=") {
        // A new challenge's scheme, or a token68: this challenge has no more parameters.
        at = start;
        break;
      }
      at += 1;
      skip(" \t");
      const value = header.charAt(at) === '"' ? quoted() : token();
      params.set(name.toLowerCase(), value);
      skip(" \t");
      if (header.charAt(at) !== ",") {
        break;
      }
      at += 1;
    }
    // A token68 (`Basic abc==`) is no parameter: step over it.
    if (params.size === 0) {
      skip(" \t");
      while (at < header.length && header.charAt(at) !== ",") {
        at += 1;
      }
    }
    found.push({ scheme, params });
  }

  return found;
}
