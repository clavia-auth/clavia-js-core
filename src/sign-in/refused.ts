/** Why a sign-in did not complete (clavia's `docs/design/sdks.md` §2, *Errors*). */
export type SignInRefusal =
  /** The callback reached a browser that did not start the attempt, or the attempt is unknown or spent. */
  | "unknown_attempt"
  /** The person, or the issuer on their behalf, or the application's `onSignedIn`, refused. */
  | "access_denied"
  /** Anything else the issuer answered: an error, or an answer that did not check out. */
  | "provider_error"
  /** The issuer could not be reached: a refused connection, a certificate, a name, a timeout. */
  | "unreachable";

/**
 * A sign-in that did not complete. It never carries the issuer's `error_description`: a provider's words never
 * reach a page, and the default page says nothing more than "Sign-in failed". The `error` code the issuer sent,
 * when it sent one, is in `code`, for the logs.
 *
 * @example
 * ```ts
 * const clavia = createClavia({
 *   // …
 *   signInFailed: (error) =>
 *     new Response(error.reason === "access_denied" ? "You declined to sign in." : "Sign-in failed.", {
 *       status: error.status,
 *     }),
 * });
 * ```
 */
export class SignInRefused extends Error {
  /** The tag of the error, for a `switch` over `ClaviaError`. */
  readonly _tag = "SignInRefused" as const;
  override readonly name = "SignInRefused";
  /** The OAuth 2.0 `error` code the issuer sent, when it sent one (`invalid_grant`); never its description. */
  readonly code: string | null;

  constructor(
    readonly reason: SignInRefusal,
    options: { code?: string | null; cause?: unknown } = {},
  ) {
    super(MESSAGES[reason], { cause: options.cause });
    this.code = options.code ?? null;
  }

  /** The status a page about this refusal answers with. */
  get status(): number {
    return STATUSES[this.reason];
  }
}

/** Whether `value` is a {@link SignInRefused}. */
export function isSignInRefused(value: unknown): value is SignInRefused {
  return value instanceof SignInRefused;
}

const MESSAGES: Record<SignInRefusal, string> = {
  unknown_attempt: "The sign-in attempt is unknown, spent, or belongs to another browser.",
  access_denied: "The sign-in was refused.",
  provider_error: "The issuer answered with an error, or with something that did not check out.",
  unreachable: "The issuer could not be reached.",
};

const STATUSES: Record<SignInRefusal, number> = {
  unknown_attempt: 400,
  access_denied: 403,
  provider_error: 502,
  unreachable: 503,
};
