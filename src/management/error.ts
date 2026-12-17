/**
 * One violation a problem document lists: where (`pointer` into the body, RFC 6901, or the `parameter` at
 * fault) and why; `line`, counted from 1, where the member is a text Clavia reads line by line (a tenant's
 * stylesheet, `PUT /branding/css`, each refusal at `/css` with its line).
 */
export interface ProblemDetail {
  readonly detail: string;
  readonly pointer?: string;
  readonly parameter?: string;
  readonly line?: number;
}

/** What a {@link ManagementError} is made from. */
export interface ManagementErrorInit {
  readonly status: number | null;
  readonly type?: string;
  readonly title: string;
  readonly detail?: string;
  readonly errors?: readonly ProblemDetail[];
  readonly retryAfter?: number | null;
  readonly challenge?: string | null;
  readonly cause?: unknown;
}

/**
 * The Management API refused a call, or could not be reached.
 *
 * A refusal carries the RFC 9457 problem document the API answered with (`status`, `type`, `title`, `detail`,
 * and `errors[]` saying which field or parameter is at fault). A refused token (RFC 6750 §3) carries its
 * `error` code as `title` and its `WWW-Authenticate` challenge, so a `401` with
 * `insufficient_user_authentication` can be told apart (RFC 9470 §3). A `429` or a `503` carries its
 * `Retry-After`, in seconds. When no answer came at all (the network, a timeout, an answer that cannot be
 * read), `status` is `null`.
 *
 * The client never retries on its own, but a `401` once with a new token: a `429` is the caller's to wait out.
 *
 * @example
 * ```ts
 * try {
 *   await clavia.users.create({ email });
 * } catch (error) {
 *   if (error instanceof ManagementError && error.status === 409) {
 *     // the address is taken
 *   } else if (error instanceof ManagementError && error.retryAfter !== null) {
 *     // wait error.retryAfter seconds
 *   } else {
 *     throw error;
 *   }
 * }
 * ```
 */
export class ManagementError extends Error {
  /** The tag of the error, for a `switch` over {@link ClaviaError}. */
  readonly _tag = "ManagementError" as const;
  override readonly name = "ManagementError";
  /** The HTTP status, or `null` when no answer came. */
  readonly status: number | null;
  /** The problem type: `about:blank` when the answer named none (RFC 9457 §4.2.1). */
  readonly type: string;
  /** The problem's title, or the bearer error code (`invalid_token`) for a refused token. */
  readonly title: string;
  /** What went wrong, for a person to read, when the API said. */
  readonly detail: string | undefined;
  /** Which fields or parameters were refused, and why. */
  readonly errors: readonly ProblemDetail[];
  /** For a `429` or a `503`: the seconds to wait before trying again, when the API said. */
  readonly retryAfter: number | null;
  /** The `WWW-Authenticate` challenge of a refused token (RFC 6750 §3), if any. */
  readonly challenge: string | null;

  constructor(init: ManagementErrorInit) {
    super(init.detail === undefined ? init.title : `${init.title}: ${init.detail}`, { cause: init.cause });
    this.status = init.status;
    this.type = init.type ?? "about:blank";
    this.title = init.title;
    this.detail = init.detail;
    this.errors = init.errors ?? [];
    this.retryAfter = init.retryAfter ?? null;
    this.challenge = init.challenge ?? null;
  }
}

/** Whether `value` is a {@link ManagementError}. */
export function isManagementError(value: unknown): value is ManagementError {
  return value instanceof ManagementError;
}

/** The refusal an answer carries: its problem document, or its bearer error, or only its status. */
export function refusal(response: Response, body: unknown, now: number): ManagementError {
  const document = isRecord(body) ? body : {};
  const bearerError = typeof document.error === "string" ? document.error : undefined;
  const title =
    typeof document.title === "string"
      ? document.title
      : (bearerError ?? (response.statusText || `The Management API answered ${response.status}`));
  const detail =
    typeof document.detail === "string"
      ? document.detail
      : typeof document.error_description === "string"
        ? document.error_description
        : undefined;

  return new ManagementError({
    status: response.status,
    ...(typeof document.type === "string" ? { type: document.type } : {}),
    title,
    ...(detail === undefined ? {} : { detail }),
    errors: problemDetails(document.errors),
    retryAfter: response.status === 429 || response.status === 503 ? retryAfter(response.headers, now) : null,
    challenge: response.headers.get("WWW-Authenticate"),
  });
}

/** No answer, or none that could be read. */
export function unreachable(cause: unknown): ManagementError {
  if (cause instanceof ManagementError) {
    return cause;
  }

  return new ManagementError({ status: null, title: "The Management API could not be reached", cause });
}

/** `Retry-After` in seconds: delay-seconds, or an HTTP-date from `now` (RFC 9110 §10.2.3). */
export function retryAfter(headers: Headers, now: number): number | null {
  const value = headers.get("Retry-After")?.trim();
  if (value === undefined || value === "") {
    return null;
  }
  if (/^\d+$/.test(value)) {
    return Number(value);
  }
  const date = Date.parse(value);

  return Number.isNaN(date) ? null : Math.max(0, Math.ceil((date - now) / 1000));
}

function problemDetails(errors: unknown): ProblemDetail[] {
  if (!Array.isArray(errors)) {
    return [];
  }

  return errors.filter(isRecord).map((error) => ({
    detail: typeof error.detail === "string" ? error.detail : "Invalid.",
    ...(typeof error.pointer === "string" ? { pointer: error.pointer } : {}),
    ...(typeof error.parameter === "string" ? { parameter: error.parameter } : {}),
    ...(typeof error.line === "number" && Number.isInteger(error.line) && error.line > 0 ? { line: error.line } : {}),
  }));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
