/**
 * What a signed-in session holds, kept on the server and sealed in the store (clavia's `docs/design/sdks.md` §4,
 * *Values*). Every time is in milliseconds since the Unix epoch.
 */

/** A JSON value, as the application's own session `data` must be. */
export type JsonValue = null | boolean | number | string | readonly JsonValue[] | { readonly [key: string]: JsonValue };

/** What the issuer gave for a session. Never sent to the browser. */
export interface TokenSet {
  readonly accessToken: string;
  /** When the access token expires. */
  readonly accessTokenExpiresAt: number;
  /** `null` when the issuer gave none: the session then ends with its access token. */
  readonly refreshToken: string | null;
  /** Kept for RP-initiated logout's `id_token_hint`. */
  readonly idToken: string;
  /** The scopes the access token carries. */
  readonly scopes: readonly string[];
  /** The session's DPoP key (RFC 9449), as a private JWK, when DPoP is on; otherwise `null`. */
  readonly dpopKey: JsonWebKey | null;
}

/** Who signed in, as userinfo describes them (OpenID Connect Core §5.1). */
export interface Person {
  readonly sub: string;
  readonly name: string | null;
  readonly email: string | null;
  readonly email_verified: boolean | null;
  readonly picture: string | null;
}

/** A session: the person, their tokens, and the application's own `data`. */
export interface Session {
  readonly person: Person;
  /** The `sid` of the person's session at the issuer, which back-channel logout names. */
  readonly sid: string | null;
  readonly tokens: TokenSet;
  readonly createdAt: number;
  /** The absolute end: after it the person signs in again, however active. */
  readonly expiresAt: number;
  /** When the session was last used, for the idle lifetime. */
  readonly lastSeenAt: number;
  /** The application's own data, at most {@link MAX_SESSION_DATA_BYTES} of JSON. */
  readonly data: JsonValue;
}

/** What a sign-in in progress remembers between the redirect and the callback. */
export interface SignInAttempt {
  /** OAuth 2.0 `state`: the callback belongs to this attempt. */
  readonly state: string;
  readonly nonce: string;
  /** PKCE's `code_verifier` (RFC 7636). */
  readonly codeVerifier: string;
  /** Where to land once signed in: a local path, checked when the sign-in started. */
  readonly returnTo: string;
  /** The `acr_values` asked for (RFC 9470), or `null`. */
  readonly acrValues: string | null;
  /** The `max_age` asked for, in seconds (OpenID Connect Core §3.1.2.1), or `null`; absent before 0.3. */
  readonly maxAge?: number | null;
  /**
   * The address the sign-in suggests the person will use (`login_hint`, OpenID Connect Core §3.1.2.1), or
   * `null`; absent before 0.4. A hint for the issuer's pages, and nothing this SDK reads back.
   */
  readonly loginHint?: string | null;
  /** The DPoP key made for this sign-in, when DPoP is on; otherwise `null`. */
  readonly dpopKey: JsonWebKey | null;
}

/** The most the application's session `data` may weigh, as UTF-8 JSON. */
export const MAX_SESSION_DATA_BYTES = 4096;
