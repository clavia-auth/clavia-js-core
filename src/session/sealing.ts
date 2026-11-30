// Records sealed with AES-256-GCM on Web Crypto (clavia's docs/design/sdks.md §2 *Where the session lives*, §7
// *A leaked store opens nothing*): `v1.` and base64url(iv ‖ ciphertext ‖ tag). What the record is kept under is
// bound in as associated data (the handle's digest for a session, the state for an attempt), so a record moved
// under another key does not open.

import { fromBase64Url, toBase64Url, utf8 } from "../encoding.js";
import type { HandleDigest, Sealed } from "./ports.js";
import { type JsonValue, MAX_SESSION_DATA_BYTES, type Session, type SignInAttempt } from "./values.js";

const VERSION = "v1.";
const IV_BYTES = 12;
const TAG_BYTES = 16;

/**
 * The keys records are sealed with: 32 bytes each, base64url. The first seals; every one opens, so a key is
 * rotated by putting the new one first and dropping the old one once its sessions have ended.
 */
export class SessionKeys {
  readonly #keys: readonly CryptoKey[];

  private constructor(keys: readonly CryptoKey[]) {
    this.#keys = keys;
  }

  static async from(keys: string | readonly string[]): Promise<SessionKeys> {
    const list = typeof keys === "string" ? [keys] : keys;
    if (list.length === 0) {
      throw new TypeError("sessionKey is required: 32 bytes, base64url.");
    }
    const imported = await Promise.all(
      list.map((key, position) => {
        const bytes = typeof key === "string" ? fromBase64Url(key) : null;
        if (bytes?.length !== 32) {
          // Which one, never what it is.
          throw new TypeError(`sessionKey ${String(position + 1)} is not 32 bytes of base64url.`);
        }

        return crypto.subtle.importKey("raw", bytes, "AES-GCM", false, ["encrypt", "decrypt"]);
      }),
    );

    return new SessionKeys(imported);
  }

  /** Seals `value` for `context`. */
  async seal(value: unknown, context: string): Promise<Sealed> {
    const key = this.#keys[0];
    if (key === undefined) {
      throw new TypeError("No session key.");
    }
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const sealed = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: utf8.encode(context) },
        key,
        utf8.encode(JSON.stringify(value)),
      ),
    );
    const bytes = new Uint8Array(IV_BYTES + sealed.length);
    bytes.set(iv);
    bytes.set(sealed, IV_BYTES);

    return VERSION + toBase64Url(bytes);
  }

  /** What `sealed` holds, or `null` when it does not open: another context, a key not held, tampered, truncated. */
  async open(sealed: Sealed, context: string): Promise<unknown> {
    const bytes = sealed.startsWith(VERSION) ? fromBase64Url(sealed.slice(VERSION.length)) : null;
    if (bytes === null || bytes.length < IV_BYTES + TAG_BYTES) {
      return null;
    }
    const iv = bytes.subarray(0, IV_BYTES);
    const data = bytes.subarray(IV_BYTES);
    for (const key of this.#keys) {
      try {
        const plain = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv, additionalData: utf8.encode(context) },
          key,
          data,
        );

        return JSON.parse(new TextDecoder().decode(plain)) as unknown;
      } catch {
        // Not this key: the next one, or no record at all.
      }
    }

    return null;
  }
}

/** A session, sealed under its handle's digest. Refuses `data` heavier than {@link MAX_SESSION_DATA_BYTES}. */
export async function sealSession(keys: SessionKeys, key: HandleDigest, session: Session): Promise<Sealed> {
  const data = utf8.encode(JSON.stringify(session.data)).length;
  if (data > MAX_SESSION_DATA_BYTES) {
    throw new RangeError(
      `The session's data is ${String(data)} bytes of JSON; at most ${String(MAX_SESSION_DATA_BYTES)}.`,
    );
  }

  return keys.seal(session, `clavia:session:${key}`);
}

/** The session sealed under `key`, or `null`: a record that does not open, or opens to something else, is none. */
export async function openSession(keys: SessionKeys, key: HandleDigest, sealed: Sealed): Promise<Session | null> {
  const value = await keys.open(sealed, `clavia:session:${key}`);

  return isSession(value) ? value : null;
}

/** A sign-in attempt, sealed under its state. */
export function sealAttempt(keys: SessionKeys, attempt: SignInAttempt): Promise<Sealed> {
  return keys.seal(attempt, `clavia:attempt:${attempt.state}`);
}

/** The attempt sealed under `state`, or `null`. */
export async function openAttempt(keys: SessionKeys, state: string, sealed: Sealed): Promise<SignInAttempt | null> {
  const value = await keys.open(sealed, `clavia:attempt:${state}`);

  return isAttempt(value) && value.state === state ? value : null;
}

function isSession(value: unknown): value is Session {
  if (!isRecord(value) || !isRecord(value.person) || !isRecord(value.tokens)) {
    return false;
  }
  const { person, tokens } = value;

  return (
    typeof person.sub === "string" &&
    isNullable(person.name, "string") &&
    isNullable(person.email, "string") &&
    isNullable(person.email_verified, "boolean") &&
    isNullable(person.picture, "string") &&
    isNullable(value.sid, "string") &&
    typeof tokens.accessToken === "string" &&
    typeof tokens.accessTokenExpiresAt === "number" &&
    isNullable(tokens.refreshToken, "string") &&
    typeof tokens.idToken === "string" &&
    Array.isArray(tokens.scopes) &&
    tokens.scopes.every((scope) => typeof scope === "string") &&
    (tokens.dpopKey === null || isRecord(tokens.dpopKey)) &&
    typeof value.createdAt === "number" &&
    typeof value.expiresAt === "number" &&
    typeof value.lastSeenAt === "number" &&
    "data" in value &&
    isJson(value.data)
  );
}

function isAttempt(value: unknown): value is SignInAttempt {
  return (
    isRecord(value) &&
    typeof value.state === "string" &&
    typeof value.nonce === "string" &&
    typeof value.codeVerifier === "string" &&
    typeof value.returnTo === "string" &&
    isNullable(value.acrValues, "string") &&
    (value.maxAge === undefined || value.maxAge === null || typeof value.maxAge === "number") &&
    (value.loginHint === undefined || isNullable(value.loginHint, "string")) &&
    (value.dpopKey === null || isRecord(value.dpopKey))
  );
}

function isNullable(value: unknown, type: "string" | "boolean"): boolean {
  return value === null || typeof value === type;
}

function isJson(value: unknown): value is JsonValue {
  return value !== undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
