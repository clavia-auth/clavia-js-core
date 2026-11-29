// The logout token of a back-channel logout, checked as OpenID Connect Back-Channel Logout 1.0 §2.6 says (clavia's
// docs/design/sdks.md §7). oauth4webapi checks ID tokens but has no helper for a logout token, so its signature is
// verified with `jose`, against the issuer's keys, which this module fetches and keeps.

import { createLocalJWKSet, decodeProtectedHeader, errors, type JSONWebKeySet, jwtVerify } from "jose";

import { toBase64Url, utf8 } from "../encoding.js";
import type { ReplayCache } from "../session/ports.js";
import type { Settings } from "./options.js";
import type { Provider } from "./provider.js";

/** The event a logout token carries (Back-Channel Logout §2.4). */
export const BACK_CHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

/** A logout token is accepted within five minutes of its `iat` (design §7). */
const IAT_WINDOW_SECONDS = 5 * 60;
/** A `jti` is remembered longer than a token can be accepted, so a replay is always caught. */
const REPLAY_TTL_SECONDS = 2 * IAT_WINDOW_SECONDS;
/** The keys are fetched again on an unknown `kid` at most once a minute, and every five minutes. */
const KEYS_REFETCH_MS = 60_000;
const KEYS_MAX_AGE_MS = 5 * 60_000;
/** Only signatures with a key pair: never `none`, never a secret shared with the client. */
const ALGORITHMS = [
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

/** Whose sessions a logout token ends: every session of its `sid`, or of its `sub` when it names no `sid`. */
export interface LogoutTarget {
  readonly sid: string | null;
  readonly sub: string | null;
}

export class LogoutTokens {
  readonly #settings: Settings;
  readonly #provider: Provider;
  readonly #replays: ReplayCache;
  #keys: { readonly set: ReturnType<typeof createLocalJWKSet>; readonly at: number } | null = null;

  constructor(settings: Settings, provider: Provider, replays: ReplayCache) {
    this.#settings = settings;
    this.#provider = provider;
    this.#replays = replays;
  }

  /**
   * Whose sessions `token` ends, or `null` when it is refused: a `typ` other than `logout+jwt`, a signature that
   * is not the issuer's, another `iss`, an `aud` without this client, an `iat` more than five minutes away, no
   * back-channel logout event, neither `sid` nor `sub`, a `nonce`, no `jti`, or a `jti` already seen.
   */
  async verify(token: string): Promise<LogoutTarget | null> {
    let header: ReturnType<typeof decodeProtectedHeader>;
    try {
      header = decodeProtectedHeader(token);
    } catch {
      return null;
    }
    // §2.6 step 2: `typ`, when present, is `logout+jwt` (with or without the `application/` prefix).
    if (header.typ !== undefined && !/^(application\/)?logout\+jwt$/i.test(header.typ)) {
      return null;
    }
    const server = await this.#provider.server();
    const now = this.#settings.clock.now();
    let claims: Record<string, unknown>;
    try {
      ({ payload: claims } = await jwtVerify(token, (protectedHeader, signed) => this.#key(protectedHeader, signed), {
        issuer: server.issuer,
        audience: this.#settings.clientId,
        algorithms: ALGORITHMS,
        currentDate: new Date(now),
        clockTolerance: 30,
      }));
    } catch {
      return null;
    }

    const events = claims.events;
    const iat = claims.iat;
    const sid = typeof claims.sid === "string" && claims.sid !== "" ? claims.sid : null;
    const sub = typeof claims.sub === "string" && claims.sub !== "" ? claims.sub : null;
    if (
      typeof iat !== "number" ||
      Math.abs(now / 1000 - iat) > IAT_WINDOW_SECONDS ||
      typeof events !== "object" ||
      events === null ||
      typeof (events as Record<string, unknown>)[BACK_CHANNEL_LOGOUT_EVENT] !== "object" ||
      (sid === null && sub === null) ||
      "nonce" in claims ||
      typeof claims.jti !== "string" ||
      claims.jti === ""
    ) {
      return null;
    }
    // §2.6 step 7, last: each token once. Claimed after every other check, so a forged token spends nothing.
    const replay = await sha256(`${server.issuer} ${claims.jti}`);
    if (!(await this.#replays.claim(`logout:${replay}`, REPLAY_TTL_SECONDS))) {
      return null;
    }

    return { sid, sub };
  }

  /** The issuer's key for this token: by `kid` and the key's algorithm, fetched again for an unknown `kid`. */
  async #key(
    header: Parameters<ReturnType<typeof createLocalJWKSet>>[0],
    signed: Parameters<ReturnType<typeof createLocalJWKSet>>[1],
  ) {
    const now = this.#settings.clock.now();
    if (this.#keys === null || now - this.#keys.at > KEYS_MAX_AGE_MS) {
      this.#keys = { set: createLocalJWKSet(await this.#fetchKeys()), at: now };
    }
    try {
      return await this.#keys.set(header, signed);
    } catch (error) {
      if (!(error instanceof errors.JWKSNoMatchingKey) || now - this.#keys.at < KEYS_REFETCH_MS) {
        throw error;
      }
      this.#keys = { set: createLocalJWKSet(await this.#fetchKeys()), at: now };

      return this.#keys.set(header, signed);
    }
  }

  async #fetchKeys(): Promise<JSONWebKeySet> {
    const server = await this.#provider.server();
    if (server.jwks_uri === undefined) {
      throw new TypeError("The issuer names no jwks_uri.");
    }
    const response = await this.#settings.fetch(server.jwks_uri, {
      headers: { Accept: "application/json" },
      redirect: "manual",
    });
    if (!response.ok) {
      throw new TypeError(`The issuer's keys answered ${String(response.status)}.`);
    }
    const body: unknown = await response.json();
    if (typeof body !== "object" || body === null || !Array.isArray((body as { keys?: unknown }).keys)) {
      throw new TypeError("The issuer's keys are not a JWK set.");
    }

    return body as JSONWebKeySet;
  }
}

async function sha256(value: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(value))));
}
