// The logout token of a back-channel logout, checked as OpenID Connect Back-Channel Logout 1.0 §2.6 says (clavia's
// docs/design/sdks.md §7). oauth4webapi checks ID tokens but has no helper for a logout token, so its signature is
// verified with `jose`, against the issuer's keys.
//
// Checking one calls the issuer only when it must: the issuer and its keys come from what the core already holds
// (the discovery document last read, the keys that checked the ID tokens, the keys kept here), and only a `kid`
// none of them knows fetches the keys, at most every few seconds (`key-refetch.ts`). An issuer may post the token and wait for the answer
// before it answers anything else (the conformance suite does): a call to it from here would wait for ever.
//
// Held keys are used for at most an hour after the issuer gave them (#58), then fetched again: a key the issuer
// withdrew must not verify logout tokens for as long as the process lives. A logout token can end sessions, never
// open one, and an hour is enough for a logout to follow a sign-in.

import { createLocalJWKSet, decodeProtectedHeader, errors, type JSONWebKeySet, jwtVerify } from "jose";

import { toBase64Url, utf8 } from "../encoding.js";
import { UNKNOWN_KID_REFETCH_MS } from "../key-refetch.js";
import type { ReplayCache } from "../session/ports.js";
import type { Settings } from "./options.js";
import type { Provider } from "./provider.js";

/** The event a logout token carries (Back-Channel Logout §2.4). */
export const BACK_CHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

/** A logout token is accepted within five minutes of its `iat` (design §7). */
const IAT_WINDOW_SECONDS = 5 * 60;
/** A `jti` is remembered longer than a token can be accepted, so a replay is always caught. */
const REPLAY_TTL_SECONDS = 2 * IAT_WINDOW_SECONDS;
/** Held keys check a logout token for at most an hour after they were fetched (#58). */
const KEYS_KNOWN_MS = 60 * 60 * 1000;
/** Whose sessions a logout token ends: every session of its `sid`, or of its `sub` when it names no `sid`. */
export interface LogoutTarget {
  readonly sid: string | null;
  readonly sub: string | null;
}

export class LogoutTokens {
  readonly #settings: Settings;
  readonly #provider: Provider;
  readonly #replays: ReplayCache;
  /**
   * The keys this checks with: where they came from, when the issuer gave them (here or to check an ID token), and
   * when this last fetched them (or never), which bounds how often an unknown `kid` calls the issuer.
   */
  #keys: {
    readonly set: ReturnType<typeof createLocalJWKSet>;
    readonly source: JSONWebKeySet;
    readonly receivedAt: number;
    readonly fetchedAt: number | null;
  } | null = null;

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
    // The issuer as discovery named it, from the document already read: discovery is read again only when none was.
    const server = this.#provider.knownServer() ?? (await this.#provider.server());
    const issuer = server.issuer;
    // Signed as an ID token is (Back-Channel Logout 1.0 §2.4): with the algorithm the client is registered with.
    const algorithms = [this.#settings.idTokenSigningAlgorithm];
    const now = this.#settings.clock.now();
    let claims: Record<string, unknown>;
    try {
      ({ payload: claims } = await jwtVerify(token, (protectedHeader, signed) => this.#key(protectedHeader, signed), {
        issuer,
        audience: this.#settings.clientId,
        algorithms,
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
    const replay = await sha256(`${issuer} ${claims.jti}`);
    if (!(await this.#replays.claim(`logout:${replay}`, REPLAY_TTL_SECONDS))) {
      return null;
    }

    return { sid, sub };
  }

  /**
   * The issuer's key for this token, by `kid` and the key's algorithm: from the keys already held, then from those
   * that checked the ID tokens, and only then fetched, at most every {@link UNKNOWN_KID_REFETCH_MS}. Keys fetched an hour ago or more are not
   * used: the ID tokens' keys when they are younger, or the issuer's fetched again.
   */
  async #key(
    header: Parameters<ReturnType<typeof createLocalJWKSet>>[0],
    signed: Parameters<ReturnType<typeof createLocalJWKSet>>[1],
  ) {
    const now = this.#settings.clock.now();
    const fresh = (keys: { readonly fetchedAt: number } | null) =>
      keys !== null && now - keys.fetchedAt < KEYS_KNOWN_MS;
    const provided = this.#provider.knownKeys();
    const known = fresh(provided) ? provided : null;
    if (this.#keys === null || now - this.#keys.receivedAt >= KEYS_KNOWN_MS) {
      this.#keys =
        known === null
          ? this.#fetched(await this.#fetchKeys(), now)
          : { ...this.#adopted(known), fetchedAt: this.#keys?.fetchedAt ?? null };
    }
    try {
      return await this.#keys.set(header, signed);
    } catch (error) {
      if (!(error instanceof errors.JWKSNoMatchingKey)) {
        throw error;
      }
    }
    // The ID tokens' keys may be newer than these (a rotation seen at sign-in): no call to the issuer for them.
    if (known !== null && known.jwks !== this.#keys.source) {
      this.#keys = { ...this.#adopted(known), fetchedAt: this.#keys.fetchedAt };
      try {
        return await this.#keys.set(header, signed);
      } catch (error) {
        if (!(error instanceof errors.JWKSNoMatchingKey)) {
          throw error;
        }
      }
    }
    const fetchedAt = this.#keys.fetchedAt;
    if (fetchedAt !== null && now - fetchedAt < UNKNOWN_KID_REFETCH_MS) {
      throw new errors.JWKSNoMatchingKey();
    }
    this.#keys = this.#fetched(await this.#fetchKeys(), now);

    return this.#keys.set(header, signed);
  }

  #adopted(known: { readonly jwks: JSONWebKeySet; readonly fetchedAt: number }) {
    return { set: createLocalJWKSet(known.jwks), source: known.jwks, receivedAt: known.fetchedAt, fetchedAt: null };
  }

  #fetched(keys: JSONWebKeySet, now: number) {
    return { set: createLocalJWKSet(keys), source: keys, receivedAt: now, fetchedAt: now };
  }

  async #fetchKeys(): Promise<JSONWebKeySet> {
    const server = this.#provider.knownServer() ?? (await this.#provider.server());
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
