/**
 * Where sessions and sign-in attempts are kept: ports an application or an adapter provides (clavia's
 * `docs/design/sdks.md` §4, *Ports*). A store sees sealed records and handle digests only: a leaked store opens
 * no session and names nobody but by `sub` and `sid`.
 */

/** A sealed record: opaque to the store, opened by the core alone. */
export type Sealed = string;

/**
 * What a session is kept under: the SHA-256 digest of the handle the browser holds (base64url). The store never
 * sees the handle itself.
 */
export type HandleDigest = string;

/**
 * Sessions, by the digest of their handle, with an index by `sid` and by `sub` for back-channel logout, and a
 * lock per session that serialises refreshes across processes.
 *
 * Every TTL is in seconds; a record past its TTL is gone. `SessionStoreContract`
 * (`@clavia-auth/core/testing`) is what an implementation must pass.
 *
 * @example
 * ```ts
 * import { memorySessionStore } from "@clavia-auth/core";
 *
 * const sessions: SessionStore = memorySessionStore({ production: process.env.NODE_ENV === "production" });
 * ```
 */
export interface SessionStore {
  /** Keeps a new session under `key`, indexed by its `sid` (when it has one) and its `sub`. */
  create(key: HandleDigest, record: Sealed, ttl: number, index: SessionIndex): Promise<void>;
  /** The session under `key`, or `null` when there is none (never kept, ended, or past its TTL). */
  read(key: HandleDigest): Promise<Sealed | null>;
  /**
   * Replaces the session under `key` and its TTL, keeping its index. A session that no longer exists stays
   * gone: a refresh that finishes after a sign-out or a back-channel logout does not bring it back.
   */
  save(key: HandleDigest, record: Sealed, ttl: number): Promise<void>;
  /** Ends the session under `key`; returns it, or `null` when there was none. */
  destroy(key: HandleDigest): Promise<Sealed | null>;
  /** Ends every session of an issuer's session `sid`; returns how many. */
  destroyBySid(sid: string): Promise<number>;
  /** Ends every session of a person; returns how many. */
  destroyBySubject(sub: string): Promise<number>;
  /**
   * Runs `work` while no other caller, in any process, holds the lock of `key`, and returns what it returns.
   * The lock is released when `work` settles, whether it resolves or throws.
   */
  exclusively<T>(key: HandleDigest, work: () => Promise<T>): Promise<T>;
}

/** What a session is indexed by. */
export interface SessionIndex {
  readonly sid: string | null;
  readonly sub: string;
}

/**
 * Sign-in attempts, by their `state`, each taken once. `AttemptStoreContract` (`@clavia-auth/core/testing`) is
 * what an implementation must pass.
 */
export interface AttemptStore {
  /** Keeps an attempt under its `state` for `ttl` seconds. */
  put(record: Sealed, state: string, ttl: number): Promise<void>;
  /** The attempt under `state`, removed as it is read: of callers racing for it, one alone gets it. */
  take(state: string): Promise<Sealed | null>;
}

/**
 * Values seen once, for a time: a back-channel logout token's `jti` is claimed here, so the same token is never
 * accepted twice. `ReplayCacheContract` (`@clavia-auth/core/testing`) is what an implementation must pass.
 *
 * @example
 * ```ts
 * import { memoryReplayCache } from "@clavia-auth/core";
 *
 * const replays: ReplayCache = memoryReplayCache({ production: process.env.NODE_ENV === "production" });
 * ```
 */
export interface ReplayCache {
  /**
   * `true` the first time `key` is claimed, `false` while it is remembered: for `ttl` seconds. Of callers racing
   * for the same key, one alone gets `true`.
   */
  claim(key: string, ttl: number): Promise<boolean>;
}
