import { type Clock, systemClock } from "../clock.js";
import type { AttemptStore, HandleDigest, ReplayCache, Sealed, SessionIndex, SessionStore } from "./ports.js";

/** What the in-memory stores take. */
export interface MemoryStoreOptions {
  /**
   * Whether the application runs in production, where an in-memory store is refused: its sessions die with
   * the process, and its lock serialises nothing across processes. The core reads no environment, so the
   * adapter or the application says so (`process.env.NODE_ENV === "production"`).
   */
  readonly production: boolean;
  /** The time, for the TTLs; the system clock by default. */
  readonly clock?: Clock;
}

interface Entry {
  readonly record: Sealed;
  readonly until: number;
}

/**
 * Sessions kept in this process's memory, for tests and a single development process. Refused in production.
 *
 * @example
 * ```ts
 * const sessions = memorySessionStore({ production: process.env.NODE_ENV === "production" });
 * ```
 */
export function memorySessionStore(options: MemoryStoreOptions): SessionStore {
  refuseInProduction(options, "memorySessionStore");
  const clock = options.clock ?? systemClock;
  const sessions = new Map<HandleDigest, Entry & { readonly index: SessionIndex }>();
  const locks = new Map<HandleDigest, Promise<unknown>>();

  const live = (key: HandleDigest) => {
    const entry = sessions.get(key);
    if (entry !== undefined && entry.until <= clock.now()) {
      sessions.delete(key);

      return undefined;
    }

    return entry;
  };
  const destroyWhere = (matches: (index: SessionIndex) => boolean): number => {
    let count = 0;
    for (const key of [...sessions.keys()]) {
      const entry = live(key);
      if (entry !== undefined && matches(entry.index)) {
        sessions.delete(key);
        count += 1;
      }
    }

    return count;
  };

  return {
    create(key, record, ttl, index) {
      sessions.set(key, { record, until: clock.now() + ttl * 1000, index: { sid: index.sid, sub: index.sub } });

      return Promise.resolve();
    },
    read(key) {
      return Promise.resolve(live(key)?.record ?? null);
    },
    save(key, record, ttl) {
      const entry = live(key);
      if (entry !== undefined) {
        sessions.set(key, { record, until: clock.now() + ttl * 1000, index: entry.index });
      }

      return Promise.resolve();
    },
    destroy(key) {
      const entry = live(key);
      sessions.delete(key);

      return Promise.resolve(entry?.record ?? null);
    },
    destroyBySid(sid) {
      return Promise.resolve(destroyWhere((index) => index.sid === sid));
    },
    destroyBySubject(sub) {
      return Promise.resolve(destroyWhere((index) => index.sub === sub));
    },
    async exclusively(key, work) {
      const before = locks.get(key) ?? Promise.resolve();
      // `before` never rejects: it is the previous holder's settled run.
      const run = before.then(() => work());
      const settled = run.then(
        () => undefined,
        () => undefined,
      );
      locks.set(key, settled);
      try {
        return await run;
      } finally {
        if (locks.get(key) === settled) {
          locks.delete(key);
        }
      }
    },
  };
}

/**
 * Sign-in attempts kept in this process's memory, for tests and a single development process. Refused in
 * production.
 *
 * @example
 * ```ts
 * const attempts = memoryAttemptStore({ production: process.env.NODE_ENV === "production" });
 * ```
 */
export function memoryAttemptStore(options: MemoryStoreOptions): AttemptStore {
  refuseInProduction(options, "memoryAttemptStore");
  const clock = options.clock ?? systemClock;
  const attempts = new Map<string, Entry>();

  return {
    put(record, state, ttl) {
      attempts.set(state, { record, until: clock.now() + ttl * 1000 });

      return Promise.resolve();
    },
    take(state) {
      const entry = attempts.get(state);
      attempts.delete(state);

      return Promise.resolve(entry !== undefined && entry.until > clock.now() ? entry.record : null);
    },
  };
}

/**
 * Values seen once, kept in this process's memory, for tests and a single development process. Refused in
 * production: a token replayed to another process would be accepted there.
 *
 * @example
 * ```ts
 * const replays = memoryReplayCache({ production: process.env.NODE_ENV === "production" });
 * ```
 */
export function memoryReplayCache(options: MemoryStoreOptions): ReplayCache {
  refuseInProduction(options, "memoryReplayCache");
  const clock = options.clock ?? systemClock;
  const seen = new Map<string, number>();

  return {
    claim(key, ttl) {
      const now = clock.now();
      for (const [value, until] of seen) {
        if (until <= now) {
          seen.delete(value);
        }
      }
      if (seen.has(key)) {
        return Promise.resolve(false);
      }
      seen.set(key, now + ttl * 1000);

      return Promise.resolve(true);
    },
  };
}

function refuseInProduction(options: MemoryStoreOptions, name: string): void {
  if (options.production) {
    throw new Error(
      `${name} keeps sessions in one process's memory, and is refused in production: use a shared store, such as Redis.`,
    );
  }
}
