// Sessions and sign-in attempts in Redis (clavia's docs/design/sdks.md §2 *Refresh*, §4): the lock that
// serialises refreshes across processes, and the indexes back-channel logout ends sessions by. Taken from the
// dashboard's src/adapters/session/redis-session-store.ts. Every write that touches more than one key is a Lua
// script, so it is atomic; that needs a standalone Redis (or Sentinel) 7.0 or later, not a Cluster.

import { toBase64Url, utf8 } from "../encoding.js";
import type { AttemptStore, HandleDigest, ReplayCache, SessionStore } from "../session/ports.js";

/**
 * The one method of a Redis client the stores use, as `ioredis` has it: a command and its arguments. Typed here
 * rather than imported, so the package carries no Node.js types; an `ioredis` client fits as it is.
 */
export interface RedisClient {
  call(command: string, ...args: (string | number)[]): Promise<unknown>;
}

/** What the Redis stores take. */
export interface RedisStoreOptions {
  /** Prepended to every key, to share a Redis with other data: `clavia:` by default. */
  readonly prefix?: string;
  /** How long a session's lock is held at most, in milliseconds: 10 seconds by default, far longer than a refresh. */
  readonly lockLease?: number;
  /**
   * How long a caller waits for another's lock before giving up, in milliseconds: 15 seconds by default, longer
   * than a lease, so a lock left by a process that died is waited out rather than reported.
   */
  readonly lockWait?: number;
}

const DEFAULT_PREFIX = "clavia:";
const DEFAULT_LEASE = 10_000;
const DEFAULT_WAIT = 15_000;

// KEYS: the session, the set of its index keys, then each index. ARGV: the record, the TTL, the session's key.
// An index lives as long as its longest session: EXPIRE NX sets a first TTL, GT only ever extends it.
const CREATE = `
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
redis.call('DEL', KEYS[2])
for i = 3, #KEYS do
  redis.call('SADD', KEYS[i], ARGV[3])
  redis.call('EXPIRE', KEYS[i], ARGV[2], 'NX')
  redis.call('EXPIRE', KEYS[i], ARGV[2], 'GT')
  redis.call('SADD', KEYS[2], KEYS[i])
end
redis.call('EXPIRE', KEYS[2], ARGV[2])
return 1`;

// KEYS: the session, the set of its index keys. ARGV: the record, the TTL. Nothing when the session is gone (XX):
// a refresh that ends after a sign-out does not bring the session back.
const SAVE = `
if not redis.call('SET', KEYS[1], ARGV[1], 'XX', 'EX', ARGV[2]) then
  return 0
end
redis.call('EXPIRE', KEYS[2], ARGV[2])
for _, index in ipairs(redis.call('SMEMBERS', KEYS[2])) do
  redis.call('EXPIRE', index, ARGV[2], 'NX')
  redis.call('EXPIRE', index, ARGV[2], 'GT')
end
return 1`;

// KEYS: the session, the set of its index keys. ARGV: the session's key. Returns the record, or nil.
const DESTROY = `
local record = redis.call('GET', KEYS[1])
redis.call('DEL', KEYS[1])
for _, index in ipairs(redis.call('SMEMBERS', KEYS[2])) do
  redis.call('SREM', index, ARGV[1])
end
redis.call('DEL', KEYS[2])
return record`;

// KEYS: an index. ARGV: the prefix. Ends every session the index names, counting only those still there.
const DESTROY_INDEXED = `
local count = 0
for _, key in ipairs(redis.call('SMEMBERS', KEYS[1])) do
  local indexes = ARGV[1] .. 'indexes:' .. key
  count = count + redis.call('DEL', ARGV[1] .. 'session:' .. key)
  for _, index in ipairs(redis.call('SMEMBERS', indexes)) do
    redis.call('SREM', index, key)
  end
  redis.call('DEL', indexes)
end
redis.call('DEL', KEYS[1])
return count`;

// KEYS: the lock. ARGV: the holder's token. Releases the lock only for its holder: a lease that ran out may now
// be somebody else's.
const RELEASE = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0`;

/**
 * Sessions in Redis, shared by every process of the application: the store to run in production.
 *
 * A session is kept under `{prefix}session:{digest of its handle}`, sealed, with two indexes (by `sid` and by
 * `sub`, each by its SHA-256) for back-channel logout. `exclusively()` takes `{prefix}lock:{digest}` with
 * `SET NX PX` and a random token, waits while another process holds it, and releases it with a script that
 * checks the token; a process that dies holding it frees it when the lease ends.
 *
 * Needs a standalone Redis (or Sentinel) 7.0 or later; not a Cluster.
 *
 * @example
 * ```ts
 * import { Redis } from "ioredis";
 * import { redisSessionStore } from "@clavia-auth/core/redis";
 *
 * const sessions = redisSessionStore(new Redis(process.env.REDIS_URL!));
 * ```
 */
export function redisSessionStore(redis: RedisClient, options: RedisStoreOptions = {}): SessionStore {
  const prefix = options.prefix ?? DEFAULT_PREFIX;
  const lease = positive(options.lockLease ?? DEFAULT_LEASE, "lockLease");
  const wait = positive(options.lockWait ?? DEFAULT_WAIT, "lockWait");
  const session = (key: HandleDigest) => `${prefix}session:${key}`;
  const indexes = (key: HandleDigest) => `${prefix}indexes:${key}`;
  const index = async (kind: "sid" | "sub", value: string) => `${prefix}${kind}:${await sha256(value)}`;

  return {
    async create(key, record, ttl, { sid, sub }) {
      const keys = [session(key), indexes(key), await index("sub", sub)];
      if (sid !== null) {
        keys.push(await index("sid", sid));
      }
      await redis.call("EVAL", CREATE, keys.length, ...keys, record, seconds(ttl), key);
    },
    async read(key) {
      return text(await redis.call("GET", session(key)));
    },
    async save(key, record, ttl) {
      await redis.call("EVAL", SAVE, 2, session(key), indexes(key), record, seconds(ttl));
    },
    async destroy(key) {
      return text(await redis.call("EVAL", DESTROY, 2, session(key), indexes(key), key));
    },
    async destroyBySid(sid) {
      return Number(await redis.call("EVAL", DESTROY_INDEXED, 1, await index("sid", sid), prefix));
    },
    async destroyBySubject(sub) {
      return Number(await redis.call("EVAL", DESTROY_INDEXED, 1, await index("sub", sub), prefix));
    },
    async exclusively(key, work) {
      const lock = `${prefix}lock:${key}`;
      const token = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
      const deadline = Date.now() + wait;
      let pause = 10;
      while ((await redis.call("SET", lock, token, "NX", "PX", lease)) !== "OK") {
        if (Date.now() >= deadline) {
          throw new Error(`The lock of a session was held by another caller for ${String(wait)} ms; nothing was done.`);
        }
        await sleep(pause);
        pause = Math.min(pause * 2, 200);
      }
      try {
        return await work();
      } finally {
        await redis.call("EVAL", RELEASE, 1, lock, token);
      }
    },
  };
}

/**
 * Sign-in attempts in Redis, under `{prefix}attempt:{state}`, each taken once (`GETDEL`, Redis 6.2 or later).
 *
 * @example
 * ```ts
 * import { Redis } from "ioredis";
 * import { redisAttemptStore } from "@clavia-auth/core/redis";
 *
 * const attempts = redisAttemptStore(new Redis(process.env.REDIS_URL!));
 * ```
 */
export function redisAttemptStore(redis: RedisClient, options: Pick<RedisStoreOptions, "prefix"> = {}): AttemptStore {
  const prefix = options.prefix ?? DEFAULT_PREFIX;
  const attempt = (state: string) => `${prefix}attempt:${state}`;

  return {
    async put(record, state, ttl) {
      await redis.call("SET", attempt(state), record, "EX", seconds(ttl));
    },
    async take(state) {
      return text(await redis.call("GETDEL", attempt(state)));
    },
  };
}

/**
 * Values seen once, in Redis, under `{prefix}replay:{key}` (`SET NX EX`): a back-channel logout token is accepted
 * once across every process of the application.
 *
 * @example
 * ```ts
 * import { Redis } from "ioredis";
 * import { redisReplayCache } from "@clavia-auth/core/redis";
 *
 * const replays = redisReplayCache(new Redis(process.env.REDIS_URL!));
 * ```
 */
export function redisReplayCache(redis: RedisClient, options: Pick<RedisStoreOptions, "prefix"> = {}): ReplayCache {
  const prefix = options.prefix ?? DEFAULT_PREFIX;

  return {
    async claim(key, ttl) {
      return (await redis.call("SET", `${prefix}replay:${key}`, "1", "NX", "EX", seconds(ttl))) === "OK";
    },
  };
}

async function sha256(value: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(value))));
}

/** A TTL Redis takes: whole seconds, at least one. */
function seconds(ttl: number): number {
  return Math.max(1, Math.ceil(ttl));
}

function positive(value: number, name: string): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new TypeError(`${name} must be a positive number of milliseconds.`);
  }

  return value;
}

/** A string reply, or `null`; a Buffer (a client set to return them) as its UTF-8 text. */
function text(reply: unknown): string | null {
  if (reply === null || reply === undefined) {
    return null;
  }
  if (typeof reply === "string") {
    return reply;
  }
  if (reply instanceof Uint8Array) {
    return new TextDecoder().decode(reply);
  }

  throw new TypeError("Redis answered with something that is not a string.");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
