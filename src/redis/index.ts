/**
 * `@clavia-auth/core/redis`: sessions and sign-in attempts in Redis, shared by every process of an application,
 * with the lock that serialises refreshes across them. On any client with `ioredis`'s `call()`; `ioredis` is an
 * optional peer dependency, needed only by an application that imports this entry point.
 *
 * @example
 * ```ts
 * import { Redis } from "ioredis";
 * import { redisAttemptStore, redisSessionStore } from "@clavia-auth/core/redis";
 *
 * const redis = new Redis(process.env.REDIS_URL!);
 * const sessions = redisSessionStore(redis);
 * const attempts = redisAttemptStore(redis);
 * const replays = redisReplayCache(redis);
 * ```
 *
 * @module
 */

export {
  type RedisClient,
  redisAttemptStore,
  redisReplayCache,
  redisSessionStore,
  type RedisStoreOptions,
} from "./stores.js";
