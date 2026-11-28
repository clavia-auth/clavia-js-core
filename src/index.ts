/**
 * `@clavia-auth/core`: the framework-free core of the Clavia SDKs, on the Fetch API, Web Crypto and Promises.
 *
 * The Management API client is `@clavia-auth/core/management`. Here: the errors, the clock, and the ports and
 * values sign-in stands on (where sessions and sign-in attempts are kept), with in-memory stores for tests and
 * development; their contracts are `@clavia-auth/core/testing`. Sign-in itself follows (clavia's
 * `docs/design/sdks.md`).
 *
 * @example
 * ```ts
 * import { isClaviaError } from "@clavia-auth/core";
 *
 * if (isClaviaError(error) && error._tag === "ManagementError") {
 *   // …
 * }
 * ```
 *
 * @module
 */

export { type ClaviaError, isClaviaError } from "./errors.js";
export { type Clock, systemClock } from "./clock.js";
export { ManagementError } from "./management/error.js";
export type { AttemptStore, HandleDigest, Sealed, SessionIndex, SessionStore } from "./session/ports.js";
export {
  type JsonValue,
  MAX_SESSION_DATA_BYTES,
  type Person,
  type Session,
  type SignInAttempt,
  type TokenSet,
} from "./session/values.js";
export { memoryAttemptStore, memorySessionStore, type MemoryStoreOptions } from "./session/memory.js";
