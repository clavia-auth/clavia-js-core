/**
 * `@clavia-auth/core`: the framework-free core of the Clavia SDKs, on the Fetch API, Web Crypto and Promises.
 *
 * The Management API client is `@clavia-auth/core/management`, access token checks for an API are
 * `@clavia-auth/core/api`. Here: sign-in as a backend for frontend
 * (`createClavia`), the errors, the clock, and the ports sessions and sign-in attempts are kept through, with
 * in-memory stores for tests and development; their contracts and a fake provider are
 * `@clavia-auth/core/testing`. Back-channel logout and step-up (RFC 9470) are part of sign-in.
 *
 * @example
 * ```ts
 * import { isClaviaError } from "@clavia-auth/core";
 *
 * if (isClaviaError(error) && error._tag === "SignInRefused") {
 *   // …
 * }
 * ```
 *
 * @module
 */

export { type ClaviaError, isClaviaError } from "./errors.js";
export { type Clock, systemClock } from "./clock.js";
export { ManagementError } from "./management/error.js";
export type { AttemptStore, HandleDigest, ReplayCache, Sealed, SessionIndex, SessionStore } from "./session/ports.js";
export {
  type JsonValue,
  MAX_SESSION_DATA_BYTES,
  type Person,
  type Session,
  type SignInAttempt,
  type TokenSet,
} from "./session/values.js";
export {
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
  type MemoryStoreOptions,
} from "./session/memory.js";
export { type Clavia, createClavia, SIGN_IN_ATTEMPT_LIFETIME } from "./sign-in/clavia.js";
export { type ClientKeyAlgorithm, clientPublicKeys } from "./sign-in/client-key.js";
export type { ClaviaOptions, ClientAuthentication, SignInDecision } from "./sign-in/options.js";
export {
  type ClaviaPerIssuer,
  type ClaviaPerIssuerOptions,
  createClaviaPerIssuer,
  type IssuerChoice,
} from "./sign-in/per-issuer.js";
export type { CurrentSession } from "./sign-in/session.js";
export { isSignInRefused, SignInRefused, type SignInRefusal } from "./sign-in/refused.js";
export { isStepUpRequired, StepUpRequired, stepUpRequired } from "./sign-in/step-up.js";
export { isTokenRefused, TokenRefused, type TokenRefusal } from "./api/refused.js";
