/**
 * `@clavia-auth/core`: the framework-free core of the Clavia SDKs, on the Fetch API, Web Crypto and Promises.
 *
 * The Management API client is `@clavia-auth/core/management`; sign-in and token checks follow
 * (clavia's `docs/design/sdks.md`).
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
