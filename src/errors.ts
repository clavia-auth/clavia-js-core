import { ManagementError } from "./management/error.js";

/**
 * Every error the SDK raises on purpose: a closed set, each member with a `_tag`, so an adapter maps them one
 * to one and a `switch` over `_tag` is exhaustive. It grows with the SDK (sign-in, token checks); today it is
 * the Management API's refusal alone.
 *
 * @example
 * ```ts
 * function describe(error: ClaviaError): string {
 *   switch (error._tag) {
 *     case "ManagementError":
 *       return `The Management API answered ${error.status ?? "nothing"}`;
 *   }
 * }
 * ```
 */
export type ClaviaError = ManagementError;

/** Whether `value` is one of the SDK's own errors ({@link ClaviaError}). */
export function isClaviaError(value: unknown): value is ClaviaError {
  return value instanceof ManagementError;
}
