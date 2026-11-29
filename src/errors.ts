import { TokenRefused } from "./api/refused.js";
import { ManagementError } from "./management/error.js";
import { SignInRefused } from "./sign-in/refused.js";
import { StepUpRequired } from "./sign-in/step-up.js";

/**
 * Every error the SDK raises on purpose: a closed set, each member with a `_tag`, so an adapter maps them one
 * to one and a `switch` over `_tag` is exhaustive.
 *
 * @example
 * ```ts
 * function describe(error: ClaviaError): string {
 *   switch (error._tag) {
 *     case "ManagementError":
 *       return `The Management API answered ${error.status ?? "nothing"}`;
 *     case "SignInRefused":
 *       return `The sign-in was refused: ${error.reason}`;
 *     case "StepUpRequired":
 *       return `The API asks for a stronger sign-in: ${error.acrValues ?? ""}`;
 *     case "TokenRefused":
 *       return `An access token was refused: ${error.reason}`;
 *   }
 * }
 * ```
 */
export type ClaviaError = ManagementError | SignInRefused | StepUpRequired | TokenRefused;

/** Whether `value` is one of the SDK's own errors ({@link ClaviaError}). */
export function isClaviaError(value: unknown): value is ClaviaError {
  return (
    value instanceof ManagementError ||
    value instanceof SignInRefused ||
    value instanceof StepUpRequired ||
    value instanceof TokenRefused
  );
}
