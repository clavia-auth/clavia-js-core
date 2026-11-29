/**
 * `@clavia-auth/core/api`: access token checks for an API that speaks the Fetch API's `Request` (Hono, Bun, Deno, a
 * Next.js route handler): JWT access tokens (RFC 9068), opaque ones by introspection (RFC 7662), the DPoP binding
 * (RFC 9449 §7), and refusals that render their RFC 6750 and RFC 9470 challenges (clavia's `docs/design/sdks.md`
 * §5.6).
 *
 * @example
 * ```ts
 * import { createVerifier, TokenRefused } from "@clavia-auth/core/api";
 *
 * const verifier = createVerifier({ issuer, audience, url: "https://reports.example.com", replayCache });
 * const token = await verifier.verify(request, { scopes: ["read:reports"], acr: "urn:example:mfa" });
 * // on TokenRefused: return error.response()
 * export const GET = verifier.metadataRoute(); // /.well-known/oauth-protected-resource (RFC 9728)
 * ```
 *
 * @module
 */

export {
  type AccessToken,
  createVerifier,
  type IntrospectionOptions,
  type Verifier,
  type VerifierOptions,
  type VerifyOptions,
} from "./verifier.js";
export { type ChallengeDetails, isTokenRefused, TokenRefused, type TokenRefusal } from "./refused.js";
