/**
 * `@clavia-auth/core/management`: a typed client for Clavia's Management API, generated from the document of
 * a stated Clavia release ({@link CONTRACT_RELEASE}), with its own client-credentials token.
 *
 * @example
 * ```ts
 * import { createManagementClient, type ManagementSchemas } from "@clavia-auth/core/management";
 *
 * const clavia = createManagementClient({
 *   issuer: "https://auth.example.com",
 *   baseUrl: "https://management.example.com/api/v1",
 *   audience: "https://management.example.com/api/v1/",
 *   clientId: process.env.CLAVIA_MANAGEMENT_CLIENT_ID!,
 *   clientSecret: process.env.CLAVIA_MANAGEMENT_CLIENT_SECRET!,
 * });
 *
 * const user: ManagementSchemas["User"] = await clavia.users.get("usr_…");
 * ```
 *
 * @module
 */

export {
  createManagementClient,
  type MachineManagementClientOptions,
  type ManagementClient,
  type ManagementClientOptions,
  type SuppliedTokenManagementClientOptions,
} from "./client.js";
export type { BinaryBody, CallOptions } from "./call.js";
export { isManagementError, ManagementError, type ManagementErrorInit, type ProblemDetail } from "./error.js";
export {
  CONTRACT_RELEASE,
  MANAGEMENT_SCOPES,
  type ManagementOperations,
  type ManagementScope,
  type AuditOperations,
  type ClientsOperations,
  type ConnectionsOperations,
  type InitialAccessTokensOperations,
  type ProvisioningTokensOperations,
  type ResourceServersOperations,
  type RolesOperations,
  type SamlKeysOperations,
  type SigningKeysOperations,
  type UsersOperations,
  type WebhooksOperations,
} from "./generated/operations.js";
export type { components, operations, paths } from "./generated/paths.js";
export type { Clock } from "../clock.js";

import type { components } from "./generated/paths.js";

/**
 * The contract's schemas by name, for the values the operations take and return.
 *
 * @example
 * ```ts
 * type User = ManagementSchemas["User"];
 * type NewUser = ManagementSchemas["UserCreate"];
 * ```
 */
export type ManagementSchemas = components["schemas"];
