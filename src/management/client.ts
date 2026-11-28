import createClient from "openapi-fetch";

import { type Clock, systemClock } from "../clock.js";
import { refusal, unreachable } from "./error.js";
import { managementOperations, type ManagementOperations, type ManagementScope } from "./generated/operations.js";
import type { paths } from "./generated/paths.js";
import { ClientCredentials } from "./token.js";

/** Every path of the contract starts here; the base URL names it, as the Management API's own URL does. */
const API_PATH = "/api/v1";

/** How to reach the Management API, and as whom. */
export interface ManagementClientOptions {
  /** The issuer, whose discovery document names the token endpoint: `https://auth.example.com`. */
  readonly issuer: string | URL;
  /**
   * The Management API's URL, as given, never worked out from the issuer: `https://management.example.com/api/v1`.
   * It ends with `/api/v1`.
   */
  readonly baseUrl: string | URL;
  /**
   * The Management API's identifier, as given: `https://management.example.com/api/v1/` by default, with
   * its slash, and whatever `CLAVIA_MANAGEMENT_API_IDENTIFIER` renames it to.
   */
  readonly audience: string;
  /** A confidential client granted on the Management API. */
  readonly clientId: string;
  readonly clientSecret: string;
  /** As the client is registered: `client_secret_basic` (the default) or `client_secret_post`. */
  readonly clientAuthentication?: "client_secret_basic" | "client_secret_post";
  /** The scopes to ask for; by default none is named, and the client grant's own apply. */
  readonly scopes?: readonly ManagementScope[];
  /** The Fetch API to call with; the global `fetch` by default. */
  readonly fetch?: typeof fetch;
  /** The time, to tell when the token is due; the system clock by default. */
  readonly clock?: Clock;
}

/**
 * The Management API, one method per operation of the contract, grouped by tag: `users.create`,
 * `clients.rotateSecret`. Every method resolves with what the API answered, or rejects with a
 * {@link ManagementError}.
 */
export type ManagementClient = ManagementOperations;

/**
 * A Management API client acting as a machine client, with its own access token by the client credentials
 * grant (docs/design/sdks.md §5.7).
 *
 * The token is kept until a minute before it expires, and fetched once at a time per client: make one client
 * per process and share it. A `401` takes a new token and the call is sent again, once; nothing else is
 * retried. A call never follows a redirect.
 *
 * Server-side only: the client holds a secret, and refuses to be made in a browser.
 *
 * @example
 * ```ts
 * import { createManagementClient, ManagementError } from "@clavia-auth/core/management";
 *
 * const clavia = createManagementClient({
 *   issuer: "https://auth.example.com",
 *   baseUrl: "https://management.example.com/api/v1",
 *   audience: "https://management.example.com/api/v1/",
 *   clientId: process.env.CLAVIA_MANAGEMENT_CLIENT_ID!,
 *   clientSecret: process.env.CLAVIA_MANAGEMENT_CLIENT_SECRET!,
 * });
 *
 * const user = await clavia.users.create({ email: "ada@example.com", name: "Ada" });
 * const page = await clavia.users.list({ q: "ada", per_page: 20 });
 * await clavia.users.update(user.id, { name: "Ada Lovelace" });
 * ```
 */
export function createManagementClient(options: ManagementClientOptions): ManagementClient {
  if (typeof (globalThis as { document?: unknown }).document !== "undefined") {
    throw new TypeError("createManagementClient holds a client secret and runs on a server only, not in a browser.");
  }
  const issuer = secureUrl(options.issuer, "issuer");
  const baseUrl = secureUrl(options.baseUrl, "baseUrl");
  const path = baseUrl.pathname.replace(/\/+$/, "");
  if (!path.endsWith(API_PATH) || baseUrl.search !== "" || baseUrl.hash !== "") {
    throw new TypeError(`baseUrl is the Management API's URL, ending with ${API_PATH}: ${baseUrl.href} does not.`);
  }
  for (const [name, value] of [
    ["audience", options.audience],
    ["clientId", options.clientId],
    ["clientSecret", options.clientSecret],
  ] as const) {
    if (typeof value !== "string" || value === "") {
      throw new TypeError(`${name} is required.`);
    }
  }

  const fetcher = options.fetch ?? globalThis.fetch.bind(globalThis);
  const clock = options.clock ?? systemClock;
  const credentials = new ClientCredentials({
    issuer,
    audience: options.audience,
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    clientAuthentication: options.clientAuthentication ?? "client_secret_basic",
    scopes: options.scopes ?? [],
    fetch: fetcher,
    clock,
  });

  const send = async (request: Request, token: string): Promise<Response> => {
    const headers = new Headers(request.headers);
    headers.set("Authorization", `Bearer ${token}`);
    headers.set("Accept", "application/json");
    try {
      return await fetcher(new Request(request, { headers, redirect: "manual" }));
    } catch (cause) {
      throw unreachable(cause);
    }
  };

  const http = createClient<paths>({
    baseUrl: baseUrl.origin + path.slice(0, -API_PATH.length),
    fetch: async (request: Request) => {
      // Kept to send again: a body can be read once.
      const again = request.clone();
      const token = await credentials.token();
      let response = await send(request, token);
      if (response.status === 401 && expired(response)) {
        credentials.forget(token);
        response = await send(again, await credentials.token());
      }
      if (!response.ok) {
        throw refusal(response, await body(response), clock.now());
      }

      return response;
    },
  });

  return managementOperations(http);
}

/**
 * A `401` a new token may cure: the token was refused (`invalid_token`), or none was taken. One that asks
 * for a stronger sign-in (`insufficient_user_authentication`, RFC 9470 §3) is not: a machine token never
 * gets one.
 */
function expired(response: Response): boolean {
  const challenge = response.headers.get("WWW-Authenticate") ?? "";
  const error = /(?:^|[\s,])error="?([\w-]+)"?/.exec(challenge)?.[1];

  return error === undefined || error === "invalid_token";
}

async function body(response: Response): Promise<unknown> {
  try {
    const text = await response.text();

    return text === "" ? null : (JSON.parse(text) as unknown);
  } catch {
    return null;
  }
}

/** https, or http to a loopback address in development; never credentials or a fragment in it. */
function secureUrl(value: string | URL, name: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new TypeError(`${name} is not a URL.`);
  }
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new TypeError(`${name} must be https (plain http only to localhost): ${url.origin}.`);
  }
  if (url.username !== "" || url.password !== "" || url.hash !== "") {
    throw new TypeError(`${name} must carry no credentials and no fragment.`);
  }

  return url;
}
