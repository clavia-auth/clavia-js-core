import createClient from "openapi-fetch";

import { type Clock, systemClock } from "../clock.js";
import { refuseInBrowser, secureUrl } from "../urls.js";
import { ManagementError, refusal, unreachable } from "./error.js";
import { managementOperations, type ManagementOperations, type ManagementScope } from "./generated/operations.js";
import type { paths } from "./generated/paths.js";
import { ClientCredentials } from "./token.js";

/** Every path of the contract starts here; the base URL names it, as the Management API's own URL does. */
const API_PATH = "/api/v1";

/** What both ways of calling the Management API take. */
interface ManagementClientBaseOptions {
  /**
   * The Management API's URL, as given, never worked out from the issuer: `https://management.example.com/api/v1`.
   * It ends with `/api/v1`.
   */
  readonly baseUrl: string | URL;
  /** The Fetch API to call with; the global `fetch` by default. */
  readonly fetch?: typeof fetch;
  /** The time, to tell when a token is due and how long `Retry-After` is; the system clock by default. */
  readonly clock?: Clock;
}

/**
 * How to reach the Management API, and as whom: as a machine client, with its own token by client credentials
 * ({@link MachineManagementClientOptions}), or with a token the application supplies, such as the signed-in
 * person's ({@link SuppliedTokenManagementClientOptions}). The two are exclusive.
 */
export type ManagementClientOptions = MachineManagementClientOptions | SuppliedTokenManagementClientOptions;

/** The Management API called as a machine client, with its own token by the client credentials grant. */
export interface MachineManagementClientOptions extends ManagementClientBaseOptions {
  /** The issuer, whose discovery document names the token endpoint: `https://auth.example.com`. */
  readonly issuer: string | URL;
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
  readonly accessToken?: never;
}

/**
 * The Management API called with a token the application supplies, such as the signed-in person's: they then see
 * only what their roles allow there.
 */
export interface SuppliedTokenManagementClientOptions extends ManagementClientBaseOptions {
  /**
   * The access token for the Management API, asked before every call and sent as `Bearer`. A `401` is not
   * retried: the token is the application's to renew, or the person's to sign in again for, or to step up for
   * from the challenge the {@link ManagementError} carries (`challenge`). When it throws, or gives no token, the
   * call rejects with a {@link ManagementError} whose `status` is `null`, the error it threw as `cause`.
   */
  readonly accessToken: () => string | Promise<string>;
  readonly issuer?: never;
  readonly audience?: never;
  readonly clientId?: never;
  readonly clientSecret?: never;
  readonly clientAuthentication?: never;
  readonly scopes?: never;
}

/** The options a machine client takes, which a supplied token leaves out. */
const MACHINE_OPTIONS = ["issuer", "audience", "clientId", "clientSecret", "clientAuthentication", "scopes"] as const;

/**
 * The Management API, one method per operation of the contract, grouped by tag: `users.create`,
 * `clients.rotateSecret`. Every method resolves with what the API answered, or rejects with a
 * {@link ManagementError}.
 */
export type ManagementClient = ManagementOperations;

type Transport = (request: Request) => Promise<Response>;

/**
 * A Management API client (docs/design/sdks.md §5.7), in one of two ways:
 *
 * - **As a machine client**, with its own access token by the client credentials grant. The token is kept until a
 *   minute before it expires, and fetched once at a time per client: make one client per process and share it. A
 *   `401` takes a new token and the call is sent again, once.
 * - **With a token the application supplies** (`accessToken`), such as the signed-in person's, asked before every
 *   call. A `401` is not retried: it is the application's to handle.
 *
 * Nothing else is retried, and a call never follows a redirect. Server-side only: it refuses to be made in a
 * browser.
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
 *
 * @example
 * ```ts
 * // As the person signed in, with their session's access token for the Management API's audience
 * // (`clavia.accessToken(request)` here; `accessToken()` with @clavia-auth/next).
 * const asPerson = createManagementClient({
 *   baseUrl: "https://management.example.com/api/v1",
 *   accessToken: async () => {
 *     const token = await clavia.accessToken(request);
 *     if (token === null) throw new Error("Not signed in.");
 *     return token;
 *   },
 * });
 * const users = await asPerson.users.list(); // what their roles allow
 * ```
 */
export function createManagementClient(options: ManagementClientOptions): ManagementClient {
  refuseInBrowser("createManagementClient");
  const baseUrl = secureUrl(options.baseUrl, "baseUrl");
  const path = baseUrl.pathname.replace(/\/+$/, "");
  if (!path.endsWith(API_PATH) || baseUrl.search !== "" || baseUrl.hash !== "") {
    throw new TypeError(`baseUrl is the Management API's URL, ending with ${API_PATH}: ${baseUrl.href} does not.`);
  }
  const fetcher = options.fetch ?? globalThis.fetch.bind(globalThis);
  const clock = options.clock ?? systemClock;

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
  const answer = async (response: Response): Promise<Response> => {
    if (!response.ok) {
      throw refusal(response, await body(response), clock.now());
    }

    return response;
  };
  const operations = (transport: Transport): ManagementClient =>
    managementOperations(
      createClient<paths>({ baseUrl: baseUrl.origin + path.slice(0, -API_PATH.length), fetch: transport }),
    );

  if (options.accessToken !== undefined) {
    const given = options as unknown as Record<string, unknown>;
    const mixed = MACHINE_OPTIONS.filter((name) => given[name] !== undefined);
    if (mixed.length > 0) {
      throw new TypeError(
        `accessToken is a token the application supplies, and ${mixed.join(", ")} a machine client's: pass one or the other.`,
      );
    }
    if (typeof options.accessToken !== "function") {
      throw new TypeError("accessToken is a function returning the access token.");
    }
    const supplied = options.accessToken;

    return operations(async (request) => answer(await send(request, await suppliedToken(supplied))));
  }

  return operations(machineTransport(options, send, answer, clock, fetcher));
}

/** The token the application supplies, or a {@link ManagementError} with no status when it gives none. */
async function suppliedToken(supplied: () => string | Promise<string>): Promise<string> {
  let token: unknown;
  try {
    token = await supplied();
  } catch (cause) {
    if (cause instanceof ManagementError) {
      throw cause;
    }
    throw new ManagementError({ status: null, title: "No access token for the Management API", cause });
  }
  if (typeof token !== "string" || token === "") {
    throw new ManagementError({ status: null, title: "No access token for the Management API" });
  }

  return token;
}

/** Calls as a machine client: its own token, renewed once on a `401` that a new token may cure. */
function machineTransport(
  options: MachineManagementClientOptions,
  send: (request: Request, token: string) => Promise<Response>,
  answer: (response: Response) => Promise<Response>,
  clock: Clock,
  fetcher: typeof fetch,
): Transport {
  const issuer = secureUrl(options.issuer, "issuer");
  for (const [name, value] of [
    ["audience", options.audience],
    ["clientId", options.clientId],
    ["clientSecret", options.clientSecret],
  ] as const) {
    if (typeof value !== "string" || value === "") {
      throw new TypeError(`${name} is required.`);
    }
  }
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

  return async (request) => {
    // Kept to send again: a body can be read once.
    const again = request.clone();
    const token = await credentials.token();
    let response = await send(request, token);
    if (response.status === 401 && expired(response)) {
      credentials.forget(token);
      response = await send(again, await credentials.token());
    }

    return answer(response);
  };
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
