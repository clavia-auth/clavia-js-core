// One application signing people in with several issuers, the issuer chosen per request (clavia's
// `docs/design/multi-tenancy-organisations.md` §2, *The dashboard of every tenant*): a `createClavia` per issuer, made
// when first asked for and kept, all on the same stores, session keys and client credential.

import { refuseInBrowser } from "../urls.js";
import { isHandle } from "../session/handle.js";
import { type Clavia, makeClavia } from "./clavia.js";
import { cookieNames, readCookie } from "./cookies.js";
import type { ClaviaOptions } from "./options.js";
import type { CurrentSession } from "./session.js";

/** The most issuers kept at once: past it, the one asked for least recently is made again when next asked for. */
const MOST_ISSUERS = 1000;

/** The issuer a request is for, and the application as it is served for that issuer. */
export interface IssuerChoice {
  /** The issuer, as for {@link createClavia}: `https://auth.acme.example.com`. */
  readonly issuer: string | URL;
  /** The application's origin the request came on, as for {@link createClavia}: `https://management.acme.example.com`. */
  readonly appUrl: string | URL;
  /** The client registered with this issuer, when it is not the same everywhere. */
  readonly clientId?: string;
  /**
   * The API the session's access token is for, at this issuer (its identifier), when it is not the same everywhere: a
   * tenant's own Management API, at `https://management.{tenant}.example.com/api/v1/`.
   */
  readonly audience?: string;
}

/** Everything {@link createClaviaPerIssuer} is configured with: `createClavia`'s options, but the issuer is chosen. */
export interface ClaviaPerIssuerOptions extends Omit<ClaviaOptions, "issuer" | "appUrl" | "clientId"> {
  /**
   * The issuer `request` is for, or `null` when it is for none (an unknown host): then every route answers `404`
   * and no session exists. Decided from what the request names (its host), against the issuers this application
   * serves; never trust a host the application has not checked. Called for every request; cache what it reads.
   */
  readonly issuerFor: (request: Request) => IssuerChoice | null | Promise<IssuerChoice | null>;
  /** The client, when every issuer has it under the same id (the dashboard's `clavia-dashboard`). */
  readonly clientId?: string;
}

/** {@link Clavia}, for whichever issuer each request is for. */
export interface ClaviaPerIssuer extends Clavia {
  /** The `createClavia` of the issuer `request` is for, or `null` when it is for none. */
  for(request: Request): Promise<Clavia | null>;
}

/**
 * Clavia for an application that signs people in with several issuers from one process: the issuer, the
 * application's origin and the client are chosen per request (`issuerFor`), each served as {@link createClavia}
 * serves one. A multi-tenant application, such as Clavia's dashboard served on every tenant's own host, gives the
 * issuer its host stands for.
 *
 * Every option but the issuer is shared, the stores included, and nothing crosses issuers: a session is served on
 * the issuer it was made with alone (a handle carried to another host is no session there), a back-channel logout
 * ends only its own issuer's sessions, and a client key opens each issuer's client with an assertion naming that
 * issuer (`aud`). Every option is checked at the first request for each issuer: check them in a test.
 *
 * @example
 * ```ts
 * import { createClaviaPerIssuer } from "@clavia-auth/core";
 *
 * const ROOT = "example.com";
 * const clavia = createClaviaPerIssuer({
 *   clientId: "clavia-dashboard",
 *   clientKey: JSON.parse(process.env.CLAVIA_CLIENT_KEY!),
 *   sessionKey: process.env.CLAVIA_SESSION_KEY!,
 *   sessions, attempts, replayCache,
 *   // management.{tenant}.example.com signs in with auth.{tenant}.example.com
 *   issuerFor: (request) => {
 *     const host = new URL(request.url).hostname;
 *     const tenant = /^management\.(?:([a-z0-9-]+)\.)?example\.com$/.exec(host);
 *     if (tenant === null) return null;
 *     return { issuer: `https://${host.replace(/^management\./, "auth.")}`, appUrl: `https://${host}` };
 *   },
 * });
 * export default { fetch: (request: Request) => clavia.handle(request) };
 * ```
 */
export function createClaviaPerIssuer(options: ClaviaPerIssuerOptions): ClaviaPerIssuer {
  refuseInBrowser("createClaviaPerIssuer");
  const { issuerFor, ...shared } = options;
  if (typeof issuerFor !== "function") {
    throw new TypeError("issuerFor is required: the issuer each request is for, or null.");
  }
  const made = new Map<string, Clavia>();

  const of = (choice: IssuerChoice): Clavia => {
    const issuer = new URL(choice.issuer).href;
    const appUrl = new URL(choice.appUrl).href;
    const clientId = choice.clientId ?? shared.clientId;
    if (clientId === undefined) {
      throw new TypeError("clientId is required: as an option, or for each issuer from issuerFor.");
    }
    const audience = choice.audience ?? shared.audience;
    const key = JSON.stringify([issuer, appUrl, clientId, audience ?? null]);
    let clavia = made.get(key);
    if (clavia === undefined) {
      clavia = makeClavia(
        { ...shared, issuer, appUrl, clientId, ...(audience === undefined ? {} : { audience }) },
        true,
      );
      if (made.size >= MOST_ISSUERS) {
        const oldest = made.keys().next();
        if (oldest.done !== true) {
          made.delete(oldest.value);
        }
      }
    } else {
      made.delete(key);
    }
    made.set(key, clavia);

    return clavia;
  };

  const forRequest = async (request: Request): Promise<Clavia | null> => {
    const choice = await issuerFor(request);

    return choice === null ? null : of(choice);
  };

  return {
    for: forRequest,
    async handle(request) {
      return (await forRequest(request))?.handle(request) ?? new Response("Not found.", { status: 404 });
    },
    async session(request): Promise<CurrentSession | null> {
      return (await forRequest(request))?.session(request) ?? null;
    },
    async accessToken(request) {
      return (await forRequest(request))?.accessToken(request) ?? null;
    },
    async idToken(request) {
      return (await forRequest(request))?.idToken(request) ?? null;
    },
    async fetch(request, input, init) {
      return (await forRequest(request))?.fetch(request, input, init) ?? null;
    },
    hasSessionCookie(request) {
      // The cookie is named alike for every issuer: whether it opens a session there is `session()`'s question.
      return [true, false].some((secure) => isHandle(readCookie(request, cookieNames(secure).session)));
    },
  };
}
