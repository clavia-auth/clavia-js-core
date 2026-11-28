import * as oauth from "oauth4webapi";

import type { Clock } from "../clock.js";
import { ManagementError, unreachable } from "./error.js";

/** A machine token renewed this long before it expires (docs/design/sdks.md §2, *Management token*). */
const AHEAD_MS = 60_000;

export interface ClientCredentialsOptions {
  readonly issuer: URL;
  readonly audience: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly clientAuthentication: "client_secret_basic" | "client_secret_post";
  readonly scopes: readonly string[];
  readonly fetch: typeof fetch;
  readonly clock: Clock;
}

interface Token {
  readonly value: string;
  /** When it stops being used: a minute before `exp`. */
  readonly until: number;
}

/**
 * The client's own access token for the Management API, by the client credentials grant (RFC 6749 §4.4),
 * with the token endpoint read from the issuer's discovery document (OpenID Connect Discovery §4).
 *
 * The token is kept until a minute before it expires, and one request is in flight at a time: callers that
 * arrive while it is being fetched wait for that one. A machine token has no refresh token, so a second fetch
 * would only be waste, never a replay; a guard in the process is enough.
 */
export class ClientCredentials {
  readonly #options: ClientCredentialsOptions;
  #server: Promise<oauth.AuthorizationServer> | null = null;
  #token: Token | null = null;
  #pending: Promise<string> | null = null;

  constructor(options: ClientCredentialsOptions) {
    this.#options = options;
  }

  /** A token good for at least another minute. */
  token(): Promise<string> {
    const token = this.#token;
    if (token !== null && this.#options.clock.now() < token.until) {
      return Promise.resolve(token.value);
    }
    this.#pending ??= this.#fetch().finally(() => {
      this.#pending = null;
    });

    return this.#pending;
  }

  /**
   * Forgets `value` if it is still the token kept, so the next {@link token} fetches another. A token that
   * was already replaced is left alone: several calls refused with the same token renew it once.
   */
  forget(value: string): void {
    if (this.#token?.value === value) {
      this.#token = null;
    }
  }

  async #fetch(): Promise<string> {
    const { audience, clientId, clientSecret, clientAuthentication, scopes, clock } = this.#options;
    const server = await this.#discover();
    const client: oauth.Client = { client_id: clientId };
    const authentication =
      clientAuthentication === "client_secret_post"
        ? oauth.ClientSecretPost(clientSecret)
        : oauth.ClientSecretBasic(clientSecret);
    const parameters = new URLSearchParams({ audience });
    if (scopes.length > 0) {
      parameters.set("scope", scopes.join(" "));
    }

    let response: oauth.TokenEndpointResponse;
    try {
      const answer = await oauth.clientCredentialsGrantRequest(
        server,
        client,
        authentication,
        parameters,
        this.#httpOptions(),
      );
      response = await oauth.processClientCredentialsResponse(server, client, answer);
    } catch (cause) {
      throw tokenRefusal(cause);
    }

    const now = clock.now();
    const lifetime = typeof response.expires_in === "number" ? response.expires_in * 1000 : 0;
    // A token that expires within the minute is used for this call and not kept.
    this.#token = lifetime > AHEAD_MS ? { value: response.access_token, until: now + lifetime - AHEAD_MS } : null;

    return response.access_token;
  }

  #discover(): Promise<oauth.AuthorizationServer> {
    const issuer = this.#options.issuer;
    this.#server ??= oauth
      .discoveryRequest(issuer, { algorithm: "oidc", ...this.#httpOptions() })
      // The document must name this issuer, exactly (Discovery §4.3).
      .then((response) => oauth.processDiscoveryResponse(issuer, response))
      .catch((cause: unknown) => {
        // A failed discovery is tried again on the next call.
        this.#server = null;
        throw tokenRefusal(cause);
      });

    return this.#server;
  }

  #httpOptions() {
    return {
      [oauth.customFetch]: this.#options.fetch,
      // Plain http only to a loopback issuer, which createManagementClient has already checked: development.
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- deprecated to stand out, as it does here
      ...(this.#options.issuer.protocol === "http:" ? { [oauth.allowInsecureRequests]: true } : {}),
    };
  }
}

/**
 * The issuer refused the client, or answered with something that cannot be used. Its `error` code is kept,
 * its `error_description` is not: a provider's words never reach a page (docs/design/sdks.md §2, *Errors*).
 */
function tokenRefusal(cause: unknown): ManagementError {
  if (cause instanceof ManagementError) {
    return cause;
  }
  if (cause instanceof oauth.ResponseBodyError) {
    return new ManagementError({ status: cause.status, title: cause.error, cause });
  }
  if (cause instanceof oauth.WWWAuthenticateChallengeError) {
    const error = cause.cause[0]?.parameters.error;

    return new ManagementError({
      status: cause.status,
      title: error ?? "The issuer refused the client",
      challenge: cause.response.headers.get("WWW-Authenticate"),
      cause,
    });
  }
  if (cause instanceof oauth.OperationProcessingError) {
    return new ManagementError({ status: null, title: "The issuer's answer was refused", cause });
  }

  return unreachable(cause);
}
