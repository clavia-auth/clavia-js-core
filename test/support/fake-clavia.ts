/**
 * A Clavia that answers through the `fetch` port: discovery, the token endpoint, and whatever Management API
 * routes a test gives it. It records every request it is sent, as it arrived.
 */

export const ISSUER = "https://auth.example.com";
export const BASE_URL = "https://management.example.com/api/v1";
export const AUDIENCE = "https://management.example.com/api/v1/";
export const CLIENT_ID = "machine";
export const CLIENT_SECRET = "s3cr3t-never-shown";

export interface Seen {
  readonly method: string;
  readonly url: URL;
  readonly headers: Headers;
  readonly body: string;
  readonly redirect: RequestRedirect;
}

export type Route = (request: Seen) => Response | Promise<Response>;

export interface FakeClaviaOptions {
  /** The issuer the discovery document names. */
  issuer?: string;
  /** Seconds a token lives (`expires_in`). */
  expiresIn?: number;
  /** Answers the token endpoint instead of issuing a token. */
  token?: Route;
}

export class FakeClavia {
  readonly seen: Seen[] = [];
  readonly routes = new Map<string, Route>();
  issued = 0;
  #options: FakeClaviaOptions;

  constructor(options: FakeClaviaOptions = {}) {
    this.#options = options;
  }

  /** Answers `METHOD /path` (the path from the origin, `/api/v1/users`). */
  on(method: string, path: string, route: Route): this {
    this.routes.set(`${method} ${path}`, route);

    return this;
  }

  requests(path: string): Seen[] {
    return this.seen.filter((request) => request.url.pathname === path);
  }

  readonly fetch: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    if (request.signal.aborted) {
      throw new DOMException("The operation was aborted.", "AbortError");
    }
    const seen: Seen = {
      method: request.method,
      url: new URL(request.url),
      headers: request.headers,
      body: await request.text(),
      redirect: request.redirect,
    };
    this.seen.push(seen);
    // Let the callers waiting on the same token pile up, as they would on a network.
    await new Promise((resolve) => setTimeout(resolve, 1));

    if (seen.url.href === `${ISSUER}/.well-known/openid-configuration`) {
      return Response.json({
        issuer: this.#options.issuer ?? ISSUER,
        token_endpoint: `${ISSUER}/oauth2/token`,
        token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
      });
    }
    if (seen.url.href === `${ISSUER}/oauth2/token`) {
      if (this.#options.token !== undefined) {
        return this.#options.token(seen);
      }
      this.issued += 1;

      return Response.json(
        { access_token: `token-${this.issued}`, token_type: "Bearer", expires_in: this.#options.expiresIn ?? 300 },
        { headers: { "Cache-Control": "no-store" } },
      );
    }
    const route = this.routes.get(`${seen.method} ${seen.url.pathname}`);
    if (route === undefined) {
      return problem(404, "Not Found", `No route for ${seen.method} ${seen.url.pathname} in this test.`);
    }

    return route(seen);
  };
}

export function problem(status: number, title: string, detail: string, extra: Record<string, unknown> = {}): Response {
  return new Response(JSON.stringify({ type: "about:blank", title, status, detail, ...extra }), {
    status,
    headers: { "Content-Type": "application/problem+json" },
  });
}

export function bearerError(error: string, extra = ""): Response {
  return new Response(JSON.stringify({ error, error_description: "Described." }), {
    status: 401,
    headers: { "Content-Type": "application/json", "WWW-Authenticate": `Bearer error="${error}"${extra}` },
  });
}

/** A movable clock. */
export function clock(start = Date.parse("2026-11-28T12:00:00Z")) {
  let now = start;

  return {
    now: () => now,
    advance: (ms: number) => {
      now += ms;
    },
  };
}
