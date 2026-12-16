// An application signing people in with Clavia on @clavia-auth/core alone: no framework, Node.js's own HTTP
// server, sessions in Redis. Run it with `node examples/core/server.ts` (Node.js 22.18 or later runs TypeScript
// as it is) after `npm run build`; examples/core/README.md says what to set.

import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";

import {
  type Clavia,
  createClavia,
  createClaviaPerIssuer,
  isStepUpRequired,
  type IssuerChoice,
} from "@clavia-auth/core";
import { redisAttemptStore, redisReplayCache, redisSessionStore } from "@clavia-auth/core/redis";
import { Redis } from "ioredis";

const env = (name: string): string => {
  const value = process.env[name];
  if (value === undefined || value === "") {
    throw new Error(`${name} is not set: see examples/core/README.md.`);
  }

  return value;
};

/** An optional setting, or `undefined`. */
const optional = (name: string): string | undefined => {
  const value = process.env[name];

  return value === undefined || value === "" ? undefined : value;
};

/**
 * Several issuers, one per origin the application is served on (`CLAVIA_ISSUERS`: `origin issuer client_id`, comma
 * separated): a multi-tenant application, each tenant on its own host. Otherwise one issuer, `CLAVIA_ISSUER`.
 */
const issuers: readonly (IssuerChoice & { readonly appUrl: URL })[] = (optional("CLAVIA_ISSUERS") ?? "")
  .split(",")
  .filter((entry) => entry.trim() !== "")
  .map((entry) => {
    const [origin = "", issuer = "", clientId = ""] = entry.trim().split(/\s+/);

    return { appUrl: new URL(origin), issuer, clientId };
  });
const appUrl = issuers[0]?.appUrl ?? new URL(env("CLAVIA_APP_URL"));
const redis = new Redis(env("REDIS_URL"));
const stackFetch = await issuerFetch();
const audience = optional("CLAVIA_AUDIENCE");
const scopes = optional("CLAVIA_SCOPES")?.split(" ");
/** An API the /api page calls with the session's access token, if any: `CLAVIA_EXAMPLE_API`. */
const api = optional("CLAVIA_EXAMPLE_API");

/**
 * The client's credential: its private key (`CLAVIA_CLIENT_KEY`, a private JWK as JSON) for a client registered with
 * `private_key_jwt`, or its secret.
 */
const clientKey = optional("CLAVIA_CLIENT_KEY");
const credential =
  clientKey === undefined
    ? { clientSecret: env("CLAVIA_CLIENT_SECRET") }
    : { clientKey: JSON.parse(clientKey) as JsonWebKey };

const shared = {
  ...credential,
  sessionKey: env("CLAVIA_SESSION_KEY").split(","),
  ...(audience === undefined ? {} : { audience }),
  ...(scopes === undefined ? {} : { scopes }),
  sessions: redisSessionStore(redis),
  attempts: redisAttemptStore(redis),
  // Back-channel logout: each logout token accepted once, across every process.
  replayCache: redisReplayCache(redis),
  // DPoP (RFC 9449), for a client registered with dpop_bound_access_tokens: CLAVIA_DPOP=1.
  dpop: optional("CLAVIA_DPOP") === "1",
  ...(stackFetch === undefined ? {} : { fetch: stackFetch }),
};

const clavia: Clavia =
  issuers.length === 0
    ? createClavia({ ...shared, issuer: env("CLAVIA_ISSUER"), clientId: env("CLAVIA_CLIENT_ID"), appUrl })
    : createClaviaPerIssuer({
        ...shared,
        // The origin the request came on: one of those configured, or none (404).
        issuerFor: (request) => issuers.find((choice) => choice.appUrl.origin === new URL(request.url).origin) ?? null,
      });

/** The application's own pages; everything under /auth/ is Clavia's. */
async function route(request: Request): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname.startsWith("/auth/")) {
    return clavia.handle(request);
  }
  if (url.pathname === "/" && request.method === "GET") {
    const session = await clavia.session(request);
    if (session === null) {
      return page(`<p>Signed out.</p><p><a href="/auth/sign-in?return_to=/">Sign in</a></p>`);
    }
    const who = session.person.name ?? session.person.email ?? session.person.sub;

    return page(
      `<p id="person">Signed in as <strong>${escape(who)}</strong> (${escape(session.person.sub)}).</p>` +
        `<form method="post" action="/auth/sign-out"><button type="submit">Sign out</button></form>`,
    );
  }
  if (url.pathname === "/token" && request.method === "GET") {
    // The access token stays on the server: this page shows only a fingerprint of it, enough to tell two tokens
    // apart (the end-to-end test does) without ever showing one.
    const token = await clavia.accessToken(request);
    const body =
      token === null
        ? { signedIn: false }
        : { signedIn: true, fingerprint: createHash("sha256").update(token).digest("hex").slice(0, 16) };

    return Response.json(body, { headers: { "Cache-Control": "no-store" } });
  }
  if (url.pathname === "/api" && request.method === "GET" && api !== undefined) {
    // An API call on the server, with the session's token: as Bearer, or as DPoP with a proof when CLAVIA_DPOP is
    // on. An API that asks for a stronger sign-in (RFC 9470) sends the person to sign in again at that level, and
    // back here.
    try {
      const answer = await clavia.fetch(request, api);
      if (answer === null) {
        return Response.redirect(new URL("/auth/sign-in?return_to=/api", request.url), 303);
      }

      return page(`<p id="api">The API answered ${String(answer.status)}.</p>`);
    } catch (error) {
      if (isStepUpRequired(error)) {
        return Response.redirect(new URL(error.signInPath("/api"), request.url), 303);
      }
      throw error;
    }
  }

  return new Response("Not found.", { status: 404 });
}

function page(body: string): Response {
  return new Response(`<!doctype html><meta charset="utf-8"><title>Clavia example</title>${body}`, {
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
  });
}

function escape(text: string): string {
  return text.replace(/[&<>"']/g, (character) => `&#${String(character.charCodeAt(0))};`);
}

/** Node.js's request, as a Fetch API `Request` the core takes. */
async function toRequest(incoming: IncomingMessage): Promise<Request> {
  const headers = new Headers();
  for (const [name, value] of Object.entries(incoming.headers)) {
    for (const item of Array.isArray(value) ? value : value === undefined ? [] : [value]) {
      headers.append(name, item);
    }
  }
  const chunks: Buffer[] = [];
  for await (const chunk of incoming) {
    chunks.push(chunk as Buffer);
  }
  const method = incoming.method ?? "GET";

  // The origin the request came on, when it is one the application is served on; the first one otherwise.
  const host = incoming.headers.host;
  const origin = issuers.find((choice) => choice.appUrl.host === host)?.appUrl ?? appUrl;

  // The request target's path and query alone, on that origin: an absolute target (`GET http://elsewhere/`) never
  // moves the request, nor the addresses built from it, to another origin.
  // Set on a copy of the origin, never parsed again as a reference: a path such as `//elsewhere/` stays a path.
  const target = new URL(incoming.url ?? "/", "http://target.invalid");
  const url = new URL(origin);
  url.pathname = target.pathname;
  url.search = target.search;
  if (url.origin !== origin.origin) {
    throw new Error("A request target moved the origin.");
  }

  return new Request(url, {
    method,
    headers,
    body: method === "GET" || method === "HEAD" ? null : Buffer.concat(chunks),
  });
}

/** A Fetch API `Response`, written to Node.js's. Every `Set-Cookie` is kept apart. */
async function send(response: Response, outgoing: ServerResponse): Promise<void> {
  const headers: Record<string, string | string[]> = {};
  response.headers.forEach((value, name) => {
    if (name !== "set-cookie") {
      headers[name] = value;
    }
  });
  const cookies = response.headers.getSetCookie();
  if (cookies.length > 0) {
    headers["set-cookie"] = cookies;
  }
  outgoing.writeHead(response.status, headers);
  outgoing.end(Buffer.from(await response.arrayBuffer()));
}

/**
 * The global `fetch`, unless `CLAVIA_EXAMPLE_CONNECT_TO` (`address:port`) says the issuer's names are reached at
 * another address, as with Clavia's end-to-end stack: its names are then called as they are, over a connection to
 * that address, trusting `CLAVIA_EXAMPLE_CA` alone. A real deployment sets neither.
 */
async function issuerFetch(): Promise<typeof fetch | undefined> {
  const connectTo = process.env.CLAVIA_EXAMPLE_CONNECT_TO;
  if (connectTo === undefined || connectTo === "") {
    return undefined;
  }
  const { Agent, buildConnector, fetch: undiciFetch } = await import("undici");
  const [address = "127.0.0.1", port = "443"] = connectTo.split(":");
  const connect = buildConnector({ ca: readFileSync(env("CLAVIA_EXAMPLE_CA"), "utf8") });
  const dispatcher = new Agent({
    connect: (options, callback) => {
      connect({ ...options, hostname: address, port, servername: options.hostname }, callback);
    },
  });

  return async (input, init) => {
    const request = new Request(input, init);
    const response = await undiciFetch(request.url, {
      method: request.method,
      headers: [...request.headers],
      body: request.body === null ? null : await request.arrayBuffer(),
      redirect: request.redirect,
      signal: request.signal,
      dispatcher,
    });

    return new Response(response.body as BodyInit | null, {
      status: response.status,
      statusText: response.statusText,
      headers: [...response.headers],
    });
  };
}

function serve(incoming: IncomingMessage, outgoing: ServerResponse): void {
  toRequest(incoming)
    .then(route)
    .then((response) => send(response, outgoing))
    .catch((error: unknown) => {
      // The error's kind only: a token or a secret never reaches a log.
      console.error("request failed:", error instanceof Error ? error.name : "unknown");
      outgoing.writeHead(500, { "Content-Type": "text/plain" }).end("Something went wrong.");
    });
}

// The issuer posts logout tokens to the back-channel logout URI over https (Back-Channel Logout §2.2): with
// CLAVIA_EXAMPLE_BACKCHANNEL_PORT, a TLS certificate and its key, the example answers that route there too, on
// every interface, so the issuer (in a container, on Clavia's end-to-end stack) reaches it. Only that route.
const backchannelPort = optional("CLAVIA_EXAMPLE_BACKCHANNEL_PORT");
if (backchannelPort !== undefined) {
  createHttpsServer(
    { cert: readFileSync(env("CLAVIA_EXAMPLE_TLS_CERT")), key: readFileSync(env("CLAVIA_EXAMPLE_TLS_KEY")) },
    (incoming, outgoing) => {
      if (incoming.url !== "/auth/backchannel-logout") {
        outgoing.writeHead(404).end();

        return;
      }
      serve(incoming, outgoing);
    },
  ).listen(Number(backchannelPort), "0.0.0.0");
}

const port = Number(process.env.PORT ?? appUrl.port);
createServer(serve).listen(port, "127.0.0.1", () => {
  console.log(`listening on http://localhost:${String(port)}`);
});
