// An application signing people in with Clavia on @clavia-auth/core alone: no framework, Node.js's own HTTP
// server, sessions in Redis. Run it with `node examples/core/server.ts` (Node.js 22.18 or later runs TypeScript
// as it is) after `npm run build`; examples/core/README.md says what to set.

import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";

import { createClavia } from "@clavia-auth/core";
import { redisAttemptStore, redisSessionStore } from "@clavia-auth/core/redis";
import { Redis } from "ioredis";

const env = (name: string): string => {
  const value = process.env[name];
  if (value === undefined || value === "") {
    throw new Error(`${name} is not set: see examples/core/README.md.`);
  }

  return value;
};

const appUrl = new URL(env("CLAVIA_APP_URL"));
const redis = new Redis(env("REDIS_URL"));

const clavia = createClavia({
  issuer: env("CLAVIA_ISSUER"),
  clientId: env("CLAVIA_CLIENT_ID"),
  clientSecret: env("CLAVIA_CLIENT_SECRET"),
  appUrl,
  sessionKey: env("CLAVIA_SESSION_KEY").split(","),
  sessions: redisSessionStore(redis),
  attempts: redisAttemptStore(redis),
  fetch: await issuerFetch(),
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

  return new Request(new URL(incoming.url ?? "/", appUrl), {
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

const port = Number(process.env.PORT ?? appUrl.port);
createServer((incoming, outgoing) => {
  toRequest(incoming)
    .then(route)
    .then((response) => send(response, outgoing))
    .catch((error: unknown) => {
      // The error's kind only: a token or a secret never reaches a log.
      console.error("request failed:", error instanceof Error ? error.name : "unknown");
      outgoing.writeHead(500, { "Content-Type": "text/plain" }).end("Something went wrong.");
    });
}).listen(port, "127.0.0.1", () => {
  console.log(`listening on http://localhost:${String(port)}`);
});
