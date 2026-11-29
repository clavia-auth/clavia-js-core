// An API checking Clavia's access tokens on @clavia-auth/core alone: no framework, Node.js's own HTTP server.
// Run it with `node examples/api/server.ts` (Node.js 22.18 or later runs TypeScript as it is) after `npm run build`;
// examples/api/README.md says what to set.

import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";

import { memoryReplayCache } from "@clavia-auth/core";
import { createVerifier, TokenRefused } from "@clavia-auth/core/api";
import { redisReplayCache } from "@clavia-auth/core/redis";
import { Redis } from "ioredis";

const env = (name: string): string => {
  const value = process.env[name];
  if (value === undefined || value === "") {
    throw new Error(`${name} is not set: see examples/api/README.md.`);
  }

  return value;
};

/** An optional setting, or `undefined`. */
const optional = (name: string): string | undefined => {
  const value = process.env[name];

  return value === undefined || value === "" ? undefined : value;
};

const redisUrl = optional("REDIS_URL");
const introspectionClient = optional("CLAVIA_API_CLIENT_ID");
const issuerFetchOverride = await issuerFetch();

const verifier = createVerifier({
  issuer: env("CLAVIA_ISSUER"),
  // The API's identifier at Clavia: a token for another API is refused.
  audience: env("CLAVIA_API_AUDIENCE"),
  // Where callers reach this API: what a DPoP proof must name, whatever the request's Host says.
  url: env("CLAVIA_API_URL"),
  // Each DPoP proof accepted once: shared by every process with Redis, this process alone without.
  replayCache:
    redisUrl === undefined ? memoryReplayCache({ production: false }) : redisReplayCache(new Redis(redisUrl)),
  // Opaque tokens (Clavia's default) are checked at the introspection endpoint, as this client.
  ...(introspectionClient === undefined
    ? {}
    : { introspection: { clientId: introspectionClient, clientSecret: env("CLAVIA_API_CLIENT_SECRET") } }),
  ...(issuerFetchOverride === undefined ? {} : { fetch: issuerFetchOverride }),
});
const metadata = verifier.metadataRoute();

/** The API's routes: reading reports takes `read:reports`, writing them `write:reports`. */
async function route(request: Request): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === new URL(verifier.metadataUrl).pathname) {
    return metadata(request);
  }
  if (url.pathname !== "/reports") {
    return new Response("Not found.", { status: 404 });
  }
  const scope = request.method === "GET" ? "read:reports" : "write:reports";
  try {
    const token = await verifier.verify(request, { scopes: [scope] });

    // Who the token acts for and how it was checked; never the token itself.
    return Response.json({
      sub: token.sub,
      clientId: token.clientId,
      scopes: token.scopes,
      checkedBy: token.checkedBy,
      bound: token.jkt !== null,
    });
  } catch (error) {
    if (error instanceof TokenRefused) {
      return error.response();
    }
    throw error;
  }
}

const port = Number(process.env.PORT ?? "3001");
createServer((incoming, outgoing) => {
  void serve(incoming, outgoing);
}).listen(port, () => {
  console.log(`The example API is listening on ${env("CLAVIA_API_URL")} (port ${String(port)}).`);
});

/** Node.js's request as a Fetch API `Request`, and the `Response` written back. */
async function serve(incoming: IncomingMessage, outgoing: ServerResponse): Promise<void> {
  const headers = new Headers();
  for (const [name, value] of Object.entries(incoming.headers)) {
    for (const one of Array.isArray(value) ? value : value === undefined ? [] : [value]) {
      headers.append(name, one);
    }
  }
  const chunks: Buffer[] = [];
  for await (const chunk of incoming) {
    chunks.push(chunk as Buffer);
  }
  const method = incoming.method ?? "GET";
  const request = new Request(new URL(incoming.url ?? "/", `http://${incoming.headers.host ?? "localhost"}`), {
    method,
    headers,
    ...(method === "GET" || method === "HEAD" ? {} : { body: Buffer.concat(chunks) }),
  });
  let response: Response;
  try {
    response = await route(request);
  } catch (error) {
    console.error(error);
    response = new Response("Something went wrong.", { status: 500 });
  }
  outgoing.writeHead(response.status, Object.fromEntries(response.headers));
  outgoing.end(Buffer.from(await response.arrayBuffer()));
}

/**
 * For the end-to-end tests: Clavia's names reached at `CLAVIA_EXAMPLE_CONNECT_TO` (`address:port`), trusting the
 * stack's own CA (`CLAVIA_EXAMPLE_CA`). Unset, the global fetch.
 */
async function issuerFetch(): Promise<typeof fetch | undefined> {
  const connectTo = optional("CLAVIA_EXAMPLE_CONNECT_TO");
  if (connectTo === undefined) {
    return undefined;
  }
  const { Agent, buildConnector, fetch: undiciFetch } = await import("undici");
  const [address = "127.0.0.1", connectPort = "443"] = connectTo.split(":");
  const connect = buildConnector({ ca: readFileSync(env("CLAVIA_EXAMPLE_CA"), "utf8") });
  const dispatcher = new Agent({
    connect: (options, callback) => {
      connect({ ...options, hostname: address, port: connectPort, servername: options.hostname }, callback);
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
