// Where Clavia's end-to-end stack is, and how to reach it: the settings test/e2e/README.md lists, as clavia's own
// Stack.php reads them.

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { Agent, buildConnector, fetch as undiciFetch } from "undici";

import { createManagementClient, type ManagementClient } from "../../../src/management/index.js";

export const DOMAIN = "clavia.test";
export const ISSUER = `https://auth.${DOMAIN}`;

export function setting(name: string, fallback: string): string {
  const value = process.env[name];

  return value === undefined || value === "" ? fallback : value;
}

export const work = setting("CLAVIA_E2E_WORK", "clavia/test/e2e/.work");
/** Where Caddy is published: the stack's names are reached there. */
export const address = setting("CLAVIA_E2E_ADDRESS", "127.0.0.1");
export const httpsPort = setting("CLAVIA_E2E_HTTPS_PORT", "443");
/** The CA of the stack's certificate, made on this machine by mkcert and trusted nowhere else. */
export const caPath = setting("CLAVIA_E2E_CA", `${work}/rootCA.pem`);
/** The stack's certificate, for `*.clavia.test`. */
export const certificatePath = `${work}/certs/${DOMAIN}.pem`;

/**
 * How Clavia's console is run in the stack: the compose service, then the command, space-separated. clavia's PHP
 * server is `php php bin/clavia`; clavia-server's `clavia /clavia`.
 */
const consoleCommand = setting("CLAVIA_E2E_CONSOLE", "php php bin/clavia")
  .split(" ")
  .filter((part) => part !== "");

/** Runs Clavia's console in the stack (`docker compose … exec`), as an operator does on the server, and its output. */
export function claviaConsole(...args: string[]): string {
  const compose = resolve(work, "..", "compose.yaml");

  return execFileSync("docker", ["compose", "-f", compose, "exec", "-T", ...consoleCommand, ...args], {
    stdio: "pipe",
    encoding: "utf8",
  });
}

/** The machine client `seed-dev` printed (`curl -u 'id:secret' …`): the one holding every management scope. */
export function machineClient(): { clientId: string; clientSecret: string } {
  const seed = readFileSync(setting("CLAVIA_E2E_SEED", `${work}/seed.txt`), "utf8");
  const credentials = /-u '([A-Za-z0-9._~-]+):([A-Za-z0-9._~-]+)'/.exec(seed);
  if (credentials?.[1] === undefined || credentials[2] === undefined) {
    throw new Error("No machine client in the seed output: run clavia's test/e2e/up.sh.");
  }

  return { clientId: credentials[1], clientSecret: credentials[2] };
}

// The stack's names, called as they are, over a connection to wherever its Caddy is published (as clavia's
// Stack.php does): no /etc/hosts entry is needed, and the stack's own CA is the only one trusted.
const connect = buildConnector({ ca: readFileSync(caPath, "utf8") });
const dispatcher = new Agent({
  connect: (options, callback) => {
    connect({ ...options, hostname: address, port: httpsPort, servername: options.hostname }, callback);
  },
});

export const stackFetch: typeof fetch = async (input, init) => {
  const request = new Request(input, init);
  const body = request.body === null ? null : await request.arrayBuffer();
  const response = await undiciFetch(request.url, {
    method: request.method,
    headers: [...request.headers],
    body,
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

/**
 * The bootstrap client of a tenant `seed-dev` made (`Created tenant acme at …; bootstrap client …, secret …`), as
 * `up.sh` keeps it in `tenants.txt`: the client holding every scope of that tenant's Management API; `null` when
 * there is none (a stack older than tenants).
 */
export function tenantClient(slug: string): { clientId: string; clientSecret: string } | null {
  let tenants: string;
  try {
    tenants = readFileSync(`${work}/tenants.txt`, "utf8");
  } catch {
    return null;
  }
  const lines = tenants.split("\n").filter((line) => line.startsWith(`Created tenant ${slug} at `));
  const credentials = /; bootstrap client ([A-Za-z0-9._~-]+), secret ([A-Za-z0-9._~-]+) /.exec(lines.at(-1) ?? "");

  return credentials?.[1] === undefined || credentials[2] === undefined
    ? null
    : { clientId: credentials[1], clientSecret: credentials[2] };
}

/** The issuer of a tenant: `auth.{slug}.clavia.test`, or the system tenant's without a slug. */
export function issuerOf(slug?: string): string {
  return slug === undefined ? ISSUER : `https://auth.${slug}.${DOMAIN}`;
}

/**
 * The Management API, as the seeded machine client; or a tenant's, as its bootstrap client (`null` when the stack
 * has no such tenant).
 */
export function management(): ManagementClient;
export function management(slug: string): ManagementClient | null;
export function management(slug?: string): ManagementClient | null {
  const credentials = slug === undefined ? machineClient() : tenantClient(slug);
  if (credentials === null) {
    return null;
  }
  const host = `management.${slug === undefined ? "" : `${slug}.`}${DOMAIN}`;

  return createManagementClient({
    issuer: issuerOf(slug),
    baseUrl: `https://${host}/api/v1`,
    audience: `https://${host}/api/v1/`,
    ...credentials,
    fetch: stackFetch,
  });
}
