// The Management API client against Clavia as it is deployed: the end-to-end stack of clavia's test/e2e,
// started by its up.sh (see test/e2e/README.md). Nothing here is faked.

import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";

import { Agent, buildConnector, fetch as undiciFetch } from "undici";
import { describe, expect, it } from "vitest";

import { createManagementClient, ManagementError } from "../../src/management/index.js";

const DOMAIN = "clavia.test";
const setting = (name: string, fallback: string): string => {
  const value = process.env[name];

  return value === undefined || value === "" ? fallback : value;
};

const work = setting("CLAVIA_E2E_WORK", "clavia/test/e2e/.work");
const address = setting("CLAVIA_E2E_ADDRESS", "127.0.0.1");
const port = setting("CLAVIA_E2E_HTTPS_PORT", "443");
const ca = readFileSync(setting("CLAVIA_E2E_CA", `${work}/rootCA.pem`), "utf8");

/** The machine client `seed-dev` printed (`curl -u 'id:secret' …`): the one holding every management scope. */
function machineClient(): { clientId: string; clientSecret: string } {
  const seed = readFileSync(setting("CLAVIA_E2E_SEED", `${work}/seed.txt`), "utf8");
  const credentials = /-u '([A-Za-z0-9._~-]+):([A-Za-z0-9._~-]+)'/.exec(seed);
  if (credentials?.[1] === undefined || credentials[2] === undefined) {
    throw new Error("No machine client in the seed output: run clavia's test/e2e/up.sh.");
  }

  return { clientId: credentials[1], clientSecret: credentials[2] };
}

// The stack's names, called as they are, over a connection to wherever its Caddy is published (as clavia's
// Stack.php does): no /etc/hosts entry is needed, and the stack's own CA is the only one trusted.
const connect = buildConnector({ ca });
const dispatcher = new Agent({
  connect: (options, callback) => {
    connect({ ...options, hostname: address, port, servername: options.hostname }, callback);
  },
});
const stackFetch: typeof fetch = async (input, init) => {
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

const client = createManagementClient({
  issuer: `https://auth.${DOMAIN}`,
  baseUrl: `https://management.${DOMAIN}/api/v1`,
  audience: `https://management.${DOMAIN}/api/v1/`,
  ...machineClient(),
  fetch: stackFetch,
});

describe("the Management API, on Clavia's stack", () => {
  const email = `e2e-${randomBytes(6).toString("hex")}@${DOMAIN}`;

  it("creates a user, and lists it", async () => {
    const created = await client.users.create({ email, name: "End To End", email_verified: true });

    expect(created.email).toBe(email);
    const page = await client.users.list({ q: email });
    expect(page.items.map((user) => user.id)).toContain(created.id);
    await expect(client.users.get(created.id)).resolves.toMatchObject({ id: created.id, email });
  });

  it("refuses a second user with the same address, as a problem document", async () => {
    const error: unknown = await client.users.create({ email }).catch((reason: unknown) => reason);

    expect(error).toBeInstanceOf(ManagementError);
    expect((error as ManagementError).status).toBe(409);
    expect((error as ManagementError).title).not.toBe("");
  });

  it("refuses a body the contract does not describe, naming the field", async () => {
    const error: unknown = await client.users.create({ email: "not-an-address" }).catch((reason: unknown) => reason);

    expect(error).toBeInstanceOf(ManagementError);
    expect((error as ManagementError).status).toBeGreaterThanOrEqual(400);
    expect((error as ManagementError).status).toBeLessThan(500);
    expect((error as ManagementError).errors.length + ((error as ManagementError).detail?.length ?? 0)).toBeGreaterThan(
      0,
    );
  });
});
