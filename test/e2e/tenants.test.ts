// Two issuers from one process, each proved to with the same key (clavia's docs/design/multi-tenancy-organisations.md
// §9 slice 12): the example application of examples/core with `createClaviaPerIssuer`, served on two origins, one
// for the stack's system tenant and one for its tenant `acme`, its client in each registered with `private_key_jwt`
// and the same public key, driven by a real browser through each tenant's own pages. Nothing here is faked. Needs
// `npm run build`, Playwright's Chromium, a Redis at CLAVIA_E2E_REDIS_URL, a stack with the tenant `acme`, and a
// Clavia that takes `private_key_jwt`: without one of the last three it is skipped.

import { randomBytes, webcrypto } from "node:crypto";
import { existsSync } from "node:fs";

import type { BrowserContext, Page } from "playwright";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { toBase64Url } from "../../src/encoding.js";
import { clientPublicKeys } from "../../src/index.js";
import type { ManagementClient } from "../../src/management/index.js";
import { launchBrowser } from "./support/browser.js";
import { type Example, freePort, startExample } from "./support/example.js";
import { address, caPath, DOMAIN, httpsPort, issuerOf, management, stackFetch } from "./support/stack.js";

const redisUrl = process.env.CLAVIA_E2E_REDIS_URL;
const acme = management("acme");

/** Whether the system tenant's discovery offers `private_key_jwt`: a Clavia before 0.18 does not. */
async function takesKeys(): Promise<boolean> {
  try {
    const discovery = (await (await stackFetch(`${issuerOf()}/.well-known/openid-configuration`)).json()) as {
      token_endpoint_auth_methods_supported?: unknown;
    };

    return (
      Array.isArray(discovery.token_endpoint_auth_methods_supported) &&
      discovery.token_endpoint_auth_methods_supported.includes("private_key_jwt")
    );
  } catch {
    return false;
  }
}

const runnable = redisUrl !== undefined && redisUrl !== "" && acme !== null && (await takesKeys());

interface Tenant {
  /** The tenant's slug; none for the system tenant. */
  readonly slug?: string;
  readonly api: ManagementClient;
  /** The origin the application is served on for this tenant. */
  readonly origin: string;
  /** The name its person goes by there, so a page tells which tenant signed them in. */
  readonly name: string;
}

describe.skipIf(!runnable)("one process signing in to two tenants, by key", () => {
  const person = {
    email: `e2e-${randomBytes(6).toString("hex")}@${DOMAIN}`,
    password: `pw-${randomBytes(12).toString("hex")}`,
  };
  let tenants: readonly Tenant[] = [];
  let example: Example;
  let context: BrowserContext;
  let page: Page;
  const cleanup: (() => unknown)[] = [];

  beforeAll(async () => {
    if (!existsSync("dist/index.js")) {
      throw new Error("The example imports the package as built: run `npm run build` first.");
    }
    const port = await freePort();
    tenants = [
      { api: management(), origin: `http://localhost:${String(port)}`, name: "Ada of the system tenant" },
      { slug: "acme", api: acme as ManagementClient, origin: `http://127.0.0.1:${String(port)}`, name: "Ada of acme" },
    ];
    const pair = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const kid = `e2e-${randomBytes(4).toString("hex")}`;
    const privateJwk = { ...(await webcrypto.subtle.exportKey("jwk", pair.privateKey)), kid };
    // The public half as the application would publish it: the SDK's own set.
    const published = clientPublicKeys(privateJwk) as Parameters<ManagementClient["clients"]["create"]>[0]["jwks"];

    const issuers: string[] = [];
    for (const tenant of tenants) {
      const user = await tenant.api.users.create({ ...person, name: tenant.name, email_verified: true });
      cleanup.push(() => tenant.api.users.delete(user.id));
      const client = await tenant.api.clients.create({
        name: `Core per issuer ${randomBytes(4).toString("hex")}`,
        client_type: "confidential",
        // Clavia 0.18's method: the Management API document this package is generated from (0.17.1) predates it.
        token_endpoint_auth_method: "private_key_jwt" as "client_secret_basic",
        jwks: published,
        redirect_uris: [`${tenant.origin}/auth/callback`],
        post_logout_redirect_uris: [`${tenant.origin}/`],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        is_first_party: true,
        connections: ["password"],
      });
      cleanup.push(() => tenant.api.clients.delete(client.client_id));
      expect(client.client_secret).toBeNull();
      issuers.push(`${tenant.origin} ${issuerOf(tenant.slug)} ${client.client_id}`);
    }

    example = await startExample(
      {
        CLAVIA_ISSUERS: issuers.join(","),
        CLAVIA_CLIENT_KEY: JSON.stringify(privateJwk),
        CLAVIA_SESSION_KEY: toBase64Url(randomBytes(32)),
        REDIS_URL: redisUrl ?? "",
        CLAVIA_EXAMPLE_CONNECT_TO: `${address}:${httpsPort}`,
        CLAVIA_EXAMPLE_CA: caPath,
      },
      port,
      tenants[0]?.origin ?? "",
    );
    cleanup.push(() => example.process.kill());
    const stack = await launchBrowser([`auth.acme.${DOMAIN}`]);
    cleanup.push(() => stack.close());
    context = await stack.browser.newContext();
    page = await context.newPage();
  }, 120_000);

  afterAll(async () => {
    for (const undo of cleanup.reverse()) {
      await Promise.resolve()
        .then(undo)
        .catch(() => undefined);
    }
  });

  it("signs in to each tenant on its own pages, as that tenant's person", async () => {
    for (const tenant of tenants) {
      await page.goto(`${tenant.origin}/`);
      await page.getByRole("link", { name: "Sign in" }).click();

      await page.waitForURL((url) => url.origin === issuerOf(tenant.slug));
      await page.locator('input[name="email"]').fill(person.email);
      await page.locator('input[name="password"]').fill(person.password);
      await page.locator('input[name="password"]').press("Enter");

      await page.waitForURL(`${tenant.origin}/`);
      expect(await page.locator("#person").textContent()).toContain(tenant.name);
    }
  });

  it("keeps each session to its own tenant", async () => {
    const [system, other] = tenants;
    if (system === undefined || other === undefined) {
      throw new Error("Two tenants.");
    }
    const handleOf = async (origin: string) =>
      (await context.cookies(origin)).find((cookie) => cookie.name === "clavia_session")?.value ?? "";
    const signedIn = async (origin: string, handle: string) => {
      const answer = await fetch(`${origin}/token`, { headers: { Cookie: `clavia_session=${handle}` } });

      return ((await answer.json()) as { signedIn: boolean }).signedIn;
    };
    const [systemHandle, otherHandle] = [await handleOf(system.origin), await handleOf(other.origin)];

    expect(systemHandle).not.toBe(otherHandle);
    expect(await signedIn(system.origin, systemHandle)).toBe(true);
    expect(await signedIn(other.origin, otherHandle)).toBe(true);
    // A handle carried to the other tenant's origin is no session there.
    expect(await signedIn(other.origin, systemHandle)).toBe(false);
    expect(await signedIn(system.origin, otherHandle)).toBe(false);
  });
});
