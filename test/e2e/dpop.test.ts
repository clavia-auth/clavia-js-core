// DPoP on @clavia-auth/core alone, against Clavia as it is deployed (clavia's docs/design/sdks.md §9 slice 5): a
// client registered with `dpop_bound_access_tokens`, whose every token request Clavia refuses without a proof,
// signs in through Clavia's own pages, calls userinfo with its bound token, and refreshes. Needs `npm run build`,
// Playwright's Chromium, and a Redis at CLAVIA_E2E_REDIS_URL.

import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";

import { Redis } from "ioredis";
import { calculateJwkThumbprint, decodeJwt } from "jose";
import type { BrowserContext, Page } from "playwright";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { toBase64Url } from "../../src/encoding.js";
import { redisSessionStore } from "../../src/redis/index.js";
import { handleDigest } from "../../src/session/handle.js";
import { openSession, sealSession, SessionKeys } from "../../src/session/sealing.js";
import type { Session } from "../../src/session/values.js";
import { launchBrowser, type StackBrowser } from "./support/browser.js";
import { type Example, freePort, startExample } from "./support/example.js";
import { address, caPath, DOMAIN, httpsPort, ISSUER, management, stackFetch } from "./support/stack.js";

const redisUrl = process.env.CLAVIA_E2E_REDIS_URL;

describe.skipIf(redisUrl === undefined || redisUrl === "")("DPoP on the core alone, on Clavia's stack", () => {
  const api = management();
  const sessionKey = toBase64Url(randomBytes(32));
  const person = {
    email: `e2e-${randomBytes(6).toString("hex")}@${DOMAIN}`,
    password: `pw-${randomBytes(12).toString("hex")}`,
    name: "Ada Proof",
  };
  let example: Example;
  let context: BrowserContext;
  let page: Page;
  let redis: Redis;
  let userinfoEndpoint = "";
  const cleanup: (() => unknown)[] = [];
  let handle = "";

  beforeAll(async () => {
    if (!existsSync("dist/index.js")) {
      throw new Error("The example imports the package as built: run `npm run build` first.");
    }
    redis = new Redis(redisUrl ?? "");
    cleanup.push(() => {
      redis.disconnect();
    });
    const discovery = (await (await stackFetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as {
      userinfo_endpoint: string;
      dpop_signing_alg_values_supported?: string[];
    };
    userinfoEndpoint = discovery.userinfo_endpoint;

    const port = await freePort();
    const appUrl = `http://localhost:${String(port)}`;
    const user = await api.users.create({ ...person, email_verified: true });
    cleanup.push(() => api.users.delete(user.id));
    const client = await api.clients.create({
      name: `Core DPoP example ${randomBytes(4).toString("hex")}`,
      client_type: "confidential",
      token_endpoint_auth_method: "client_secret_basic",
      redirect_uris: [`${appUrl}/auth/callback`],
      post_logout_redirect_uris: [`${appUrl}/`],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      is_first_party: true,
      connections: ["password"],
      // Every token request without a proof is refused (invalid_dpop_proof).
      dpop_bound_access_tokens: true,
    });
    cleanup.push(() => api.clients.delete(client.client_id));
    if (client.client_secret === null) {
      throw new Error("A confidential client came back without a secret.");
    }

    example = await startExample(
      {
        CLAVIA_ISSUER: ISSUER,
        CLAVIA_CLIENT_ID: client.client_id,
        CLAVIA_CLIENT_SECRET: client.client_secret,
        CLAVIA_APP_URL: appUrl,
        CLAVIA_SESSION_KEY: sessionKey,
        CLAVIA_DPOP: "1",
        // The example's /api page calls userinfo with the session's bound token, through clavia.fetch().
        CLAVIA_EXAMPLE_API: userinfoEndpoint,
        REDIS_URL: redisUrl ?? "",
        CLAVIA_EXAMPLE_CONNECT_TO: `${address}:${httpsPort}`,
        CLAVIA_EXAMPLE_CA: caPath,
      },
      port,
      appUrl,
    );
    cleanup.push(() => example.process.kill());
    const stack: StackBrowser = await launchBrowser();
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

  it("signs in through Clavia's own pages, with proofs Clavia requires", async () => {
    await page.goto(`${example.url}/`);
    await page.getByRole("link", { name: "Sign in" }).click();
    await page.waitForURL((url) => url.hostname === `auth.${DOMAIN}`);
    await page.locator('input[name="email"]').fill(person.email);
    await page.locator('input[name="password"]').fill(person.password);
    await page.locator('input[name="password"]').press("Enter");

    await page.waitForURL(`${example.url}/`);
    expect(await page.locator("#person").textContent()).toContain(person.name);
    handle = (await context.cookies(example.url)).find((cookie) => cookie.name === "clavia_session")?.value ?? "";
    expect(handle).toMatch(/^[A-Za-z0-9_-]{43}$/);

    // The session holds its key, sealed; the token Clavia issued is bound to it.
    const session = await stored();
    expect(session.tokens.dpopKey?.d).toBeTypeOf("string");
    await expectBound(session);
  });

  it("calls userinfo with the bound token, which Clavia refuses as Bearer", async () => {
    await page.goto(`${example.url}/api`);
    expect(await page.locator("#api").textContent()).toBe("The API answered 200.");

    const answer = await stackFetch(userinfoEndpoint, {
      headers: { Authorization: `Bearer ${(await stored()).tokens.accessToken}` },
    });
    expect(answer.status).toBe(401);
  });

  it("refreshes with a proof by the same key, and the new token is bound too", async () => {
    const before = await stored();
    await expire();

    await page.goto(`${example.url}/api`);
    expect(await page.locator("#api").textContent()).toBe("The API answered 200.");

    const after = await stored();
    expect(after.tokens.accessToken).not.toBe(before.tokens.accessToken);
    expect(after.tokens.dpopKey).toEqual(before.tokens.dpopKey);
    await expectBound(after);
    const answer = await stackFetch(userinfoEndpoint, {
      headers: { Authorization: `Bearer ${after.tokens.accessToken}` },
    });
    expect(answer.status).toBe(401);
  });

  /** The session the browser's cookie names, opened with the session key the test holds. */
  async function stored(): Promise<Session> {
    const keys = await SessionKeys.from(sessionKey);
    const key = await handleDigest(handle);
    const sealed = await redisSessionStore(redis).read(key);
    const session = sealed === null ? null : await openSession(keys, key, sealed);
    if (session === null) {
      throw new Error("No session in Redis.");
    }

    return session;
  }

  /** The access token, when it is a JWT, names the session key's thumbprint as `cnf.jkt` (RFC 9449 §6.1). */
  async function expectBound(session: Session): Promise<void> {
    const key = session.tokens.dpopKey;
    const jkt = await calculateJwkThumbprint({ kty: key?.kty, crv: key?.crv, x: key?.x, y: key?.y });
    let claims: ReturnType<typeof decodeJwt> | null = null;
    try {
      claims = decodeJwt(session.tokens.accessToken);
    } catch {
      // An opaque token: Bearer's refusal is the proof it is bound.
    }
    if (claims !== null) {
      expect((claims.cnf as { jkt?: string } | undefined)?.jkt).toBe(jkt);
    }
  }

  /** The session's access token made due now: the test holds the session key. Clavia's token is untouched. */
  async function expire(): Promise<void> {
    const keys = await SessionKeys.from(sessionKey);
    const key = await handleDigest(handle);
    const session = await stored();
    const expired = { ...session, tokens: { ...session.tokens, accessTokenExpiresAt: Date.now() - 1000 } };
    await redisSessionStore(redis).save(key, await sealSession(keys, key, expired), 3600);
  }
});
