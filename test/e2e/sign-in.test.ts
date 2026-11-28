// Sign-in on @clavia-auth/core alone, against Clavia as it is deployed: the example application of
// examples/core, run as it would be, driven by a real browser through Clavia's own pages (clavia's
// docs/design/sdks.md §7, §8, §9 slice 2). Nothing here is faked. Needs `npm run build` (the example imports the
// package as an application does), Playwright's Chromium, and a Redis at CLAVIA_E2E_REDIS_URL.

import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";

import { Redis } from "ioredis";
import type { BrowserContext, Page } from "playwright";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { toBase64Url } from "../../src/encoding.js";
import { redisSessionStore } from "../../src/redis/index.js";
import { handleDigest } from "../../src/session/handle.js";
import { openSession, sealSession, SessionKeys } from "../../src/session/sealing.js";
import { launchBrowser, type StackBrowser } from "./support/browser.js";
import { address, caPath, DOMAIN, httpsPort, ISSUER, management } from "./support/stack.js";

const redisUrl = process.env.CLAVIA_E2E_REDIS_URL;

interface Example {
  readonly url: string;
  readonly process: ChildProcess;
}

interface Token {
  readonly signedIn: boolean;
  readonly fingerprint?: string;
}

describe.skipIf(redisUrl === undefined || redisUrl === "")("sign-in on the core alone, on Clavia's stack", () => {
  const api = management();
  const sessionKey = toBase64Url(randomBytes(32));
  const person = {
    email: `e2e-${randomBytes(6).toString("hex")}@${DOMAIN}`,
    password: `pw-${randomBytes(12).toString("hex")}`,
    name: "Ada Example",
  };
  let first: Example;
  let second: Example;
  let context: BrowserContext;
  let page: Page;
  let redis: Redis;
  /** What afterAll undoes, newest first: added as each thing starts, so a setup that fails part-way is undone too. */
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
    const [appPort, otherPort] = [await freePort(), await freePort()];
    const appUrl = `http://localhost:${String(appPort)}`;

    const user = await api.users.create({ ...person, email_verified: true });
    cleanup.push(() => api.users.delete(user.id));
    const client = await api.clients.create({
      name: `Core example ${randomBytes(4).toString("hex")}`,
      client_type: "confidential",
      token_endpoint_auth_method: "client_secret_basic",
      redirect_uris: [`${appUrl}/auth/callback`],
      post_logout_redirect_uris: [`${appUrl}/`],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      is_first_party: true,
      connections: ["password"],
    });
    cleanup.push(() => api.clients.delete(client.client_id));
    if (client.client_secret === null) {
      throw new Error("A confidential client came back without a secret.");
    }

    const env = {
      CLAVIA_ISSUER: ISSUER,
      CLAVIA_CLIENT_ID: client.client_id,
      CLAVIA_CLIENT_SECRET: client.client_secret,
      CLAVIA_APP_URL: appUrl,
      CLAVIA_SESSION_KEY: sessionKey,
      REDIS_URL: redisUrl ?? "",
      CLAVIA_EXAMPLE_CONNECT_TO: `${address}:${httpsPort}`,
      CLAVIA_EXAMPLE_CA: caPath,
    };
    // Two processes of one application: the same client, the same Redis, the same session key.
    [first, second] = await Promise.all([
      startExample(env, appPort, appUrl),
      startExample(env, otherPort, `http://localhost:${String(otherPort)}`),
    ]);
    cleanup.push(
      () => first.process.kill(),
      () => second.process.kill(),
    );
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

  it("signs in through Clavia's own pages, and lands back signed in", async () => {
    await page.goto(`${first.url}/`);
    await page.getByRole("link", { name: "Sign in" }).click();

    await page.waitForURL((url) => url.hostname === `auth.${DOMAIN}`);
    await page.locator('input[name="email"]').fill(person.email);
    await page.locator('input[name="password"]').fill(person.password);
    await page.locator('input[name="password"]').press("Enter");

    await page.waitForURL(`${first.url}/`);
    expect(await page.locator("#person").textContent()).toContain(person.name);
    handle = (await context.cookies(first.url)).find((cookie) => cookie.name === "clavia_session")?.value ?? "";
    expect(handle).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("refreshes an access token past its lifetime, against the real server", async () => {
    const before = await token(first);
    expect(before.signedIn).toBe(true);
    expect(await token(first)).toEqual(before);

    await expireAccessToken();
    const after = await token(first);

    expect(after.signedIn).toBe(true);
    expect(after.fingerprint).not.toBe(before.fingerprint);
  });

  it("makes one refresh for twenty calls at once across two processes, and the session survives", async () => {
    const before = await token(first);
    await expireAccessToken();

    const calls = await Promise.all(Array.from({ length: 20 }, (_, i) => token(i % 2 === 0 ? first : second)));

    // A second refresh would hand out a second token; a replay would end the session (signedIn: false).
    expect(calls.every((call) => call.signedIn)).toBe(true);
    expect(new Set(calls.map((call) => call.fingerprint)).size).toBe(1);
    expect(calls[0]?.fingerprint).not.toBe(before.fingerprint);

    // The refresh family is still good: Clavia revokes all of it on a replay.
    await expireAccessToken();
    const again = await token(second);
    expect(again.signedIn).toBe(true);
    expect(again.fingerprint).not.toBe(calls[0]?.fingerprint);
  });

  it("signs out at Clavia too, and the old session cookie opens nothing", async () => {
    const visited: string[] = [];
    page.on("request", (request) => visited.push(request.url()));
    await page.goto(`${first.url}/`);
    await page.getByRole("button", { name: "Sign out" }).click();

    // Back from Clavia's end-session endpoint with the `state` sent there (RP-Initiated Logout §3).
    await page.waitForURL((url) => url.origin === first.url && url.pathname === "/");
    expect(await page.locator("body").textContent()).toContain("Signed out.");
    expect(visited.some((url) => url.startsWith(`${ISSUER}/oidc/logout?`))).toBe(true);
    expect(await token(first)).toEqual({ signedIn: false });
  });

  /** What /token answers for the signed-in browser's session cookie. */
  async function token(example: Example): Promise<Token> {
    const response = await fetch(`${example.url}/token`, { headers: { Cookie: `clavia_session=${handle}` } });
    expect(response.status).toBe(200);

    return (await response.json()) as Token;
  }

  /**
   * Makes the session's access token expire now, as if its lifetime had passed: the test holds the session key,
   * so it opens the record in Redis, moves the expiry, and seals it back. Clavia's token is untouched.
   */
  async function expireAccessToken(): Promise<void> {
    const keys = await SessionKeys.from(sessionKey);
    const key = await handleDigest(handle);
    const store = redisSessionStore(redis);
    const sealed = await store.read(key);
    const session = sealed === null ? null : await openSession(keys, key, sealed);
    if (session === null) {
      throw new Error("No session to expire.");
    }
    const expired = { ...session, tokens: { ...session.tokens, accessTokenExpiresAt: Date.now() - 1000 } };
    await store.save(key, await sealSession(keys, key, expired), 3600);
  }
});

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo;
      server.close(() => {
        resolve(port);
      });
    });
  });
}

/** The example, as its own process: `node examples/core/server.ts`, ready once it says it listens. */
function startExample(env: Record<string, string>, port: number, url: string): Promise<Example> {
  const child = spawn(process.execPath, ["examples/core/server.ts"], {
    env: { ...process.env, ...env, PORT: String(port) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`The example did not start:\n${output}`));
    }, 20_000);
    const read = (chunk: Buffer) => {
      output += chunk.toString();
      if (output.includes("listening on")) {
        clearTimeout(timer);
        resolve({ url, process: child });
      }
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`The example exited (${String(code)}):\n${output}`));
    });
  });
}
