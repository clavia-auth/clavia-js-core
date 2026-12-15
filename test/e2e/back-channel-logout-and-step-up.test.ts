// Sessions ended at Clavia, and step-up, on @clavia-auth/core alone, against Clavia as it is deployed (clavia's
// docs/design/sdks.md §5.4, §5.5, §8, §9 slice 4): the example application of examples/core, driven by a real
// browser through Clavia's own pages. Needs `npm run build`, Playwright's Chromium, a Redis at
// CLAVIA_E2E_REDIS_URL, and the stack started with test/e2e/compose.override.yaml merged in
// (CLAVIA_E2E_COMPOSE_OVERRIDE), so Clavia reaches the example's back-channel logout URI on this machine.

import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";

import type { BrowserContext, Page } from "playwright";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { toBase64Url } from "../../src/encoding.js";
import { launchBrowser } from "./support/browser.js";
import { type Example, freePort, startExample, totp } from "./support/example.js";
import { address, caPath, certificatePath, DOMAIN, httpsPort, ISSUER, management, work } from "./support/stack.js";

const redisUrl = process.env.CLAVIA_E2E_REDIS_URL ?? "";
const MANAGEMENT_API = `https://management.${DOMAIN}/api/v1/`;

describe.skipIf(redisUrl === "")("sessions ended at Clavia, and step-up, on Clavia's stack", () => {
  const api = management();
  /** What afterAll undoes, newest first. */
  const cleanup: (() => unknown)[] = [];
  let context: BrowserContext;
  let page: Page;

  beforeAll(async () => {
    if (!existsSync("dist/index.js")) {
      throw new Error("The example imports the package as built: run `npm run build` first.");
    }
    const browser = await launchBrowser();
    cleanup.push(() => browser.close());
    context = await browser.browser.newContext();
    page = await context.newPage();
  }, 60_000);

  afterAll(async () => {
    for (const undo of cleanup.reverse()) {
      await Promise.resolve()
        .then(undo)
        .catch(() => undefined);
    }
  });

  /** A person who signs in with a password, under a name no other run uses; deleted after the run. */
  async function person(roles: readonly string[] = []) {
    const made = {
      email: `e2e-${randomBytes(6).toString("hex")}@${DOMAIN}`,
      password: `pw-${randomBytes(12).toString("hex")}`,
      name: "Ada Example",
    };
    const user = await api.users.create({ ...made, email_verified: true });
    cleanup.push(() => api.users.delete(user.id));
    for (const role of roles) {
      await api.roles.assign(role, { user_ids: [user.id] });
    }

    return { ...made, id: user.id };
  }

  /** An application registered at Clavia, and the example running as it. */
  async function application(
    options: { backChannel?: boolean; audience?: string; scopes?: string; api?: string } = {},
  ): Promise<Example> {
    const port = await freePort();
    const appUrl = `http://localhost:${String(port)}`;
    const backchannelPort = options.backChannel === true ? await freePort() : null;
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
      // `app.clavia.test` is this machine to Clavia's containers (test/e2e/compose.override.yaml).
      ...(backchannelPort === null
        ? {}
        : {
            backchannel_logout_uri: `https://app.${DOMAIN}:${String(backchannelPort)}/auth/backchannel-logout`,
            backchannel_logout_session_required: true,
          }),
    });
    cleanup.push(() => api.clients.delete(client.client_id));
    if (client.client_secret === null) {
      throw new Error("A confidential client came back without a secret.");
    }
    const example = await startExample(
      {
        CLAVIA_ISSUER: ISSUER,
        CLAVIA_CLIENT_ID: client.client_id,
        CLAVIA_CLIENT_SECRET: client.client_secret,
        CLAVIA_APP_URL: appUrl,
        CLAVIA_SESSION_KEY: toBase64Url(randomBytes(32)),
        REDIS_URL: redisUrl,
        CLAVIA_EXAMPLE_CONNECT_TO: `${address}:${httpsPort}`,
        CLAVIA_EXAMPLE_CA: caPath,
        ...(options.audience === undefined ? {} : { CLAVIA_AUDIENCE: options.audience }),
        ...(options.scopes === undefined ? {} : { CLAVIA_SCOPES: options.scopes }),
        ...(options.api === undefined ? {} : { CLAVIA_EXAMPLE_API: options.api }),
        ...(backchannelPort === null
          ? {}
          : {
              CLAVIA_EXAMPLE_BACKCHANNEL_PORT: String(backchannelPort),
              CLAVIA_EXAMPLE_TLS_CERT: certificatePath,
              CLAVIA_EXAMPLE_TLS_KEY: `${work}/certs/${DOMAIN}-key.pem`,
            }),
      },
      port,
      appUrl,
    );
    cleanup.push(() => example.process.kill());

    return example;
  }

  /** Signs in on Clavia's login page, from the example's home page, and lands back signed in. */
  async function signIn(example: Example, who: { email: string; password: string; name: string }) {
    await context.clearCookies();
    await page.goto(`${example.url}/`);
    await page.getByRole("link", { name: "Sign in" }).click();
    await page.waitForURL((url) => url.hostname === `auth.${DOMAIN}`);
    await page.locator('input[name="email"]').fill(who.email);
    await page.locator('input[name="password"]').fill(who.password);
    await page.locator('input[name="password"]').press("Enter");
    await page.waitForURL(`${example.url}/`);
    expect(await page.locator("#person").textContent()).toContain(who.name);
  }

  /** Whether the browser's session still opens at the example. */
  async function signedIn(example: Example): Promise<boolean> {
    const cookie = (await context.cookies(example.url)).find((value) => value.name === "clavia_session");
    if (cookie === undefined) {
      return false;
    }
    const response = await fetch(`${example.url}/token`, { headers: { Cookie: `clavia_session=${cookie.value}` } });

    return ((await response.json()) as { signedIn: boolean }).signedIn;
  }

  it("ends the application's session when an operator ends the person's sessions at Clavia", async () => {
    const example = await application({ backChannel: true });
    const who = await person();
    await signIn(example, who);
    expect(await signedIn(example)).toBe(true);

    await api.users.endSessions(who.id);

    // The logout token is posted once Clavia has answered: the session ends a moment later.
    const deadline = Date.now() + 20_000;
    while ((await signedIn(example)) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
    expect(await signedIn(example)).toBe(false);
  });

  it("steps up when an API asks for a second factor, and comes back with a token it accepts", async () => {
    // The Management API's mfa_policy is global, and `required` in a seeded stack: this test sets it, and puts it
    // back whatever happens. A token a client obtained as itself is never refused for it (the other tests' machine
    // client), and no other test signs a person in to it.
    const servers = await api.resourceServers.list({ per_page: 100 });
    const managementApi = servers.items.find((server) => server.identifier === MANAGEMENT_API);
    const roles = await api.roles.list({ per_page: 100 });
    const administrator = roles.items.find((role) => role.name === "Administrator");
    if (managementApi === undefined || administrator === undefined) {
      throw new Error("The stack lists no Management API, or no Administrator role: was it seeded?");
    }
    const who = await person([administrator.id]);
    const example = await application({
      audience: MANAGEMENT_API,
      scopes: "openid profile email read:users",
      api: `${MANAGEMENT_API}users?per_page=1`,
    });

    try {
      // One factor at sign-in: the API does not ask for more yet.
      await api.resourceServers.update(managementApi.id, { mfa_policy: "optional" });
      await signIn(example, who);
      await api.resourceServers.update(managementApi.id, { mfa_policy: "required" });

      // Now it does: the example is told so (insufficient_user_authentication), sends the browser to sign in
      // again with the acr_values the API named, and Clavia asks for the missing factor, not the password.
      await page.goto(`${example.url}/api`);
      await page.waitForURL((url) => url.hostname === `auth.${DOMAIN}`);
      expect(page.url()).not.toContain("/auth/login");
      await takeWhatClaviaAsks(example);

      await page.waitForURL(`${example.url}/api`);
      expect(await page.locator("#api").textContent()).toContain("answered 200");
    } finally {
      await api.resourceServers.update(managementApi.id, { mfa_policy: "required" });
    }
  });

  /**
   * What Clavia asks of someone it has a session for, until the browser is back at the example: a second factor
   * to set up (an authenticator app, the first time) or to answer.
   */
  /**
   * One of Clavia's forms, by where it goes. Clavia's pages are found by what Clavia keeps stable, which its own
   * scripts and scenarios read too: a form's action, a field's name, its `data-` attributes. Never by their words,
   * which Clavia rewords and translates: a page reworded broke this run once (clavia-auth/clavia#433).
   */
  function claviaForm(action: string) {
    return page.locator(`form[action="${action}"]`);
  }

  async function takeWhatClaviaAsks(example: Example): Promise<void> {
    let secret = "";
    for (let step = 0; step < 6; step++) {
      await page.waitForURL(
        (url) => url.origin === example.url || (url.hostname === `auth.${DOMAIN}` && url.pathname.startsWith("/auth/")),
      );
      const url = new URL(page.url());
      if (url.origin === example.url) {
        return;
      }
      if (url.pathname.startsWith("/auth/consent")) {
        // One form, two buttons: the decision is the value of the one pressed.
        await claviaForm("/auth/consent").locator('button[name="decision"][value="allow"]').click();
      } else if (url.pathname.startsWith("/auth/mfa/enroll")) {
        // The factors that can be set up first, where the app's card is the form going to /auth/mfa/enroll.
        const start = claviaForm("/auth/mfa/enroll").locator('button[type="submit"]');
        if (await start.isVisible()) {
          await start.click();
        }
        // The key, printed whole as it is copied (`<p class="secret">`), then the code proving the app holds it.
        secret = (await page.locator("p.secret").innerText()).trim();
        const confirm = claviaForm("/auth/mfa/enroll/confirm");
        await confirm.locator('input[name="code"]').fill(totp(secret));
        await confirm.locator('button[type="submit"]').click();
        // The recovery codes, shown once. Since Clavia 0.15.0 a box says they are saved, and the browser asks for it
        // before going on; an older Clavia has none.
        await page.locator("[data-codes] li").first().waitFor();
        const goOn = claviaForm("/auth/mfa/enroll/continue");
        const saved = goOn.locator('input[type="checkbox"]');
        if ((await saved.count()) > 0) {
          await saved.check();
        }
        await goOn.locator('button[type="submit"]').click();
      } else if (url.pathname.startsWith("/auth/mfa")) {
        const challenge = claviaForm("/auth/mfa");
        await challenge.locator('input[name="code"]').fill(totp(secret));
        await challenge.locator('button[type="submit"]').click();
      } else {
        throw new Error(`Clavia asked something this test does not know: ${url.pathname}.`);
      }
    }

    throw new Error(`Still on ${page.url()} after six steps.`);
  }
});
