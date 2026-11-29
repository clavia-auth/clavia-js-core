import { describe, expect, it } from "vitest";

import {
  type ClaviaOptions,
  createClavia,
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
} from "../../src/index.js";
import { toBase64Url } from "../../src/encoding.js";
import { handleDigest } from "../../src/session/handle.js";
import { fakeProvider, type FakeProviderOptions } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const APP = "https://app.example.test";
const KEY = toBase64Url(new Uint8Array(32).fill(7));

async function setUp(options: Partial<ClaviaOptions> = {}, provider: FakeProviderOptions = {}) {
  const time = clock(Date.now());
  const fake = await fakeProvider({ clock: time, ...provider });
  const sessions = memorySessionStore({ production: false, clock: time });
  let fetcher: typeof fetch = fake.fetch;
  const clavia = createClavia({
    issuer: fake.issuer,
    clientId: fake.clientId,
    clientSecret: fake.clientSecret,
    appUrl: APP,
    sessionKey: KEY,
    sessions,
    attempts: memoryAttemptStore({ production: false, clock: time }),
    replayCache: memoryReplayCache({ production: false, clock: time }),
    fetch: (input, init) => fetcher(input, init),
    clock: time,
    ...options,
  });

  return {
    clavia,
    fake,
    sessions,
    /** Replaces how the issuer is reached, from now on. */
    reach: (replacement: typeof fetch) => {
      fetcher = replacement;
    },
  };
}

/** Signs in through the fake provider; returns the session handle the browser holds. */
async function signIn({ clavia, fake }: Awaited<ReturnType<typeof setUp>>): Promise<string> {
  const started = await clavia.handle(new Request(`${APP}/auth/sign-in`));
  const attemptCookie = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
  const callback = await fake.authorize(started.headers.get("Location") ?? "");
  const done = await clavia.handle(new Request(callback, { headers: { Cookie: attemptCookie } }));
  const session = done.headers.getSetCookie().find((cookie) => cookie.startsWith("__Host-clavia_session="));
  const handle = session?.split(";")[0]?.split("=")[1];
  if (handle === undefined || handle === "") {
    throw new Error("The sign-in made no session.");
  }

  return handle;
}

function signOut(clavia: { handle(request: Request): Promise<Response> }, headers: Record<string, string> = {}) {
  return clavia.handle(new Request(`${APP}/auth/sign-out`, { method: "POST", headers: { Origin: APP, ...headers } }));
}

function cleared(response: Response): boolean {
  return response.headers
    .getSetCookie()
    .some((cookie) => cookie.startsWith("__Host-clavia_session=;") && cookie.includes("Max-Age=0"));
}

describe("signing out", () => {
  it("ends the session, gives its refresh token back, and ends the session at the issuer", async () => {
    const setup = await setUp();
    const handle = await signIn(setup);
    const refresh = setup.fake.requests.find((request) => request.url.pathname === "/oauth2/token");
    expect(refresh).toBeDefined();

    const response = await signOut(setup.clavia, { Cookie: `__Host-clavia_session=${handle}` });

    expect(response.status).toBe(303);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(cleared(response)).toBe(true);
    expect(await setup.sessions.read(await handleDigest(handle))).toBeNull();
    expect(setup.fake.revoked).toHaveLength(1);
    expect(setup.fake.revoked[0]).toMatch(/^rt_/);
    const revocation = setup.fake.requests.find((request) => request.url.pathname === "/oauth2/revoke");
    expect(revocation?.form.get("token_type_hint")).toBe("refresh_token");

    const location = new URL(response.headers.get("Location") ?? "");
    expect(`${location.origin}${location.pathname}`).toBe(`${setup.fake.issuer}/logout`);
    expect(location.searchParams.get("id_token_hint")).toMatch(/^ey/);
    expect(location.searchParams.get("client_id")).toBe(setup.fake.clientId);
    expect(location.searchParams.get("post_logout_redirect_uri")).toBe(`${APP}/`);
    expect(location.searchParams.get("state")).toMatch(/^[A-Za-z0-9_-]{20,}$/);
  });

  it("sends the issuer back to signedOutPath", async () => {
    const setup = await setUp({ signedOutPath: "/goodbye" });
    const handle = await signIn(setup);

    const response = await signOut(setup.clavia, { Cookie: `__Host-clavia_session=${handle}` });

    const location = new URL(response.headers.get("Location") ?? "");
    expect(location.searchParams.get("post_logout_redirect_uri")).toBe(`${APP}/goodbye`);
  });

  it("signs out even when the issuer refuses to take the refresh token back", async () => {
    const setup = await setUp();
    const handle = await signIn(setup);
    setup.fake.next.revocation = { status: 503 };

    const response = await signOut(setup.clavia, { Cookie: `__Host-clavia_session=${handle}` });

    expect(response.status).toBe(303);
    expect(new URL(response.headers.get("Location") ?? "").pathname).toBe("/logout");
    expect(await setup.sessions.read(await handleDigest(handle))).toBeNull();
    expect(cleared(response)).toBe(true);
  });

  it("signs out even when the revocation endpoint cannot be reached", async () => {
    const setup = await setUp();
    const handle = await signIn(setup);
    setup.reach((input, init) => {
      const url = new URL(new Request(input, init).url);

      return url.pathname === "/oauth2/revoke"
        ? Promise.reject(new TypeError("fetch failed"))
        : setup.fake.fetch(input, init);
    });

    const response = await signOut(setup.clavia, { Cookie: `__Host-clavia_session=${handle}` });

    expect(response.status).toBe(303);
    expect(new URL(response.headers.get("Location") ?? "").pathname).toBe("/logout");
    expect(await setup.sessions.read(await handleDigest(handle))).toBeNull();
  });

  it("lands on signedOutPath when the issuer names no end-session endpoint", async () => {
    const setup = await setUp({ signedOutPath: "/bye" });
    setup.fake.next.discovery = { end_session_endpoint: undefined };
    const handle = await signIn(setup);

    const response = await signOut(setup.clavia, { Cookie: `__Host-clavia_session=${handle}` });

    expect(response.headers.get("Location")).toBe(`${APP}/bye`);
    expect(cleared(response)).toBe(true);
  });

  it.each([
    ["no session cookie", {}],
    ["a cookie that is no handle", { Cookie: "__Host-clavia_session=not-a-handle" }],
    ["a handle to no session", { Cookie: `__Host-clavia_session=${"A".repeat(43)}` }],
  ])("with %s, lands on signedOutPath and clears the cookie", async (_, headers) => {
    const setup = await setUp();

    const response = await signOut(setup.clavia, headers);

    expect(response.status).toBe(303);
    expect(response.headers.get("Location")).toBe(`${APP}/`);
    expect(cleared(response)).toBe(true);
    expect(setup.fake.revoked).toHaveLength(0);
  });

  it.each([
    ["another site's Origin", "https://evil.example"],
    ["the application's origin on another port", "https://app.example.test:8443"],
    ["an opaque Origin", "null"],
    ["no Origin", null],
  ])("refuses %s, and changes nothing", async (_, origin) => {
    const setup = await setUp();
    const handle = await signIn(setup);
    const headers = new Headers({ Cookie: `__Host-clavia_session=${handle}` });
    if (origin !== null) {
      headers.set("Origin", origin);
    }

    const response = await setup.clavia.handle(new Request(`${APP}/auth/sign-out`, { method: "POST", headers }));

    expect(response.status).toBe(403);
    expect(response.headers.getSetCookie()).toEqual([]);
    expect(await setup.sessions.read(await handleDigest(handle))).not.toBeNull();
    expect(setup.fake.revoked).toHaveLength(0);
  });

  it("is never a GET: an image tag on any site could fire one", async () => {
    const setup = await setUp();
    const handle = await signIn(setup);

    const response = await setup.clavia.handle(
      new Request(`${APP}/auth/sign-out`, { headers: { Cookie: `__Host-clavia_session=${handle}`, Origin: APP } }),
    );

    expect(response.status).toBe(405);
    expect(response.headers.get("Allow")).toBe("POST");
    expect(await setup.sessions.read(await handleDigest(handle))).not.toBeNull();
  });

  it("leaves the other routes' methods as they were, and no route on the object prototype", async () => {
    const { clavia } = await setUp();

    const postSignIn = await clavia.handle(new Request(`${APP}/auth/sign-in`, { method: "POST" }));
    const prototype = await clavia.handle(new Request(`${APP}/auth/constructor`));

    expect(postSignIn.status).toBe(405);
    expect(postSignIn.headers.get("Allow")).toBe("GET");
    expect(prototype.status).toBe(404);
  });

  it.each([
    ["another site", "https://evil.example/bye"],
    ["a protocol-relative URL", "//evil.example"],
    ["a path with a backslash", "/\\evil.example"],
    ["a relative path", "bye"],
  ])("refuses a signedOutPath to %s", async (_, signedOutPath) => {
    await expect(setUp({ signedOutPath })).rejects.toThrow(/signedOutPath is a local path/);
  });
});
