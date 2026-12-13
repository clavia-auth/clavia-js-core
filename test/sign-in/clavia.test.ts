import { afterEach, describe, expect, it, vi } from "vitest";

import {
  type ClaviaOptions,
  createClavia,
  isClaviaError,
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
  type SessionStore,
  SignInRefused,
} from "../../src/index.js";
import { toBase64Url } from "../../src/encoding.js";
import { handleDigest } from "../../src/session/handle.js";
import { openSession, SessionKeys } from "../../src/session/sealing.js";
import { type FakeProvider, fakeProvider, type FakeProviderOptions } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const APP = "https://app.example.test";
const KEY = toBase64Url(new Uint8Array(32).fill(7));

async function setUp(options: Partial<ClaviaOptions> = {}, provider: FakeProviderOptions = {}) {
  const time = clock(Date.now());
  const fake = await fakeProvider({ clock: time, ...provider });
  const sessions = memorySessionStore({ production: false, clock: time });
  const attempts = memoryAttemptStore({ production: false, clock: time });
  const created: { key: string; ttl: number; sid: string | null; sub: string }[] = [];
  const recording: SessionStore = {
    ...sessions,
    create: (key, record, ttl, index) => {
      created.push({ key, ttl, ...index });

      return sessions.create(key, record, ttl, index);
    },
  };
  const clavia = createClavia({
    issuer: fake.issuer,
    clientId: fake.clientId,
    clientSecret: fake.clientSecret,
    appUrl: APP,
    sessionKey: KEY,
    sessions: recording,
    attempts,
    replayCache: memoryReplayCache({ production: false, clock: time }),
    fetch: fake.fetch,
    clock: time,
    ...options,
  });

  return { clavia, fake, sessions, created, time };
}

type Setup = Awaited<ReturnType<typeof setUp>>;

/** The browser's part: start, go to the provider, come back. */
async function start({ clavia }: Setup, returnTo?: string) {
  const query = returnTo === undefined ? "" : `?return_to=${encodeURIComponent(returnTo)}`;
  const response = await clavia.handle(new Request(`${APP}/auth/sign-in${query}`));
  const cookie = response.headers.getSetCookie()[0] ?? "";

  return { response, location: response.headers.get("Location") ?? "", cookie: cookie.split(";")[0] ?? "" };
}

async function signIn(setup: Setup, options: { returnTo?: string; error?: string; iss?: string } = {}) {
  const started = await start(setup, options.returnTo);
  const callback = await setup.fake.authorize(started.location, options);

  return setup.clavia.handle(new Request(callback, { headers: { Cookie: started.cookie } }));
}

function tokenRequests(fake: FakeProvider) {
  return fake.requests.filter((request) => request.url.pathname === "/oauth2/token");
}

describe("createClavia", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const base = {
    issuer: "https://auth.example.test",
    clientId: "app",
    clientSecret: "secret",
    appUrl: APP,
    sessionKey: KEY,
    sessions: memorySessionStore({ production: false }),
    attempts: memoryAttemptStore({ production: false }),
    replayCache: memoryReplayCache({ production: false }),
  };

  it.each([
    ["an http issuer", { issuer: "http://auth.example.test" }, /issuer must be https/],
    ["an http application", { appUrl: "http://app.example.test" }, /appUrl must be https/],
    ["an application URL with a path", { appUrl: `${APP}/reports` }, /appUrl is the application's origin/],
    ["no client secret", { clientSecret: "" }, /clientSecret is required/],
    ["a short session key", { sessionKey: toBase64Url(new Uint8Array(16)) }, /sessionKey 1 is not 32 bytes/],
    ["no session key", { sessionKey: [] }, /sessionKey is required/],
    ["a session shorter than 5 minutes", { session: { absoluteLifetime: 60 } }, /absoluteLifetime/],
    ["a session longer than 90 days", { session: { absoluteLifetime: 91 * 86400 } }, /absoluteLifetime/],
    [
      "an idle lifetime past the absolute one",
      { session: { absoluteLifetime: 3600, idleLifetime: 7200 } },
      /idleLifetime/,
    ],
    ["routes outside the application", { routes: { base: "//evil.example" } }, /routes.base is a local path/],
    ["a scope with a space", { scopes: ["openid profile"] }, /scope tokens/],
    ["an unsigned ID token algorithm", { idTokenSigningAlgorithm: "none" }, /idTokenSigningAlgorithm.*never none/],
    ["a shared-secret algorithm", { idTokenSigningAlgorithm: "HS256" }, /idTokenSigningAlgorithm.*never HS/],
    ["an algorithm it doesn't know", { idTokenSigningAlgorithm: "RS1" }, /idTokenSigningAlgorithm is one of/],
  ])("refuses %s", (_, options, message) => {
    expect(() => createClavia({ ...base, ...options })).toThrow(message);
  });

  it("never shows a session key it refuses", () => {
    const key = "short-but-secret";

    expect(() => createClavia({ ...base, sessionKey: key })).toThrow(/sessionKey 1/);
    try {
      createClavia({ ...base, sessionKey: key });
    } catch (error) {
      expect(String(error)).not.toContain(key);
    }
  });

  it("refuses to run in a browser", () => {
    vi.stubGlobal("document", {});

    expect(() => createClavia(base)).toThrow(/not in a browser/);
  });
});

describe("the ID token's signing algorithm", () => {
  it("is RS256 by default", async () => {
    const setup = await setUp();

    expect((await signIn(setup)).status).toBe(303);
    expect(setup.created).toHaveLength(1);
  });

  it("is the one the client is registered with, and another is refused", async () => {
    const registered = await setUp({ idTokenSigningAlgorithm: "ES256" }, { signingAlgorithm: "ES256" });
    expect((await signIn(registered)).status).toBe(303);

    const other = await setUp({ idTokenSigningAlgorithm: "ES256" });
    // The issuer signs with RS256, which it advertises too: not what this client is registered with.
    expect((await signIn(other)).status).toBe(502);
    expect(other.created).toHaveLength(0);
  });

  it("refuses the first sign-in, as it starts, when the issuer doesn't advertise it", async () => {
    const setup = await setUp({ idTokenSigningAlgorithm: "PS256" });

    const response = await setup.clavia.handle(new Request(`${APP}/auth/sign-in`));

    expect(response.status).toBe(502);
    expect(response.headers.get("Location")).toBeNull();
    expect(setup.fake.authorizations).toHaveLength(0);
  });
});

describe("sign-in", () => {
  it("pushes the request and sends the browser with client_id and request_uri alone", async () => {
    const setup = await setUp({ audience: "https://reports.example.test" });

    const { response, location } = await start(setup, "/reports?tab=2");

    expect(response.status).toBe(303);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    const url = new URL(location);
    expect(`${url.origin}${url.pathname}`).toBe(`${setup.fake.issuer}/authorize`);
    expect([...url.searchParams.keys()].sort()).toEqual(["client_id", "request_uri"]);
    const [pushed] = setup.fake.requests.filter((request) => request.url.pathname === "/oauth2/par");
    expect(Object.fromEntries(pushed?.form ?? [])).toMatchObject({
      response_type: "code",
      redirect_uri: `${APP}/auth/callback`,
      scope: "openid profile email",
      code_challenge_method: "S256",
      audience: "https://reports.example.test",
    });
    expect(pushed?.form.get("state")).toMatch(/^[\w-]{20,}$/);
    expect(pushed?.form.get("nonce")).toMatch(/^[\w-]{20,}$/);
    expect(pushed?.form.get("code_challenge")).toMatch(/^[\w-]{43}$/);
    expect(pushed?.form.has("code_verifier")).toBe(false);
  });

  it("puts the parameters in the URL when the issuer offers no pushed requests", async () => {
    const setup = await setUp({}, { par: false });

    const url = new URL((await start(setup)).location);

    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("redirect_uri")).toBe(`${APP}/auth/callback`);
    expect(url.searchParams.has("request_uri")).toBe(false);
  });

  it("sets the attempt cookie with the __Host- prefix", async () => {
    const setup = await setUp();

    const { response } = await start(setup);

    expect(response.headers.getSetCookie()[0]).toMatch(
      /^__Host-clavia_tx=[\w-]+; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax; Secure$/,
    );
  });

  it("drops the prefix and Secure over http://localhost, in development", async () => {
    const setup = await setUp({ appUrl: "http://localhost:3000" });

    const response = await setup.clavia.handle(new Request("http://localhost:3000/auth/sign-in"));

    expect(response.headers.getSetCookie()[0]).toMatch(
      /^clavia_tx=[\w-]+; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax$/,
    );
  });

  it.each([
    ["another site", "https://evil.example"],
    ["a protocol-relative URL", "//evil.example"],
    ["a backslash", "/\\evil.example"],
    ["a backslash further on", "/a\\b"],
    ["a control character", "/a\nb"],
    ["a relative path", "reports"],
  ])("refuses a return_to that is %s, and starts nothing", async (_, returnTo) => {
    const setup = await setUp();

    const { response } = await start(setup, returnTo);

    expect(response.status).toBe(400);
    expect(response.headers.has("Location")).toBe(false);
    expect(response.headers.getSetCookie()).toEqual([]);
    expect(setup.fake.requests).toHaveLength(0);
  });

  it("reads discovery once, for its max-age", async () => {
    const setup = await setUp();

    await start(setup);
    await start(setup);
    setup.time.advance(301_000);
    await start(setup);

    expect(
      setup.fake.requests.filter((request) => request.url.pathname === "/.well-known/openid-configuration"),
    ).toHaveLength(2);
  });

  it("is refused when discovery names another issuer", async () => {
    const setup = await setUp();
    setup.fake.next.discovery = { issuer: "https://evil.example" };

    const { response } = await start(setup);

    expect(response.status).toBe(502);
    expect(await response.text()).toBe("Sign-in failed.");
  });

  it("is refused when discovery names an http endpoint", async () => {
    const setup = await setUp();
    setup.fake.next.discovery = { token_endpoint: "http://auth.example.test/oauth2/token" };

    expect((await start(setup)).response.status).toBe(502);
  });

  it("is unreachable when the issuer does not answer", async () => {
    const setup = await setUp({ fetch: () => Promise.reject(new TypeError("fetch failed")) });

    const { response } = await start(setup);

    expect(response.status).toBe(503);
    expect(await response.text()).toBe("Sign-in failed.");
  });
});

describe("the callback", () => {
  it("makes a session behind a new handle, and sends the browser where it asked to go", async () => {
    const setup = await setUp({ session: { absoluteLifetime: 86400, idleLifetime: 3600 } });

    const response = await signIn(setup, { returnTo: "/reports?tab=2" });

    expect(response.status).toBe(303);
    expect(response.headers.get("Location")).toBe(`${APP}/reports?tab=2`);
    const [clear, session] = response.headers.getSetCookie();
    expect(clear).toMatch(/^__Host-clavia_tx=; Path=\/; Max-Age=0;/);
    expect(session).toMatch(
      /^__Host-clavia_session=[\w-]{43}; Path=\/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure$/,
    );
    const handle = /=([\w-]{43});/.exec(session ?? "")?.[1] ?? "";
    const key = await handleDigest(handle);
    expect(setup.created).toEqual([{ key, ttl: 3600, sid: "sid_fake", sub: "usr_fake" }]);

    const sealed = await setup.sessions.read(key);
    const opened = await openSession(await SessionKeys.from(KEY), key, sealed ?? "");
    expect(opened).toMatchObject({
      person: { sub: "usr_fake", name: "Ada Lovelace", email: "ada@example.test", email_verified: true, picture: null },
      sid: "sid_fake",
      tokens: { scopes: ["openid", "profile", "email"], dpopKey: null },
      expiresAt: setup.time.now() + 86_400_000,
      data: null,
    });
    expect(opened?.tokens.accessTokenExpiresAt).toBe(setup.time.now() + 300_000);
    expect(opened?.tokens.refreshToken).toMatch(/^rt_/);
  });

  it("lands on / without a return_to", async () => {
    const setup = await setUp();

    expect((await signIn(setup)).headers.get("Location")).toBe(`${APP}/`);
  });

  it("keeps what onSignedIn returns as the session's data, and is told who signed in", async () => {
    const onSignedIn = vi.fn(() => ({ data: { plan: "pro" } }));
    const setup = await setUp({ onSignedIn });

    const response = await signIn(setup);

    expect(onSignedIn).toHaveBeenCalledWith(
      expect.objectContaining({ sub: "usr_fake", email: "ada@example.test" }),
      expect.objectContaining({ iss: setup.fake.issuer, sub: "usr_fake", sid: "sid_fake" }),
    );
    const handle = /__Host-clavia_session=([\w-]{43})/.exec(response.headers.getSetCookie().join())?.[1] ?? "";
    const key = await handleDigest(handle);
    const opened = await openSession(await SessionKeys.from(KEY), key, (await setup.sessions.read(key)) ?? "");
    expect(opened?.data).toEqual({ plan: "pro" });
  });

  it("is refused when onSignedIn refuses", async () => {
    const setup = await setUp({ onSignedIn: () => false });

    const response = await signIn(setup);

    expect(response.status).toBe(403);
    expect(setup.created).toHaveLength(0);
  });

  describe("is unknown_attempt, with nothing redeemed,", () => {
    it("without the attempt cookie", async () => {
      const setup = await setUp();
      const started = await start(setup);
      const callback = await setup.fake.authorize(started.location);

      const response = await setup.clavia.handle(new Request(callback));

      expect(response.status).toBe(400);
      expect(tokenRequests(setup.fake)).toHaveLength(0);
    });

    it("in another browser, whose cookie names another attempt", async () => {
      const setup = await setUp();
      const mine = await start(setup);
      const theirs = await start(setup);
      const callback = await setup.fake.authorize(mine.location);

      const response = await setup.clavia.handle(new Request(callback, { headers: { Cookie: theirs.cookie } }));

      expect(response.status).toBe(400);
      expect(tokenRequests(setup.fake)).toHaveLength(0);
    });

    it("when the callback is sent again", async () => {
      const setup = await setUp();
      const started = await start(setup);
      const callback = await setup.fake.authorize(started.location);
      const request = () => new Request(callback, { headers: { Cookie: started.cookie } });

      expect((await setup.clavia.handle(request())).status).toBe(303);
      const replayed = await setup.clavia.handle(request());

      expect(replayed.status).toBe(400);
      expect(tokenRequests(setup.fake)).toHaveLength(1);
    });

    it("past the attempt's ten minutes", async () => {
      const setup = await setUp();
      const started = await start(setup);
      const callback = await setup.fake.authorize(started.location);
      setup.time.advance(601_000);

      const response = await setup.clavia.handle(new Request(callback, { headers: { Cookie: started.cookie } }));

      expect(response.status).toBe(400);
      expect(tokenRequests(setup.fake)).toHaveLength(0);
    });
  });

  it("is access_denied when the person refuses, and shows nothing the issuer said", async () => {
    const setup = await setUp();

    const response = await signIn(setup, { error: "access_denied" });

    expect(response.status).toBe(403);
    const body = await response.text();
    expect(body).toBe("Sign-in failed.");
    expect(body).not.toContain("fake provider");
    expect(response.headers.getSetCookie()[0]).toMatch(/^__Host-clavia_tx=; Path=\/; Max-Age=0;/);
  });

  it("is provider_error for any other error, keeping its code but not its description", async () => {
    const failures: SignInRefused[] = [];
    const setup = await setUp({
      signInFailed: (error) => {
        failures.push(error);

        return new Response("custom page", { status: error.status });
      },
    });

    const response = await signIn(setup, { error: "server_error" });

    expect(response.status).toBe(502);
    expect(await response.text()).toBe("custom page");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.getSetCookie()[0]).toMatch(/^__Host-clavia_tx=; /);
    expect(failures[0]).toMatchObject({ _tag: "SignInRefused", reason: "provider_error", code: "server_error" });
    expect(isClaviaError(failures[0])).toBe(true);
    expect(failures[0]?.message).not.toContain("fake provider");
  });

  it("is refused when the response's iss names another issuer (RFC 9207)", async () => {
    const setup = await setUp();

    const response = await signIn(setup, { iss: "https://evil.example" });

    expect(response.status).toBe(502);
    expect(tokenRequests(setup.fake)).toHaveLength(0);
  });

  it.each([
    ["a nonce from another attempt", { claims: { nonce: "another" } }],
    ["another issuer", { claims: { iss: "https://evil.example" } }],
    ["another audience", { claims: { aud: "another-app" } }],
    ["several audiences and another azp", { claims: { aud: ["app", "other"], azp: "other" } }],
    ["an expired token", { claims: { exp: Math.floor(Date.now() / 1000) - 3600 } }],
    ["no signature (alg: none)", { signedWith: "none" as const }],
    ["a key the issuer never published", { signedWith: "foreign" as const }],
    ["a kid the issuer never published", { header: { kid: "another-key" } }],
    ["a header naming another algorithm than the key's", { header: { alg: "ES256" } }],
    ["a signature by the issuer's key for another algorithm it advertises", { signedWith: "other-algorithm" as const }],
    ["an HMAC algorithm", { header: { alg: "HS256" } }],
  ])("refuses an ID token with %s, and makes no session", async (_, tampering) => {
    const setup = await setUp();
    setup.fake.next.idToken = tampering;

    const response = await signIn(setup);

    expect(response.status).toBe(502);
    expect(setup.created).toHaveLength(0);
  });

  it("refuses userinfo about someone else", async () => {
    const setup = await setUp();
    setup.fake.next.userinfo = { sub: "usr_other" };

    const response = await signIn(setup);

    expect(response.status).toBe(502);
    expect(setup.created).toHaveLength(0);
  });

  it("is unreachable when the token endpoint does not answer", async () => {
    const setup = await setUp();
    const fetch = setup.fake.fetch;
    let down = false;
    const flaky: typeof globalThis.fetch = (input, init) =>
      down ? Promise.reject(new TypeError("fetch failed")) : fetch(input, init);
    const clavia = createClavia({
      issuer: setup.fake.issuer,
      clientId: setup.fake.clientId,
      clientSecret: setup.fake.clientSecret,
      appUrl: APP,
      sessionKey: KEY,
      sessions: setup.sessions,
      attempts: memoryAttemptStore({ production: false }),
      replayCache: memoryReplayCache({ production: false }),
      fetch: flaky,
    });
    const restarted = await clavia.handle(new Request(`${APP}/auth/sign-in`));
    const cookie = (restarted.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
    const again = await setup.fake.authorize(restarted.headers.get("Location") ?? "");
    down = true;

    const response = await clavia.handle(new Request(again, { headers: { Cookie: cookie } }));

    expect(response.status).toBe(503);
  });
});

describe("handle", () => {
  it("answers 404 outside its routes, and 405 for another method", async () => {
    const { clavia } = await setUp();

    expect((await clavia.handle(new Request(`${APP}/auth/elsewhere`))).status).toBe(404);
    expect((await clavia.handle(new Request(`${APP}/reports`))).status).toBe(404);
    expect((await clavia.handle(new Request(`${APP}/auth`))).status).toBe(404);
    const post = await clavia.handle(new Request(`${APP}/auth/sign-in`, { method: "POST" }));
    expect(post.status).toBe(405);
    expect(post.headers.get("Allow")).toBe("GET");
  });

  it("serves its routes under the base it is given", async () => {
    const { clavia } = await setUp({ routes: { base: "/account/" } });

    expect((await clavia.handle(new Request(`${APP}/account/sign-in`))).status).toBe(303);
    expect((await clavia.handle(new Request(`${APP}/auth/sign-in`))).status).toBe(404);
  });
});

describe("an ID token signed by a key published since the keys were fetched (OIDC Core §10.1.1, #87)", () => {
  const keyFetches = (fake: FakeProvider) =>
    fake.requests.filter((request) => request.url.pathname === "/.well-known/jwks.json").length;

  it("is accepted after one fetch of the keys, a few seconds after the last", async () => {
    // As after Clavia's rotate and revoke: a fresh key signs before anyone has it.
    const setup = await setUp();
    expect((await signIn(setup)).status).toBe(303);
    const fetched = keyFetches(setup.fake);
    await setup.fake.rotateKeys();
    setup.time.advance(6_000);

    const response = await signIn(setup);

    expect(response.status).toBe(303);
    expect(setup.created).toHaveLength(2);
    expect(keyFetches(setup.fake)).toBe(fetched + 1);
  });

  it("keeps the keys it fetched: the next sign-in fetches nothing", async () => {
    const setup = await setUp();
    await signIn(setup);
    await setup.fake.rotateKeys();
    setup.time.advance(6_000);
    await signIn(setup);
    const fetched = keyFetches(setup.fake);

    expect((await signIn(setup)).status).toBe(303);
    expect(keyFetches(setup.fake)).toBe(fetched);
  });

  it("is refused within seconds of the last fetch, and a stream of unknown kids fetches once per interval", async () => {
    const setup = await setUp();
    await signIn(setup);
    const fetched = keyFetches(setup.fake);

    setup.fake.next.idToken = { header: { kid: "made-up-1" } };
    expect((await signIn(setup)).status).toBe(502);
    expect(keyFetches(setup.fake)).toBe(fetched);

    setup.time.advance(5_000);
    setup.fake.next.idToken = { header: { kid: "made-up-2" } };
    expect((await signIn(setup)).status).toBe(502);
    setup.fake.next.idToken = { header: { kid: "made-up-3" } };
    expect((await signIn(setup)).status).toBe(502);
    expect(keyFetches(setup.fake)).toBe(fetched + 1);
  });
});
