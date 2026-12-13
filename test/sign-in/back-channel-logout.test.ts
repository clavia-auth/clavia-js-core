import { describe, expect, it } from "vitest";

import {
  type ClaviaOptions,
  createClavia,
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
  type ReplayCache,
} from "../../src/index.js";
import { toBase64Url } from "../../src/encoding.js";
import { fakeProvider, type FakeProviderOptions, type LogoutTokenTampering } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const APP = "https://app.example.test";
const KEY = toBase64Url(new Uint8Array(32).fill(7));
const ROUTE = `${APP}/auth/backchannel-logout`;
/** How long held keys check a logout token (#58). */
const HOUR = 60 * 60 * 1000;

/** How many times the issuer's keys were fetched. */
const keyFetches = (fake: Awaited<ReturnType<typeof fakeProvider>>) =>
  fake.requests.filter((request) => request.url.pathname === "/.well-known/jwks.json").length;

async function setUp(options: Partial<ClaviaOptions> = {}, provider: FakeProviderOptions = {}) {
  const time = clock(Date.now());
  const fake = await fakeProvider({ clock: time, ...provider });
  const sessions = memorySessionStore({ production: false, clock: time });
  const replayCache = memoryReplayCache({ production: false, clock: time });
  const clavia = createClavia({
    issuer: fake.issuer,
    clientId: fake.clientId,
    clientSecret: fake.clientSecret,
    appUrl: APP,
    sessionKey: KEY,
    sessions,
    attempts: memoryAttemptStore({ production: false, clock: time }),
    replayCache,
    fetch: fake.fetch,
    clock: time,
    ...options,
  });

  /** Signs in, and returns the request a browser then sends with its session cookie. */
  const signIn = async () => {
    const started = await clavia.handle(new Request(`${APP}/auth/sign-in`));
    const attemptCookie = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
    const callback = await fake.authorize(started.headers.get("Location") ?? "");
    const done = await clavia.handle(new Request(callback, { headers: { Cookie: attemptCookie } }));
    const cookie =
      done.headers
        .getSetCookie()
        .find((value) => value.startsWith("__Host-clavia_session="))
        ?.split(";")[0] ?? "";

    return () => new Request(`${APP}/reports`, { headers: { Cookie: cookie } });
  };

  /** What the issuer posts. */
  const post = (body: string, contentType = "application/x-www-form-urlencoded") =>
    clavia.handle(new Request(ROUTE, { method: "POST", headers: { "Content-Type": contentType }, body }));
  const logout = async (tampering?: LogoutTokenTampering) =>
    post(new URLSearchParams({ logout_token: await fake.logoutToken(tampering) }).toString());

  return { clavia, fake, time, signIn, post, logout };
}

describe("back-channel logout", () => {
  it("ends every session of the token's sid, and answers 200, not to be cached", async () => {
    const { clavia, signIn, logout } = await setUp();
    const first = await signIn();
    const second = await signIn();

    const response = await logout();

    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await clavia.session(first())).toBeNull();
    expect(await clavia.session(second())).toBeNull();
  });

  it("ends every session of the person when the token names no sid", async () => {
    const { clavia, signIn, logout } = await setUp({}, { sid: null });
    const session = await signIn();

    expect((await logout()).status).toBe(200);
    expect(await clavia.session(session())).toBeNull();
  });

  it("ends only the sessions of the sid it names", async () => {
    const { clavia, signIn, logout } = await setUp();
    const session = await signIn();

    expect((await logout({ claims: { sid: "another-sid", sub: "someone-else" } })).status).toBe(200);
    expect(await clavia.session(session())).not.toBeNull();
  });

  it("accepts a token once: the same jti again is refused", async () => {
    const { signIn, logout } = await setUp();
    await signIn();

    expect((await logout({ claims: { jti: "the-same" } })).status).toBe(200);
    const replayed = await logout({ claims: { jti: "the-same" } });

    expect(replayed.status).toBe(400);
    expect(await replayed.json()).toEqual({ error: "invalid_request" });
  });

  it.each<[string, LogoutTokenTampering]>([
    ["a typ other than logout+jwt", { header: { typ: "JWT" } }],
    ["no signature (alg none)", { signedWith: "none" }],
    ["a key the issuer never published", { signedWith: "foreign" }],
    ["an unknown kid", { header: { kid: "not-a-key-of-the-issuer" } }],
    ["a header naming a shared-secret algorithm", { header: { alg: "HS256" } }],
    ["another issuer", { claims: { iss: "https://evil.example.test" } }],
    ["another audience", { claims: { aud: "another-client" } }],
    ["an iat six minutes old", { claims: { iat: Math.floor(Date.now() / 1000) - 360, exp: undefined } }],
    ["an iat six minutes ahead", { claims: { iat: Math.floor(Date.now() / 1000) + 360 } }],
    ["no back-channel logout event", { claims: { events: { "https://example.test/other": {} } } }],
    [
      "an event that is not an object",
      { claims: { events: { "http://schemas.openid.net/event/backchannel-logout": "yes" } } },
    ],
    ["neither sid nor sub", { claims: { sid: undefined, sub: undefined } }],
    ["a nonce", { claims: { nonce: "a-nonce" } }],
    ["no jti", { claims: { jti: undefined } }],
    ["an expired token", { claims: { exp: Math.floor(Date.now() / 1000) - 120 } }],
  ])("refuses a token with %s, ending nothing", async (_, tampering) => {
    const { clavia, signIn, logout } = await setUp();
    const session = await signIn();

    const response = await logout(tampering);

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await clavia.session(session())).not.toBeNull();
  });

  it("accepts the typ with its application/ prefix, and a token with no typ", async () => {
    const { logout } = await setUp();

    expect((await logout({ header: { typ: "application/logout+jwt" } })).status).toBe(200);
    expect((await logout({ header: { typ: undefined } })).status).toBe(200);
  });

  it("does not spend the jti of a token refused for another reason", async () => {
    const { logout } = await setUp();

    expect((await logout({ claims: { jti: "kept", aud: "another-client" } })).status).toBe(400);
    expect((await logout({ claims: { jti: "kept" } })).status).toBe(200);
  });

  it("fetches the issuer's keys again for a kid it does not know, once every five seconds at most", async () => {
    const { fake, logout, time } = await setUp();
    const keys = () => fake.requests.filter((request) => request.url.pathname === "/.well-known/jwks.json").length;
    expect((await logout()).status).toBe(200);
    const fetched = keys();

    await logout({ header: { kid: "rotated-1" } });
    await logout({ header: { kid: "rotated-2" } });
    expect(keys()).toBe(fetched);

    time.advance(5_000);
    await logout({ header: { kid: "rotated-3" } });
    expect(keys()).toBe(fetched + 1);
  });

  it("accepts a logout token signed by a key published since the keys were fetched (#87)", async () => {
    const { fake, signIn, logout, time } = await setUp();
    await signIn();
    expect((await logout()).status).toBe(200);
    await fake.rotateKeys();
    time.advance(6_000);

    expect((await logout()).status).toBe(200);
  });

  it("checks a logout token with no call to the issuer once its keys are known, discovery past its max-age too", async () => {
    const { clavia, fake, signIn, logout, time } = await setUp();
    const session = await signIn();
    // Discovery's max-age is past, and the keys are not an hour old: checking reads what the core already holds.
    time.advance(HOUR - 1);
    const calls = fake.requests.length;

    expect((await logout()).status).toBe(200);

    expect(fake.requests.length).toBe(calls);
    expect(await clavia.session(session())).toBeNull();
  });

  it("checks a later logout token with no call either, the keys kept between them", async () => {
    const { fake, signIn, logout } = await setUp();
    await signIn();
    expect((await logout()).status).toBe(200);
    const calls = fake.requests.length;

    expect((await logout()).status).toBe(200);

    expect(fake.requests.length).toBe(calls);
  });

  it("fetches the keys once for a kid none of the held keys has, then not again within five seconds", async () => {
    const { fake, signIn, logout } = await setUp();
    await signIn();
    const keys = () => fake.requests.filter((request) => request.url.pathname === "/.well-known/jwks.json").length;
    const discovery = () =>
      fake.requests.filter((request) => request.url.pathname.endsWith("openid-configuration")).length;
    const [fetched, discovered] = [keys(), discovery()];

    expect((await logout({ header: { kid: "rotated-1" } })).status).toBe(400);
    expect((await logout({ header: { kid: "rotated-2" } })).status).toBe(400);

    expect(keys()).toBe(fetched + 1);
    expect(discovery()).toBe(discovered);
  });

  it("refuses a logout token signed with another algorithm the issuer advertises, though by its own key", async () => {
    const { logout } = await setUp();

    // The client is registered with RS256 (the default): an ES256 signature by the issuer's ES256 key is refused.
    expect((await logout({ signedWith: "other-algorithm" })).status).toBe(400);
    expect((await logout()).status).toBe(200);
  });

  it("accepts the algorithm the client is registered with, and refuses RS256 then", async () => {
    const { logout } = await setUp({ idTokenSigningAlgorithm: "ES256" }, { signingAlgorithm: "ES256" });

    expect((await logout()).status).toBe(200);
    expect((await logout({ signedWith: "other-algorithm" })).status).toBe(400);
  });

  it("fetches the keys again once those that checked the ID token are an hour old", async () => {
    const { clavia, fake, signIn, logout, time } = await setUp();
    const session = await signIn();
    const fetched = keyFetches(fake);
    // A key the issuer withdrew must not check logout tokens for as long as the process lives (#58).
    time.advance(HOUR);

    expect((await logout()).status).toBe(200);

    expect(keyFetches(fake)).toBe(fetched + 1);
    expect(await clavia.session(session())).toBeNull();
  });

  it("fetches the keys it kept again once they are an hour old, and not before", async () => {
    const { fake, logout, time } = await setUp();
    expect((await logout()).status).toBe(200);
    const fetched = keyFetches(fake);

    time.advance(HOUR - 1);
    expect((await logout()).status).toBe(200);
    expect(keyFetches(fake)).toBe(fetched);

    time.advance(1);
    expect((await logout()).status).toBe(200);
    expect(keyFetches(fake)).toBe(fetched + 1);
  });

  it("still fetches the keys when a logout token is the first thing it checks", async () => {
    const { fake, logout } = await setUp();

    expect((await logout()).status).toBe(200);

    expect(fake.requests.some((request) => request.url.pathname === "/.well-known/jwks.json")).toBe(true);
  });

  it.each([
    ["a GET", () => new Request(ROUTE)],
    [
      "a JSON body",
      () => new Request(ROUTE, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }),
    ],
  ])("refuses %s", async (_, request) => {
    const { clavia } = await setUp();

    const response = await clavia.handle(request());

    expect([400, 405]).toContain(response.status);
  });

  it.each([
    ["no logout_token", ""],
    ["an empty logout_token", "logout_token="],
    ["two logout_tokens", "logout_token=a&logout_token=b"],
    ["a logout_token that is no JWT", "logout_token=not-a-jwt"],
  ])("refuses %s", async (_, body) => {
    const { post } = await setUp();

    const response = await post(body);

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
  });

  it("is refused at start without a replay cache, or with one that is not one", async () => {
    await expect(setUp({ replayCache: undefined as unknown as ReplayCache })).rejects.toThrow(
      /replayCache is required/,
    );
    await expect(setUp({ replayCache: {} as ReplayCache })).rejects.toThrow(/replayCache is required/);
  });
});
