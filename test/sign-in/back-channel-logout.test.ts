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

  it("fetches the issuer's keys again for a kid it does not know, once a minute at most", async () => {
    const { fake, logout, time } = await setUp();
    const keys = () => fake.requests.filter((request) => request.url.pathname === "/.well-known/jwks.json").length;
    expect((await logout()).status).toBe(200);
    const fetched = keys();

    await logout({ header: { kid: "rotated-1" } });
    await logout({ header: { kid: "rotated-2" } });
    expect(keys()).toBe(fetched);

    time.advance(61_000);
    await logout({ header: { kid: "rotated-3" } });
    expect(keys()).toBe(fetched + 1);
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

  it("answers 501 without a replay cache: back-channel logout is off", async () => {
    const { clavia, fake } = await setUp({ replayCache: undefined as unknown as ReplayCache });
    const token = await fake.logoutToken();

    const response = await clavia.handle(
      new Request(ROUTE, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ logout_token: token }).toString(),
      }),
    );

    expect(response.status).toBe(501);
  });

  it("refuses a replay cache that is not one", async () => {
    await expect(setUp({ replayCache: {} as ReplayCache })).rejects.toThrow(/replayCache/);
  });
});
