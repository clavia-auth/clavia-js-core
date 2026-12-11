import { decodeJwt } from "jose";
import { describe, expect, it } from "vitest";

import {
  type ClaviaOptions,
  createClavia,
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
  type SessionStore,
  SignInRefused,
} from "../../src/index.js";
import { toBase64Url } from "../../src/encoding.js";
import { handleDigest } from "../../src/session/handle.js";
import { type FakeProviderOptions, fakeProvider, type IdTokenTampering } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const APP = "https://app.example.test";
const KEY = toBase64Url(new Uint8Array(32).fill(7));
const MINUTE = 60_000;

async function setUp(options: Partial<ClaviaOptions> = {}, provider: FakeProviderOptions = {}) {
  const time = clock(Date.now());
  const fake = await fakeProvider({ clock: time, ...provider });
  const store = memorySessionStore({ production: false, clock: time });
  const saves: { key: string; ttl: number }[] = [];
  let reads = 0;
  const sessions: SessionStore = {
    ...store,
    read: (key) => {
      reads += 1;

      return store.read(key);
    },
    save: (key, record, ttl) => {
      saves.push({ key, ttl });

      return store.save(key, record, ttl);
    },
  };
  let unreachable = false;
  const clavia = createClavia({
    issuer: fake.issuer,
    clientId: fake.clientId,
    clientSecret: fake.clientSecret,
    appUrl: APP,
    sessionKey: KEY,
    sessions,
    attempts: memoryAttemptStore({ production: false, clock: time }),
    replayCache: memoryReplayCache({ production: false, clock: time }),
    // The token endpoint can be made unreachable, the rest still answering.
    fetch: (input, init) => {
      const url = new Request(input, init).url;
      if (unreachable && url.endsWith("/oauth2/token")) {
        return Promise.reject(new TypeError("fetch failed"));
      }

      return fake.fetch(input, init);
    },
    clock: time,
    ...options,
  });

  /** Signs in, and returns the request a browser then sends with its session cookie. */
  const signIn = async () => {
    const started = await clavia.handle(new Request(`${APP}/auth/sign-in`));
    const attemptCookie = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
    const callback = await fake.authorize(started.headers.get("Location") ?? "");
    const done = await clavia.handle(new Request(callback, { headers: { Cookie: attemptCookie } }));
    const sessionCookie =
      done.headers
        .getSetCookie()
        .find((cookie) => cookie.startsWith("__Host-clavia_session="))
        ?.split(";")[0] ?? "";
    const handle = sessionCookie.slice(sessionCookie.indexOf("=") + 1);

    return { request: () => new Request(`${APP}/reports`, { headers: { Cookie: sessionCookie } }), handle };
  };

  return {
    clavia,
    fake,
    store,
    sessions,
    saves,
    reads: () => reads,
    time,
    signIn,
    unreachable: (value: boolean) => {
      unreachable = value;
    },
  };
}

async function refusal(promise: Promise<unknown>): Promise<SignInRefused> {
  const error: unknown = await promise.then(
    () => {
      throw new Error("The call succeeded.");
    },
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(SignInRefused);

  return error as SignInRefused;
}

describe("session()", () => {
  it("tells who is signed in, their scopes and the application's data, and never a token", async () => {
    const setup = await setUp({ onSignedIn: () => ({ data: { plan: "pro" } }) }, { person: { sub: "usr_1" } });
    const { request } = await setup.signIn();

    const session = await setup.clavia.session(request());

    expect(session).toEqual({
      person: { sub: "usr_1", name: "Ada Lovelace", email: "ada@example.test", email_verified: true, picture: null },
      scopes: ["openid", "profile", "email"],
      data: { plan: "pro" },
    });
    expect(JSON.stringify(session)).not.toMatch(/at_|rt_|eyJ/);
  });

  it("is null without a session cookie", async () => {
    const setup = await setUp();

    expect(await setup.clavia.session(new Request(`${APP}/reports`))).toBeNull();
  });

  it("is null for a cookie that is not a handle, without asking the store", async () => {
    const setup = await setUp();

    const session = await setup.clavia.session(
      new Request(`${APP}/reports`, { headers: { Cookie: "__Host-clavia_session=../../etc/passwd" } }),
    );

    expect(session).toBeNull();
    expect(setup.reads()).toBe(0);
  });

  it("is null for a record that does not open: tampered with, or moved under another handle", async () => {
    const setup = await setUp();
    const first = await setup.signIn();
    const second = await setup.signIn();
    const [firstKey, secondKey] = [await handleDigest(first.handle), await handleDigest(second.handle)];
    const secondRecord = await setup.store.read(secondKey);

    await setup.store.save(firstKey, secondRecord ?? "", 60);
    expect(await setup.clavia.session(first.request())).toBeNull();

    await setup.store.save(secondKey, `${secondRecord?.slice(0, -4) ?? ""}AAAA`, 60);
    expect(await setup.clavia.session(second.request())).toBeNull();
  });

  it("ends past its absolute lifetime, however active", async () => {
    const setup = await setUp({ session: { absoluteLifetime: 600, idleLifetime: 300 } });
    const { request, handle } = await setup.signIn();

    for (let elapsed = 0; elapsed < 600; elapsed += 120) {
      expect(await setup.clavia.session(request())).not.toBeNull();
      setup.time.advance(120_000);
    }

    expect(await setup.clavia.session(request())).toBeNull();
    expect(await setup.store.read(await handleDigest(handle))).toBeNull();
  });

  it("ends when unused for longer than its idle lifetime", async () => {
    const setup = await setUp({ session: { idleLifetime: 600 } });
    const { request } = await setup.signIn();

    setup.time.advance(599_000);
    expect(await setup.clavia.session(request())).not.toBeNull();
    setup.time.advance(599_000);
    expect(await setup.clavia.session(request())).not.toBeNull();
    setup.time.advance(600_000);

    expect(await setup.clavia.session(request())).toBeNull();
  });

  it("writes when it was last seen back at most once a minute, and never past its end", async () => {
    const setup = await setUp({ session: { absoluteLifetime: 600, idleLifetime: 600 } });
    const { request } = await setup.signIn();

    await setup.clavia.session(request());
    setup.time.advance(30_000);
    await setup.clavia.session(request());
    expect(setup.saves).toHaveLength(0);

    setup.time.advance(31_000);
    await Promise.all([setup.clavia.session(request()), setup.clavia.session(request())]);

    expect(setup.saves).toHaveLength(1);
    // 61 seconds in, 539 are left of the session's 600.
    expect(setup.saves[0]?.ttl).toBe(539);
  });
});

describe("accessToken()", () => {
  it("is null without a session", async () => {
    const setup = await setUp();

    expect(await setup.clavia.accessToken(new Request(`${APP}/reports`))).toBeNull();
  });

  it("hands out the session's token while it has more than a minute left, without refreshing", async () => {
    const setup = await setUp();
    const { request } = await setup.signIn();

    const first = await setup.clavia.accessToken(request());
    setup.time.advance(239_000);
    const second = await setup.clavia.accessToken(request());

    expect(first).toMatch(/^at_/);
    expect(second).toBe(first);
    expect(setup.fake.refreshes).toBe(0);
  });

  it("refreshes once for twenty calls in parallel, and every one takes the new token", async () => {
    const setup = await setUp();
    const { request } = await setup.signIn();
    const before = await setup.clavia.accessToken(request());
    setup.time.advance(240_000);

    const tokens = await Promise.all(Array.from({ length: 20 }, () => setup.clavia.accessToken(request())));

    expect(setup.fake.refreshes).toBe(1);
    expect(new Set(tokens).size).toBe(1);
    expect(tokens[0]).not.toBe(before);
    expect(await setup.clavia.session(request())).not.toBeNull();
    // The rotated refresh token is the one kept: the next refresh works.
    setup.time.advance(240_000);
    expect(await setup.clavia.accessToken(request())).not.toBe(tokens[0]);
    expect(setup.fake.refreshes).toBe(2);
  });

  it("keeps the refresh token when the issuer does not rotate it", async () => {
    const setup = await setUp({}, { rotateRefreshTokens: false });
    const { request } = await setup.signIn();

    for (let refresh = 1; refresh <= 3; refresh += 1) {
      setup.time.advance(240_000);
      expect(await setup.clavia.accessToken(request())).toMatch(/^at_/);
      expect(setup.fake.refreshes).toBe(refresh);
    }
  });

  it("ends the session when the issuer refuses the refresh token", async () => {
    const setup = await setUp();
    const { request } = await setup.signIn();
    setup.time.advance(240_000);
    setup.fake.next.token = { error: "invalid_grant" };

    expect(await setup.clavia.accessToken(request())).toBeNull();
    expect(await setup.clavia.session(request())).toBeNull();
  });

  it("keeps the session when the issuer cannot be reached, and refreshes once it can", async () => {
    const setup = await setUp();
    const { request } = await setup.signIn();
    setup.time.advance(240_000);
    setup.unreachable(true);

    expect((await refusal(setup.clavia.accessToken(request()))).reason).toBe("unreachable");
    expect(await setup.clavia.session(request())).not.toBeNull();

    setup.unreachable(false);
    expect(await setup.clavia.accessToken(request())).toMatch(/^at_/);
    expect(setup.fake.refreshes).toBe(1);
  });

  it("keeps the session when the issuer answers another error", async () => {
    const setup = await setUp();
    const { request } = await setup.signIn();
    setup.time.advance(240_000);
    setup.fake.next.token = { error: "invalid_request" };

    const error = await refusal(setup.clavia.accessToken(request()));

    expect(error.reason).toBe("provider_error");
    expect(error.code).toBe("invalid_request");
    expect(await setup.clavia.session(request())).not.toBeNull();

    setup.fake.next.token = { error: "server_error", status: 500 };
    expect((await refusal(setup.clavia.accessToken(request()))).reason).toBe("provider_error");
    expect(await setup.clavia.session(request())).not.toBeNull();
    expect(setup.fake.refreshes).toBe(0);
  });

  it("keeps a refreshed session no longer than its absolute lifetime", async () => {
    const setup = await setUp({ session: { absoluteLifetime: 300, idleLifetime: 300 } });
    const { request } = await setup.signIn();
    setup.time.advance(240_000);

    await setup.clavia.accessToken(request());

    expect(setup.saves.at(-1)?.ttl).toBe(60);
  });

  it("refreshes nothing for a session that has ended", async () => {
    const setup = await setUp({ session: { absoluteLifetime: 300, idleLifetime: 300 } });
    const { request } = await setup.signIn();
    setup.time.advance(5 * MINUTE);

    expect(await setup.clavia.accessToken(request())).toBeNull();
    expect(setup.fake.refreshes).toBe(0);
  });
});

describe("idToken()", () => {
  it("is the session's ID token, as the issuer signed it, and refreshes nothing", async () => {
    const setup = await setUp({}, { person: { sub: "usr_1" } });
    const { request } = await setup.signIn();

    const idToken = await setup.clavia.idToken(request());

    expect(idToken).toMatch(/^eyJ[\w-]+\.[\w-]+\.[\w-]+$/);
    expect(decodeJwt(idToken ?? "")).toMatchObject({ iss: setup.fake.issuer, sub: "usr_1", aud: setup.fake.clientId });
    expect(setup.fake.refreshes).toBe(0);
  });

  it("is null without a session, and for a session that has ended", async () => {
    const setup = await setUp({ session: { absoluteLifetime: 300, idleLifetime: 300 } });

    expect(await setup.clavia.idToken(new Request(`${APP}/reports`))).toBeNull();

    const { request } = await setup.signIn();
    setup.time.advance(5 * MINUTE);
    expect(await setup.clavia.idToken(request())).toBeNull();
  });

  it("is still returned past the ID token's exp and the access token's expiry, with no refresh", async () => {
    const setup = await setUp();
    const { request } = await setup.signIn();
    const idToken = await setup.clavia.idToken(request());
    setup.time.advance(10 * MINUTE);

    expect(await setup.clavia.idToken(request())).toBe(idToken);
    expect(setup.fake.refreshes).toBe(0);
  });

  it("is the new one after a refresh that returned one, checked and kept", async () => {
    const setup = await setUp({}, { rotateRefreshTokens: false });
    const { request } = await setup.signIn();
    const before = await setup.clavia.idToken(request());
    setup.time.advance(240_000);

    expect(await setup.clavia.accessToken(request())).toMatch(/^at_/);
    const after = await setup.clavia.idToken(request());

    expect(setup.fake.refreshes).toBe(1);
    expect(after).not.toBe(before);
    expect(decodeJwt(after ?? "").iat).toBeGreaterThan(decodeJwt(before ?? "").iat ?? 0);
    // The same sign-in (OIDC Core §12.2): its auth_time.
    expect(decodeJwt(after ?? "").auth_time).toBe(decodeJwt(before ?? "").auth_time);
  });

  it("is the old one after a refresh that returned none, as Clavia does", async () => {
    const setup = await setUp({}, { idTokenOnRefresh: false });
    const { request } = await setup.signIn();
    const before = await setup.clavia.idToken(request());
    setup.time.advance(240_000);

    expect(await setup.clavia.accessToken(request())).toMatch(/^at_/);

    expect(setup.fake.refreshes).toBe(1);
    expect(await setup.clavia.idToken(request())).toBe(before);
  });

  describe("a refreshed ID token that does not check out ends the session and revokes the new refresh token", () => {
    const cases: [string, IdTokenTampering, string][] = [
      ["naming another person", { claims: { sub: "usr_someone_else" } }, "id_token_sub"],
      ["from another issuer", { claims: { iss: "https://elsewhere.example.test" } }, "id_token_iss"],
      ["for another client", { claims: { aud: "another-app" } }, "id_token_aud"],
      ["for this client among others, with no azp", { claims: { aud: ["app", "another-app"] } }, "id_token_aud"],
      ["of another sign-in", { claims: { auth_time: 1 } }, "id_token_auth_time"],
      ["expired", { claims: { exp: 1 } }, "id_token_exp"],
      ["signed by a key the issuer never published", { signedWith: "foreign" }, "id_token_signature"],
      ["signed with an algorithm the client did not choose", { signedWith: "other-algorithm" }, "id_token_alg"],
      ["not signed", { signedWith: "none" }, "id_token_alg"],
    ];

    for (const [name, tampering, code] of cases) {
      it(name, async () => {
        const refused: SignInRefused[] = [];
        const setup = await setUp({ onRefreshRefused: (error) => void refused.push(error) });
        const { request } = await setup.signIn();
        setup.time.advance(240_000);
        setup.fake.next.idToken = tampering;

        expect(await setup.clavia.accessToken(request())).toBeNull();

        expect(await setup.clavia.session(request())).toBeNull();
        expect(await setup.clavia.idToken(request())).toBeNull();
        expect(setup.fake.refreshes).toBe(1);
        // The refresh token the refresh returned is given back.
        expect(setup.fake.revoked).toHaveLength(1);
        expect(setup.fake.revoked[0]).toMatch(/^rt_/);
        expect(refused.map(({ reason, code }) => ({ reason, code }))).toEqual([{ reason: "provider_error", code }]);
        // It goes to the logs: oauth4webapi's error, which holds the answer and its tokens, is not attached.
        expect(refused[0]?.cause).toBeUndefined();
      });
    }

    it("given back even when the issuer does not rotate refresh tokens: the one still alive", async () => {
      const setup = await setUp({}, { rotateRefreshTokens: false });
      const { request } = await setup.signIn();
      setup.time.advance(240_000);
      setup.fake.next.idToken = { claims: { sub: "usr_someone_else" } };

      expect(await setup.clavia.accessToken(request())).toBeNull();

      expect(setup.fake.revoked).toHaveLength(1);
      setup.time.advance(240_000);
      expect(await setup.clavia.accessToken(request())).toBeNull();
      expect(setup.fake.refreshes).toBe(1);
    });

    it("whatever onRefreshRefused throws, and without one", async () => {
      for (const options of [{ onRefreshRefused: () => Promise.reject(new Error("logger down")) }, {}]) {
        const setup = await setUp(options);
        const { request } = await setup.signIn();
        setup.time.advance(240_000);
        setup.fake.next.idToken = { claims: { sub: "usr_someone_else" } };

        expect(await setup.clavia.accessToken(request())).toBeNull();
        expect(await setup.clavia.session(request())).toBeNull();
      }
    });
  });

  it("is not reported when the issuer refuses the refresh token: that is no provider error", async () => {
    const refused: SignInRefused[] = [];
    const setup = await setUp({ onRefreshRefused: (error) => void refused.push(error) });
    const { request } = await setup.signIn();
    setup.time.advance(240_000);
    setup.fake.next.token = { error: "invalid_grant" };

    expect(await setup.clavia.accessToken(request())).toBeNull();
    expect(refused).toEqual([]);
    expect(setup.fake.revoked).toEqual([]);
  });
});

describe("hasSessionCookie()", () => {
  it("is true for a request carrying a session cookie, and reads no store", async () => {
    const { clavia, signIn, reads } = await setUp();
    const { request } = await signIn();
    const before = reads();

    expect(clavia.hasSessionCookie(request())).toBe(true);
    expect(reads()).toBe(before);
  });

  it.each([
    ["no cookie", ""],
    ["another cookie only", "theme=dark"],
    ["the attempt cookie only", `__Host-clavia_tx=${"A".repeat(43)}`],
    ["a value that is no handle", "__Host-clavia_session=not-a-handle"],
    ["an empty value", "__Host-clavia_session="],
    ["the development name over https", `clavia_session=${"A".repeat(43)}`],
  ])("is false for %s", async (_, cookie) => {
    const { clavia } = await setUp();

    expect(clavia.hasSessionCookie(new Request(`${APP}/reports`, { headers: { Cookie: cookie } }))).toBe(false);
  });

  it("is true for a cookie shaped like a handle whose session does not exist: session() is what says so", async () => {
    const { clavia } = await setUp();
    const request = new Request(`${APP}/reports`, { headers: { Cookie: `__Host-clavia_session=${"A".repeat(43)}` } });

    expect(clavia.hasSessionCookie(request)).toBe(true);
    await expect(clavia.session(request)).resolves.toBeNull();
  });

  it("reads the development name over http://localhost", async () => {
    const { clavia } = await setUp({ appUrl: "http://localhost:3000" });
    const handle = "A".repeat(43);

    expect(
      clavia.hasSessionCookie(
        new Request("http://localhost:3000/reports", { headers: { Cookie: `clavia_session=${handle}` } }),
      ),
    ).toBe(true);
    expect(
      clavia.hasSessionCookie(
        new Request("http://localhost:3000/reports", { headers: { Cookie: `__Host-clavia_session=${handle}` } }),
      ),
    ).toBe(false);
  });
});
