import { describe, expect, it } from "vitest";

import { createClavia, memoryAttemptStore, memoryReplayCache, memorySessionStore } from "../../src/index.js";
import { toBase64Url } from "../../src/encoding.js";
import { handleDigest, newHandle } from "../../src/session/handle.js";
import { openSession, SessionKeys } from "../../src/session/sealing.js";
import { expireAccessToken, fakeProvider } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const APP = "https://app.example.test";
const KEY = toBase64Url(new Uint8Array(32).fill(7));
const OLD_KEY = toBase64Url(new Uint8Array(32).fill(9));

async function setUp(sessionKey: string | readonly string[] = KEY) {
  const time = clock(Date.now());
  const fake = await fakeProvider({ clock: time });
  const sessions = memorySessionStore({ production: false, clock: time });
  const clavia = createClavia({
    issuer: fake.issuer,
    clientId: fake.clientId,
    clientSecret: fake.clientSecret,
    appUrl: APP,
    sessionKey,
    sessions,
    attempts: memoryAttemptStore({ production: false, clock: time }),
    replayCache: memoryReplayCache({ production: false, clock: time }),
    fetch: fake.fetch,
    clock: time,
  });

  const started = await clavia.handle(new Request(`${APP}/auth/sign-in`));
  const attemptCookie = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
  const callback = await fake.authorize(started.headers.get("Location") ?? "");
  const done = await clavia.handle(new Request(callback, { headers: { Cookie: attemptCookie } }));
  const cookie =
    done.headers
      .getSetCookie()
      .find((value) => value.startsWith("__Host-clavia_session="))
      ?.split(";")[0] ?? "";
  const handle = cookie.slice(cookie.indexOf("=") + 1);
  const request = () => new Request(`${APP}/reports`, { headers: { Cookie: cookie } });
  const stored = async (keys: string | readonly string[] = sessionKey) => {
    const key = await handleDigest(handle);
    const sealed = await sessions.read(key);

    return sealed === null ? null : openSession(await SessionKeys.from(keys), key, sealed);
  };

  return { clavia, fake, sessions, time, handle, request, stored };
}

describe("expireAccessToken", () => {
  it("makes the access token due, so the next accessToken() refreshes it, and changes nothing else", async () => {
    const { clavia, fake, sessions, time, handle, request, stored } = await setUp();
    const before = await stored();
    const token = await clavia.accessToken(request());
    expect(fake.refreshes).toBe(0);

    await expireAccessToken({ sessions, sessionKey: KEY, handle, clock: time });

    const expired = await stored();
    expect(expired?.tokens.accessTokenExpiresAt).toBe(time.now() - 1000);
    expect({ ...expired, tokens: { ...expired?.tokens, accessTokenExpiresAt: 0 } }).toEqual({
      ...before,
      tokens: { ...before?.tokens, accessTokenExpiresAt: 0 },
    });
    const refreshed = await clavia.accessToken(request());
    expect(fake.refreshes).toBe(1);
    expect(refreshed).not.toBe(token);
  });

  it("works with a key list, sealing with the first key", async () => {
    const { sessions, time, handle, stored } = await setUp([KEY, OLD_KEY]);

    await expireAccessToken({ sessions, sessionKey: [KEY, OLD_KEY], handle, clock: time });

    expect((await stored(KEY))?.tokens.accessTokenExpiresAt).toBe(time.now() - 1000);
  });

  it("refuses a handle with no session", async () => {
    const { sessions } = await setUp();

    await expect(expireAccessToken({ sessions, sessionKey: KEY, handle: newHandle() })).rejects.toThrow(
      /no session is kept/,
    );
  });

  it("refuses a value that is no handle", async () => {
    const { sessions } = await setUp();

    await expect(expireAccessToken({ sessions, sessionKey: KEY, handle: "not-a-handle" })).rejects.toThrow(
      /not a session cookie/,
    );
  });

  it("refuses a key that does not open the session, and leaves the record as it was", async () => {
    const { sessions, handle, stored } = await setUp();
    const before = await stored();

    await expect(expireAccessToken({ sessions, sessionKey: OLD_KEY, handle })).rejects.toThrow(/does not open/);
    expect(await stored()).toEqual(before);
  });

  it("refuses a tampered record", async () => {
    const { sessions, handle } = await setUp();
    const key = await handleDigest(handle);
    const sealed = (await sessions.read(key)) ?? "";
    await sessions.save(key, sealed.slice(0, -4) + (sealed.endsWith("AAAA") ? "BBBB" : "AAAA"), 3600);

    await expect(expireAccessToken({ sessions, sessionKey: KEY, handle })).rejects.toThrow(/does not open/);
  });
});
