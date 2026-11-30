import { describe, expect, it } from "vitest";

import { toBase64Url } from "../../src/encoding.js";
import { handleDigest, isHandle, newHandle } from "../../src/session/handle.js";
import { openAttempt, openSession, SessionKeys, sealAttempt, sealSession } from "../../src/session/sealing.js";
import type { Session, SignInAttempt } from "../../src/session/values.js";

const key = () => toBase64Url(crypto.getRandomValues(new Uint8Array(32)));

const SESSION: Session = {
  person: { sub: "usr_1", name: "Ada", email: "ada@example.com", email_verified: true, picture: null },
  sid: "sid_1",
  tokens: {
    accessToken: "access-token-never-stored-in-clear",
    accessTokenExpiresAt: 1_800_000_000_000,
    refreshToken: "refresh-token",
    idToken: "id-token",
    scopes: ["openid", "profile"],
    dpopKey: null,
  },
  createdAt: 1_700_000_000_000,
  expiresAt: 1_800_000_000_000,
  lastSeenAt: 1_700_000_000_000,
  data: { plan: "pro", seats: 3 },
};

const ATTEMPT: SignInAttempt = {
  state: "state-1",
  nonce: "nonce-1",
  codeVerifier: "verifier-1",
  returnTo: "/reports",
  acrValues: null,
  dpopKey: null,
};

describe("a handle", () => {
  it("is 256 random bits, and new every time", () => {
    const handles = new Set(Array.from({ length: 100 }, newHandle));

    expect(handles.size).toBe(100);
    for (const handle of handles) {
      expect(isHandle(handle)).toBe(true);
    }
  });

  it.each([
    ["nothing", undefined],
    ["an empty value", ""],
    ["a short value", "abc"],
    ["a value with padding", `${"A".repeat(42)}=`],
    ["a value outside base64url", `${"A".repeat(42)}+`],
  ])("is not %s", (_, value) => {
    expect(isHandle(value)).toBe(false);
  });

  it("is kept under its SHA-256 digest, never as it is", async () => {
    const handle = newHandle();
    const digest = await handleDigest(handle);

    expect(digest).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(digest).not.toBe(handle);
    expect(await handleDigest(handle)).toBe(digest);
  });
});

describe("a sealed session", () => {
  it("opens under its handle's digest, and shows nothing in clear", async () => {
    const keys = await SessionKeys.from(key());
    const digest = await handleDigest(newHandle());

    const sealed = await sealSession(keys, digest, SESSION);

    expect(sealed).toMatch(/^v1\.[A-Za-z0-9_-]+$/);
    expect(sealed).not.toContain("access-token");
    expect(atob(sealed.slice(3).replace(/-/g, "+").replace(/_/g, "/"))).not.toContain("ada@example.com");
    expect(await openSession(keys, digest, sealed)).toEqual(SESSION);
  });

  it("does not open when moved under another handle", async () => {
    const keys = await SessionKeys.from(key());
    const sealed = await sealSession(keys, await handleDigest(newHandle()), SESSION);

    expect(await openSession(keys, await handleDigest(newHandle()), sealed)).toBeNull();
  });

  it("does not open when tampered with, truncated, or not a record at all", async () => {
    const keys = await SessionKeys.from(key());
    const digest = await handleDigest(newHandle());
    const sealed = await sealSession(keys, digest, SESSION);
    const flipped = sealed.slice(0, 20) + (sealed[20] === "A" ? "B" : "A") + sealed.slice(21);

    expect(await openSession(keys, digest, flipped)).toBeNull();
    expect(await openSession(keys, digest, sealed.slice(0, 30))).toBeNull();
    expect(await openSession(keys, digest, "v2." + sealed.slice(3))).toBeNull();
    expect(await openSession(keys, digest, "not a record")).toBeNull();
    expect(await openSession(keys, digest, "")).toBeNull();
  });

  it("does not open under a key not held", async () => {
    const digest = await handleDigest(newHandle());
    const sealed = await sealSession(await SessionKeys.from(key()), digest, SESSION);

    expect(await openSession(await SessionKeys.from(key()), digest, sealed)).toBeNull();
  });

  it("is sealed by the first key and opened by any: a key rotates", async () => {
    const [old, current] = [key(), key()];
    const digest = await handleDigest(newHandle());
    const sealedBefore = await sealSession(await SessionKeys.from(old), digest, SESSION);
    const rotated = await SessionKeys.from([current, old]);

    expect(await openSession(rotated, digest, sealedBefore)).toEqual(SESSION);
    const sealedAfter = await sealSession(rotated, digest, SESSION);
    expect(await openSession(await SessionKeys.from(current), digest, sealedAfter)).toEqual(SESSION);
    expect(await openSession(await SessionKeys.from(old), digest, sealedAfter)).toBeNull();
  });

  it("is not a session when it opens to something else", async () => {
    const keys = await SessionKeys.from(key());
    const digest = await handleDigest(newHandle());
    const sealed = await keys.seal({ person: { sub: "usr_1" } }, `clavia:session:${digest}`);

    expect(await openSession(keys, digest, sealed)).toBeNull();
  });

  it("refuses data heavier than 4 KiB of JSON", async () => {
    const keys = await SessionKeys.from(key());
    const digest = await handleDigest(newHandle());

    await expect(sealSession(keys, digest, { ...SESSION, data: "x".repeat(4094) })).resolves.toBeTypeOf("string");
    await expect(sealSession(keys, digest, { ...SESSION, data: "x".repeat(4095) })).rejects.toThrow(RangeError);
  });
});

describe("a sealed attempt", () => {
  it("opens under its state alone", async () => {
    const keys = await SessionKeys.from(key());
    const sealed = await sealAttempt(keys, ATTEMPT);

    expect(await openAttempt(keys, "state-1", sealed)).toEqual(ATTEMPT);
    expect(await openAttempt(keys, "state-2", sealed)).toBeNull();
  });

  it("carries the step-up and the address hint it was made with, and opens without them", async () => {
    const keys = await SessionKeys.from(key());
    const asked = { ...ATTEMPT, acrValues: "urn:example:acr:mfa", maxAge: 0, loginHint: "ada@example.test" };

    expect(await openAttempt(keys, "state-1", await sealAttempt(keys, asked))).toEqual(asked);
    expect(await openAttempt(keys, "state-1", await sealAttempt(keys, ATTEMPT))).toEqual(ATTEMPT);
  });

  it("is never taken for a session, nor a session for an attempt", async () => {
    const keys = await SessionKeys.from(key());
    const digest = await handleDigest(newHandle());
    const session = await sealSession(keys, digest, SESSION);
    const attempt = await sealAttempt(keys, { ...ATTEMPT, state: digest });

    expect(await openAttempt(keys, digest, session)).toBeNull();
    expect(await openSession(keys, digest, attempt)).toBeNull();
  });
});

describe("session keys", () => {
  it.each([
    ["none", []],
    ["a short key", [toBase64Url(new Uint8Array(16))]],
    ["a long key", [toBase64Url(new Uint8Array(33))]],
    ["a key outside base64url", ["not base64url!"]],
    ["a bad second key", [key(), "short"]],
  ])("refuse %s, never showing a key", async (_, keys: string[]) => {
    const error: unknown = await SessionKeys.from(keys).catch((reason: unknown) => reason);

    expect(error).toBeInstanceOf(TypeError);
    for (const value of keys) {
      if (value !== "") {
        expect((error as Error).message).not.toContain(value);
      }
    }
  });
});
