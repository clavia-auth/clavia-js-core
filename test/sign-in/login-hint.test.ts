import { describe, expect, it } from "vitest";

import {
  type ClaviaOptions,
  createClavia,
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
} from "../../src/index.js";
import { toBase64Url } from "../../src/encoding.js";
import { fakeProvider, type FakeProviderOptions } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const APP = "https://app.example.test";
const KEY = toBase64Url(new Uint8Array(32).fill(5));
const ADA = "ada@example.test";

/** An address of exactly `length` characters: four labels, the last one cut to size. */
const addressOf = (length: number) => {
  const local = "a".repeat(64);
  const domain = `${"b".repeat(63)}.${"c".repeat(63)}.`;
  return `${local}@${domain}${"d".repeat(length - local.length - 1 - domain.length)}`;
};

describe("a sign-in that names the address the person will use", () => {
  async function setUp(options: Partial<ClaviaOptions> = {}, provider: FakeProviderOptions = {}) {
    const time = clock(Date.now());
    const fake = await fakeProvider({ clock: time, ...provider });
    const clavia = createClavia({
      issuer: fake.issuer,
      clientId: fake.clientId,
      clientSecret: fake.clientSecret,
      appUrl: APP,
      sessionKey: KEY,
      sessions: memorySessionStore({ production: false, clock: time }),
      attempts: memoryAttemptStore({ production: false, clock: time }),
      replayCache: memoryReplayCache({ production: false, clock: time }),
      fetch: fake.fetch,
      clock: time,
      ...options,
    });
    const signIn = async (query = "") => {
      const started = await clavia.handle(new Request(`${APP}/auth/sign-in${query}`));
      const attemptCookie = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
      const callback = await fake.authorize(started.headers.get("Location") ?? "");
      const done = await clavia.handle(new Request(callback, { headers: { Cookie: attemptCookie } }));

      return {
        started,
        done,
        session: () => clavia.session(new Request(`${APP}/r`, { headers: { Cookie: sessionOf(done) } })),
      };
    };

    return { clavia, fake, signIn };
  }

  const sessionOf = (response: Response) =>
    response.headers
      .getSetCookie()
      .find((value) => value.startsWith("__Host-clavia_session="))
      ?.split(";")[0] ?? "";

  it("asks the issuer to open its page with that address filled in (OpenID Connect Core §3.1.2.1)", async () => {
    const { fake, signIn } = await setUp();

    const { done } = await signIn(`?login_hint=${encodeURIComponent(ADA)}&return_to=%2Freports`);

    expect(fake.authorizations.at(-1)?.get("login_hint")).toBe(ADA);
    expect(done.status).toBe(303);
    expect(done.headers.get("Location")).toBe(`${APP}/reports`);
  });

  it("pushes it with the rest of the request, so it never reaches the address bar (RFC 9126)", async () => {
    const { fake, signIn } = await setUp();

    const { started } = await signIn(`?login_hint=${encodeURIComponent(ADA)}`);

    expect(started.headers.get("Location")).not.toContain("login_hint");
    expect(new URL(started.headers.get("Location") ?? "").searchParams.has("request_uri")).toBe(true);
    expect(fake.authorizations.at(-1)?.get("login_hint")).toBe(ADA);
  });

  it("sends it in the query when the issuer pushes nothing", async () => {
    const { fake, signIn } = await setUp({}, { par: false });

    const { started } = await signIn(`?login_hint=${encodeURIComponent(ADA)}`);

    expect(new URL(started.headers.get("Location") ?? "").searchParams.get("login_hint")).toBe(ADA);
    expect(fake.authorizations.at(-1)?.get("login_hint")).toBe(ADA);
  });

  it("keeps an address of 254 characters, what SMTP carries (RFC 5321 §4.5.3.1.3)", async () => {
    const { fake, signIn } = await setUp();
    const long = addressOf(254);

    await signIn(`?login_hint=${encodeURIComponent(long)}`);

    expect(long).toHaveLength(254);
    expect(fake.authorizations.at(-1)?.get("login_hint")).toBe(long);
  });

  it.each([
    ["a longer address", addressOf(255)],
    ["a user name", "ada"],
    ["a domain with no dot", "ada@example"],
    ["two addresses", "ada@example.test bob@example.test"],
    ["a value with a space", "ada @example.test"],
    ["an empty value", ""],
    ["spaces alone", "   "],
  ])("drops %s, and signs in all the same", async (_, hint) => {
    const { fake, signIn } = await setUp();

    const { done } = await signIn(`?login_hint=${encodeURIComponent(hint)}`);

    expect(fake.authorizations.at(-1)?.has("login_hint")).toBe(false);
    expect(done.status).toBe(303);
  });

  it("trims what the application passed on", async () => {
    const { fake, signIn } = await setUp();

    await signIn(`?login_hint=${encodeURIComponent(`  ${ADA}\n`)}`);

    expect(fake.authorizations.at(-1)?.get("login_hint")).toBe(ADA);
  });

  it("asks for nothing when the application names no address", async () => {
    const { fake, signIn } = await setUp();

    await signIn();

    expect(fake.authorizations.at(-1)?.has("login_hint")).toBe(false);
  });

  it("is a hint and nothing else: the session names the person the issuer signed in", async () => {
    const { signIn } = await setUp();

    const { session } = await signIn(`?login_hint=${encodeURIComponent("someone-else@example.test")}`);

    const signedIn = await session();
    expect(signedIn?.person.sub).toBe("usr_fake");
    expect(signedIn?.person.email).toBe("ada@example.test");
  });
});
