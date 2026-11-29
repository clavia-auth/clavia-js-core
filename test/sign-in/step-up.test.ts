import { describe, expect, it } from "vitest";

import {
  type ClaviaOptions,
  createClavia,
  isClaviaError,
  isStepUpRequired,
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
  StepUpRequired,
  stepUpRequired,
} from "../../src/index.js";
import { toBase64Url } from "../../src/encoding.js";
import { fakeProvider, type FakeProviderOptions } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const APP = "https://app.example.test";
const KEY = toBase64Url(new Uint8Array(32).fill(7));
const MFA = "urn:example:acr:mfa";

const challenge = (value: string, status = 401) =>
  new Response(null, { status, headers: { "WWW-Authenticate": value } });

describe("stepUpRequired", () => {
  it("reads the acr_values and max_age of an insufficient_user_authentication challenge (RFC 9470 §3)", () => {
    const stepUp = stepUpRequired(
      challenge(
        `Bearer error="insufficient_user_authentication", error_description="More", acr_values="${MFA} urn:x", max_age=300`,
      ),
    );

    expect(stepUp).toBeInstanceOf(StepUpRequired);
    expect(stepUp?._tag).toBe("StepUpRequired");
    expect(stepUp?.acrValues).toBe(`${MFA} urn:x`);
    expect(stepUp?.maxAge).toBe(300);
    expect(isClaviaError(stepUp)).toBe(true);
    expect(isStepUpRequired(stepUp)).toBe(true);
  });

  it("reads it from among several challenges, and from a DPoP one", () => {
    expect(
      stepUpRequired(
        challenge(
          `DPoP algs="ES256 PS256", Bearer realm="api", error="insufficient_user_authentication", acr_values="${MFA}"`,
        ),
      )?.acrValues,
    ).toBe(MFA);
    expect(
      stepUpRequired(challenge(`DPoP error="insufficient_user_authentication", acr_values="${MFA}", algs="ES256"`))
        ?.acrValues,
    ).toBe(MFA);
  });

  it("reads a quoted value with an escaped quote and a comma, and a challenge with max_age alone", () => {
    expect(
      stepUpRequired(challenge(`Bearer error="insufficient_user_authentication", acr_values="a\\"b,c"`))?.acrValues,
    ).toBe('a"b,c');
    const recent = stepUpRequired(challenge(`Bearer error="insufficient_user_authentication", max_age="60"`));
    expect(recent?.acrValues).toBeNull();
    expect(recent?.maxAge).toBe(60);
  });

  it.each([
    ["an expired token", `Bearer error="invalid_token", error_description="expired"`],
    ["a missing scope", `Bearer error="insufficient_scope", scope="read:reports"`],
    ["a bare challenge", `Bearer realm="api"`],
    ["another scheme", `Basic realm="api", error="insufficient_user_authentication"`],
    ["the error named in another parameter", `Bearer error_description="insufficient_user_authentication"`],
  ])("is null for %s", (_, value) => {
    expect(stepUpRequired(challenge(value))).toBeNull();
  });

  it("is null for an answer that is not a 401, or has no challenge", () => {
    expect(stepUpRequired(challenge(`Bearer error="insufficient_user_authentication"`, 403))).toBeNull();
    expect(stepUpRequired(new Response(null, { status: 401 }))).toBeNull();
    expect(stepUpRequired(new Response("ok"))).toBeNull();
  });

  it("builds the sign-in path that asks for the level and comes back", () => {
    expect(new StepUpRequired(MFA, 300).signInPath("/reports?x=1")).toBe(
      `/auth/sign-in?acr_values=${encodeURIComponent(MFA)}&max_age=300&return_to=%2Freports%3Fx%3D1`,
    );
    expect(new StepUpRequired(MFA).signInPath("/", "/account/")).toBe(
      `/account/sign-in?acr_values=${encodeURIComponent(MFA)}&return_to=%2F`,
    );
  });
});

describe("a step-up sign-in", () => {
  async function setUp(options: Partial<ClaviaOptions> = {}, provider: FakeProviderOptions = {}) {
    const time = clock(Date.now());
    const fake = await fakeProvider({ clock: time, ...provider });
    const sessions = memorySessionStore({ production: false, clock: time });
    const clavia = createClavia({
      issuer: fake.issuer,
      clientId: fake.clientId,
      clientSecret: fake.clientSecret,
      appUrl: APP,
      sessionKey: KEY,
      sessions,
      attempts: memoryAttemptStore({ production: false, clock: time }),
      replayCache: memoryReplayCache({ production: false, clock: time }),
      fetch: fake.fetch,
      clock: time,
      ...options,
    });
    const signIn = async (query = "", cookie = "") => {
      const started = await clavia.handle(new Request(`${APP}/auth/sign-in${query}`));
      const attemptCookie = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
      const callback = await fake.authorize(started.headers.get("Location") ?? "");
      const done = await clavia.handle(
        new Request(callback, { headers: { Cookie: [attemptCookie, cookie].filter(Boolean).join("; ") } }),
      );
      const session =
        done.headers
          .getSetCookie()
          .find((value) => value.startsWith("__Host-clavia_session="))
          ?.split(";")[0] ?? "";

      return { done, cookie: session, request: () => new Request(`${APP}/r`, { headers: { Cookie: session } }) };
    };

    return { clavia, fake, signIn };
  }

  it("asks the issuer for the level the API named, and how recent the sign-in must be", async () => {
    const { fake, signIn } = await setUp();

    await signIn(`?acr_values=${encodeURIComponent(MFA)}&max_age=0&return_to=%2Freports`);

    const asked = fake.authorizations.at(-1);
    expect(asked?.get("acr_values")).toBe(MFA);
    expect(asked?.get("max_age")).toBe("0");
  });

  it("drops acr_values the issuer does not advertise, and signs in as asked otherwise", async () => {
    const { fake, signIn } = await setUp();

    const { done } = await signIn(`?acr_values=${encodeURIComponent(`${MFA} urn:not-offered`)}`);

    expect(done.status).toBe(303);
    expect(fake.authorizations.at(-1)?.has("acr_values")).toBe(false);
  });

  it("drops acr_values when the issuer advertises none", async () => {
    const { fake, signIn } = await setUp({}, { acrValuesSupported: [] });
    fake.next.discovery = { acr_values_supported: undefined };

    await signIn(`?acr_values=${encodeURIComponent(MFA)}`);

    expect(fake.authorizations.at(-1)?.has("acr_values")).toBe(false);
  });

  it.each(["-1", "1.5", "soon", "9999999999"])("refuses max_age=%s", async (maxAge) => {
    const { clavia } = await setUp();

    const response = await clavia.handle(new Request(`${APP}/auth/sign-in?max_age=${maxAge}`));

    expect(response.status).toBe(400);
  });

  it("refuses an ID token whose sign-in is older than the max_age asked for", async () => {
    const { fake, signIn } = await setUp();
    fake.next.idToken = { claims: { auth_time: Math.floor(Date.now() / 1000) - 3600 } };

    const { done } = await signIn("?max_age=60");

    expect(done.status).toBe(502);
  });

  it("replaces the session the browser had with the new one", async () => {
    const { clavia, signIn } = await setUp();
    const before = await signIn();
    expect(await clavia.session(before.request())).not.toBeNull();

    const after = await signIn(`?acr_values=${encodeURIComponent(MFA)}`, before.cookie);

    expect(after.cookie).not.toBe(before.cookie);
    expect(await clavia.session(before.request())).toBeNull();
    expect(await clavia.session(after.request())).not.toBeNull();
  });
});
