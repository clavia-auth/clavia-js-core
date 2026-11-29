import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader, type JWK } from "jose";
import { describe, expect, it } from "vitest";

import {
  type ClaviaOptions,
  createClavia,
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
  SignInRefused,
  StepUpRequired,
} from "../../src/index.js";
import { toBase64Url, utf8 } from "../../src/encoding.js";
import { handleDigest } from "../../src/session/handle.js";
import { openSession, SessionKeys } from "../../src/session/sealing.js";
import { checkProof } from "../../src/testing/dpop.js";
import { type FakeProviderOptions, fakeProvider } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const APP = "https://app.example.test";
const API = "https://api.example.test/reports";
const KEY = toBase64Url(new Uint8Array(32).fill(9));
const MINUTE = 60_000;

/**
 * An API for `clavia.fetch()`: it records what it was sent, checks a DPoP proof as a resource server does (and asks
 * for a nonce once when told to), and answers what the test sets.
 */
function api(time: { now: () => number }) {
  const seen: Request[] = [];
  const proofs = new Set<string>();
  const state: { answer: () => Response; nonce?: string; askNonce?: string } = {
    answer: () => Response.json({ reports: [] }),
  };

  const fetch = async (request: Request): Promise<Response> => {
    seen.push(request.clone());
    const [scheme = "", token = ""] = (request.headers.get("Authorization") ?? "").split(" ");
    if (scheme === "DPoP") {
      if (state.askNonce !== undefined) {
        state.nonce = state.askNonce;
        delete state.askNonce;

        return new Response(null, {
          status: 401,
          headers: { "WWW-Authenticate": 'DPoP error="use_dpop_nonce"', "DPoP-Nonce": state.nonce },
        });
      }
      const checked = await checkProof(
        request.headers.get("DPoP") ?? "",
        {
          method: request.method,
          url: new URL(request.url),
          now: Math.floor(time.now() / 1000),
          nonce: state.nonce,
          accessToken: token,
        },
        proofs,
      );
      if ("refused" in checked) {
        return new Response(null, { status: 401, headers: { "WWW-Authenticate": 'DPoP error="invalid_dpop_proof"' } });
      }
    }

    return state.answer();
  };

  return { seen, state, fetch };
}

async function setUp(options: Partial<ClaviaOptions> = {}, provider: FakeProviderOptions = {}) {
  const time = clock(Date.now());
  const fake = await fakeProvider({ clock: time, ...provider });
  const sessions = memorySessionStore({ production: false, clock: time });
  const resource = api(time);
  const clavia = createClavia({
    issuer: fake.issuer,
    clientId: fake.clientId,
    clientSecret: fake.clientSecret,
    appUrl: APP,
    sessionKey: KEY,
    sessions,
    attempts: memoryAttemptStore({ production: false, clock: time }),
    replayCache: memoryReplayCache({ production: false, clock: time }),
    fetch: (input, init) => {
      const request = new Request(input, init);

      return request.url.startsWith(API) ? resource.fetch(request) : fake.fetch(request);
    },
    clock: time,
    ...options,
  });

  /** Signs in, and returns the request a browser then sends with its session cookie, and the session's key. */
  const signIn = async () => {
    const started = await clavia.handle(new Request(`${APP}/auth/sign-in`));
    if (started.status !== 303) {
      throw new Error(`The sign-in answered ${String(started.status)}.`);
    }
    const attemptCookie = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
    const callback = await fake.authorize(started.headers.get("Location") ?? "");
    const done = await clavia.handle(new Request(callback, { headers: { Cookie: attemptCookie } }));
    const sessionCookie =
      done.headers
        .getSetCookie()
        .find((cookie) => cookie.startsWith("__Host-clavia_session="))
        ?.split(";")[0] ?? "";
    const handle = sessionCookie.slice(sessionCookie.indexOf("=") + 1);

    return {
      done,
      request: () => new Request(`${APP}/reports`, { headers: { Cookie: sessionCookie } }),
      session: async () => {
        const key = await handleDigest(handle);
        const sealed = await sessions.read(key);

        return sealed === null ? null : openSession(await SessionKeys.from(KEY), key, sealed);
      },
    };
  };

  /** The DPoP proofs the provider was sent at `path`, decoded. */
  const proofsAt = (path: string) =>
    fake.requests
      .filter((request) => request.url.pathname === path && request.headers.has("DPoP"))
      .map((request) => ({
        header: decodeProtectedHeader(request.headers.get("DPoP") ?? ""),
        claims: decodeJwt(request.headers.get("DPoP") ?? ""),
        authorization: request.headers.get("Authorization"),
      }));

  return { clavia, fake, time, signIn, proofsAt, resource };
}

async function thumbprint(jwk: unknown): Promise<string> {
  return calculateJwkThumbprint(jwk as JWK);
}

describe("DPoP", () => {
  it("is off by default: no proof, Bearer tokens, no key in the session", async () => {
    const { signIn, fake } = await setUp();
    const { done, session } = await signIn();

    expect(done.status).toBe(303);
    expect(fake.requests.some((sent) => sent.headers.has("DPoP"))).toBe(false);
    expect((await session())?.tokens.dpopKey).toBeNull();
    expect(fake.requests.find((sent) => sent.url.pathname === "/userinfo")?.headers.get("Authorization")).toMatch(
      /^Bearer /,
    );
  });

  it("refuses an option that is not a boolean", async () => {
    await expect(setUp({ dpop: "yes" as unknown as boolean })).rejects.toThrow(/dpop is true or false/);
  });

  it("signs in with proofs at the pushed request, the token endpoint and userinfo, by one key sealed in the session", async () => {
    const { signIn, proofsAt } = await setUp({ dpop: true }, { requireDpop: true });
    const { done, session } = await signIn();

    expect(done.status).toBe(303);
    const opened = await session();
    const key = opened?.tokens.dpopKey;
    expect(key?.d).toBeTypeOf("string");
    const jkt = await thumbprint({ kty: key?.kty, crv: key?.crv, x: key?.x, y: key?.y });

    const [par] = proofsAt("/oauth2/par");
    const [token] = proofsAt("/oauth2/token");
    const [userinfo] = proofsAt("/userinfo");
    for (const proof of [par, token, userinfo]) {
      expect(proof?.header.typ).toBe("dpop+jwt");
      expect(proof?.header.alg).toBe("ES256");
      expect(await thumbprint(proof?.header.jwk)).toBe(jkt);
      expect(proof?.header.jwk).not.toHaveProperty("d");
    }
    expect(par?.claims.htu).toBe("https://auth.example.test/oauth2/par");
    expect(token?.claims.ath).toBeUndefined();
    // Userinfo is called with the bound token as DPoP, and a proof naming it.
    expect(userinfo?.authorization).toMatch(/^DPoP at_/);
    const accessToken = userinfo?.authorization?.slice("DPoP ".length) ?? "";
    expect(userinfo?.claims.ath).toBe(
      toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(accessToken)))),
    );
    expect(opened?.tokens.accessToken).toBe(accessToken);
  });

  it("binds the code by the key's thumbprint when the issuer has no pushed requests", async () => {
    const { signIn, fake } = await setUp({ dpop: true }, { par: false, requireDpop: true });
    const { done, session } = await signIn();

    expect(done.status).toBe(303);
    const key = (await session())?.tokens.dpopKey;
    expect(fake.authorizations[0]?.get("dpop_jkt")).toBe(
      await thumbprint({ kty: key?.kty, crv: key?.crv, x: key?.x, y: key?.y }),
    );
  });

  it("refreshes with a proof by the same key, which stays in the session", async () => {
    const { signIn, time, clavia, proofsAt, fake } = await setUp({ dpop: true }, { requireDpop: true });
    const { request, session } = await signIn();
    const before = (await session())?.tokens;

    time.advance(5 * MINUTE);
    const token = await clavia.accessToken(request());

    expect(fake.refreshes).toBe(1);
    expect(token).not.toBe(before?.accessToken);
    const after = (await session())?.tokens;
    expect(after?.dpopKey).toEqual(before?.dpopKey);
    const refresh = proofsAt("/oauth2/token").at(-1);
    expect(await thumbprint(refresh?.header.jwk)).toBe(
      await thumbprint({
        kty: before?.dpopKey?.kty,
        crv: before?.dpopKey?.crv,
        x: before?.dpopKey?.x,
        y: before?.dpopKey?.y,
      }),
    );
  });

  it("asks again with the nonce the issuer gives (use_dpop_nonce), then keeps sending it", async () => {
    const { signIn, fake, proofsAt, time, clavia } = await setUp({ dpop: true }, { requireDpop: true });
    fake.next.dpopNonce = "nonce-1";

    const { done, request } = await signIn();

    expect(done.status).toBe(303);
    // The pushed request was answered use_dpop_nonce, and sent again with the nonce.
    expect(fake.requests.filter((sent) => sent.url.pathname === "/oauth2/par")).toHaveLength(2);
    expect(proofsAt("/oauth2/par").at(-1)?.claims.nonce).toBe("nonce-1");
    expect(proofsAt("/oauth2/token").every((proof) => proof.claims.nonce === "nonce-1")).toBe(true);

    time.advance(5 * MINUTE);
    await clavia.accessToken(request());
    expect(proofsAt("/oauth2/token").at(-1)?.claims.nonce).toBe("nonce-1");
  });

  it("is refused by an issuer that requires proofs, when off", async () => {
    const { clavia, fake } = await setUp({}, { requireDpop: true });
    const started = await clavia.handle(new Request(`${APP}/auth/sign-in`));
    const attemptCookie = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
    const callback = await fake.authorize(started.headers.get("Location") ?? "");

    const done = await clavia.handle(new Request(callback, { headers: { Cookie: attemptCookie } }));

    expect(done.status).toBe(502);
  });
});

describe("clavia.fetch()", () => {
  it("is null without a session, and calls nothing", async () => {
    const { clavia, resource } = await setUp({ dpop: true });

    await expect(clavia.fetch(new Request(`${APP}/reports`), API)).resolves.toBeNull();
    expect(resource.seen).toHaveLength(0);
  });

  it("sends a DPoP-bound token as DPoP with a proof naming it, never as Bearer", async () => {
    const { clavia, signIn, resource } = await setUp({ dpop: true }, { requireDpop: true });
    const { request, session } = await signIn();

    const answer = await clavia.fetch(request(), API, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ month: "2026-11" }),
    });

    expect(answer?.status).toBe(200);
    const sent = resource.seen[0];
    const token = (await session())?.tokens.accessToken ?? "";
    expect(sent?.headers.get("Authorization")).toBe(`DPoP ${token}`);
    expect(decodeJwt(sent?.headers.get("DPoP") ?? "")).toMatchObject({ htm: "POST", htu: API });
    expect(await sent?.text()).toBe('{"month":"2026-11"}');
  });

  it("sends a session's token as Bearer without DPoP", async () => {
    const { clavia, signIn, resource } = await setUp();
    const { request, session } = await signIn();

    await clavia.fetch(request(), API);

    expect(resource.seen[0]?.headers.get("Authorization")).toBe(
      `Bearer ${(await session())?.tokens.accessToken ?? ""}`,
    );
    expect(resource.seen[0]?.headers.has("DPoP")).toBe(false);
  });

  it("asks again once with the API's nonce", async () => {
    const { clavia, signIn, resource } = await setUp({ dpop: true }, { requireDpop: true });
    const { request } = await signIn();
    resource.state.askNonce = "api-nonce";

    const answer = await clavia.fetch(request(), API);

    expect(answer?.status).toBe(200);
    expect(resource.seen).toHaveLength(2);
    expect(decodeJwt(resource.seen[1]?.headers.get("DPoP") ?? "").nonce).toBe("api-nonce");
  });

  it("throws StepUpRequired when the API asks for a stronger sign-in", async () => {
    const { clavia, signIn, resource } = await setUp({ dpop: true }, { requireDpop: true });
    const { request } = await signIn();
    resource.state.answer = () =>
      new Response(null, {
        status: 401,
        headers: {
          "WWW-Authenticate": 'DPoP error="insufficient_user_authentication", acr_values="urn:example:acr:mfa"',
        },
      });

    const error: unknown = await clavia.fetch(request(), API).catch((reason: unknown) => reason);

    expect(error).toBeInstanceOf(StepUpRequired);
    expect((error as StepUpRequired).acrValues).toBe("urn:example:acr:mfa");
  });

  it("gives back any other refusal as the API answered it", async () => {
    const { clavia, signIn, resource } = await setUp({ dpop: true }, { requireDpop: true });
    const { request } = await signIn();
    resource.state.answer = () =>
      new Response("no", { status: 403, headers: { "WWW-Authenticate": 'DPoP error="insufficient_scope"' } });

    const answer = await clavia.fetch(request(), API);

    expect(answer?.status).toBe(403);
    expect(await answer?.text()).toBe("no");
  });

  it("follows no redirect", async () => {
    const { clavia, signIn, resource } = await setUp();
    const { request } = await signIn();
    resource.state.answer = () => Response.redirect("https://elsewhere.example.test/", 302);

    const answer = await clavia.fetch(request(), API);

    expect(answer?.status).toBe(302);
    expect(resource.seen).toHaveLength(1);
  });

  it("refreshes first when the token is due, as accessToken() does", async () => {
    const { clavia, signIn, resource, time, fake } = await setUp({ dpop: true }, { requireDpop: true });
    const { request, session } = await signIn();
    time.advance(5 * MINUTE);

    await clavia.fetch(request(), API);

    expect(fake.refreshes).toBe(1);
    expect(resource.seen[0]?.headers.get("Authorization")).toBe(`DPoP ${(await session())?.tokens.accessToken ?? ""}`);
  });

  it("throws when the refresh fails, and keeps the session", async () => {
    const { clavia, signIn, time, fake } = await setUp({ dpop: true }, { requireDpop: true });
    const { request } = await signIn();
    time.advance(5 * MINUTE);
    fake.next.token = { error: "server_error", status: 500 };

    await expect(clavia.fetch(request(), API)).rejects.toBeInstanceOf(SignInRefused);
    await expect(clavia.session(request())).resolves.not.toBeNull();
  });
});
