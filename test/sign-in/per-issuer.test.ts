import { decodeJwt } from "jose";
import { describe, expect, it } from "vitest";

import {
  type ClaviaPerIssuerOptions,
  createClaviaPerIssuer,
  type IssuerChoice,
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
} from "../../src/index.js";
import { toBase64Url } from "../../src/encoding.js";
import { type FakeProvider, fakeProvider } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const KEY = toBase64Url(new Uint8Array(32).fill(7));
const ROOT = "example.test";
/** The tenants this application serves, as the dashboard serves Clavia's: none for the root, a slug for the others. */
const TENANTS = ["", "acme"];

const host = (kind: "auth" | "management", tenant: string) => `${kind}.${tenant === "" ? "" : `${tenant}.`}${ROOT}`;
const appOf = (tenant: string) => `https://${host("management", tenant)}`;

/** `management.{tenant}.example.test` signs in with `auth.{tenant}.example.test`; any other host with nobody. */
function issuerFor(request: Request): IssuerChoice | null {
  const { hostname } = new URL(request.url);
  const tenant = TENANTS.find((slug) => hostname === host("management", slug));

  return tenant === undefined ? null : { issuer: `https://${host("auth", tenant)}`, appUrl: appOf(tenant) };
}

async function keyPair() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);

  return {
    privateJwk: { ...(await crypto.subtle.exportKey("jwk", pair.privateKey)), kid: "dashboard-1" },
    publicJwk: { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "dashboard-1" },
  };
}

/**
 * Two issuers that know the same client by the same key, and the same person by the same `sub` and `sid` (the worst
 * case for keeping their sessions apart), behind one `fetch`, on one set of stores.
 */
async function setUp(options: Partial<ClaviaPerIssuerOptions> = {}) {
  const time = clock(Date.now());
  const { privateJwk, publicJwk } = await keyPair();
  const providers = new Map<string, FakeProvider>();
  for (const tenant of TENANTS) {
    providers.set(
      host("auth", tenant),
      await fakeProvider({
        issuer: `https://${host("auth", tenant)}`,
        clientId: "dashboard",
        clientKey: publicJwk,
        clock: time,
      }),
    );
  }
  const provider = (tenant: string) => providers.get(host("auth", tenant)) as FakeProvider;
  const fetch: typeof globalThis.fetch = (input, init) => {
    const request = new Request(input, init);
    const answering = providers.get(new URL(request.url).hostname);

    return answering === undefined ? Promise.reject(new TypeError("fetch failed")) : answering.fetch(request);
  };
  const clavia = createClaviaPerIssuer({
    clientId: "dashboard",
    clientKey: privateJwk,
    sessionKey: KEY,
    sessions: memorySessionStore({ production: false, clock: time }),
    attempts: memoryAttemptStore({ production: false, clock: time }),
    replayCache: memoryReplayCache({ production: false, clock: time }),
    fetch,
    clock: time,
    issuerFor,
    ...options,
  });

  /** Signs in on `tenant`'s host: the session cookie a browser then holds there. */
  const signIn = async (tenant: string) => {
    const started = await clavia.handle(new Request(`${appOf(tenant)}/auth/sign-in`));
    expect(started.status).toBe(303);
    const attempt = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
    const callback = await provider(tenant).authorize(started.headers.get("Location") ?? "");
    const done = await clavia.handle(new Request(callback, { headers: { Cookie: attempt } }));
    expect(done.status).toBe(303);

    return (
      done.headers
        .getSetCookie()
        .find((value) => value.startsWith("__Host-clavia_session="))
        ?.split(";")[0] ?? ""
    );
  };
  const page = (tenant: string, cookie: string) => new Request(`${appOf(tenant)}/`, { headers: { Cookie: cookie } });

  return { clavia, provider, signIn, page };
}

describe("createClaviaPerIssuer", () => {
  it("signs in to each issuer the request's host stands for, with that issuer's client and one key", async () => {
    const { clavia, provider, signIn, page } = await setUp();

    const root = await signIn("");
    const acme = await signIn("acme");

    for (const [tenant, cookie] of [
      ["", root],
      ["acme", acme],
    ] as const) {
      expect(await clavia.session(page(tenant, cookie))).toMatchObject({ person: { sub: "usr_fake" } });
      expect(decodeJwt((await clavia.idToken(page(tenant, cookie))) ?? "").iss).toBe(`https://${host("auth", tenant)}`);
      // Each issuer was asked by its own assertion, naming it alone.
      const assertions = provider(tenant)
        .requests.map((request) => request.form.get("client_assertion"))
        .filter((assertion) => assertion !== null);
      expect(assertions).toHaveLength(2);
      for (const assertion of assertions) {
        expect(decodeJwt(assertion).aud).toBe(`https://${host("auth", tenant)}`);
      }
    }
  });

  it("serves a session on the issuer it was made with alone", async () => {
    const { clavia, signIn, page } = await setUp();
    const acme = await signIn("acme");

    // The same handle, carried by hand to another tenant's host, is no session there…
    expect(await clavia.session(page("", acme))).toBeNull();
    expect(await clavia.accessToken(page("", acme))).toBeNull();
    expect(await clavia.idToken(page("", acme))).toBeNull();
    // …and is left as it is on its own.
    expect(await clavia.session(page("acme", acme))).not.toBeNull();
  });

  it("ends only its own issuer's sessions at a back-channel logout, the same sid notwithstanding", async () => {
    const { clavia, provider, signIn, page } = await setUp();
    const root = await signIn("");
    const acme = await signIn("acme");

    const logout = await clavia.handle(
      new Request(`${appOf("acme")}/auth/backchannel-logout`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ logout_token: await provider("acme").logoutToken() }).toString(),
      }),
    );

    expect(logout.status).toBe(200);
    expect(await clavia.session(page("acme", acme))).toBeNull();
    expect(await clavia.session(page("", root))).not.toBeNull();
  });

  it("signs out on another issuer's host without ending the session, or sending it anything of it", async () => {
    const { clavia, provider, signIn, page } = await setUp();
    const acme = await signIn("acme");
    const calls = () => provider("").requests.length + provider("acme").requests.length;
    const before = calls();

    const signedOut = await clavia.handle(
      new Request(`${appOf("")}/auth/sign-out`, { method: "POST", headers: { Cookie: acme, Origin: appOf("") } }),
    );

    expect(signedOut.status).toBe(303);
    expect(signedOut.headers.get("Location")).toBe(`${appOf("")}/`);
    expect(calls()).toBe(before);
    expect(provider("").revoked).toEqual([]);
    expect(provider("acme").revoked).toEqual([]);
    expect(await clavia.session(page("acme", acme))).not.toBeNull();
  });

  it("leaves another issuer's session as it is when a sign-in replaces the browser's", async () => {
    const { clavia, provider, page } = await setUp();
    const acme = await (async () => {
      const started = await clavia.handle(new Request(`${appOf("acme")}/auth/sign-in`));
      const attempt = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
      const callback = await provider("acme").authorize(started.headers.get("Location") ?? "");
      const done = await clavia.handle(new Request(callback, { headers: { Cookie: attempt } }));

      return (
        done.headers
          .getSetCookie()
          .find((value) => value.startsWith("__Host-clavia_session="))
          ?.split(";")[0] ?? ""
      );
    })();

    // A sign-in on the root's host, from a browser carrying acme's handle as its session cookie.
    const started = await clavia.handle(new Request(`${appOf("")}/auth/sign-in`));
    const attempt = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
    const callback = await provider("").authorize(started.headers.get("Location") ?? "");
    const done = await clavia.handle(new Request(callback, { headers: { Cookie: `${attempt}; ${acme}` } }));

    expect(done.status).toBe(303);
    expect(await clavia.session(page("acme", acme))).not.toBeNull();
  });

  it("refuses a logout token posted to another issuer's host", async () => {
    const { clavia, provider, signIn, page } = await setUp();
    const root = await signIn("");

    const logout = await clavia.handle(
      new Request(`${appOf("")}/auth/backchannel-logout`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ logout_token: await provider("acme").logoutToken() }).toString(),
      }),
    );

    expect(logout.status).toBe(400);
    expect(await clavia.session(page("", root))).not.toBeNull();
  });

  it("answers 404 and knows no session on a host it serves nobody on", async () => {
    const { clavia, signIn } = await setUp();
    const cookie = await signIn("acme");
    const elsewhere = (path: string) =>
      new Request(`https://management.other.${ROOT}${path}`, { headers: { Cookie: cookie } });

    expect((await clavia.handle(elsewhere("/auth/sign-in"))).status).toBe(404);
    expect(await clavia.session(elsewhere("/"))).toBeNull();
    expect(await clavia.fetch(elsewhere("/"), "https://api.example.test/")).toBeNull();
    expect(await clavia.for(elsewhere("/"))).toBeNull();
    expect(clavia.hasSessionCookie(elsewhere("/"))).toBe(true);
  });

  it("asks each issuer for the API it names, or the one every issuer shares", async () => {
    const audiences = (clavia: Awaited<ReturnType<typeof setUp>>) =>
      clavia.provider("acme").authorizations.map((parameters) => parameters.get("audience"));
    const per = await setUp({
      audience: "https://shared.example.test/",
      issuerFor: (request) => {
        const choice = issuerFor(request);

        return choice === null ? null : { ...choice, audience: `${String(choice.appUrl)}/api/v1/` };
      },
    });
    await per.signIn("acme");
    expect(audiences(per)).toEqual([`${appOf("acme")}/api/v1/`]);

    const shared = await setUp({ audience: "https://shared.example.test/" });
    await shared.signIn("acme");
    expect(audiences(shared)).toEqual(["https://shared.example.test/"]);
  });

  it("takes the client an issuer names, and needs one", async () => {
    const { clavia } = await setUp({
      clientId: undefined,
      issuerFor: (request) => ({ ...(issuerFor(request) as IssuerChoice), clientId: "dashboard" }),
    });
    expect((await clavia.handle(new Request(`${appOf("acme")}/auth/sign-in`))).status).toBe(303);

    const { clavia: without } = await setUp({ clientId: undefined });
    await expect(without.handle(new Request(`${appOf("acme")}/auth/sign-in`))).rejects.toThrow(/clientId is required/);
  });
});
