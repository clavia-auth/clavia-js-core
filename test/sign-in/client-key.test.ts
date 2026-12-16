import { decodeJwt, decodeProtectedHeader } from "jose";
import { describe, expect, it } from "vitest";

import {
  type ClaviaOptions,
  clientPublicKeys,
  createClavia,
  memoryAttemptStore,
  memoryReplayCache,
  memorySessionStore,
} from "../../src/index.js";
import { toBase64Url } from "../../src/encoding.js";
import { type FakeProvider, fakeProvider, type FakeProviderOptions } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const APP = "https://app.example.test";
const KEY = toBase64Url(new Uint8Array(32).fill(7));

type Algorithm = "ES256" | "Ed25519" | "RS256";

/** A key pair as JWKs, `kid` on both, as an application keeps its private half and publishes its public one. */
async function keyPair(algorithm: Algorithm, kid = `key-${algorithm}`) {
  const parameters =
    algorithm === "ES256"
      ? { name: "ECDSA", namedCurve: "P-256" }
      : algorithm === "Ed25519"
        ? { name: "Ed25519" }
        : {
            name: "RSASSA-PKCS1-v1_5",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
          };
  const pair = (await crypto.subtle.generateKey(parameters, true, ["sign", "verify"])) as CryptoKeyPair;

  return {
    privateJwk: { ...(await crypto.subtle.exportKey("jwk", pair.privateKey)), kid },
    publicJwk: { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid },
  };
}

async function setUp(options: Partial<ClaviaOptions>, provider: FakeProviderOptions) {
  const time = clock(Date.now());
  const fake = await fakeProvider({ clock: time, ...provider });
  const clavia = createClavia({
    issuer: fake.issuer,
    clientId: fake.clientId,
    appUrl: APP,
    sessionKey: KEY,
    sessions: memorySessionStore({ production: false, clock: time }),
    attempts: memoryAttemptStore({ production: false, clock: time }),
    replayCache: memoryReplayCache({ production: false, clock: time }),
    fetch: fake.fetch,
    clock: time,
    ...options,
  });

  const signIn = async () => {
    const started = await clavia.handle(new Request(`${APP}/auth/sign-in`));
    const attempt = (started.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
    const callback = await fake.authorize(started.headers.get("Location") ?? "");

    return clavia.handle(new Request(callback, { headers: { Cookie: attempt } }));
  };

  return { clavia, fake, time, signIn };
}

/** What the client sent to authenticate itself, at each endpoint that asked. */
function credentials(fake: FakeProvider) {
  return fake.requests
    .filter((request) => ["/oauth2/par", "/oauth2/token", "/oauth2/revoke"].includes(request.url.pathname))
    .map((request) => ({
      path: request.url.pathname,
      authorization: request.headers.get("Authorization"),
      secret: request.form.get("client_secret"),
      type: request.form.get("client_assertion_type"),
      assertion: request.form.get("client_assertion"),
    }));
}

describe("a client that proves itself with a key (private_key_jwt)", () => {
  it.each(["ES256", "Ed25519", "RS256"] as const)("signs in with an assertion signed by its %s key", async (alg) => {
    const { privateJwk, publicJwk } = await keyPair(alg);
    const { fake, signIn } = await setUp({ clientKey: privateJwk }, { clientKey: publicJwk });

    const done = await signIn();

    expect(done.status).toBe(303);
    expect(done.headers.get("Location")).toBe(`${APP}/`);
    const sent = credentials(fake);
    expect(sent.map((call) => call.path)).toEqual(["/oauth2/par", "/oauth2/token"]);
    for (const call of sent) {
      expect(call.authorization).toBeNull();
      expect(call.secret).toBeNull();
      expect(call.type).toBe("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
      const header = decodeProtectedHeader(call.assertion ?? "");
      expect(header.alg).toBe(alg);
      expect(header.kid).toBe(`key-${alg}`);
      // OpenID Connect Core §9: the client, the issuer as the audience (one string), a fresh jti.
      expect(decodeJwt(call.assertion ?? "")).toMatchObject({
        iss: fake.clientId,
        sub: fake.clientId,
        aud: fake.issuer,
      });
    }
    const jtis = sent.map((call) => decodeJwt(call.assertion ?? "").jti);
    expect(new Set(jtis).size).toBe(jtis.length);
  });

  it("refreshes and gives the refresh token back with assertions too", async () => {
    const { privateJwk, publicJwk } = await keyPair("ES256");
    const { clavia, fake, time, signIn } = await setUp({ clientKey: privateJwk }, { clientKey: publicJwk });
    const cookie = (await signIn()).headers.getSetCookie().find((value) => value.includes("clavia_session="));
    const request = () => new Request(`${APP}/reports`, { headers: { Cookie: cookie?.split(";")[0] ?? "" } });

    time.advance(10 * 60 * 1000);
    expect(await clavia.accessToken(request())).not.toBeNull();
    expect(fake.refreshes).toBe(1);
    const signedOut = await clavia.handle(
      new Request(`${APP}/auth/sign-out`, {
        method: "POST",
        headers: { Cookie: request().headers.get("Cookie") ?? "", Origin: APP },
      }),
    );

    expect(signedOut.status).toBe(303);
    expect(fake.revoked).toHaveLength(1);
    const sent = credentials(fake);
    expect(sent.map((call) => call.path)).toEqual(["/oauth2/par", "/oauth2/token", "/oauth2/token", "/oauth2/revoke"]);
    expect(sent.every((call) => call.assertion !== null && call.secret === null)).toBe(true);
  });

  it("is refused by the issuer when its key is not the one registered", async () => {
    const { privateJwk } = await keyPair("ES256");
    const { publicJwk } = await keyPair("ES256");
    const { clavia, fake } = await setUp({ clientKey: privateJwk }, { clientKey: publicJwk });

    // Refused at the pushed request, before the browser goes anywhere.
    const started = await clavia.handle(new Request(`${APP}/auth/sign-in`));

    expect(started.status).toBe(502);
    expect(started.headers.get("Location")).toBeNull();
    expect(credentials(fake).map((call) => call.path)).toEqual(["/oauth2/par"]);
  });

  it("is checked when the client is made: one credential, and a key Clavia takes", async () => {
    const { privateJwk, publicJwk } = await keyPair("ES256");
    const make = (options: Partial<ClaviaOptions>) => setUp(options, {});

    await expect(make({ clientKey: privateJwk, clientSecret: "s3cr3t" })).rejects.toThrow(/one credential/);
    await expect(make({ clientAuthentication: "private_key_jwt", clientSecret: "s3cr3t" })).rejects.toThrow(
      /clientKey is required/,
    );
    await expect(make({ clientKey: privateJwk, clientAuthentication: "client_secret_basic" })).rejects.toThrow(
      /goes with private_key_jwt/,
    );
    await expect(make({})).rejects.toThrow(/clientSecret is required, or clientKey/);
    await expect(make({ clientKey: publicJwk })).rejects.toThrow(/no "d"/);
    await expect(make({ clientKey: { ...privateJwk, alg: "RS256" } })).rejects.toThrow(/signs with ES256/);
    const p384 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]);
    await expect(make({ clientKey: await crypto.subtle.exportKey("jwk", p384.privateKey) })).rejects.toThrow(
      /EC P-256/,
    );
    const small = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign"],
    );
    await expect(make({ clientKey: await crypto.subtle.exportKey("jwk", small.privateKey) })).rejects.toThrow(
      /2048 bits or more/,
    );
  });
});

describe("clientPublicKeys", () => {
  it("publishes the public halves, marked for signatures, and nothing private", async () => {
    const ec = await keyPair("ES256", "ec-1");
    const rsa = await keyPair("RS256", "rsa-1");

    const { keys } = clientPublicKeys(ec.privateJwk, rsa.privateJwk);

    expect(keys).toHaveLength(2);
    expect(keys[0]).toMatchObject({ kty: "EC", crv: "P-256", kid: "ec-1", use: "sig", alg: "ES256" });
    expect(keys[1]).toMatchObject({ kty: "RSA", kid: "rsa-1", use: "sig", alg: "RS256" });
    for (const key of keys) {
      for (const member of ["d", "p", "q", "dp", "dq", "qi", "key_ops", "ext"]) {
        expect(key).not.toHaveProperty(member);
      }
    }
  });

  it("refuses what is not a private key it could sign with", async () => {
    const { publicJwk } = await keyPair("ES256");

    expect(() => clientPublicKeys(publicJwk)).toThrow(/key 1 is a private JWK/);
  });
});
