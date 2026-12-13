import { calculateJwkThumbprint } from "jose";
import { describe, expect, it, vi } from "vitest";

import {
  type AccessToken,
  createVerifier,
  TokenRefused,
  type VerifierOptions,
  type VerifyOptions,
} from "../../src/api/index.js";
import { isClaviaError, memoryReplayCache } from "../../src/index.js";
import { keyFits, sha256 } from "../../src/api/dpop.js";
import { toBase64Url, utf8 } from "../../src/encoding.js";
import {
  type DpopProofOptions,
  type DpopProver,
  dpopProver,
  fakeProvider,
  type FakeProviderOptions,
} from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

const API = "https://api.example.test";

async function setUp(options: Partial<VerifierOptions> = {}, provider: FakeProviderOptions = {}) {
  const time = clock(Date.now());
  const fake = await fakeProvider({ clock: time, ...provider });
  const verifier = createVerifier({
    issuer: fake.issuer,
    audience: API,
    url: API,
    replayCache: memoryReplayCache({ production: false, clock: time }),
    introspection: { clientId: fake.clientId, clientSecret: fake.clientSecret },
    fetch: fake.fetch,
    clock: time,
    ...options,
  });
  const prover = await dpopProver({ clock: time });

  return { fake, verifier, time, prover };
}

function bearer(token: string, path = "/reports", init: RequestInit = {}): Request {
  return new Request(`${API}${path}`, { ...init, headers: { Authorization: `Bearer ${token}` } });
}

async function refusal(promise: Promise<unknown>): Promise<TokenRefused> {
  const error: unknown = await promise.then(
    () => {
      throw new Error("The token was accepted.");
    },
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(TokenRefused);

  return error as TokenRefused;
}

async function refused(
  verifier: { verify(request: Request, options?: VerifyOptions): Promise<AccessToken> },
  request: Request,
  options?: VerifyOptions,
) {
  const error = await refusal(verifier.verify(request, options));
  const response = error.response();

  return { error, response, challenge: response.headers.get("WWW-Authenticate") ?? "" };
}

describe("createVerifier", () => {
  it.each([
    ["an http issuer", { issuer: "http://auth.example.test" }, /issuer must be https/],
    ["an http url", { url: "http://api.example.test" }, /url must be https/],
    ["no audience", { audience: "" }, /audience is required/],
    ["no replay cache", { replayCache: undefined }, /replayCache is required/],
    ["a leeway above 120 s", { leeway: 121 }, /leeway/],
    ["a cache above 60 s", { introspection: { clientId: "a", clientSecret: "b", cacheFor: 61 } }, /cacheFor/],
  ])("refuses %s", async (_, options, message) => {
    await expect(setUp(options as Partial<VerifierOptions>)).rejects.toThrow(message);
  });

  it("refuses to run in a browser", async () => {
    vi.stubGlobal("document", {});
    try {
      await expect(setUp()).rejects.toThrow(/not in a browser/);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe("a JWT access token", () => {
  it("is verified locally, and says who it acts for and what it allows", async () => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ scope: "read:reports write:reports", claims: { acr: "urn:example:mfa" } });

    const accepted = await verifier.verify(bearer(token), { scopes: ["read:reports"] });

    expect(accepted).toMatchObject({
      sub: "usr_fake",
      clientId: fake.clientId,
      scopes: ["read:reports", "write:reports"],
      acr: "urn:example:mfa",
      jkt: null,
      checkedBy: "jwt",
    });
    expect(fake.introspections).toBe(0);
  });

  it("acts for no person when a client acts as itself", async () => {
    const { fake, verifier } = await setUp();

    const accepted = await verifier.verify(bearer(await fake.apiToken({ sub: fake.clientId })));

    expect(accepted.sub).toBeNull();
    expect(accepted.clientId).toBe(fake.clientId);
  });

  it.each([
    ["unsigned (alg none)", { signedWith: "none" as const }],
    ["signed with HMAC under the issuer's public key", { signedWith: "hmac" as const }],
    ["naming another algorithm than its key's", { header: { alg: "ES384" } }],
    ["signed by a key the issuer never published", { signedWith: "foreign" as const }],
    ["naming a key the issuer does not have", { header: { kid: "another-key" } }],
    ["naming no key", { header: { kid: undefined } }],
    ["of another type than at+jwt", { header: { typ: "JWT" } }],
    ["from another issuer", { claims: { iss: "https://evil.example.test" } }],
    ["for another API", { audience: "https://other.example.test" }],
    ["expired beyond the leeway", { claims: { exp: Math.floor(Date.now() / 1000) - 60 } }],
    ["without a client_id", { claims: { client_id: undefined } }],
  ])("is refused when %s", async (_, tampering) => {
    const { fake, verifier } = await setUp({ introspection: undefined });
    const token = await fake.apiToken({ scope: "read:reports", ...tampering });

    const { error, response, challenge } = await refused(verifier, bearer(token));

    expect(error.reason).toBe("invalid_token");
    expect(response.status).toBe(401);
    expect(challenge).toMatch(/^Bearer error="invalid_token"/);
    expect(await response.text()).not.toContain(token);
  });

  it("is accepted within the leeway after exp", async () => {
    const { fake, verifier, time } = await setUp();
    const token = await fake.apiToken({ claims: { exp: Math.floor(time.now() / 1000) - 20 } });

    await expect(verifier.verify(bearer(token))).resolves.toMatchObject({ checkedBy: "jwt" });
  });

  it("for another API is refused before its scopes are looked at", async () => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ audience: "https://other.example.test" });

    const { error } = await refused(verifier, bearer(token), { scopes: ["read:reports"] });

    expect(error.reason).toBe("invalid_token");
  });

  it("fetches the keys again for an unknown kid at most every five seconds", async () => {
    const { fake, verifier, time } = await setUp();
    await verifier.verify(bearer(await fake.apiToken()));
    const keys = () => fake.requests.filter((request) => request.url.pathname.endsWith("/jwks.json")).length;
    const unknown = await fake.apiToken({ header: { kid: "rotated" } });

    await refusal(verifier.verify(bearer(unknown)));
    await refusal(verifier.verify(bearer(unknown)));
    expect(keys()).toBe(1);

    time.advance(5_000);
    await refusal(verifier.verify(bearer(unknown)));
    expect(keys()).toBe(2);
  });

  it("accepts a token signed by a key published since the keys were fetched (#87)", async () => {
    const { fake, verifier, time } = await setUp();
    await verifier.verify(bearer(await fake.apiToken()));
    await fake.rotateKeys();
    time.advance(6_000);

    await expect(verifier.verify(bearer(await fake.apiToken()))).resolves.toBeDefined();
  });
});

describe("an opaque access token", () => {
  it("is checked by introspection, as the API's client", async () => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ format: "opaque", scope: "read:reports" });

    const accepted = await verifier.verify(bearer(token), { scopes: ["read:reports"] });

    expect(accepted).toMatchObject({ sub: "usr_fake", scopes: ["read:reports"], checkedBy: "introspection" });
    const asked = fake.requests.find((request) => request.url.pathname === "/oauth2/introspect");
    expect(asked?.headers.get("Authorization")).toMatch(/^Basic /);
  });

  it.each([
    ["inactive", { active: false }],
    ["for another API", { audience: "https://other.example.test" }],
    ["from another issuer", { claims: { iss: "https://evil.example.test" } }],
  ])("is refused when %s", async (_, tampering) => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ format: "opaque", ...tampering });

    const { error } = await refused(verifier, bearer(token));

    expect(error.reason).toBe("invalid_token");
  });

  it("is refused without introspection configured", async () => {
    const { fake, verifier } = await setUp({ introspection: undefined });

    const { error } = await refused(verifier, bearer(await fake.apiToken({ format: "opaque" })));

    expect(error.reason).toBe("invalid_token");
  });

  it("is asked about every time unless cacheFor says otherwise", async () => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ format: "opaque" });

    await verifier.verify(bearer(token));
    await verifier.verify(bearer(token));

    expect(fake.introspections).toBe(2);
  });

  it("is kept for cacheFor, then asked about again", async () => {
    const { fake, time } = await setUp();
    const cached = createVerifier({
      issuer: fake.issuer,
      audience: API,
      url: API,
      replayCache: memoryReplayCache({ production: false, clock: time }),
      introspection: { clientId: fake.clientId, clientSecret: fake.clientSecret, cacheFor: 30 },
      fetch: fake.fetch,
      clock: time,
    });
    const token = await fake.apiToken({ format: "opaque" });

    await cached.verify(bearer(token));
    await cached.verify(bearer(token));
    expect(fake.introspections).toBe(1);

    time.advance(31_000);
    await cached.verify(bearer(token));
    expect(fake.introspections).toBe(2);
  });

  it("introspects JWTs too when always is set, so a revocation is seen at once", async () => {
    const { fake, time } = await setUp();
    const always = createVerifier({
      issuer: fake.issuer,
      audience: API,
      url: API,
      replayCache: memoryReplayCache({ production: false, clock: time }),
      introspection: { clientId: fake.clientId, clientSecret: fake.clientSecret, always: true },
      fetch: fake.fetch,
      clock: time,
    });

    const { error } = await refused(always, bearer(await fake.apiToken()));

    expect(error.reason).toBe("invalid_token");
    expect(fake.introspections).toBe(1);
  });

  it("is a 503 when the issuer cannot be reached, never the caller's fault", async () => {
    const { fake, time } = await setUp();
    const token = await fake.apiToken({ format: "opaque" });
    const unreachable = createVerifier({
      issuer: fake.issuer,
      audience: API,
      url: API,
      replayCache: memoryReplayCache({ production: false, clock: time }),
      introspection: { clientId: fake.clientId, clientSecret: fake.clientSecret },
      fetch: () => Promise.reject(new TypeError("fetch failed")),
      clock: time,
    });

    const { error, response } = await refused(unreachable, bearer(token));

    expect(error.reason).toBe("unavailable");
    expect(response.status).toBe(503);
    expect(response.headers.has("WWW-Authenticate")).toBe(false);
  });
});

describe("credentials", () => {
  it.each([
    ["no Authorization header", new Request(`${API}/reports`)],
    ["another scheme", new Request(`${API}/reports`, { headers: { Authorization: "Basic YTpi" } })],
    ["a token in the query only", new Request(`${API}/reports?access_token=abc`)],
    [
      "a token in the body only",
      new Request(`${API}/reports`, {
        method: "POST",
        body: "access_token=abc",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
      }),
    ],
  ])("are missing with %s: a bare challenge", async (_, request) => {
    const { verifier } = await setUp();

    const { error, response, challenge } = await refused(verifier, request);

    expect(error.reason).toBe("missing");
    expect(response.status).toBe(401);
    expect(challenge).not.toContain("error=");
    expect(challenge).toContain("Bearer resource_metadata=");
    expect(challenge).toContain("DPoP algs=");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
  });

  it("that cannot be read are an invalid request", async () => {
    const { verifier } = await setUp();
    const request = new Request(`${API}/reports`, { headers: { Authorization: "Bearer a b" } });

    const { error, response } = await refused(verifier, request);

    expect(error.reason).toBe("invalid_request");
    expect(response.status).toBe(400);
  });

  it("refused render RFC 6750's challenge, naming the metadata (RFC 9728)", async () => {
    const { verifier } = await setUp();

    const { challenge } = await refused(verifier, bearer("not.a.token"));

    expect(challenge).toBe(
      `Bearer error="invalid_token", resource_metadata="${API}/.well-known/oauth-protected-resource"`,
    );
  });
});

describe("the route's requirements", () => {
  it("refuse a token lacking a scope with 403 insufficient_scope, naming them", async () => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ scope: "read:reports" });

    const { error, response, challenge } = await refused(verifier, bearer(token), {
      scopes: ["read:reports", "write:reports"],
    });

    expect(error.reason).toBe("insufficient_scope");
    expect(response.status).toBe(403);
    expect(challenge).toContain('error="insufficient_scope"');
    expect(challenge).toContain('scope="read:reports write:reports"');
  });

  it("refuse a sign-in below the level asked, naming it (RFC 9470 §3)", async () => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ claims: { acr: "urn:example:password" } });

    const { error, response, challenge } = await refused(verifier, bearer(token), { acr: "urn:example:mfa" });

    expect(error.reason).toBe("insufficient_user_authentication");
    expect(response.status).toBe(401);
    expect(challenge).toContain('error="insufficient_user_authentication"');
    expect(challenge).toContain('acr_values="urn:example:mfa"');
  });

  it("refuse a sign-in older than maxAge, naming it", async () => {
    const { fake, verifier, time } = await setUp();
    const token = await fake.apiToken({ claims: { auth_time: Math.floor(time.now() / 1000) - 600 } });

    const { error, challenge } = await refused(verifier, bearer(token), { maxAge: 300 });

    expect(error.reason).toBe("insufficient_user_authentication");
    expect(challenge).toContain("max_age=300");
  });

  it("spare a client acting as itself a level or a recent sign-in: it has no person to step up (sdks.md §2)", async () => {
    const { fake, verifier } = await setUp();
    const asJwt = await fake.apiToken({ sub: fake.clientId, scope: "read:reports" });
    const byIntrospection = await fake.apiToken({ format: "opaque", sub: fake.clientId, scope: "read:reports" });
    const requirements = { scopes: ["read:reports"], acr: "urn:example:mfa", maxAge: 300 };

    for (const token of [asJwt, byIntrospection]) {
      await expect(verifier.verify(bearer(token), requirements)).resolves.toMatchObject({ sub: null, machine: true });
    }
  });

  it("hold a token with no sub to the level: its absence proves no machine (RFC 7662 §2.2)", async () => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ format: "opaque", scope: "read:reports", claims: { sub: undefined } });

    await expect(verifier.verify(bearer(token))).resolves.toMatchObject({ sub: null, machine: false });
    const { error } = await refused(verifier, bearer(token), { acr: "urn:example:mfa" });
    expect(error.reason).toBe("insufficient_user_authentication");
    const old = await refused(verifier, bearer(token), { maxAge: 300 });
    expect(old.error.reason).toBe("insufficient_user_authentication");
  });

  it("still hold a machine token to its scopes", async () => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ sub: fake.clientId, scope: "read:reports" });

    const { error } = await refused(verifier, bearer(token), { scopes: ["write:reports"], acr: "urn:example:mfa" });

    expect(error.reason).toBe("insufficient_scope");
  });

  it("accept a token that meets them", async () => {
    const { fake, verifier, time } = await setUp();
    const token = await fake.apiToken({
      scope: "read:reports",
      claims: { acr: "urn:example:mfa", auth_time: Math.floor(time.now() / 1000) - 10 },
    });

    await expect(
      verifier.verify(bearer(token), { scopes: ["read:reports"], acr: ["urn:example:mfa"], maxAge: 300 }),
    ).resolves.toMatchObject({ acr: "urn:example:mfa" });
  });
});

describe("a DPoP-bound token", () => {
  const dpop = async (
    setup: Awaited<ReturnType<typeof setUp>>,
    tampering: Parameters<Awaited<ReturnType<typeof dpopProver>>["proof"]>[0] extends infer P ? Partial<P> : never = {},
    format: "jwt" | "opaque" = "jwt",
  ) => {
    const token = await setup.fake.apiToken({ format, jkt: setup.prover.jkt, scope: "read:reports" });
    const proof = await setup.prover.proof({
      method: "GET",
      url: `${API}/reports`,
      accessToken: token,
      ...tampering,
    });

    return {
      token,
      proof,
      request: new Request(`${API}/reports`, { headers: { Authorization: `DPoP ${token}`, DPoP: proof } }),
    };
  };

  it.each(["jwt", "opaque"] as const)("is accepted with a good proof (%s)", async (format) => {
    const setup = await setUp();
    const { request } = await dpop(setup, {}, format);

    const accepted = await setup.verifier.verify(request, { scopes: ["read:reports"] });

    expect(accepted.jkt).toBe(setup.prover.jkt);
  });

  it("names the configured URL, never what the request's Host says", async () => {
    const setup = await setUp();
    const token = await setup.fake.apiToken({ jkt: setup.prover.jkt });
    // Behind a proxy, the request reaches the API under an internal name; the proof names the public URL.
    const proof = await setup.prover.proof({ method: "GET", url: `${API}/reports`, accessToken: token });
    const internal = new Request("http://10.0.0.7:8080/reports", {
      headers: { Authorization: `DPoP ${token}`, DPoP: proof },
    });

    await expect(setup.verifier.verify(internal)).resolves.toMatchObject({ jkt: setup.prover.jkt });

    // A proof made for what the Host header says is refused.
    const hostProof = await setup.prover.proof({
      method: "GET",
      url: "http://10.0.0.7:8080/reports",
      accessToken: token,
    });
    const { error } = await refused(
      setup.verifier,
      new Request("http://10.0.0.7:8080/reports", { headers: { Authorization: `DPoP ${token}`, DPoP: hostProof } }),
    );
    expect(error.reason).toBe("invalid_dpop_proof");
  });

  it.each([
    ["for another method", { method: "POST" }],
    ["for another URL", { url: `${API}/other` }],
    ["for another token", { accessToken: "another-token" }],
    ["issued too long ago", { claims: { iat: Math.floor(Date.now() / 1000) - 600 } }],
    ["without a jti", { claims: { jti: undefined } }],
    ["of another type", { header: { typ: "JWT" } }],
    ["unsigned", { header: { alg: "none" } }],
    ["signed by another key than the one it names", { signedWith: "foreign" as const }],
  ])("is refused with a proof %s", async (_, tampering) => {
    const setup = await setUp();
    const { request } = await dpop(setup, tampering);

    const { error, response, challenge } = await refused(setup.verifier, request);

    expect(error.reason).toBe("invalid_dpop_proof");
    expect(response.status).toBe(401);
    expect(challenge).toMatch(/^DPoP error="invalid_dpop_proof", algs="ES256 /);
  });

  it("is refused when the request's path names another host and the proof was made for it", async () => {
    const setup = await setUp();
    const token = await setup.fake.apiToken({ jkt: setup.prover.jkt });
    // `//evil.example/x` resolved as a reference would be https://evil.example/x: a proof made for another service.
    const proof = await setup.prover.proof({ method: "GET", url: "https://evil.example/x", accessToken: token });
    const request = new Request(`${API}//evil.example/x`, {
      headers: { Authorization: `DPoP ${token}`, DPoP: proof },
    });

    const { error } = await refused(setup.verifier, request);

    expect(error.reason).toBe("invalid_dpop_proof");
  });

  it("compares a path with dot segments or encoded ones against this API's origin", async () => {
    const setup = await setUp();
    for (const path of ["/reports/../admin", "/reports/%2e%2e/admin", "//evil.example/x"]) {
      const token = await setup.fake.apiToken({ jkt: setup.prover.jkt });
      const request = (proof: string) =>
        new Request(`${API}${path}`, { headers: { Authorization: `DPoP ${token}`, DPoP: proof } });
      const seen = new URL(`${API}${path}`).pathname;

      // A proof for another origin with the same path is refused…
      const elsewhere = await setup.prover.proof({
        method: "GET",
        url: `https://evil.example${seen}`,
        accessToken: token,
      });
      expect((await refused(setup.verifier, request(elsewhere))).error.reason).toBe("invalid_dpop_proof");

      // …and one for this API, at the path as the request has it, is accepted.
      const here = await setup.prover.proof({ method: "GET", url: `${API}${seen}`, accessToken: token });
      await expect(setup.verifier.verify(request(here))).resolves.toMatchObject({ jkt: setup.prover.jkt });
    }
  });

  it("is refused with a proof by a key it is not bound to", async () => {
    const setup = await setUp();
    const other = await dpopProver({ clock: setup.time });
    const token = await setup.fake.apiToken({ jkt: setup.prover.jkt });
    const proof = await other.proof({ method: "GET", url: `${API}/reports`, accessToken: token });

    const { error } = await refused(
      setup.verifier,
      new Request(`${API}/reports`, { headers: { Authorization: `DPoP ${token}`, DPoP: proof } }),
    );

    expect(error.reason).toBe("invalid_dpop_proof");
  });

  it("is refused when its proof is replayed", async () => {
    const setup = await setUp();
    const { token, proof, request } = await dpop(setup);
    await setup.verifier.verify(request);

    const { error } = await refused(
      setup.verifier,
      new Request(`${API}/reports`, { headers: { Authorization: `DPoP ${token}`, DPoP: proof } }),
    );

    expect(error.reason).toBe("invalid_dpop_proof");
  });

  it("is refused with no proof, or with two", async () => {
    const setup = await setUp();
    const { token, proof } = await dpop(setup);
    const two = new Headers({ Authorization: `DPoP ${token}` });
    two.append("DPoP", proof);
    two.append("DPoP", proof);

    for (const request of [
      new Request(`${API}/reports`, { headers: { Authorization: `DPoP ${token}` } }),
      new Request(`${API}/reports`, { headers: two }),
    ]) {
      expect((await refused(setup.verifier, request)).error.reason).toBe("invalid_dpop_proof");
    }
  });

  it("is refused when presented as a bearer token", async () => {
    const setup = await setUp();
    const { token } = await dpop(setup);

    const { error, challenge } = await refused(setup.verifier, bearer(token));

    expect(error.reason).toBe("invalid_token");
    expect(challenge).toMatch(/^DPoP error="invalid_token"/);
  });

  it("is the only kind accepted under the DPoP scheme: a bearer token is refused there", async () => {
    const setup = await setUp();
    const token = await setup.fake.apiToken();
    const proof = await setup.prover.proof({ method: "GET", url: `${API}/reports`, accessToken: token });

    const { error } = await refused(
      setup.verifier,
      new Request(`${API}/reports`, { headers: { Authorization: `DPoP ${token}`, DPoP: proof } }),
    );

    expect(error.reason).toBe("invalid_token");
  });
});

describe("TokenRefused", () => {
  it("is a ClaviaError, and never carries the token", async () => {
    const { fake, verifier } = await setUp();
    const token = await fake.apiToken({ audience: "https://other.example.test" });

    const { error, response } = await refused(verifier, bearer(token));

    expect(isClaviaError(error)).toBe(true);
    expect(error._tag).toBe("TokenRefused");
    expect(JSON.stringify(error) + error.message + (await response.text())).not.toContain(token);
  });
});

describe("the metadata route (RFC 9728)", () => {
  it("describes the resource, its issuer, and how to send a token", async () => {
    const { fake, verifier } = await setUp();

    const response = verifier.metadataRoute()(new Request(verifier.metadataUrl));

    expect(verifier.metadataUrl).toBe(`${API}/.well-known/oauth-protected-resource`);
    expect(await response.json()).toMatchObject({
      resource: API,
      authorization_servers: [fake.issuer],
      bearer_methods_supported: ["header"],
    });
  });

  it("puts the well-known path before the resource's path", async () => {
    const { verifier } = await setUp({ audience: `${API}/reports/`, url: `${API}/reports` });

    expect(verifier.metadataUrl).toBe(`${API}/.well-known/oauth-protected-resource/reports`);
  });
});

describe("a DPoP proof by an Ed25519 key (RFC 9864)", () => {
  /** A token bound to `prover`'s key, and a request carrying it with `prover`'s proof, tampered as asked. */
  const request = async (
    setup: Awaited<ReturnType<typeof setUp>>,
    prover: DpopProver,
    tampering: Partial<DpopProofOptions> = {},
  ) => {
    const token = await setup.fake.apiToken({ jkt: prover.jkt, scope: "read:reports" });
    const proof = await prover.proof({ method: "GET", url: `${API}/reports`, accessToken: token, ...tampering });

    return new Request(`${API}/reports`, { headers: { Authorization: `DPoP ${token}`, DPoP: proof } });
  };

  it.each(["Ed25519", "EdDSA"] as const)("is accepted under %s", async (algorithm) => {
    const setup = await setUp();
    const prover = await dpopProver({ clock: setup.time, algorithm });

    const accepted = await setup.verifier.verify(await request(setup, prover), { scopes: ["read:reports"] });

    expect(accepted.jkt).toBe(prover.jkt);
  });

  it.each([
    ["Ed25519", "EdDSA"],
    ["EdDSA", "Ed25519"],
  ] as const)(
    "binds the key, not the name: a token bound under %s takes the same key's %s proof",
    async (bound, used) => {
      const setup = await setUp();
      const prover = await dpopProver({ clock: setup.time, algorithm: bound });

      const accepted = await setup.verifier.verify(await request(setup, prover, { header: { alg: used } }));

      expect(accepted.jkt).toBe(prover.jkt);
    },
  );

  it("is accepted when the key names the header's algorithm", async () => {
    const setup = await setUp();
    const prover = await dpopProver({ clock: setup.time, algorithm: "Ed25519" });

    const accepted = await setup.verifier.verify(
      await request(setup, prover, { header: { jwk: { ...prover.publicJwk, alg: "Ed25519" } } }),
    );

    expect(accepted.jkt).toBe(prover.jkt);
  });

  it.each([
    ["Ed25519", "EdDSA"],
    ["EdDSA", "Ed25519"],
  ] as const)("is refused under %s by a key declared for %s (RFC 9864 §7)", async (header, declared) => {
    const setup = await setUp();
    const prover = await dpopProver({ clock: setup.time, algorithm: header });

    const { error, challenge } = await refused(
      setup.verifier,
      await request(setup, prover, { header: { jwk: { ...prover.publicJwk, alg: declared } } }),
    );

    expect(error.reason).toBe("invalid_dpop_proof");
    expect(challenge).toContain('algs="ES256 ES384 ES512 Ed25519 EdDSA ');
  });

  it.each(["Ed25519", "EdDSA"])("is refused under %s with a P-256 key", async (alg) => {
    const setup = await setUp();
    const prover = await dpopProver({ clock: setup.time });

    const { error } = await refused(setup.verifier, await request(setup, prover, { header: { alg } }));

    expect(error.reason).toBe("invalid_dpop_proof");
  });

  it.each(["Ed25519", "EdDSA"])("is refused under %s with a key named for X25519", async (alg) => {
    const setup = await setUp();
    const prover = await dpopProver({ clock: setup.time, algorithm: "Ed25519" });

    const { error } = await refused(
      setup.verifier,
      await request(setup, prover, { header: { alg, jwk: { ...prover.publicJwk, crv: "X25519" } } }),
    );

    expect(error.reason).toBe("invalid_dpop_proof");
  });

  it.each(["Ed25519", "EdDSA"])("is refused under %s, signed by an Ed448 key", async (alg) => {
    const setup = await setUp();
    const { publicKey, privateKey } = (await crypto.subtle.generateKey({ name: "Ed448" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const exported = await crypto.subtle.exportKey("jwk", publicKey);
    const jwk = { kty: "OKP", crv: "Ed448", x: exported.x ?? "" };
    const jkt = await calculateJwkThumbprint(jwk);
    const token = await setup.fake.apiToken({ jkt });
    const encode = (value: unknown) => toBase64Url(utf8.encode(JSON.stringify(value)));
    const input = `${encode({ typ: "dpop+jwt", alg, jwk })}.${encode({
      jti: "ed448-proof",
      htm: "GET",
      htu: `${API}/reports`,
      iat: Math.floor(setup.time.now() / 1000),
      ath: await sha256(token),
    })}`;
    const signature = await crypto.subtle.sign({ name: "Ed448" }, privateKey, utf8.encode(input));
    const proof = `${input}.${toBase64Url(new Uint8Array(signature))}`;

    const { error } = await refused(
      setup.verifier,
      new Request(`${API}/reports`, { headers: { Authorization: `DPoP ${token}`, DPoP: proof } }),
    );

    expect(error.reason).toBe("invalid_dpop_proof");
  });

  it("is checked by the SDK itself, not by jose alone: the key's alg, and the curve of an Edwards name", () => {
    const ed25519 = { kty: "OKP", crv: "Ed25519", x: "x" };

    expect(keyFits("Ed25519", ed25519)).toBe(true);
    expect(keyFits("EdDSA", ed25519)).toBe(true);
    expect(keyFits("Ed25519", { ...ed25519, alg: "Ed25519" })).toBe(true);
    expect(keyFits("Ed25519", { ...ed25519, alg: "EdDSA" })).toBe(false);
    expect(keyFits("EdDSA", { ...ed25519, alg: "Ed25519" })).toBe(false);
    expect(keyFits("EdDSA", { kty: "OKP", crv: "Ed448" })).toBe(false);
    expect(keyFits("Ed25519", { kty: "OKP", crv: "X25519" })).toBe(false);
    expect(keyFits("EdDSA", { kty: "EC", crv: "P-256" })).toBe(false);
    expect(keyFits("ES256", { kty: "EC", crv: "P-256", alg: "RS256" })).toBe(false);
    expect(keyFits(undefined, ed25519)).toBe(false);
  });
});
