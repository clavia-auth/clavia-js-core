// @clavia-auth/core/api against Clavia as it is deployed (clavia's test/e2e stack; test/e2e/README.md): an example
// API on the core alone accepts a JWT access token, an opaque one by introspection and a DPoP-bound one, as Clavia
// issues them to a machine client, and refuses what it must, each with its challenge. Nothing here is faked.

import { randomBytes } from "node:crypto";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { dpopProver, type DpopProver } from "../../src/testing/index.js";
import { type Example, freePort, startExample } from "./support/example.js";
import {
  address,
  caPath,
  claviaConsole,
  DOMAIN,
  httpsPort,
  ISSUER,
  management,
  setting,
  stackFetch,
} from "./support/stack.js";

const api = management();
const cleanup: (() => Promise<unknown>)[] = [];
const examples: Example[] = [];
const run = randomBytes(4).toString("hex");
const jwtApi = `https://jwt-${run}.api.${DOMAIN}`;
const opaqueApi = `https://opaque-${run}.api.${DOMAIN}`;
let machine: { clientId: string; clientSecret: string };
let dpopMachine: { clientId: string; clientSecret: string };
/** Whether the issuer binds tokens with DPoP: its discovery names the algorithms of a proof (RFC 9449 §5.1). */
let dpopAdvertised: boolean;
let jwtUrl: string;
let opaqueUrl: string;
let prover: DpopProver;

/** Grants are written from Clavia's shell only (clavia's docs/guides/getting-a-token.md): `clients:grant`. */
function grant(clientId: string, audience: string, scope: string): void {
  claviaConsole("clients:grant", clientId, "--audience", audience, "--scope", scope);
}

async function machineClient(dpop: boolean): Promise<{ clientId: string; clientSecret: string }> {
  const client = await api.clients.create({
    name: `Core API e2e ${run}${dpop ? " DPoP" : ""}`,
    client_type: "confidential",
    token_endpoint_auth_method: "client_secret_basic",
    grant_types: ["client_credentials"],
    response_types: [],
    is_first_party: true,
    ...(dpop ? { dpop_bound_access_tokens: true } : {}),
  });
  cleanup.push(() => api.clients.delete(client.client_id));
  if (client.client_secret === null) {
    throw new Error("A confidential client came back without a secret.");
  }

  return { clientId: client.client_id, clientSecret: client.client_secret };
}

/**
 * An access token by the client credentials grant, for `audience`. With `dpop`, the request carries a proof, and
 * a `use_dpop_nonce` answer (RFC 9449 §8) is followed once.
 */
async function token(
  client: { clientId: string; clientSecret: string },
  audience: string,
  dpop: DpopProver | null = null,
): Promise<string> {
  const endpoint = `${ISSUER}/oauth2/token`;
  const ask = async (nonce: string | null) => {
    const headers = new Headers({
      Authorization: `Basic ${btoa(`${encodeURIComponent(client.clientId)}:${encodeURIComponent(client.clientSecret)}`)}`,
      "Content-Type": "application/x-www-form-urlencoded",
    });
    if (dpop !== null) {
      headers.set(
        "DPoP",
        await dpop.proof({ method: "POST", url: endpoint, ...(nonce === null ? {} : { claims: { nonce } }) }),
      );
    }

    return stackFetch(endpoint, {
      method: "POST",
      headers,
      body: new URLSearchParams({ grant_type: "client_credentials", audience }),
    });
  };
  let answer = await ask(null);
  const nonce = answer.headers.get("DPoP-Nonce");
  if (answer.status === 400 && nonce !== null) {
    answer = await ask(nonce);
  }
  const body = (await answer.json()) as { access_token?: string; error?: string };
  if (!answer.ok || body.access_token === undefined) {
    throw new Error(`The token endpoint answered ${String(answer.status)}: ${body.error ?? "no token"}.`);
  }

  return body.access_token;
}

function call(url: string, authorization: string | null, extra: Record<string, string> = {}, method = "GET") {
  return fetch(`${url}/reports`, {
    method,
    headers: { ...(authorization === null ? {} : { Authorization: authorization }), ...extra },
  });
}

async function startApi(audience: string, introspection: boolean): Promise<string> {
  const port = await freePort();
  const url = `http://localhost:${String(port)}`;
  const redis = setting("CLAVIA_E2E_REDIS_URL", "");
  const example = await startExample(
    {
      CLAVIA_ISSUER: ISSUER,
      CLAVIA_API_AUDIENCE: audience,
      CLAVIA_API_URL: url,
      CLAVIA_EXAMPLE_CONNECT_TO: `${address}:${httpsPort}`,
      CLAVIA_EXAMPLE_CA: caPath,
      ...(redis === "" ? {} : { REDIS_URL: redis }),
      ...(introspection
        ? { CLAVIA_API_CLIENT_ID: machine.clientId, CLAVIA_API_CLIENT_SECRET: machine.clientSecret }
        : {}),
    },
    port,
    url,
    "examples/api/server.ts",
  );
  examples.push(example);

  return url;
}

beforeAll(async () => {
  for (const [identifier, format] of [
    [jwtApi, "jwt"],
    [opaqueApi, "opaque"],
  ] as const) {
    const created = await api.resourceServers.create({
      identifier,
      name: `Core API e2e ${format} ${run}`,
      access_token_format: format,
      permissions: [{ value: "read:reports" }, { value: "write:reports" }],
    });
    cleanup.push(() => api.resourceServers.delete(created.id));
  }
  const discovery = (await (await stackFetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as {
    dpop_signing_alg_values_supported?: string[];
  };
  dpopAdvertised = (discovery.dpop_signing_alg_values_supported ?? []).length > 0;
  machine = await machineClient(false);
  // Reading only: writing reports is never granted, so a route that writes them refuses.
  grant(machine.clientId, jwtApi, "read:reports");
  grant(machine.clientId, opaqueApi, "read:reports");
  if (dpopAdvertised) {
    dpopMachine = await machineClient(true);
    grant(dpopMachine.clientId, jwtApi, "read:reports");
    prover = await dpopProver();
  }

  jwtUrl = await startApi(jwtApi, false);
  opaqueUrl = await startApi(opaqueApi, true);
});

afterAll(async () => {
  for (const example of examples) {
    example.process.kill();
  }
  for (const step of cleanup.reverse()) {
    await step().catch(() => undefined);
  }
});

describe("@clavia-auth/core/api, on Clavia's stack", () => {
  it("accepts a JWT access token (RFC 9068), verified locally", async () => {
    const answer = await call(jwtUrl, `Bearer ${await token(machine, jwtApi)}`);

    expect(answer.status).toBe(200);
    expect(await answer.json()).toMatchObject({
      sub: null,
      clientId: machine.clientId,
      scopes: ["read:reports"],
      checkedBy: "jwt",
      bound: false,
    });
  });

  it("accepts an opaque access token by introspection, and refuses it once revoked", async () => {
    const opaque = await token(machine, opaqueApi);

    const answer = await call(opaqueUrl, `Bearer ${opaque}`);
    expect(answer.status).toBe(200);
    expect(await answer.json()).toMatchObject({ clientId: machine.clientId, checkedBy: "introspection" });

    const revoked = await stackFetch(`${ISSUER}/oauth2/revoke`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${btoa(`${machine.clientId}:${machine.clientSecret}`)}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ token: opaque }),
    });
    expect(revoked.status).toBe(200);
    const refused = await call(opaqueUrl, `Bearer ${opaque}`);
    expect(refused.status).toBe(401);
    expect(refused.headers.get("WWW-Authenticate")).toContain('error="invalid_token"');
  });

  it("accepts a DPoP-bound token with its proof, and refuses the proof replayed or the token as Bearer", async (test) => {
    // An issuer that names no DPoP algorithm binds nothing (clavia-server before its DPoP milestone): skipped.
    if (!dpopAdvertised) {
      test.skip();
    }
    const bound = await token(dpopMachine, jwtApi, prover);
    const proof = await prover.proof({ method: "GET", url: `${jwtUrl}/reports`, accessToken: bound });

    const answer = await call(jwtUrl, `DPoP ${bound}`, { DPoP: proof });
    expect(answer.status).toBe(200);
    expect(await answer.json()).toMatchObject({ clientId: dpopMachine.clientId, bound: true });

    const replayed = await call(jwtUrl, `DPoP ${bound}`, { DPoP: proof });
    expect(replayed.status).toBe(401);
    expect(replayed.headers.get("WWW-Authenticate")).toMatch(/^DPoP error="invalid_dpop_proof", algs="/);

    const asBearer = await call(jwtUrl, `Bearer ${bound}`);
    expect(asBearer.status).toBe(401);
    expect(asBearer.headers.get("WWW-Authenticate")).toMatch(/^DPoP error="invalid_token"/);
  });

  it("accepts a token bound by an Ed25519 proof under Ed25519, and under EdDSA from the same key", async (test) => {
    const discovery = (await (await stackFetch(`${ISSUER}/.well-known/openid-configuration`)).json()) as {
      dpop_signing_alg_values_supported?: string[];
    };
    if (!(discovery.dpop_signing_alg_values_supported ?? []).includes("Ed25519")) {
      // Clavia accepts Ed25519 proofs from 0.7.0 (clavia-auth/clavia#279): edge must, an older release is skipped.
      expect(process.env.CLAVIA_E2E_IMAGE ?? "", "edge advertises Ed25519 for DPoP proofs").not.toMatch(/:edge$/);
      test.skip();
    }
    const edwards = await dpopProver({ algorithm: "Ed25519" });
    const bound = await token(dpopMachine, jwtApi, edwards);

    for (const alg of ["Ed25519", "EdDSA"]) {
      const proof = await edwards.proof({
        method: "GET",
        url: `${jwtUrl}/reports`,
        accessToken: bound,
        header: { alg },
      });
      const answer = await call(jwtUrl, `DPoP ${bound}`, { DPoP: proof });
      expect(answer.status, alg).toBe(200);
      expect(await answer.json()).toMatchObject({ clientId: dpopMachine.clientId, bound: true });
    }

    // Declared for one name, the key is refused under the other (RFC 9864 §7).
    const declared = await edwards.proof({
      method: "GET",
      url: `${jwtUrl}/reports`,
      accessToken: bound,
      header: { alg: "EdDSA", jwk: { ...edwards.publicJwk, alg: "Ed25519" } },
    });
    const refused = await call(jwtUrl, `DPoP ${bound}`, { DPoP: declared });
    expect(refused.status).toBe(401);
    expect(refused.headers.get("WWW-Authenticate")).toMatch(/^DPoP error="invalid_dpop_proof"/);
  });

  it("refuses a token for another API, and a tampered one", async () => {
    const forOther = await call(jwtUrl, `Bearer ${await token(machine, opaqueApi)}`);
    expect(forOther.status).toBe(401);
    expect(forOther.headers.get("WWW-Authenticate")).toContain('error="invalid_token"');

    const jwt = await token(machine, jwtApi);
    const [header, , signature] = jwt.split(".");
    const forged = `${header ?? ""}.${btoa(JSON.stringify({ sub: "usr_admin", aud: jwtApi })).replace(/=+$/, "")}.${signature ?? ""}`;
    const tampered = await call(jwtUrl, `Bearer ${forged}`);
    expect(tampered.status).toBe(401);
  });

  it("refuses a scope the token lacks with 403 insufficient_scope, naming it", async () => {
    const answer = await call(jwtUrl, `Bearer ${await token(machine, jwtApi)}`, {}, "POST");

    expect(answer.status).toBe(403);
    expect(answer.headers.get("WWW-Authenticate")).toContain('error="insufficient_scope", scope="write:reports"');
  });

  it("challenges a request with no credentials, naming its metadata, which it serves (RFC 9728)", async () => {
    const answer = await call(jwtUrl, null);
    expect(answer.status).toBe(401);
    const challenge = answer.headers.get("WWW-Authenticate") ?? "";
    expect(challenge).not.toContain("error=");
    const metadataUrl = /resource_metadata="([^"]+)"/.exec(challenge)?.[1] ?? "";

    const metadata = await fetch(metadataUrl);
    expect(await metadata.json()).toMatchObject({
      resource: `${jwtUrl}/`,
      authorization_servers: [ISSUER],
      bearer_methods_supported: ["header"],
    });
  });
});
