// DPoP proofs for tests (RFC 9449): checked as the fake provider checks them (§4.3), enough of a real server's checks
// that the core's own proofs are tested against them; and made, good or deliberately wrong, by `dpopProver`, so an
// API's checks are tested against every attack. Web standards and `jose` only.

import { calculateJwkThumbprint, compactVerify, decodeProtectedHeader, importJWK, type JWK } from "jose";

import { type Clock, systemClock } from "../clock.js";
import { toBase64Url, utf8 } from "../encoding.js";

// --- Checking a proof, for the fake provider ---------------------------------------------------------------------

/** What a proof must match. */
export interface ProofExpectations {
  readonly method: string;
  /** The URL the request went to; its query and fragment are not part of `htu`. */
  readonly url: URL;
  /** Now, in seconds since the epoch, as the server's clock reads it. */
  readonly now: number;
  /** The nonce the server asked for, if any: the proof must carry it. */
  readonly nonce?: string | undefined;
  /** The access token the request presents, if any: the proof must name it (`ath`). */
  readonly accessToken?: string | undefined;
}

/** A proof checked: the thumbprint of its key (`jkt`), or why it is refused. */
export type ProofCheck = { readonly jkt: string } | { readonly refused: string };

/** How far a proof's `iat` may be from now, in seconds. */
const LEEWAY = 60;

/** Checks the `DPoP` header of a request, and that its `jti` is new in `seen`. Used by the fake provider. */
export async function checkProof(proof: string, expected: ProofExpectations, seen: Set<string>): Promise<ProofCheck> {
  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(proof);
  } catch {
    return { refused: "not a JWS" };
  }
  const jwk: JWK | undefined = header.jwk;
  if (header.typ !== "dpop+jwt" || header.alg !== "ES256" || jwk === undefined || "d" in jwk) {
    return { refused: "header" };
  }
  let claims: Record<string, unknown>;
  try {
    const { payload } = await compactVerify(proof, await importJWK(jwk, "ES256"));
    claims = JSON.parse(new TextDecoder().decode(payload)) as Record<string, unknown>;
  } catch {
    return { refused: "signature" };
  }
  const htu = `${expected.url.origin}${expected.url.pathname}`;
  if (claims.htm !== expected.method || claims.htu !== htu) {
    return { refused: "htm or htu" };
  }
  if (typeof claims.iat !== "number" || Math.abs(claims.iat - expected.now) > LEEWAY) {
    return { refused: "iat" };
  }
  if (typeof claims.jti !== "string" || seen.has(claims.jti)) {
    return { refused: "jti" };
  }
  if (expected.nonce !== undefined && claims.nonce !== expected.nonce) {
    return { refused: "nonce" };
  }
  if (expected.accessToken !== undefined && claims.ath !== (await sha256(expected.accessToken))) {
    return { refused: "ath" };
  }
  seen.add(claims.jti);

  return { jkt: await calculateJwkThumbprint(jwk) };
}

// --- Making a proof, for an API's tests --------------------------------------------------------------------------

/** One proof to sign: for this request, and what to make wrong in it. */
export interface DpopProofOptions {
  /** The request's method (`htm`). */
  readonly method: string;
  /** The request's URL (`htu`); its query and fragment are left out, as RFC 9449 §4.2 says. */
  readonly url: string | URL;
  /** The access token the proof goes with (`ath`), or none, as at the token endpoint. */
  readonly accessToken?: string;
  /** Claims replacing or adding to the ones signed (`jti`, `iat`, `htu`, `nonce`…); `undefined` removes one. */
  readonly claims?: Readonly<Record<string, unknown>>;
  /** Header members replacing or adding to the ones signed (`typ`, `alg`, `jwk`…). */
  readonly header?: Readonly<Record<string, unknown>>;
  /** Signed by the prover's own key (by default), or by another key while naming the prover's in its header. */
  readonly signedWith?: "own" | "foreign";
}

/**
 * The algorithm of a prover's key, as its proofs name it: `ES256` (a P-256 key), or `Ed25519` or `EdDSA` (an Ed25519
 * key either way: RFC 9864 §2.2 names it `Ed25519`, and deprecates RFC 8037's `EdDSA`, still accepted beside it).
 */
export type DpopProverAlgorithm = "ES256" | "Ed25519" | "EdDSA";

/** A client's DPoP key, and the proofs it signs. */
export interface DpopProver {
  /** The algorithm its proofs name, unless a proof's `header.alg` says another. */
  readonly algorithm: DpopProverAlgorithm;
  /** The key's thumbprint (RFC 7638), which a token bound to it carries as `cnf.jkt`. */
  readonly jkt: string;
  /** The public key, as a proof's header carries it. */
  readonly publicJwk: JsonWebKey;
  /** A proof for one request. */
  proof(options: DpopProofOptions): Promise<string>;
}

/**
 * A DPoP key for tests: a key pair (ES256 by default; `algorithm: "Ed25519"` or `"EdDSA"` for an Ed25519 key), its
 * thumbprint, and proofs signed with it. Give its `jkt` to `fakeProvider().apiToken({ jkt })` for a token bound to
 * it. The signature is the key's: an Ed25519 prover's proof given `header: { alg: "EdDSA" }` is the same key's
 * proof under the other name, and its thumbprint, over `crv`, `kty` and `x` only (RFC 7638 §3.2), is the same.
 *
 * @example
 * ```ts
 * import { dpopProver, fakeProvider } from "@clavia-auth/core/testing";
 *
 * const prover = await dpopProver();
 * const token = await provider.apiToken({ jkt: prover.jkt });
 * const request = new Request("https://api.example.test/reports", {
 *   headers: {
 *     Authorization: `DPoP ${token}`,
 *     DPoP: await prover.proof({ method: "GET", url: "https://api.example.test/reports", accessToken: token }),
 *   },
 * });
 *
 * const edwards = await dpopProver({ algorithm: "Ed25519" });
 * const proof = await edwards.proof({ method: "GET", url, accessToken: token, header: { alg: "EdDSA" } });
 * ```
 */
export async function dpopProver(
  options: { readonly clock?: Clock; readonly algorithm?: DpopProverAlgorithm } = {},
): Promise<DpopProver> {
  const clock = options.clock ?? systemClock;
  const algorithm = options.algorithm ?? "ES256";
  const edwards = algorithm !== "ES256";
  const keyAlgorithm = edwards ? { name: "Ed25519" } : { name: "ECDSA", namedCurve: "P-256" };
  const signAlgorithm = edwards ? { name: "Ed25519" } : { name: "ECDSA", hash: "SHA-256" };
  const own = (await crypto.subtle.generateKey(keyAlgorithm, true, ["sign", "verify"])) as CryptoKeyPair;
  const foreign = (await crypto.subtle.generateKey(keyAlgorithm, false, ["sign", "verify"])) as CryptoKeyPair;
  const exported = await crypto.subtle.exportKey("jwk", own.publicKey);
  const publicJwk: JsonWebKey = edwards
    ? { kty: "OKP", crv: "Ed25519", x: exported.x ?? "" }
    : { kty: "EC", crv: exported.crv ?? "P-256", x: exported.x ?? "", y: exported.y ?? "" };
  const jkt = await calculateJwkThumbprint(publicJwk);

  return {
    algorithm,
    jkt,
    publicJwk,
    async proof(proofOptions) {
      const url = new URL(proofOptions.url);
      const header: Record<string, unknown> = {
        typ: "dpop+jwt",
        alg: algorithm,
        jwk: publicJwk,
        ...proofOptions.header,
      };
      const claims: Record<string, unknown> = {
        jti: toBase64Url(crypto.getRandomValues(new Uint8Array(16))),
        htm: proofOptions.method,
        htu: `${url.origin}${url.pathname}`,
        iat: Math.floor(clock.now() / 1000),
        ...(proofOptions.accessToken === undefined ? {} : { ath: await sha256(proofOptions.accessToken) }),
        ...proofOptions.claims,
      };
      const encode = (value: unknown) => toBase64Url(utf8.encode(JSON.stringify(value)));
      const input = `${encode(header)}.${encode(claims)}`;
      const key = proofOptions.signedWith === "foreign" ? foreign.privateKey : own.privateKey;
      const signature = await crypto.subtle.sign(signAlgorithm, key, utf8.encode(input));

      return `${input}.${toBase64Url(new Uint8Array(signature))}`;
    },
  };
}

async function sha256(value: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(value))));
}
