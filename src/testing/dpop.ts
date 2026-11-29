// DPoP proofs, as the fake provider checks them (RFC 9449 §4.3): enough of a real server's checks that the core's
// proofs are tested against them. Used by the fake provider alone.

import { calculateJwkThumbprint, compactVerify, decodeProtectedHeader, importJWK, type JWK } from "jose";

import { toBase64Url, utf8 } from "../encoding.js";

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

/** Checks the `DPoP` header of a request, and that its `jti` is new in `seen`. */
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
  if (expected.accessToken !== undefined) {
    const ath = toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(expected.accessToken))));
    if (claims.ath !== ath) {
      return { refused: "ath" };
    }
  }
  seen.add(claims.jti);

  return { jkt: await calculateJwkThumbprint(jwk) };
}
