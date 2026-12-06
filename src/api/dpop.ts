// A DPoP proof, checked as RFC 9449 §4.3 and §7 say, as Clavia checks its own (clavia's docs/design/sdks.md §2 *DPoP
// (API)*): the URL is the one the API is configured with, never what the request's `Host` claims.

import { calculateJwkThumbprint, decodeProtectedHeader, EmbeddedJWK, jwtVerify } from "jose";

import type { Clock } from "../clock.js";
import { toBase64Url, utf8 } from "../encoding.js";
import type { ReplayCache } from "../session/ports.js";
import { ALGORITHMS } from "./issuer.js";

/** A proof is accepted within a minute of its `iat`, either way, plus the leeway. */
const PROOF_WINDOW_SECONDS = 60;

export interface ProofCheck {
  /** The proof, the request's one `DPoP` header. */
  readonly proof: string;
  /** The request's method (`htm`). */
  readonly method: string;
  /** The URL the proof must name (`htu`): the configured URL's origin, and the request's path. */
  readonly url: URL;
  /** The access token the proof must hash (`ath`). */
  readonly accessToken: string;
  /** The thumbprint the token is bound to (`cnf.jkt`). */
  readonly jkt: string;
  readonly leeway: number;
  readonly clock: Clock;
  readonly replays: ReplayCache;
}

/**
 * Whether `proof` is good for this request: `typ` `dpop+jwt`, an asymmetric algorithm, a public key in its header
 * that signed it, `htm` and `htu` this request's, `iat` within the window, `ath` the token's hash, the key the one
 * the token is bound to, and its `jti` never seen with this key. The `jti` is claimed last, so a proof that fails
 * any other check spends nothing.
 */
export async function proofHolds(check: ProofCheck): Promise<boolean> {
  let header: ReturnType<typeof decodeProtectedHeader>;
  try {
    header = decodeProtectedHeader(check.proof);
  } catch {
    return false;
  }
  const jwk = header.jwk;
  // §4.3 checks 5 and 6: a public key in the header; a private part is never accepted.
  if (typeof jwk !== "object" || "d" in jwk || jwk.kty === "oct" || !keyFits(header.alg, jwk)) {
    return false;
  }
  const now = check.clock.now();
  let claims: Record<string, unknown>;
  try {
    ({ payload: claims } = await jwtVerify(check.proof, EmbeddedJWK, {
      typ: "dpop+jwt",
      algorithms: [...ALGORITHMS],
      currentDate: new Date(now),
    }));
  } catch {
    return false;
  }

  const { jti, htm, htu, iat, ath } = claims;
  if (
    typeof jti !== "string" ||
    jti === "" ||
    htm !== check.method ||
    typeof htu !== "string" ||
    !sameUrl(htu, check.url) ||
    typeof iat !== "number" ||
    Math.abs(now / 1000 - iat) > PROOF_WINDOW_SECONDS + check.leeway ||
    ath !== (await sha256(check.accessToken))
  ) {
    return false;
  }
  // §7.1: the key that signed the proof is the one the token is bound to.
  if ((await calculateJwkThumbprint(jwk, "sha256")) !== check.jkt) {
    return false;
  }
  // §11.1: each proof once, per key, remembered longer than it can be accepted.
  const ttl = 2 * (PROOF_WINDOW_SECONDS + check.leeway);

  return check.replays.claim(`dpop:${check.jkt}:${await sha256(jti)}`, ttl);
}

/**
 * Whether the header's key is one `alg` may be verified with, checked here and not left to `jose` alone: a key that
 * names an `alg` names the header's (RFC 7517 §4.4; RFC 9864 §7), so an `Ed25519` proof by a key declared `EdDSA` is
 * refused, and the reverse; and `Ed25519` and `EdDSA` both mean an `OKP` key on `Ed25519` (RFC 9864 §2.2, RFC 8037
 * §2), never Ed448 or X25519. A key without `alg` serves either name: its thumbprint, the binding, has no `alg`.
 */
export function keyFits(
  alg: string | undefined,
  jwk: { readonly kty?: string; readonly crv?: string; readonly alg?: string },
) {
  if (alg === undefined || (jwk.alg !== undefined && jwk.alg !== alg)) {
    return false;
  }

  return alg === "Ed25519" || alg === "EdDSA" ? jwk.kty === "OKP" && jwk.crv === "Ed25519" : true;
}

/** `htu` against the expected URL, without query or fragment (RFC 9449 §4.3 check 9), both normalised. */
function sameUrl(htu: string, expected: URL): boolean {
  try {
    const proof = new URL(htu);

    return proof.origin === expected.origin && proof.pathname === expected.pathname;
  } catch {
    return false;
  }
}

export async function sha256(value: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(value))));
}
