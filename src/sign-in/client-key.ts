// The key a confidential client proves itself with instead of a secret (`private_key_jwt`, OpenID Connect Core §9,
// RFC 7523 §2.2): checked when the client is made, imported once, and its public half published by the application
// at the URL its registration names (`jwks_uri`).

import { importJWK } from "jose";

import { fromBase64Url } from "../encoding.js";

/** A client's private key, checked: the JWK as given, and the JWS algorithm it signs with. */
export interface ClientKey {
  readonly jwk: JsonWebKey & { readonly kid?: string };
  readonly alg: ClientKeyAlgorithm;
}

/**
 * What a client assertion may be signed with: the algorithms Clavia verifies an assertion with (ES256, Ed25519 and
 * its older name EdDSA, RS256), each a key pair. Never `none`, a MAC (`client_secret_jwt` needs the secret on both
 * sides), nor PS256.
 */
export type ClientKeyAlgorithm = "ES256" | "Ed25519" | "EdDSA" | "RS256";

/** The members of a JWK that are private (RFC 7518 §6.2.2, §6.3.2, RFC 8037 §2): never published. */
const PRIVATE_MEMBERS = new Set(["d", "p", "q", "dp", "dq", "qi", "oth", "k"]);

/** The fewest bits of an RSA modulus Clavia takes (2048, as NIST SP 800-131A asks). */
const LEAST_RSA_BITS = 2048;

/**
 * Checks `value` as a client's private key: an EC P-256, OKP Ed25519 or RSA (2048 bits or more) private JWK, its
 * `alg`, when it names one, one that key suits. Throws a `TypeError` naming what is wrong, never the key.
 */
export function clientKey(value: unknown, name = "clientKey"): ClientKey {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new TypeError(`${name} is a private JWK (an object): EC P-256, OKP Ed25519 or RSA.`);
  }
  const jwk = value as JsonWebKey & { readonly kid?: unknown };
  if (typeof jwk.d !== "string" || jwk.d === "") {
    throw new TypeError(`${name} is a private JWK: it has no "d".`);
  }
  if (jwk.kid !== undefined && (typeof jwk.kid !== "string" || jwk.kid === "")) {
    throw new TypeError(`${name}'s "kid", when given, is a string: the one the published key carries.`);
  }
  const suits = suitedAlgorithms(jwk);
  if (suits.length === 0) {
    throw new TypeError(
      `${name} is an EC P-256, OKP Ed25519 or RSA key of ${String(LEAST_RSA_BITS)} bits or more: ` +
        `${String(jwk.kty)}${jwk.crv === undefined ? "" : ` ${jwk.crv}`} is not.`,
    );
  }
  const alg = jwk.alg ?? suits[0];
  if (alg === undefined || !(suits as readonly string[]).includes(alg)) {
    throw new TypeError(`${name}'s "alg" is ${String(jwk.alg)}; this key signs with ${suits.join(" or ")}.`);
  }

  return { jwk: jwk as ClientKey["jwk"], alg: alg as ClientKeyAlgorithm };
}

/** The algorithms a key of this type suits, the preferred first; none for a key Clavia would refuse. */
function suitedAlgorithms(jwk: JsonWebKey): readonly ClientKeyAlgorithm[] {
  switch (jwk.kty) {
    case "EC":
      return jwk.crv === "P-256" && typeof jwk.x === "string" && typeof jwk.y === "string" ? ["ES256"] : [];
    case "OKP":
      return jwk.crv === "Ed25519" && typeof jwk.x === "string" ? ["Ed25519", "EdDSA"] : [];
    case "RSA":
      return typeof jwk.n === "string" && typeof jwk.e === "string" && modulusBits(jwk.n) >= LEAST_RSA_BITS
        ? ["RS256"]
        : [];
    default:
      return [];
  }
}

/** The size of an RSA modulus given in base64url, leading zero bytes not counted; 0 for one that does not decode. */
function modulusBits(n: string): number {
  const bytes = fromBase64Url(n);
  if (bytes === null) {
    return 0;
  }
  const first = bytes.findIndex((byte) => byte !== 0);

  return first === -1 ? 0 : (bytes.length - first) * 8;
}

/**
 * The key as Web Crypto holds it, for signing alone, and the `kid` to name it by. Imported once per client: the
 * private half then lives in a `CryptoKey` that cannot be exported again.
 */
export async function signingKey(key: ClientKey): Promise<{ readonly key: CryptoKey; readonly kid?: string }> {
  const imported = await importJWK(
    { ...key.jwk, ext: false, key_ops: ["sign"] },
    key.alg === "EdDSA" ? "Ed25519" : key.alg,
  );
  if (!(imported instanceof CryptoKey)) {
    throw new TypeError("clientKey is not a key pair's private half.");
  }

  return key.jwk.kid === undefined ? { key: imported } : { key: imported, kid: key.jwk.kid };
}

/**
 * The public halves of a client's keys as a JWK Set (RFC 7517 §5), for the application to serve at the URL its
 * client is registered with (`jwks_uri`): every private member taken out, each key marked for signatures with the
 * algorithm it signs with. Serve it with `Content-Type: application/jwk-set+json`; it is public. During a rotation,
 * give the new key and the old one, the new one signing (`clientKey`) once the issuer has read the set.
 *
 * @example
 * ```ts
 * import { clientPublicKeys } from "@clavia-auth/core";
 *
 * const key = JSON.parse(process.env.CLAVIA_CLIENT_KEY!); // a private JWK, with its kid
 * // GET /.well-known/jwks.json
 * return Response.json(clientPublicKeys(key), { headers: { "Content-Type": "application/jwk-set+json" } });
 * ```
 */
export function clientPublicKeys(...keys: readonly JsonWebKey[]): { readonly keys: readonly JsonWebKey[] } {
  return {
    keys: keys.map((given, position) => {
      const checked = clientKey(given, `key ${String(position + 1)}`);
      const published: Record<string, unknown> = {};
      for (const [member, value] of Object.entries(checked.jwk)) {
        if (!PRIVATE_MEMBERS.has(member) && member !== "key_ops" && member !== "ext") {
          published[member] = value;
        }
      }

      return { ...published, use: "sig", alg: checked.alg };
    }),
  };
}
