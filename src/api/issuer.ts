// The issuer, as an API sees it: its discovery document (for the JWKS and the introspection endpoint), and its keys,
// each used only with its own algorithm (clavia's docs/design/sdks.md §2 *Token checks (API)*).

import { importJWK, type JWK } from "jose";
import * as oauth from "oauth4webapi";

import type { Clock } from "../clock.js";
import { UNKNOWN_KID_REFETCH_MS } from "../key-refetch.js";

/** Discovery is kept for its `max-age`, at most a day; an hour when the issuer gives none. */
const MOST_DISCOVERY_MS = 24 * 60 * 60 * 1000;
const DEFAULT_DISCOVERY_MS = 60 * 60 * 1000;
/** The keys are fetched again every five minutes, and on an unknown `kid` (`key-refetch.ts`). */
const KEYS_MAX_AGE_MS = 5 * 60_000;

/**
 * The signature algorithms an access token or a proof may use: a key pair always, never `none` or a shared secret.
 * `Ed25519` (RFC 9864 §2.2) before `EdDSA`, which RFC 9864 §4.1.2 deprecates: the challenge's `algs` lists them in
 * this order, so a client taking the first Edwards name it knows takes the new one.
 */
export const ALGORITHMS: readonly string[] = [
  "ES256",
  "ES384",
  "ES512",
  "Ed25519",
  "EdDSA",
  "PS256",
  "PS384",
  "PS512",
  "RS256",
  "RS384",
  "RS512",
];

/** The issuer could not be reached, or answered with something that cannot be used. */
export class IssuerUnavailable extends Error {
  override readonly name = "IssuerUnavailable";
}

export interface IssuerSettings {
  readonly issuer: URL;
  readonly fetch: typeof fetch;
  readonly clock: Clock;
}

export class Issuer {
  readonly #settings: IssuerSettings;
  #server: { readonly metadata: oauth.AuthorizationServer; readonly until: number } | null = null;
  #keys: { readonly keys: readonly JWK[]; readonly at: number } | null = null;

  constructor(settings: IssuerSettings) {
    this.#settings = settings;
  }

  /** The discovery document, cached (OpenID Connect Discovery §4); the issuer it names is the one configured. */
  async server(): Promise<oauth.AuthorizationServer> {
    const now = this.#settings.clock.now();
    if (this.#server !== null && now < this.#server.until) {
      return this.#server.metadata;
    }
    const { issuer } = this.#settings;
    try {
      const response = await oauth.discoveryRequest(issuer, { algorithm: "oidc", ...this.httpOptions() });
      const maxAge = /(?:^|,)\s*max-age=(\d+)/i.exec(response.headers.get("Cache-Control") ?? "")?.[1];
      const metadata = await oauth.processDiscoveryResponse(issuer, response);
      const keep = maxAge === undefined ? DEFAULT_DISCOVERY_MS : Math.min(Number(maxAge) * 1000, MOST_DISCOVERY_MS);
      this.#server = { metadata, until: now + keep };

      return metadata;
    } catch (cause) {
      throw new IssuerUnavailable("The issuer's discovery document could not be read.", { cause });
    }
  }

  /**
   * The issuer's key named `kid`, imported for its own algorithm, or `null` when the issuer has no such key or the
   * key's algorithm is not `alg`: the algorithm is the key's, never the token header's. An unknown `kid` fetches
   * the keys again, at most every {@link UNKNOWN_KID_REFETCH_MS} (OpenID Connect Core §10.1.1).
   */
  async key(kid: string, alg: string): Promise<CryptoKey | Uint8Array | null> {
    const now = this.#settings.clock.now();
    if (this.#keys === null || now - this.#keys.at > KEYS_MAX_AGE_MS) {
      this.#keys = { keys: await this.#fetchKeys(), at: now };
    }
    let jwk = this.#keys.keys.find((candidate) => candidate.kid === kid);
    if (jwk === undefined && now - this.#keys.at >= UNKNOWN_KID_REFETCH_MS) {
      this.#keys = { keys: await this.#fetchKeys(), at: now };
      jwk = this.#keys.keys.find((candidate) => candidate.kid === kid);
    }
    if (jwk === undefined || keyAlgorithm(jwk) !== alg || !ALGORITHMS.includes(alg)) {
      return null;
    }
    try {
      return await importJWK(jwk, alg);
    } catch {
      return null;
    }
  }

  httpOptions() {
    return {
      [oauth.customFetch]: this.#settings.fetch,
      // Plain http only to a loopback issuer, which createVerifier has already checked: development.
      // eslint-disable-next-line @typescript-eslint/no-deprecated -- deprecated to stand out, as it does here
      ...(this.#settings.issuer.protocol === "http:" ? { [oauth.allowInsecureRequests]: true } : {}),
    };
  }

  async #fetchKeys(): Promise<JWK[]> {
    const server = await this.server();
    if (server.jwks_uri === undefined) {
      throw new IssuerUnavailable("The issuer names no jwks_uri.");
    }
    let body: unknown;
    try {
      const response = await this.#settings.fetch(server.jwks_uri, {
        headers: { Accept: "application/json" },
        redirect: "manual",
      });
      if (!response.ok) {
        throw new IssuerUnavailable(`The issuer's keys answered ${String(response.status)}.`);
      }
      body = await response.json();
    } catch (cause) {
      throw cause instanceof IssuerUnavailable
        ? cause
        : new IssuerUnavailable("The issuer's keys could not be read.", { cause });
    }
    const keys = (body as { keys?: unknown } | null)?.keys;
    if (!Array.isArray(keys)) {
      throw new IssuerUnavailable("The issuer's keys are not a JWK set.");
    }

    // Public signing keys only: a key with a secret part, or one for encryption, is never used.
    return keys.filter(
      (key): key is JWK =>
        typeof key === "object" &&
        key !== null &&
        typeof (key as JWK).kid === "string" &&
        !("d" in key) &&
        (key as JWK).kty !== "oct" &&
        ((key as JWK).use === undefined || (key as JWK).use === "sig"),
    );
  }
}

/**
 * The algorithm a key is for: its `alg`, or, without one, the only one its type allows (`ES256` for P-256,
 * `EdDSA` for Ed25519). An RSA key without `alg` could be `RS256` or `PS256`: it is taken as `RS256`, RFC 7518's
 * default, and nothing else.
 */
export function keyAlgorithm(jwk: JWK): string | null {
  if (typeof jwk.alg === "string") {
    return jwk.alg;
  }
  switch (jwk.kty) {
    case "EC":
      return jwk.crv === "P-256" ? "ES256" : jwk.crv === "P-384" ? "ES384" : jwk.crv === "P-521" ? "ES512" : null;
    case "OKP":
      return jwk.crv === "Ed25519" ? "EdDSA" : null;
    case "RSA":
      return "RS256";
    default:
      return null;
  }
}
