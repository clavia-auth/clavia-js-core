// DPoP for the application (RFC 9449; clavia's docs/design/sdks.md §2 *DPoP (application)*): one ES256 key per
// session, made at sign-in and sealed with the session, since a confidential client's refresh family is not bound
// (RFC 9449 §5) and the key must outlive any one process. Proofs are made by oauth4webapi's DPoP handle, which keeps
// the server's nonces per origin.

import * as oauth from "oauth4webapi";

/** Handles kept, each with the nonces its servers asked for; the oldest goes first. */
const MOST_HANDLES = 1000;

/** A new session key: ES256, as a private JWK, to seal with the sign-in attempt and then the session. */
export async function newDpopKey(): Promise<JsonWebKey> {
  const pair = await oauth.generateKeyPair("ES256", { extractable: true });

  return crypto.subtle.exportKey("jwk", pair.privateKey);
}

/**
 * The DPoP handles of one `createClavia`, by session key: a handle remembers the nonces the issuer and the APIs ask
 * for (`DPoP-Nonce`, RFC 9449 §8 and §9), so a nonce asked for once is sent from then on.
 */
export class DpopHandles {
  readonly #handles = new Map<string, oauth.DPoPHandle>();

  /** The handle for `jwk`, made by a client whose clock skew is `client`'s. */
  async handle(jwk: JsonWebKey, client: oauth.Client): Promise<oauth.DPoPHandle> {
    const skew = client[oauth.clockSkew] ?? 0;
    const id = `${jwk.x ?? ""}.${jwk.y ?? ""}.${String(skew)}`;
    const kept = this.#handles.get(id);
    if (kept !== undefined) {
      // The most recently used last: the oldest is dropped first.
      this.#handles.delete(id);
      this.#handles.set(id, kept);

      return kept;
    }
    const publicJwk: JsonWebKey = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
    const [privateKey, publicKey] = await Promise.all([
      crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]),
      crypto.subtle.importKey("jwk", publicJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]),
    ]);
    const handle = oauth.DPoP(client, { privateKey, publicKey });
    if (this.#handles.size >= MOST_HANDLES) {
      const oldest = this.#handles.keys().next().value;
      if (oldest !== undefined) {
        this.#handles.delete(oldest);
      }
    }
    this.#handles.set(id, handle);

    return handle;
  }
}

/**
 * Runs `work`, and once more if the server asked for a DPoP nonce (`use_dpop_nonce`, RFC 9449 §8, §9): the handle
 * has kept the nonce from that answer, and the second proof carries it.
 */
export async function withNonce<T>(dpop: oauth.DPoPHandle | undefined, work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error) {
    if (dpop !== undefined && oauth.isDPoPNonceError(error)) {
      return work();
    }
    throw error;
  }
}
