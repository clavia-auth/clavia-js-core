import { type Clock, systemClock } from "../clock.js";
import { handleDigest, isHandle } from "../session/handle.js";
import type { SessionStore } from "../session/ports.js";
import { openSession, SessionKeys, sealSession } from "../session/sealing.js";

/** What {@link expireAccessToken} needs to reach one session. */
export interface ExpireAccessTokenOptions {
  /** The store the application keeps its sessions in: the same one, or one on the same Redis. */
  readonly sessions: SessionStore;
  /** The application's `sessionKey`, as `createClavia` takes it: one key, or a list whose first one seals. */
  readonly sessionKey: string | readonly string[];
  /** The handle: the value of the browser's session cookie. */
  readonly handle: string;
  /** The time, as the application sees it; the system clock by default. */
  readonly clock?: Clock;
}

/**
 * **For tests only.** Makes a session's access token due now, as if its lifetime had passed, so the next
 * `accessToken()` refreshes it against the issuer, which a test cannot ask to issue shorter-lived tokens.
 *
 * It opens the session kept under the handle with the session key, moves the access token's expiry a second into
 * the past, and saves the record back for the rest of its absolute lifetime. Nothing else in the session changes,
 * and the issuer's token is untouched. A handle with no session, or a record the key does not open, is refused.
 *
 * It holds the application's session key: never use it outside tests. A second process with its clock set ahead
 * does not replace it with DPoP, since a proof carries the process's clock and an issuer accepts proofs dated a
 * few seconds ahead at most.
 *
 * @example
 * ```ts
 * import { expireAccessToken } from "@clavia-auth/core/testing";
 * import { redisSessionStore } from "@clavia-auth/core/redis";
 *
 * await expireAccessToken({ sessions: redisSessionStore(redis), sessionKey, handle: sessionCookieValue });
 * // the next clavia.accessToken(request) refreshes the token
 * ```
 */
export async function expireAccessToken(options: ExpireAccessTokenOptions): Promise<void> {
  const { sessions, handle } = options;
  const clock = options.clock ?? systemClock;
  if (!isHandle(handle)) {
    throw new Error("expireAccessToken: the handle is not a session cookie's value.");
  }
  const keys = await SessionKeys.from(options.sessionKey);
  const key = await handleDigest(handle);
  const sealed = await sessions.read(key);
  if (sealed === null) {
    throw new Error("expireAccessToken: no session is kept under this handle.");
  }
  const session = await openSession(keys, key, sealed);
  if (session === null) {
    throw new Error("expireAccessToken: the session does not open with this session key.");
  }
  const now = clock.now();
  const remaining = Math.ceil((session.expiresAt - now) / 1000);
  if (remaining <= 0) {
    throw new Error("expireAccessToken: the session has ended.");
  }
  const expired = { ...session, tokens: { ...session.tokens, accessTokenExpiresAt: now - 1000 } };
  await sessions.save(key, await sealSession(keys, key, expired), remaining);
}
