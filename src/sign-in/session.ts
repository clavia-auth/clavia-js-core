// Using a session (clavia's docs/design/sdks.md §5.2): reading it, ending it when its time is up, and refreshing
// its access token under the session's lock (§2 *Refresh*, §7 *A refresh token is presented at most once*).

import { decodeJwt } from "jose";

import type { HandleDigest } from "../session/ports.js";
import { handleDigest, isHandle } from "../session/handle.js";
import { openSession, sealSession, type SessionKeys } from "../session/sealing.js";
import type { JsonValue, Person, Session } from "../session/values.js";
import { readCookie } from "./cookies.js";
import type { Settings } from "./options.js";
import type { Provider } from "./provider.js";
import { SignInRefused } from "./refused.js";

/** An access token this close to expiring is refreshed before it is handed out, in milliseconds. */
export const REFRESH_AHEAD_MS = 60_000;

/** `lastSeenAt` is written back at most this often, in milliseconds. */
export const TOUCH_INTERVAL_MS = 60_000;

/** What `session()` tells about the person signed in: never a token. */
export interface CurrentSession {
  readonly person: Person;
  /** The scopes the session's access token carries. */
  readonly scopes: readonly string[];
  /** The application's own data, as `onSignedIn` gave it. */
  readonly data: JsonValue;
}

/** What an API call needs of a session: its access token, and the DPoP key the token is bound to, if any. */
export interface Credentials {
  readonly accessToken: string;
  readonly dpopKey: JsonWebKey | null;
}

function credentialsOf(session: Session): Credentials {
  return { accessToken: session.tokens.accessToken, dpopKey: session.tokens.dpopKey };
}

interface Found {
  readonly key: HandleDigest;
  readonly session: Session;
}

/**
 * Whether `session` was made with `issuer`: its ID token's `iss`, compared as discovery's `issuer` is (as URLs).
 * Whatever reads, ends or uses a session asks first, so a handle carried to another issuer's host (one application
 * signing in to several, on shared stores) is none there: never read, ended, nor its tokens sent to that issuer.
 */
export function issuedBy(session: Session, issuer: URL): boolean {
  try {
    const { iss } = decodeJwt(session.tokens.idToken);

    return typeof iss === "string" && URL.canParse(iss) && new URL(iss).href === issuer.href;
  } catch {
    return false;
  }
}

/** The sessions of one `createClavia`. */
export class Sessions {
  readonly #config: Settings;
  readonly #provider: Provider;
  readonly #keys: () => Promise<SessionKeys>;
  readonly #cookie: string;

  constructor(config: Settings, provider: Provider, keys: () => Promise<SessionKeys>, cookie: string) {
    this.#config = config;
    this.#provider = provider;
    this.#keys = keys;
    this.#cookie = cookie;
  }

  async session(request: Request): Promise<CurrentSession | null> {
    const found = await this.#find(request);
    if (found === null) {
      return null;
    }
    const { person, tokens, data } = found.session;

    return { person, scopes: tokens.scopes, data };
  }

  /** The session's ID token, as the sign-in or the last refresh returned it, expired or not; nothing is refreshed. */
  async idToken(request: Request): Promise<string | null> {
    return (await this.#find(request))?.session.tokens.idToken ?? null;
  }

  async accessToken(request: Request): Promise<string | null> {
    return (await this.credentials(request))?.accessToken ?? null;
  }

  /** The session's access token, refreshed first when due, with the DPoP key it is bound to (or `null`). */
  async credentials(request: Request): Promise<Credentials | null> {
    const found = await this.#find(request);
    if (found === null) {
      return null;
    }
    if (!this.#due(found.session)) {
      return credentialsOf(found.session);
    }

    // Under the session's lock, across processes: read again, and refresh only if it is still due, so the
    // requests that waited take the new tokens instead of spending the old refresh token.
    return this.#config.sessions.exclusively(found.key, async () => {
      const current = await this.#open(found.key);
      if (current === null) {
        return null;
      }
      if (!this.#due(current)) {
        return credentialsOf(current);
      }
      if (current.tokens.refreshToken === null) {
        await this.#config.sessions.destroy(found.key);

        return null;
      }
      // Throws on anything but a refused refresh token: the token was not spent, so the session stays.
      const refreshed = await this.#provider.refresh(current);
      if (refreshed === null || refreshed instanceof SignInRefused) {
        // Refused, or an ID token that did not check out (§5.2): the refresh token was spent either way.
        await this.#config.sessions.destroy(found.key);
        if (refreshed !== null) {
          await this.#report(refreshed);
        }

        return null;
      }
      const now = this.#config.clock.now();
      const session: Session = {
        ...current,
        tokens: {
          accessToken: refreshed.accessToken,
          accessTokenExpiresAt: now + (refreshed.expiresIn ?? 0) * 1000,
          // A server that does not rotate keeps the one it has (RFC 6749 §6).
          refreshToken: refreshed.refreshToken ?? current.tokens.refreshToken,
          idToken: refreshed.idToken ?? current.tokens.idToken,
          scopes:
            refreshed.scope === null
              ? current.tokens.scopes
              : refreshed.scope.split(" ").filter((scope) => scope !== ""),
          dpopKey: current.tokens.dpopKey,
        },
        lastSeenAt: now,
      };
      await this.#save(found.key, session);

      return credentialsOf(session);
    });
  }

  /**
   * The session the request's cookie names, if it is still on: a cookie that is not a handle is no session
   * (and the store is not asked), a record that does not open is none, and one past its end or idle too long is
   * ended. `lastSeenAt` is written back at most once a minute.
   */
  async #find(request: Request): Promise<Found | null> {
    const handle = readCookie(request, this.#cookie);
    if (!isHandle(handle)) {
      return null;
    }
    const key = await handleDigest(handle);
    const session = await this.#open(key);
    if (session === null) {
      return null;
    }
    if (this.#config.clock.now() - session.lastSeenAt < TOUCH_INTERVAL_MS) {
      return { key, session };
    }

    // Written under the lock, from a record read again: a write from a stale read could put back a refresh
    // token another request has just spent.
    const touched = await this.#config.sessions.exclusively(key, async () => {
      const current = await this.#open(key);
      if (current === null) {
        return null;
      }
      const now = this.#config.clock.now();
      if (now - current.lastSeenAt < TOUCH_INTERVAL_MS) {
        return current;
      }
      const seen: Session = { ...current, lastSeenAt: now };
      await this.#save(key, seen);

      return seen;
    });

    return touched === null ? null : { key, session: touched };
  }

  /**
   * The session under `key`, opened, or `null`: one past its end or idle too long is ended here. A session made
   * with another issuer is none here, and is left as it is: one application signing in to several issuers with the
   * same stores ({@link createClaviaPerIssuer}) serves each session on its own issuer's host alone, so a handle
   * carried to another host means nothing there.
   */
  async #open(key: HandleDigest): Promise<Session | null> {
    const sealed = await this.#config.sessions.read(key);
    const session = sealed === null ? null : await openSession(await this.#keys(), key, sealed);
    if (session === null || !issuedBy(session, this.#config.issuer)) {
      return null;
    }
    const now = this.#config.clock.now();
    if (now >= session.expiresAt || now - session.lastSeenAt >= this.#config.idleLifetime * 1000) {
      await this.#config.sessions.destroy(key);

      return null;
    }

    return session;
  }

  /** Tells the application, which logs it; what its hook throws is not the caller's problem. */
  async #report(error: SignInRefused): Promise<void> {
    try {
      await this.#config.onRefreshRefused?.(error);
    } catch {
      // The session has ended whatever the hook does.
    }
  }

  /** Kept for its idle lifetime, never past its absolute end. */
  async #save(key: HandleDigest, session: Session): Promise<void> {
    const remaining = Math.ceil((session.expiresAt - this.#config.clock.now()) / 1000);
    const ttl = Math.max(1, Math.min(this.#config.idleLifetime, remaining));
    await this.#config.sessions.save(key, await sealSession(await this.#keys(), key, session), ttl);
  }

  #due(session: Session): boolean {
    return this.#config.clock.now() >= session.tokens.accessTokenExpiresAt - REFRESH_AHEAD_MS;
  }
}
