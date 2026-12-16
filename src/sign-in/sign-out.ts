// Signing out (clavia's docs/design/sdks.md §5.3, §7 *A session is fixed by nobody*): `POST` only, from the
// application's own pages, then the session ended here, its refresh token given back, and the session ended at
// the issuer too (OpenID Connect RP-Initiated Logout 1.0).

import * as oauth from "oauth4webapi";

import { handleDigest, isHandle } from "../session/handle.js";
import { openSession, type SessionKeys } from "../session/sealing.js";
import { type CookieNames, readCookie, setCookie } from "./cookies.js";
import type { Settings } from "./options.js";
import type { Provider } from "./provider.js";
import { issuedBy } from "./session.js";

export interface SignOutContext {
  readonly config: Settings;
  readonly provider: Provider;
  readonly cookies: CookieNames;
  readonly sessionKeys: () => Promise<SessionKeys>;
}

/**
 * `POST {base}/sign-out`. A request whose `Origin` is not the application's is refused (`403`) and changes
 * nothing: a sign-out another site could fire would let it sign anyone out. Otherwise the session is ended first,
 * then its refresh token is revoked, best effort, and the browser goes to the issuer's end-session endpoint, or
 * to `signedOutPath` when there was no session or the issuer has no such endpoint. The session cookie is cleared
 * on every sign-out.
 *
 * A session made with another issuer (a handle carried to another host of an application signing in to several) is
 * no session here: it is left as it is, and none of its tokens is sent to this issuer.
 */
export async function signOut(request: Request, context: SignOutContext): Promise<Response> {
  const { config, provider, cookies } = context;
  // Browsers send `Origin` on every POST; a request without one, or with `null`, is not the application's form.
  if (request.headers.get("Origin") !== config.appUrl.origin) {
    return new Response("Forbidden.", {
      status: 403,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
    });
  }

  const clear = setCookie(cookies.session, "", 0, config.secureCookies);
  const handle = readCookie(request, cookies.session);
  if (!isHandle(handle)) {
    return redirect(config.signedOutUrl, clear);
  }
  const key = await handleDigest(handle);
  const keys = await context.sessionKeys();
  const open = async (sealed: string | null) => (sealed === null ? null : openSession(keys, key, sealed));
  // Another issuer's session is none here: left as it is, and nothing of it sent to this issuer.
  const found = await open(await config.sessions.read(key));
  if (found === null || !issuedBy(found, config.issuer)) {
    return redirect(config.signedOutUrl, clear);
  }
  // Ended first: whatever happens next, the session is gone here. Its tokens are taken from what was ended, which a
  // refresh in between may have rotated.
  const session = await open(await config.sessions.destroy(key));
  if (session === null) {
    return redirect(config.signedOutUrl, clear);
  }

  if (session.tokens.refreshToken !== null) {
    await provider.revoke(session.tokens.refreshToken);
  }
  const endSession = await provider.endSessionUrl(
    session.tokens.idToken,
    config.signedOutUrl.href,
    oauth.generateRandomState(),
  );

  return redirect(endSession ?? config.signedOutUrl, clear);
}

function redirect(location: URL, cookie: string): Response {
  return new Response(null, {
    status: 303,
    headers: { Location: location.href, "Set-Cookie": cookie, "Cache-Control": "no-store" },
  });
}
