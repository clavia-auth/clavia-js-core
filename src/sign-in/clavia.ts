import * as oauth from "oauth4webapi";

import { handleDigest, isHandle, newHandle } from "../session/handle.js";
import { openAttempt, openSession, sealAttempt, sealSession, SessionKeys } from "../session/sealing.js";
import type { JsonValue, Session, SignInAttempt } from "../session/values.js";
import { refuseInBrowser } from "../urls.js";
import { cookieNames, equalInConstantTime, readCookie, setCookie } from "./cookies.js";
import { backChannelLogout } from "./back-channel-logout.js";
import { newDpopKey } from "./dpop.js";
import { LogoutTokens } from "./logout-token.js";
import { type ClaviaOptions, settings } from "./options.js";
import { Provider } from "./provider.js";
import { SignInRefused } from "./refused.js";
import { isLocalPath } from "./return-to.js";
import { type CurrentSession, issuedBy, Sessions } from "./session.js";
import { signOut } from "./sign-out.js";
import { stepUpRequired } from "./step-up.js";

/** How long a sign-in may take between the redirect and the callback, in seconds. */
export const SIGN_IN_ATTEMPT_LIFETIME = 600;

/**
 * What a `login_hint` must look like to be passed on: one `@`, a dotted domain, no space. Deliberately loose —
 * it decides nothing, it only keeps a value with nowhere to go out of an authorization request.
 */
const ADDRESS = /^[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$/;

/** The routes under `routes.base`, and the one method each answers. */
const ROUTES: Readonly<Record<string, "GET" | "POST">> = {
  "sign-in": "GET",
  callback: "GET",
  "sign-out": "POST",
  "backchannel-logout": "POST",
};

/** Clavia for an application signing people in, as a backend for frontend. */
export interface Clavia {
  /**
   * Serves the routes under `routes.base` (`/auth` by default), Fetch API `Request` to `Response`:
   *
   * - `GET {base}/sign-in?return_to=/path` sends the browser to the issuer. A `return_to` that is not a local
   *   path is refused (`400`); without one, the person lands on `/`.
   * - `GET {base}/callback` completes the sign-in and sends the browser to its `return_to`, or answers the
   *   `signInFailed` page.
   * - `POST {base}/sign-out`, from a form of the application's own pages, ends the session, gives its refresh
   *   token back and sends the browser to the issuer to end its session there, then to `signedOutPath`. A request
   *   whose `Origin` is not `appUrl`'s is refused (`403`), and changes nothing; browsers send `Origin` on every
   *   `POST`. There is no `GET` sign-out: an image tag on any site could fire one.
   * - `POST {base}/backchannel-logout`, from the issuer (OpenID Connect Back-Channel Logout 1.0): the logout token
   *   checked as its §2.6 says, each accepted once, then every session of its `sid` (or of its `sub`) ended;
   *   `400` for a token refused. Each token is remembered in the `replayCache` it is given. Register
   *   `{appUrl}{base}/backchannel-logout` as the client's back-channel logout URI.
   * - `GET {base}/sign-in?acr_values=…&max_age=…` asks for a step-up (RFC 9470): `acr_values` is kept only when
   *   every value is one the issuer advertises (`acr_values_supported`), and the new session replaces the one the
   *   browser had. `StepUpRequired.signInPath()` builds the address.
   * - `GET {base}/sign-in?login_hint=…` says which address the person will use, so the issuer's page opens with
   *   it filled in (OpenID Connect Core §3.1.2.1). A hint and nothing else: an address of at most 254 characters
   *   is passed on, anything else is dropped, and neither refuses the sign-in.
   *
   * Any other request answers `404` (`405` for another method on a route), so an application can mount
   * `handle` on `{base}/*` alone and leave everything else to its own routes.
   */
  handle(request: Request): Promise<Response>;

  /**
   * The person signed in on `request`, from its session cookie, or `null`: no cookie, a session ended, past its
   * absolute lifetime, or unused for longer than its idle lifetime. Never a token.
   *
   * @example
   * ```ts
   * const session = await clavia.session(request);
   * if (session === null) {
   *   return Response.redirect(new URL("/auth/sign-in?return_to=/reports", request.url), 303);
   * }
   * return new Response(`Hello, ${session.person.name ?? session.person.sub}`);
   * ```
   */
  session(request: Request): Promise<CurrentSession | null>;

  /**
   * The session's access token, to call the API it is for, refreshed first when it expires within a minute.
   * Server-side only: never send it to the browser.
   *
   * A refresh happens under the session's lock, across processes, after reading the session again, so
   * requests in parallel make one refresh and take its tokens: Clavia spends a refresh token on every use.
   * `null` when there is no session, or when the issuer refuses the refresh token (the session then ends, and
   * the person signs in again). Throws a `SignInRefused` (`provider_error`, `unreachable`) when the refresh
   * fails otherwise; the session is kept, since its refresh token was not spent.
   *
   * @example
   * ```ts
   * const token = await clavia.accessToken(request);
   * if (token === null) {
   *   return Response.redirect(new URL("/auth/sign-in", request.url), 303);
   * }
   * const reports = await fetch("https://reports.example.com/api", { headers: { Authorization: `Bearer ${token}` } });
   * ```
   */
  accessToken(request: Request): Promise<string | null>;

  /**
   * The session's ID token, compact, as the issuer returned it at sign-in or at the last refresh that brought one,
   * or `null` when there is no session. It reads the session as {@link Clavia.session} does and refreshes nothing:
   * an ID token past its `exp` is still returned, since it still records the sign-in. Server-side only: never send
   * it to the browser.
   *
   * An ID token proves the sign-in to this client (its `aud` is the client) and is not a credential for an API:
   * call an API with {@link Clavia.accessToken} or {@link Clavia.fetch}. It is for showing a person their own sign-in,
   * or for an `id_token_hint` (OpenID Connect Core §3.1.2.1).
   *
   * A refresh that returns an ID token is held to OpenID Connect Core §12.2 against the one it replaces (the same
   * `iss`, `sub`, `aud`, `azp`, and `auth_time`), and checked as at sign-in; one that fails ends the session
   * (`onRefreshRefused`). A refresh that returns none keeps the one the session has.
   *
   * @example
   * ```ts
   * const idToken = await clavia.idToken(request);
   * if (idToken === null) {
   *   return Response.redirect(new URL("/auth/sign-in", request.url), 303);
   * }
   * // jose's decodeJwt: who signed in, and when, read from a token the core has already checked
   * const { sub, auth_time } = decodeJwt(idToken);
   * ```
   */
  idToken(request: Request): Promise<string | null>;

  /**
   * Calls an API with the session's access token, refreshed first as {@link Clavia.accessToken} does: `request` is
   * the application's incoming request (its session cookie), `input` and `init` the API call, as `fetch` takes them.
   *
   * The token goes as `Bearer`, or, with `dpop: true`, as `DPoP` with a fresh proof made with the session's key
   * and naming the token (RFC 9449 §7), retried once when the API asks for a nonce. A token bound to a key is never
   * sent as `Bearer`. No redirect is followed, so the token never travels to another address.
   *
   * Resolves with the API's answer, a refusal included, or `null` when there is no session (send the person to sign
   * in). Throws a `StepUpRequired` when the API asks for a stronger sign-in (RFC 9470 §3), and a `SignInRefused`
   * when the refresh fails, as `accessToken()` does.
   *
   * @example
   * ```ts
   * try {
   *   const answer = await clavia.fetch(request, "https://reports.example.com/api/reports");
   *   if (answer === null) {
   *     return Response.redirect(new URL("/auth/sign-in?return_to=/reports", request.url), 303);
   *   }
   *   return new Response(await answer.text(), { status: answer.status });
   * } catch (error) {
   *   if (isStepUpRequired(error)) {
   *     return Response.redirect(new URL(error.signInPath("/reports"), request.url), 303);
   *   }
   *   throw error;
   * }
   * ```
   */
  fetch(request: Request, input: string | URL | Request, init?: RequestInit): Promise<Response | null>;

  /**
   * Whether `request` carries a session cookie shaped like a handle: a shortcut that reads no store and opens
   * nothing, for a proxy or a middleware that sends a browser without one to sign in before rendering anything.
   * `true` does not mean the session exists: {@link Clavia.session} is what says so, and what every page that
   * needs a person must ask.
   *
   * @example
   * ```ts
   * // a proxy in front of every page but the public ones
   * if (!clavia.hasSessionCookie(request)) {
   *   const signIn = new URL("/auth/sign-in", request.url);
   *   signIn.searchParams.set("return_to", new URL(request.url).pathname);
   *   return Response.redirect(signIn, 303);
   * }
   * ```
   */
  hasSessionCookie(request: Request): boolean;
}

/**
 * Clavia for an application that signs people in with an OpenID Connect issuer, as a backend for frontend
 * (clavia's `docs/design/sdks.md` §5.1): the code flow with PKCE, pushed authorization requests whenever the
 * issuer offers them, the ID token checked, the person read from userinfo, and a session kept on the server
 * behind a 256-bit handle in one cookie. The tokens never reach the browser.
 *
 * Every option is checked here: a mistake throws now, not at the first sign-in. Server-side only: it refuses to
 * be made in a browser.
 *
 * @example
 * ```ts
 * import { createClavia, memoryAttemptStore, memoryReplayCache, memorySessionStore } from "@clavia-auth/core";
 *
 * const production = process.env.NODE_ENV === "production";
 * const clavia = createClavia({
 *   issuer: "https://auth.example.com",
 *   clientId: process.env.CLAVIA_CLIENT_ID!,
 *   clientSecret: process.env.CLAVIA_CLIENT_SECRET!,
 *   appUrl: "https://reports.example.com",
 *   sessionKey: process.env.CLAVIA_SESSION_KEY!,
 *   sessions: memorySessionStore({ production }),
 *   attempts: memoryAttemptStore({ production }),
 *   replayCache: memoryReplayCache({ production }),
 * });
 *
 * // any server speaking the Fetch API: Bun, Deno, Hono, a Next.js route handler
 * export default { fetch: (request: Request) => clavia.handle(request) };
 * ```
 */
export function createClavia(options: ClaviaOptions): Clavia {
  refuseInBrowser("createClavia");

  return makeClavia(options, false);
}

/** {@link createClavia}, its session index keyed by the issuer too when `perIssuer` (`createClaviaPerIssuer`). */
export function makeClavia(options: ClaviaOptions, perIssuer: boolean): Clavia {
  const config = settings(options, perIssuer);
  const provider = new Provider(config);
  const cookies = cookieNames(config.secureCookies);
  let keys: Promise<SessionKeys> | null = null;
  const sessionKeys = () => (keys ??= SessionKeys.from(config.sessionKeys));
  const sessions = new Sessions(config, provider, sessionKeys, cookies.session);
  const logoutTokens = new LogoutTokens(config, provider, config.replayCache);

  const failed = async (error: SignInRefused, request: Request, headers: Headers): Promise<Response> => {
    const page =
      (await config.signInFailed?.(error, request)) ??
      new Response("Sign-in failed.", {
        status: error.status,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    const response = new Response(page.body, page);
    for (const [name, value] of headers) {
      response.headers.append(name, value);
    }
    response.headers.set("Cache-Control", "no-store");

    return response;
  };

  const signIn = async (request: Request, url: URL): Promise<Response> => {
    const returnTo = url.searchParams.get("return_to") ?? "/";
    if (!isLocalPath(returnTo)) {
      return new Response("return_to is not a local path.", {
        status: 400,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    const maxAge = url.searchParams.get("max_age");
    if (maxAge !== null && !/^\d{1,9}$/.test(maxAge)) {
      return new Response("max_age is a number of seconds.", {
        status: 400,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    let location: URL;
    let attempt: SignInAttempt;
    try {
      attempt = {
        state: oauth.generateRandomState(),
        nonce: oauth.generateRandomNonce(),
        codeVerifier: oauth.generateRandomCodeVerifier(),
        returnTo,
        acrValues: await advertised(url.searchParams.get("acr_values")),
        maxAge: maxAge === null ? null : Number(maxAge),
        loginHint: usableHint(url.searchParams.get("login_hint")),
        // With DPoP, the session's key is made now: the pushed request and the code are bound to it.
        dpopKey: config.dpop ? await newDpopKey() : null,
      };
      location = await provider.authorizationUrl(attempt);
      await config.attempts.put(
        await sealAttempt(await sessionKeys(), attempt),
        attempt.state,
        SIGN_IN_ATTEMPT_LIFETIME,
      );
    } catch (error) {
      if (error instanceof SignInRefused) {
        return failed(error, request, new Headers());
      }
      throw error;
    }

    return redirect(location, [
      setCookie(cookies.attempt, attempt.state, SIGN_IN_ATTEMPT_LIFETIME, config.secureCookies),
    ]);
  };

  const callback = async (request: Request, url: URL): Promise<Response> => {
    // The attempt cookie goes, whatever happens.
    const clear = new Headers({ "Set-Cookie": setCookie(cookies.attempt, "", 0, config.secureCookies) });
    try {
      const attempt = await claim(request, url);
      const redeemed = await provider.redeem(url, attempt);
      const decision = await config.onSignedIn?.(redeemed.person, redeemed.claims);
      if (decision === false) {
        throw new SignInRefused("access_denied");
      }
      const data: JsonValue = decision === undefined ? null : decision.data;

      const now = config.clock.now();
      const session: Session = {
        person: redeemed.person,
        sid: typeof redeemed.claims.sid === "string" ? redeemed.claims.sid : null,
        tokens: {
          accessToken: redeemed.accessToken,
          accessTokenExpiresAt: now + (redeemed.expiresIn ?? 0) * 1000,
          refreshToken: redeemed.refreshToken,
          idToken: redeemed.idToken,
          scopes: (redeemed.scope ?? config.scopes.join(" ")).split(" ").filter((scope) => scope !== ""),
          // Sealed with the session: every process that opens it makes its proofs with the same key.
          dpopKey: attempt.dpopKey,
        },
        createdAt: now,
        expiresAt: now + config.absoluteLifetime * 1000,
        lastSeenAt: now,
        data,
      };
      // A new handle at every sign-in, never one the browser brought (§7, *A session is fixed by nobody*).
      const handle = newHandle();
      const key = await handleDigest(handle);
      await config.sessions.create(key, await sealSession(await sessionKeys(), key, session), config.idleLifetime, {
        sid: session.sid === null ? null : config.indexed(session.sid),
        sub: config.indexed(session.person.sub),
      });
      // A step-up, or a second sign-in: the new session replaces the one this browser had (§5.5), when it was made
      // with this issuer; another issuer's is no session here, and is left as it is.
      const previous = readCookie(request, cookies.session);
      if (isHandle(previous)) {
        const previousKey = await handleDigest(previous);
        const sealed = await config.sessions.read(previousKey);
        const replaced = sealed === null ? null : await openSession(await sessionKeys(), previousKey, sealed);
        if (replaced !== null && issuedBy(replaced, config.issuer)) {
          await config.sessions.destroy(previousKey);
        }
      }

      return redirect(new URL(attempt.returnTo, config.appUrl), [
        clear.get("Set-Cookie") ?? "",
        setCookie(cookies.session, handle, config.absoluteLifetime, config.secureCookies),
      ]);
    } catch (error) {
      if (error instanceof SignInRefused) {
        return failed(error, request, clear);
      }
      throw error;
    }
  };

  /**
   * The `login_hint` asked for, kept only when this SDK could fill a field with it (design §5.1, step 1): an
   * address, at most 254 characters — what SMTP carries (RFC 5321 §4.5.3.1.3). Anything else is dropped rather
   * than refused: a hint never decides whether somebody signs in.
   */
  const usableHint = (asked: string | null): string | null => {
    const hint = (asked ?? "").trim();

    return hint !== "" && hint.length <= 254 && ADDRESS.test(hint) ? hint : null;
  };

  /** `acr_values` asked for, kept only when the issuer advertises every value (design §5.1, step 1). */
  const advertised = async (asked: string | null): Promise<string | null> => {
    const values = (asked ?? "").split(" ").filter((value) => value !== "");
    if (values.length === 0) {
      return null;
    }
    const supported = (await provider.server()).acr_values_supported;

    return Array.isArray(supported) && values.every((value) => supported.includes(value)) ? values.join(" ") : null;
  };

  /** The attempt this callback belongs to, taken once: the state must be the browser's own (RFC 9700 §4.7). */
  const claim = async (request: Request, url: URL): Promise<SignInAttempt> => {
    const state = url.searchParams.get("state");
    const expected = readCookie(request, cookies.attempt);
    if (state === null || expected === null || state === "" || !equalInConstantTime(state, expected)) {
      throw new SignInRefused("unknown_attempt");
    }
    const sealed = await config.attempts.take(state);
    const attempt = sealed === null ? null : await openAttempt(await sessionKeys(), state, sealed);
    if (attempt === null) {
      throw new SignInRefused("unknown_attempt");
    }

    return attempt;
  };

  return {
    async handle(request) {
      const url = new URL(request.url);
      const route = url.pathname.startsWith(`${config.base}/`) ? url.pathname.slice(config.base.length + 1) : null;
      // Own keys only: `/auth/constructor` is no route.
      const method = route !== null && Object.hasOwn(ROUTES, route) ? ROUTES[route] : undefined;
      if (route === null || method === undefined) {
        return new Response("Not found.", { status: 404 });
      }
      if (request.method !== method) {
        return new Response("Method not allowed.", { status: 405, headers: { Allow: method } });
      }
      if (route === "sign-out") {
        return signOut(request, { config, provider, cookies, sessionKeys });
      }
      if (route === "backchannel-logout") {
        return backChannelLogout(request, config, logoutTokens);
      }

      return route === "sign-in" ? signIn(request, url) : callback(request, url);
    },
    session: (request) => sessions.session(request),
    accessToken: (request) => sessions.accessToken(request),
    idToken: (request) => sessions.idToken(request),
    async fetch(request, input, init) {
      const credentials = await sessions.credentials(request);
      if (credentials === null) {
        return null;
      }
      const answer = await provider.callApi(credentials.accessToken, credentials.dpopKey, new Request(input, init));
      const stepUp = stepUpRequired(answer);
      if (stepUp !== null) {
        throw stepUp;
      }

      return answer;
    },
    hasSessionCookie: (request) => isHandle(readCookie(request, cookies.session)),
  };
}

function redirect(location: URL, cookies: readonly string[]): Response {
  const headers = new Headers({ Location: location.href, "Cache-Control": "no-store" });
  for (const cookie of cookies) {
    if (cookie !== "") {
      headers.append("Set-Cookie", cookie);
    }
  }

  return new Response(null, { status: 303, headers });
}
