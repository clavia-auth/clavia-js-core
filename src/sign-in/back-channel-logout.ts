// Back-channel logout (OpenID Connect Back-Channel Logout 1.0, clavia's docs/design/sdks.md §5.4): the issuer posts
// a logout token whenever a session ends there (an operator, a deactivation, a SCIM deprovisioning), and every
// session of the application it names ends too.

import type { Settings } from "./options.js";
import type { LogoutTokens } from "./logout-token.js";

const NO_STORE = { "Cache-Control": "no-store" };

/**
 * `POST {base}/backchannel-logout`: `application/x-www-form-urlencoded`, with exactly one `logout_token`. A token
 * refused, or a request built wrong, answers `400` `invalid_request` and ends nothing; otherwise every session of
 * its `sid` ends (or of its `sub` when it has none), and the answer is `200`, never cached (§2.8). Nothing is
 * logged, the token least of all.
 */
export async function backChannelLogout(request: Request, config: Settings, tokens: LogoutTokens): Promise<Response> {
  const type = request.headers.get("Content-Type")?.split(";")[0]?.trim().toLowerCase();
  if (type !== "application/x-www-form-urlencoded") {
    return invalid();
  }
  const form = new URLSearchParams(await request.text());
  const values = form.getAll("logout_token");
  const token = values[0];
  if (values.length !== 1 || token === undefined || token === "") {
    return invalid();
  }

  const target = await tokens.verify(token);
  if (target === null) {
    return invalid();
  }
  if (target.sid !== null) {
    await config.sessions.destroyBySid(config.indexed(target.sid));
  } else if (target.sub !== null) {
    await config.sessions.destroyBySubject(config.indexed(target.sub));
  }

  return new Response(null, { status: 200, headers: NO_STORE });
}

function invalid(): Response {
  return new Response(JSON.stringify({ error: "invalid_request" }), {
    status: 400,
    headers: { "Content-Type": "application/json", ...NO_STORE },
  });
}
