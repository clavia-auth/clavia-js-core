// The two cookies (clavia's docs/design/sdks.md §2, *Cookies*): `__Host-` (Secure, Path=/, no Domain), HttpOnly,
// SameSite=Lax. Over http://localhost in development, the same without the prefix and Secure.

export interface CookieNames {
  readonly attempt: string;
  readonly session: string;
}

export function cookieNames(secure: boolean): CookieNames {
  return secure
    ? { attempt: "__Host-clavia_tx", session: "__Host-clavia_session" }
    : { attempt: "clavia_tx", session: "clavia_session" };
}

/** A `Set-Cookie` value; `maxAge` 0 deletes the cookie. */
export function setCookie(name: string, value: string, maxAge: number, secure: boolean): string {
  return [
    `${name}=${value}`,
    "Path=/",
    `Max-Age=${String(Math.max(0, Math.floor(maxAge)))}`,
    "HttpOnly",
    "SameSite=Lax",
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}

/** The value of cookie `name` in a request, or `null`. */
export function readCookie(request: Request, name: string): string | null {
  const header = request.headers.get("Cookie");
  if (header === null) {
    return null;
  }
  for (const part of header.split(";")) {
    const at = part.indexOf("=");
    if (at !== -1 && part.slice(0, at).trim() === name) {
      return part.slice(at + 1).trim();
    }
  }

  return null;
}

/** Whether two strings are equal, in a time that does not depend on where they differ. */
export function equalInConstantTime(a: string, b: string): boolean {
  const left = new TextEncoder().encode(a);
  const right = new TextEncoder().encode(b);
  let difference = left.length ^ right.length;
  for (let i = 0; i < left.length; i += 1) {
    difference |= (left[i] ?? 0) ^ (right[i % Math.max(1, right.length)] ?? 0);
  }

  return difference === 0;
}
