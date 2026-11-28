/**
 * Whether `value` is a local path, where a browser may go once signed in: `/` followed by anything but `/` or
 * `\`, and no control character (clavia's `docs/design/sdks.md` §2, *Return path*). A value that is not is
 * refused, never repaired: an open redirect after sign-in is the classic phishing aid.
 */
export function isLocalPath(value: string): boolean {
  return (
    value.startsWith("/") &&
    !value.startsWith("//") &&
    !value.startsWith("/\\") &&
    // eslint-disable-next-line no-control-regex -- control characters are what is refused
    !/[\u0000-\u001f\u007f]/.test(value) &&
    !value.includes("\\")
  );
}
