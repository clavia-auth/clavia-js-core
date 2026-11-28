// What every entry point checks of the URLs it is given, and of where it runs (clavia's docs/design/sdks.md §7).

const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];

/** Whether `url` names this machine: plain http is allowed there, for development. */
export function isLoopback(url: URL): boolean {
  return LOOPBACK.includes(url.hostname);
}

/** https, or http to a loopback address in development; never credentials or a fragment in it. */
export function secureUrl(value: string | URL, name: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new TypeError(`${name} is not a URL.`);
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopback(url))) {
    throw new TypeError(`${name} must be https (plain http only to localhost): ${url.origin}.`);
  }
  if (url.username !== "" || url.password !== "" || url.hash !== "") {
    throw new TypeError(`${name} must carry no credentials and no fragment.`);
  }

  return url;
}

/** Refuses to run in a browser: what holds a secret runs on a server only. */
export function refuseInBrowser(what: string): void {
  if (typeof (globalThis as { document?: unknown }).document !== "undefined") {
    throw new TypeError(`${what} holds a client secret and runs on a server only, not in a browser.`);
  }
}
