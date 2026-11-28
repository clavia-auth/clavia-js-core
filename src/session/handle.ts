import { fromBase64Url, toBase64Url, utf8 } from "../encoding.js";
import type { HandleDigest } from "./ports.js";

/** A handle is 256 random bits, base64url: 43 characters. */
const HANDLE = /^[A-Za-z0-9_-]{43}$/;

/** A new handle for a browser to hold: 256 random bits, never one the browser brought. */
export function newHandle(): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

/** Whether `value` is shaped as a handle: what a cookie brings is checked before anything is looked up. */
export function isHandle(value: string | null | undefined): value is string {
  return typeof value === "string" && HANDLE.test(value) && fromBase64Url(value)?.length === 32;
}

/** What a handle is kept under: its SHA-256, so the store never holds what opens a session. */
export async function handleDigest(handle: string): Promise<HandleDigest> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(handle))));
}
