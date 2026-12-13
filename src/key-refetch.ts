// How often an issuer's keys may be fetched again because a token names a `kid` they lack (OpenID Connect Core 1.0
// §10.1.1: a relying party that sees an unknown `kid` fetches the key set again). Shared by every place this SDK
// selects a key by `kid`: ID tokens (`sign-in/provider.ts`), logout tokens (`sign-in/logout-token.ts`) and an API's
// access tokens (`api/issuer.ts`).
//
// Five seconds, not a minute (#87). A key can sign before anyone has it: Clavia's rotate and revoke puts a fresh key
// in place at once, and an application that fetched the keys less than a minute earlier refused every token it
// signed, the next sign-ins of the very operator who revoked included. Five seconds keeps the guard's purpose, a
// stream of tokens naming made-up `kid`s costs at most one fetch every five seconds rather than one per token, and
// lets a sign-in a few seconds after a rotation through.

/** The least time between two fetches of an issuer's keys caused by an unknown `kid`, in milliseconds. */
export const UNKNOWN_KID_REFETCH_MS = 5_000;
