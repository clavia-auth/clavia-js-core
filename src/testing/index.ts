/**
 * `@clavia-auth/core/testing`: what an application or an adapter tests its own code against: the contracts every
 * session store and attempt store must pass, a fake OpenID Connect provider that issues real signed tokens (access
 * tokens for an API included) and can be told to answer wrongly, DPoP proofs (`dpopProver`), and a way to make a
 * session's access token due (`expireAccessToken`).
 *
 * @example
 * ```ts
 * import { fakeProvider, SessionStoreContract } from "@clavia-auth/core/testing";
 *
 * for (const contract of SessionStoreContract) {
 *   it(contract.name, () => contract.run({ store: new MySessionStore(), elapse: (s) => sleep(s * 1000) }));
 * }
 *
 * const provider = await fakeProvider();
 * ```
 *
 * @module
 */

export {
  AttemptStoreContract,
  type ContractCase,
  ReplayCacheContract,
  SessionStoreContract,
  type StoreSubject,
} from "./contracts.js";
export { type DpopProofOptions, type DpopProver, type DpopProverAlgorithm, dpopProver } from "./dpop.js";
export { expireAccessToken, type ExpireAccessTokenOptions } from "./expire-access-token.js";
export {
  type ApiTokenOptions,
  type FakeProvider,
  fakeProvider,
  type FakeProviderOptions,
  type FakeProviderRequest,
  type IdTokenTampering,
  type LogoutTokenTampering,
} from "./fake-provider.js";
