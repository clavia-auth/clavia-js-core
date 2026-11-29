/**
 * `@clavia-auth/core/testing`: what an application or an adapter tests its own code against: the contracts every
 * session store and attempt store must pass, and a fake OpenID Connect provider that issues real signed tokens
 * and can be told to answer wrongly.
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
export {
  type FakeProvider,
  fakeProvider,
  type FakeProviderOptions,
  type FakeProviderRequest,
  type IdTokenTampering,
  type LogoutTokenTampering,
} from "./fake-provider.js";
