/**
 * `@clavia-auth/core/testing`: what an application or an adapter tests its own code against. Today, the contracts
 * every session store and attempt store must pass; the fakes adapters test with follow.
 *
 * @example
 * ```ts
 * import { SessionStoreContract } from "@clavia-auth/core/testing";
 *
 * for (const contract of SessionStoreContract) {
 *   it(contract.name, () => contract.run({ store: new MySessionStore(), elapse: (s) => sleep(s * 1000) }));
 * }
 * ```
 *
 * @module
 */

export { AttemptStoreContract, type ContractCase, SessionStoreContract, type StoreSubject } from "./contracts.js";
