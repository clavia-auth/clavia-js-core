import type { AttemptStore, ReplayCache, SessionStore } from "../session/ports.js";

/**
 * A store under test, with a way to let time pass: an in-memory store moves its clock, a real one (Redis) waits.
 * Each case gets a store of its own.
 */
export interface StoreSubject<Store> {
  readonly store: Store;
  /** Lets `seconds` pass, as the store sees time. */
  readonly elapse: (seconds: number) => Promise<void>;
}

/** One case of a contract: a name, and a check that rejects when the store breaks it. */
export interface ContractCase<Store> {
  readonly name: string;
  run(subject: StoreSubject<Store>): Promise<void>;
}

/**
 * What every {@link SessionStore} must do, as cases any test runner can run: an application's own store (a
 * database, Memcached) passes the same as the SDK's. The TTL cases let 2 seconds pass at most.
 *
 * @example
 * ```ts
 * import { SessionStoreContract } from "@clavia-auth/core/testing";
 * import { describe, it } from "vitest";
 *
 * describe("my session store", () => {
 *   for (const contract of SessionStoreContract) {
 *     it(contract.name, () => contract.run({ store: new MySessionStore(), elapse: (s) => sleep(s * 1000) }));
 *   }
 * });
 * ```
 */
export const SessionStoreContract: readonly ContractCase<SessionStore>[] = [
  {
    name: "reads what it was given, and nothing for a key it never had",
    async run({ store }) {
      const key = unique("key");
      await store.create(key, "record-1", 60, { sid: null, sub: unique("sub") });

      equal(await store.read(key), "record-1", "read() of a created session");
      equal(await store.read(unique("key")), null, "read() of an unknown key");
    },
  },
  {
    name: "replaces a session on save",
    async run({ store }) {
      const key = unique("key");
      await store.create(key, "record-1", 60, { sid: null, sub: unique("sub") });
      await store.save(key, "record-2", 60);

      equal(await store.read(key), "record-2", "read() after save()");
    },
  },
  {
    name: "brings no ended session back on save",
    async run({ store }) {
      const key = unique("key");
      await store.create(key, "record-1", 60, { sid: null, sub: unique("sub") });
      await store.destroy(key);
      await store.save(key, "record-2", 60);

      equal(await store.read(key), null, "read() after save() of an ended session");
    },
  },
  {
    name: "ends a session, returning it once",
    async run({ store }) {
      const key = unique("key");
      await store.create(key, "record-1", 60, { sid: null, sub: unique("sub") });

      equal(await store.destroy(key), "record-1", "the first destroy()");
      equal(await store.read(key), null, "read() after destroy()");
      equal(await store.destroy(key), null, "a second destroy()");
    },
  },
  {
    name: "ends every session of a sid, and only those",
    async run({ store }) {
      const sid = unique("sid");
      const sub = unique("sub");
      const [first, second, other, none] = [unique("key"), unique("key"), unique("key"), unique("key")];
      await store.create(first, "a", 60, { sid, sub });
      await store.create(second, "b", 60, { sid, sub: unique("sub") });
      await store.create(other, "c", 60, { sid: unique("sid"), sub });
      await store.create(none, "d", 60, { sid: null, sub });

      equal(await store.destroyBySid(sid), 2, "destroyBySid() counts what it ended");
      equal(await store.read(first), null, "a session of the sid");
      equal(await store.read(second), null, "another session of the sid");
      equal(await store.read(other), "c", "a session of another sid");
      equal(await store.read(none), "d", "a session with no sid");
      equal(await store.destroyBySid(sid), 0, "destroyBySid() again");
    },
  },
  {
    name: "ends every session of a person, and only theirs",
    async run({ store }) {
      const sub = unique("sub");
      const [first, second, other] = [unique("key"), unique("key"), unique("key")];
      await store.create(first, "a", 60, { sid: unique("sid"), sub });
      await store.create(second, "b", 60, { sid: null, sub });
      await store.create(other, "c", 60, { sid: null, sub: unique("sub") });

      equal(await store.destroyBySubject(sub), 2, "destroyBySubject() counts what it ended");
      equal(await store.read(first), null, "a session of the person");
      equal(await store.read(second), null, "another session of the person");
      equal(await store.read(other), "c", "someone else's session");
    },
  },
  {
    name: "counts no session already ended by its index",
    async run({ store }) {
      const sid = unique("sid");
      const sub = unique("sub");
      const key = unique("key");
      await store.create(key, "a", 60, { sid, sub });
      await store.destroy(key);

      equal(await store.destroyBySid(sid), 0, "destroyBySid() after destroy()");
      equal(await store.destroyBySubject(sub), 0, "destroyBySubject() after destroy()");
    },
  },
  {
    name: "forgets a session past its TTL, and save() sets a new one",
    async run({ store, elapse }) {
      const [kept, gone] = [unique("key"), unique("key")];
      await store.create(kept, "a", 1, { sid: null, sub: unique("sub") });
      await store.create(gone, "b", 1, { sid: null, sub: unique("sub") });
      await store.save(kept, "a2", 60);
      await elapse(2);

      equal(await store.read(gone), null, "read() past the TTL");
      equal(await store.read(kept), "a2", "read() of a session saved with a longer TTL");
    },
  },
  {
    name: "runs work under one key one at a time, and returns what it returns",
    async run({ store }) {
      const key = unique("key");
      let inside = 0;
      let most = 0;
      const work = async (value: number) => {
        inside += 1;
        most = Math.max(most, inside);
        await pause(20);
        inside -= 1;

        return value;
      };

      const results = await Promise.all([1, 2, 3, 4, 5].map((value) => store.exclusively(key, () => work(value))));

      equal(most, 1, "callers inside exclusively() at once");
      equal(results.join(","), "1,2,3,4,5", "what exclusively() returned");
    },
  },
  {
    name: "releases the lock when work throws",
    async run({ store }) {
      const key = unique("key");
      const failure = new Error("work failed");
      const thrown = await store
        .exclusively(key, () => Promise.reject(failure))
        .then(
          () => null,
          (reason: unknown) => reason,
        );

      equal(thrown, failure, "what exclusively() rejected with");
      equal(await store.exclusively(key, () => Promise.resolve("after")), "after", "exclusively() after a failure");
    },
  },
];

/**
 * What every {@link AttemptStore} must do, as cases any test runner can run. The TTL case lets 2 seconds pass.
 *
 * @example
 * ```ts
 * for (const contract of AttemptStoreContract) {
 *   it(contract.name, () => contract.run({ store: new MyAttemptStore(), elapse: (s) => sleep(s * 1000) }));
 * }
 * ```
 */
export const AttemptStoreContract: readonly ContractCase<AttemptStore>[] = [
  {
    name: "gives an attempt back once",
    async run({ store }) {
      const state = unique("state");
      await store.put("attempt", state, 60);

      equal(await store.take(state), "attempt", "the first take()");
      equal(await store.take(state), null, "a second take()");
    },
  },
  {
    name: "gives nothing for a state it never had",
    async run({ store }) {
      equal(await store.take(unique("state")), null, "take() of an unknown state");
    },
  },
  {
    name: "gives an attempt to one of the callers racing for it",
    async run({ store }) {
      const state = unique("state");
      await store.put("attempt", state, 60);

      const taken = await Promise.all(Array.from({ length: 5 }, () => store.take(state)));

      equal(taken.filter((record) => record !== null).length, 1, "callers that got the attempt");
    },
  },
  {
    name: "forgets an attempt past its TTL",
    async run({ store, elapse }) {
      const state = unique("state");
      await store.put("attempt", state, 1);
      await elapse(2);

      equal(await store.take(state), null, "take() past the TTL");
    },
  },
];

/**
 * What every {@link ReplayCache} must do, as cases any test runner can run. The TTL case lets 2 seconds pass.
 *
 * @example
 * ```ts
 * for (const contract of ReplayCacheContract) {
 *   it(contract.name, () => contract.run({ store: new MyReplayCache(), elapse: (s) => sleep(s * 1000) }));
 * }
 * ```
 */
export const ReplayCacheContract: readonly ContractCase<ReplayCache>[] = [
  {
    name: "claims a value once",
    async run({ store }) {
      const key = unique("jti");

      equal(await store.claim(key, 60), true, "the first claim()");
      equal(await store.claim(key, 60), false, "a second claim()");
    },
  },
  {
    name: "keeps values apart",
    async run({ store }) {
      equal(await store.claim(unique("jti"), 60), true, "claim() of one value");
      equal(await store.claim(unique("jti"), 60), true, "claim() of another");
    },
  },
  {
    name: "gives a value to one of the callers racing for it",
    async run({ store }) {
      const key = unique("jti");

      const claimed = await Promise.all(Array.from({ length: 5 }, () => store.claim(key, 60)));

      equal(claimed.filter(Boolean).length, 1, "callers that claimed the value");
    },
  },
  {
    name: "forgets a value past its TTL",
    async run({ store, elapse }) {
      const key = unique("jti");
      await store.claim(key, 1);
      await elapse(2);

      equal(await store.claim(key, 60), true, "claim() past the TTL");
    },
  },
];

function unique(prefix: string): string {
  return `${prefix}-${crypto.randomUUID()}`;
}

function pause(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function equal(actual: unknown, expected: unknown, what: string): void {
  if (!Object.is(actual, expected)) {
    throw new Error(`${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}.`);
  }
}
