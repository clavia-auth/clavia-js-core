import { describe, expect, it } from "vitest";

import { memoryAttemptStore, memoryReplayCache, memorySessionStore } from "../../src/index.js";
import { AttemptStoreContract, ReplayCacheContract, SessionStoreContract } from "../../src/testing/index.js";
import { clock } from "../support/fake-clavia.js";

function subject<Store>(make: (options: { production: false; clock: ReturnType<typeof clock> }) => Store) {
  const time = clock();

  return {
    store: make({ production: false, clock: time }),
    elapse: (seconds: number) => {
      time.advance(seconds * 1000);

      return Promise.resolve();
    },
  };
}

describe("memorySessionStore", () => {
  for (const contract of SessionStoreContract) {
    it(contract.name, () => contract.run(subject(memorySessionStore)));
  }

  it("is refused in production", () => {
    expect(() => memorySessionStore({ production: true })).toThrow(/refused in production/);
  });

  it("runs work under different keys side by side", async () => {
    const store = memorySessionStore({ production: false });
    const order: string[] = [];
    let release!: () => void;
    const held = new Promise<void>((resolve) => (release = resolve));

    const first = store.exclusively("a", async () => {
      order.push("a starts");
      await held;
      order.push("a ends");
    });
    await store.exclusively("b", async () => {
      order.push("b runs");
    });
    release();
    await first;

    expect(order).toEqual(["a starts", "b runs", "a ends"]);
  });
});

describe("memoryAttemptStore", () => {
  for (const contract of AttemptStoreContract) {
    it(contract.name, () => contract.run(subject(memoryAttemptStore)));
  }

  it("is refused in production", () => {
    expect(() => memoryAttemptStore({ production: true })).toThrow(/refused in production/);
  });
});

describe("memoryReplayCache", () => {
  for (const contract of ReplayCacheContract) {
    it(contract.name, () => contract.run(subject(memoryReplayCache)));
  }

  it("is refused in production", () => {
    expect(() => memoryReplayCache({ production: true })).toThrow(/refused in production/);
  });
});

describe("the contracts", () => {
  it("catch a store that breaks them", async () => {
    const forgetful = memorySessionStore({ production: false });
    const broken = { ...forgetful, destroyBySid: () => Promise.resolve(0) };
    const contract = SessionStoreContract.find((entry) => entry.name.startsWith("ends every session of a sid"))!;

    await expect(contract.run({ store: broken, elapse: () => Promise.resolve() })).rejects.toThrow(
      /destroyBySid\(\) counts what it ended: expected 2, got 0/,
    );
  });

  it("catch a lock that lets two callers in", async () => {
    const store = memorySessionStore({ production: false });
    const broken = { ...store, exclusively: <T>(_: string, work: () => Promise<T>) => work() };
    const contract = SessionStoreContract.find((entry) => entry.name.startsWith("runs work under one key"))!;

    await expect(contract.run({ store: broken, elapse: () => Promise.resolve() })).rejects.toThrow(
      /callers inside exclusively\(\) at once: expected 1/,
    );
  });
});
