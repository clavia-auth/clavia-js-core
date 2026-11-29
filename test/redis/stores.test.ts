import { Redis } from "ioredis";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { redisAttemptStore, redisReplayCache, redisSessionStore, type RedisClient } from "../../src/redis/index.js";
import { AttemptStoreContract, ReplayCacheContract, SessionStoreContract } from "../../src/testing/index.js";

// A Redis of its own, never a development one: CI starts a service; locally, see CONTRIBUTING.md.
const url = process.env.CLAVIA_TEST_REDIS_URL ?? "";
const sleep = (seconds: number) => new Promise<void>((resolve) => setTimeout(resolve, seconds * 1000));

describe.skipIf(url === "")("the Redis stores", () => {
  // Two connections stand in for two processes of one application.
  let one: Redis;
  let two: Redis;
  // Each run under its own prefix, so runs that overlap never meet.
  const prefix = `clavia-test:${crypto.randomUUID()}:`;

  beforeAll(() => {
    one = new Redis(url);
    two = new Redis(url);
  });

  afterAll(async () => {
    const keys = await one.keys(`${prefix}*`);
    if (keys.length > 0) {
      await one.del(...keys);
    }
    one.disconnect();
    two.disconnect();
  });

  it("take an ioredis client as it is", () => {
    const client: RedisClient = one;

    expect(typeof client.call).toBe("function");
  });

  describe("redisReplayCache", () => {
    for (const contract of ReplayCacheContract) {
      it(contract.name, () => contract.run({ store: redisReplayCache(one, { prefix }), elapse: sleep }), 10_000);
    }

    it("is shared by every process: a value one claimed, another cannot", async () => {
      const key = crypto.randomUUID();

      expect(await redisReplayCache(one, { prefix }).claim(key, 60)).toBe(true);
      expect(await redisReplayCache(two, { prefix }).claim(key, 60)).toBe(false);
    });
  });

  describe("redisSessionStore", () => {
    for (const contract of SessionStoreContract) {
      it(contract.name, () => contract.run({ store: redisSessionStore(one, { prefix }), elapse: sleep }), 10_000);
    }

    it("keeps no handle, no sid and no sub in clear in Redis", async () => {
      const store = redisSessionStore(one, { prefix });
      await store.create("digest-of-a-handle", "sealed", 60, { sid: "sid-in-clear", sub: "sub-in-clear" });

      const keys = (await one.keys(`${prefix}*`)).join(" ");
      expect(keys).toContain(`${prefix}session:digest-of-a-handle`);
      expect(keys).not.toContain("sid-in-clear");
      expect(keys).not.toContain("sub-in-clear");
    });

    it("lets one process at a time hold a session's lock", async () => {
      const first = redisSessionStore(one, { prefix });
      const second = redisSessionStore(two, { prefix });
      let inside = 0;
      let most = 0;
      const work = async () => {
        inside += 1;
        most = Math.max(most, inside);
        await sleep(0.05);
        inside -= 1;
      };

      await Promise.all(
        Array.from({ length: 6 }, (_, i) => (i % 2 === 0 ? first : second).exclusively("contended", work)),
      );

      expect(most).toBe(1);
    });

    it("frees a lock when the lease of a holder that died runs out", async () => {
      const store = redisSessionStore(two, { prefix, lockLease: 300, lockWait: 5_000 });
      // A process that took the lock and died: nobody will release it.
      await one.set(`${prefix}lock:orphaned`, "dead-holder", "PX", 300);
      const started = Date.now();

      await expect(store.exclusively("orphaned", () => Promise.resolve("ran"))).resolves.toBe("ran");

      expect(Date.now() - started).toBeGreaterThanOrEqual(200);
    });

    it("never releases a lock it no longer holds", async () => {
      const store = redisSessionStore(one, { prefix, lockLease: 100 });

      await store.exclusively("overrun", async () => {
        await sleep(0.2);
        // The lease ran out during the work, and another process took the lock.
        await two.set(`${prefix}lock:overrun`, "someone-else", "PX", 5_000);
      });

      expect(await one.get(`${prefix}lock:overrun`)).toBe("someone-else");
    });

    it("gives up, doing nothing, when the lock stays held", async () => {
      const store = redisSessionStore(two, { prefix, lockWait: 200 });
      await one.set(`${prefix}lock:held`, "a-live-holder", "PX", 5_000);
      let ran = false;

      await expect(
        store.exclusively("held", () => {
          ran = true;

          return Promise.resolve();
        }),
      ).rejects.toThrow(/held by another caller/);
      expect(ran).toBe(false);
    });

    it("refuses a lease or a wait that is not a positive duration", () => {
      expect(() => redisSessionStore(one, { lockLease: 0 })).toThrow(/lockLease/);
      expect(() => redisSessionStore(one, { lockWait: -1 })).toThrow(/lockWait/);
    });
  });

  describe("redisAttemptStore", () => {
    for (const contract of AttemptStoreContract) {
      it(contract.name, () => contract.run({ store: redisAttemptStore(one, { prefix }), elapse: sleep }), 10_000);
    }
  });
});
