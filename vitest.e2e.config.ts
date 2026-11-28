import { defineConfig } from "vitest/config";

// Against Clavia's end-to-end stack (clavia's test/e2e): see test/e2e/README.md.
export default defineConfig({
  test: {
    environment: "node",
    include: ["test/e2e/**/*.test.ts"],
    // A browser signing in through Clavia's pages takes longer than a unit test.
    testTimeout: 60_000,
  },
});
