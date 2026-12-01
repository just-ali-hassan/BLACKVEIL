import { defineConfig } from "vitest/config";

const workspacePackages = ["shared", "core", "adapters", "daemon", "cli"];

export default defineConfig({
  test: {
    maxWorkers: 4,
    projects: [
      ...workspacePackages.map((pkg) => ({
        extends: true as const,
        test: {
          name: `@blackveil/${pkg}`,
          root: `./packages/${pkg}`,
          maxWorkers: 4,
          testTimeout: 15_000,
          sequence: { groupOrder: 1 },
        },
      })),
      "web",
    ],
  },
});
