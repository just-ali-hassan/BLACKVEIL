import { defineConfig } from "tsdown";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    agents: "src/agents/index.ts",
    approvals: "src/approvals/index.ts",
    delegation: "src/delegation/index.ts",
    locks: "src/locks/index.ts",
    memory: "src/memory/index.ts",
    policy: "src/policy/index.ts",
    redaction: "src/redaction/index.ts",
    snapshots: "src/snapshots/index.ts",
    sync: "src/sync/index.ts",
    worktrees: "src/worktrees/index.ts",
  },
  format: ["esm"],
  fixedExtension: false,
  dts: true,
  clean: true,
  platform: "node",
  copy: [{ from: "src/memory/migrations", to: "dist" }],
});
