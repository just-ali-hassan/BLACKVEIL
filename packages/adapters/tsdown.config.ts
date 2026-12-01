import { defineConfig } from "tsdown";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    "agents/index": "src/agents/index.ts",
    "browser/index": "src/browser/index.ts",
    "rust-driver-rpc/index": "src/rust-driver-rpc/index.ts",
  },
  format: ["esm"],
  fixedExtension: false,
  dts: true,
  clean: true,
  platform: "node",
});
