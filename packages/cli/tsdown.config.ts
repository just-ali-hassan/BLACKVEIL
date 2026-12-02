import { defineConfig } from "tsdown";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    daemon: "src/daemon-bin.ts",
  },
  format: ["esm"],
  fixedExtension: false,
  dts: true,
  clean: true,
  platform: "node",
  noExternal: [/^@blackveil\//],
  copy: [{ from: "../core/src/memory/migrations", to: "dist" }],
});
