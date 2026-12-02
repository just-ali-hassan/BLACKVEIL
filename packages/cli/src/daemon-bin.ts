#!/usr/bin/env node
import fsSync from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runDaemonCli } from "@blackveil/daemon";

export * from "@blackveil/daemon";

function isExecutedDirectly(): boolean {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    const selfPath = fsSync.realpathSync.native(fileURLToPath(import.meta.url));
    const entryPath = fsSync.realpathSync.native(path.resolve(argv1));
    return selfPath === entryPath;
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  void runDaemonCli();
}
