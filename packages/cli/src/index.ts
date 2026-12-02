#!/usr/bin/env node
import fsSync from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SecretRedactionFilter } from "@blackveil/core";
import { type DaemonBootstrapInfo, getDaemonBootstrapInfo } from "@blackveil/daemon";
import { BLACKVEIL_API_VERSION } from "@blackveil/shared";
import { runCli } from "./commands.js";

export interface CliInfo {
  readonly apiVersion: typeof BLACKVEIL_API_VERSION;
  readonly daemon: DaemonBootstrapInfo;
}

/**
 * Builds baseline CLI diagnostic payload for Phase 0 DAG verification.
 */
export function getCliInfo(): CliInfo {
  return {
    apiVersion: BLACKVEIL_API_VERSION,
    daemon: getDaemonBootstrapInfo(),
  };
}

export * from "./autostart.js";
export * from "./commands.js";
export * from "./connect.js";
export * from "./doctor.js";
export * from "./mcp-stdio.js";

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
  runCli().catch((err: unknown) => {
    const commanderErr = err as { code?: string; exitCode?: number };
    if (
      commanderErr?.code === "commander.helpDisplayed" ||
      commanderErr?.code === "commander.version"
    ) {
      process.exit(0);
    }
    const msg = new SecretRedactionFilter().redactText(
      err instanceof Error ? err.message : String(err),
    ).text;
    process.stderr.write(`Error: ${msg}\n`);
    process.exit(commanderErr?.exitCode ?? 1);
  });
}
