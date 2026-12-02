#!/usr/bin/env node
import fsSync from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { type AdapterRegistrySummary, getAdapterRegistrySummary } from "@blackveil/adapters";
import { type CoreHealthMetadata, getCoreMetadata } from "@blackveil/core";
import { BLACKVEIL_API_VERSION } from "@blackveil/shared";
import { BlackveilDaemon } from "./daemon.js";
import { DaemonAlreadyRunningError } from "./lock.js";

export const DAEMON_DEFAULT_HOST = "127.0.0.1" as const;
export const DAEMON_DEFAULT_PORT = 4242 as const;

export interface DaemonBootstrapInfo {
  readonly host: typeof DAEMON_DEFAULT_HOST;
  readonly port: typeof DAEMON_DEFAULT_PORT;
  readonly apiVersion: typeof BLACKVEIL_API_VERSION;
  readonly core: CoreHealthMetadata;
  readonly adapters: AdapterRegistrySummary;
}

/**
 * Returns wired daemon bootstrap metadata across `shared`, `core`, and `adapters`.
 */
export function getDaemonBootstrapInfo(): DaemonBootstrapInfo {
  return {
    host: DAEMON_DEFAULT_HOST,
    port: DAEMON_DEFAULT_PORT,
    apiVersion: BLACKVEIL_API_VERSION,
    core: getCoreMetadata(),
    adapters: getAdapterRegistrySummary(),
  };
}

export * from "./approvals/index.js";
export * from "./auth/index.js";
export * from "./bootstrap.js";
export * from "./browser-manager.js";
export * from "./config/schemas.js";
export * from "./daemon.js";
export * from "./lock.js";
export * from "./logging/index.js";
export * from "./mcp/index.js";
export * from "./security/acl.js";
export * from "./ws/index.js";

/**
 * Entrypoint for running `blackveild` as a standalone process (`node dist/index.js`).
 */
export async function runDaemonCli(): Promise<void> {
  let daemon: BlackveilDaemon | null = null;
  let exiting = false;

  const shutdownAndExit = async (exitCode: number): Promise<void> => {
    if (exiting) return;
    exiting = true;
    try {
      await daemon?.stop();
    } finally {
      process.exit(exitCode);
    }
  };

  process.once("SIGINT", () => {
    void shutdownAndExit(0);
  });
  process.once("SIGTERM", () => {
    void shutdownAndExit(0);
  });

  try {
    daemon = await BlackveilDaemon.start({
      onShutdownRequested: () => {
        process.exit(0);
      },
    });
    process.stdout.write(
      `blackveild listening on http://127.0.0.1:${daemon.port} (instance=${daemon.instanceId}, mode=${daemon.mode})\n`,
    );
  } catch (err) {
    if (err instanceof DaemonAlreadyRunningError) {
      process.stdout.write(`${err.message}\n`);
      process.exit(0);
    }
    process.stderr.write(
      `blackveild failed to start: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exit(1);
  }
}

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
