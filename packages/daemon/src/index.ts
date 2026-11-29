import { type AdapterRegistrySummary, getAdapterRegistrySummary } from "@blackveil/adapters";
import { type CoreHealthMetadata, getCoreMetadata } from "@blackveil/core";
import { BLACKVEIL_API_VERSION } from "@blackveil/shared";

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
