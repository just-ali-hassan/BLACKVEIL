import { BLACKVEIL_API_VERSION, type ErrorCode } from "@blackveil/shared";

/**
 * Transport and driver adapter classes owned by `@blackveil/adapters` (`docs/ARCHITECTURE.md` §2.2).
 */
export const ADAPTER_MODULES = [
  "mcp",
  "cli-runner",
  "openai-http",
  "browser-cdp",
  "rust-driver-rpc",
] as const;

export type AdapterModule = (typeof ADAPTER_MODULES)[number];

export interface AdapterRegistrySummary {
  readonly apiVersion: typeof BLACKVEIL_API_VERSION;
  readonly modules: readonly AdapterModule[];
  readonly unavailableCode: Extract<ErrorCode, "DRIVER_UNAVAILABLE">;
}

/**
 * Returns baseline `@blackveil/adapters` metadata for Phase 0 wiring verification.
 */
export function getAdapterRegistrySummary(): AdapterRegistrySummary {
  return {
    apiVersion: BLACKVEIL_API_VERSION,
    modules: ADAPTER_MODULES,
    unavailableCode: "DRIVER_UNAVAILABLE",
  };
}

export * from "./agents/index.js";
export * from "./browser/index.js";
export * from "./rust-driver-rpc/index.js";
