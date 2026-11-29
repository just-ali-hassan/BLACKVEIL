import { BLACKVEIL_API_VERSION, type ErrorCode } from "@blackveil/shared";

/**
 * Domain subsystems owned by `@blackveil/core` (`docs/ARCHITECTURE.md` §2.2).
 */
export const CORE_SUBSYSTEMS = [
  "memory",
  "sync",
  "policy",
  "delegation",
  "locks",
  "snapshots",
  "redaction",
] as const;

export type CoreSubsystem = (typeof CORE_SUBSYSTEMS)[number];

export interface CoreHealthMetadata {
  readonly apiVersion: typeof BLACKVEIL_API_VERSION;
  readonly subsystems: readonly CoreSubsystem[];
  readonly defaultDenyCode: Extract<ErrorCode, "POLICY_DENIED">;
}

/**
 * Returns baseline `@blackveil/core` metadata for Phase 0 wiring verification.
 */
export function getCoreMetadata(): CoreHealthMetadata {
  return {
    apiVersion: BLACKVEIL_API_VERSION,
    subsystems: CORE_SUBSYSTEMS,
    defaultDenyCode: "POLICY_DENIED",
  };
}
