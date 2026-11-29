#!/usr/bin/env node
import { type DaemonBootstrapInfo, getDaemonBootstrapInfo } from "@blackveil/daemon";
import { BLACKVEIL_API_VERSION } from "@blackveil/shared";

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
