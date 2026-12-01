import { createHash } from "node:crypto";
import type { TrustPreset } from "@blackveil/shared";

/**
 * Recursively normalizes a JSON-compatible value into deterministic key-sorted form
 * so equivalent inputs always yield an identical SHA-256 `action_hash`.
 */
export function canonicalizeJsonValue(value: unknown): unknown {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : canonicalizeJsonValue(item)));
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort();
    const out: Record<string, unknown> = {};
    for (const key of sortedKeys) {
      const prop = record[key];
      if (prop !== undefined) {
        out[key] = canonicalizeJsonValue(prop);
      }
    }
    return out;
  }
  return String(value);
}

export interface ActionHashWindowBinding {
  readonly hwnd: string;
  readonly exeNameLower: string;
  readonly pid: number;
  readonly titleLower?: string;
}

export interface ComputeActionHashInput {
  readonly toolName: string;
  readonly args: unknown;
  readonly canonicalPaths: readonly string[];
  readonly workspaceId: string | null;
  readonly canonicalUrls?: readonly string[];
  readonly canonicalWindows?: readonly ActionHashWindowBinding[];
  readonly trustPreset?: TrustPreset;
}

/**
 * Computes a deterministic 64-char hex SHA-256 `action_hash` bound to:
 * - canonicalized tool name
 * - canonicalized arguments
 * - canonical target paths
 * - `workspace_id`
 * - canonical target URLs (when non-empty)
 * - canonical window targets (`hwnd`, `exe`, `pid`, `title`)
 * - effective `trust_preset`
 */
export function computeApprovalActionHash(input: ComputeActionHashInput): string {
  const payload = {
    v: 2,
    tool_name: input.toolName.trim(),
    args: canonicalizeJsonValue(input.args ?? {}),
    canonical_paths: [...input.canonicalPaths],
    workspace_id: input.workspaceId ?? null,
    trust_preset: input.trustPreset ?? null,
    ...(input.canonicalUrls && input.canonicalUrls.length > 0
      ? { canonical_urls: [...input.canonicalUrls] }
      : {}),
    canonical_windows: (input.canonicalWindows ?? [])
      .map((w) => ({
        hwnd: w.hwnd,
        exe: w.exeNameLower,
        pid: w.pid,
        ...(w.titleLower !== undefined ? { title: w.titleLower } : {}),
      }))
      .sort((a, b) => a.hwnd.localeCompare(b.hwnd)),
  };
  return createHash("sha256").update(JSON.stringify(payload), "utf8").digest("hex");
}
