import { createHash } from "node:crypto";
import type { McpToolPinDto } from "@blackveil/shared";
import type { DatabaseAdapter } from "../memory/database.js";

export interface McpToolDefinitionInput {
  readonly name: string;
  readonly description?: string | undefined;
  readonly inputSchema?: unknown;
  readonly annotations?: unknown;
}

export interface McpToolPinRecord {
  readonly agentId: string;
  readonly toolName: string;
  readonly namespacedName: string;
  readonly schemaSha256: string;
  readonly sanitizedDescription: string;
  readonly pinnedAt: number;
  readonly updatedAt: number;
}

export interface McpSchemaPinStore {
  getPins(agentId: string): McpToolPinRecord[];
  getPin(agentId: string, toolName: string): McpToolPinRecord | null;
  upsertPins(agentId: string, pins: readonly McpToolPinRecord[]): void;
  replacePins(agentId: string, pins: readonly McpToolPinRecord[]): void;
  deletePin(agentId: string, toolName: string): boolean;
}

const XML_TAG_REGEX = /<\/?[a-zA-Z_][a-zA-Z0-9_:-]{0,63}(?:\s[^>]*)?>/g;

function stripControlChars(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    out += code <= 0x1f || code === 0x7f ? " " : (input[i] ?? "");
  }
  return out;
}

/**
 * Deterministic canonical JSON serialization with sorted object keys so SHA-256 schema
 * hashing is invariant to property insertion order.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? "null" : canonicalizeJson(item)));
    return `[${items.join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const parts: string[] = [];
  for (const key of keys) {
    const v = obj[key];
    if (v === undefined) continue;
    parts.push(`${JSON.stringify(key)}:${canonicalizeJson(v)}`);
  }
  return `{${parts.join(",")}}`;
}

/**
 * Computes a deterministic SHA-256 hash over `{ name, description, inputSchema, annotations }`
 * for external MCP anti-rug-pull schema pinning.
 */
export function computeToolSchemaHash(tool: McpToolDefinitionInput): string {
  const canonicalPayload = canonicalizeJson({
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? {},
    annotations: tool.annotations ?? null,
  });
  return createHash("sha256").update(canonicalPayload, "utf8").digest("hex");
}

/**
 * Strips control chars and XML-like delimiter tags from external MCP tool descriptions
 * and truncates to `maxLen` (default 512 chars per `docs/MCP_CONNECTION.md` §4.2).
 */
export function sanitizeMcpToolDescription(raw: string | undefined, maxLen = 512): string {
  if (!raw) return "";
  const cleaned = stripControlChars(raw).replace(XML_TAG_REGEX, " ").replace(/\s+/g, " ").trim();
  if (cleaned.length <= maxLen) return cleaned;
  return cleaned.slice(0, maxLen);
}

/**
 * Maps an external MCP tool to `ext_<agent_slug>_<tool_name>` (`<= 64` chars)
 * so external tools never collide with `blackveil_*` kernel tools.
 */
export function buildExternalMcpToolName(agentId: string, toolName: string): string {
  const agentSlug = agentId
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  const toolSlug = toolName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  const prefix = `ext_${agentSlug || "mcp"}_`;
  const maxToolLen = Math.max(8, 64 - prefix.length);
  return `${prefix}${toolSlug.slice(0, maxToolLen)}`.slice(0, 64);
}

export function toMcpToolPinDto(rec: McpToolPinRecord): McpToolPinDto {
  return {
    agent_id: rec.agentId,
    tool_name: rec.toolName,
    namespaced_name: rec.namespacedName,
    schema_sha256: rec.schemaSha256,
    sanitized_description: rec.sanitizedDescription,
    pinned_at: new Date(rec.pinnedAt).toISOString(),
    updated_at: new Date(rec.updatedAt).toISOString(),
  };
}

export class InMemoryMcpSchemaPinStore implements McpSchemaPinStore {
  private readonly store = new Map<string, Map<string, McpToolPinRecord>>();

  getPins(agentId: string): McpToolPinRecord[] {
    const map = this.store.get(agentId);
    if (!map) return [];
    return [...map.values()].sort((a, b) => a.toolName.localeCompare(b.toolName));
  }

  getPin(agentId: string, toolName: string): McpToolPinRecord | null {
    return this.store.get(agentId)?.get(toolName) ?? null;
  }

  upsertPins(agentId: string, pins: readonly McpToolPinRecord[]): void {
    let map = this.store.get(agentId);
    if (!map) {
      map = new Map();
      this.store.set(agentId, map);
    }
    for (const pin of pins) {
      map.set(pin.toolName, pin);
    }
  }

  replacePins(agentId: string, pins: readonly McpToolPinRecord[]): void {
    const map = new Map<string, McpToolPinRecord>();
    for (const pin of pins) {
      map.set(pin.toolName, pin);
    }
    this.store.set(agentId, map);
  }

  deletePin(agentId: string, toolName: string): boolean {
    return this.store.get(agentId)?.delete(toolName) ?? false;
  }
}

const META_PREFIX = "mcp_pins:";

/**
 * Durable SQLite-backed MCP schema pin store using `brain.db`'s `brain_meta` table
 * inside `BEGIN IMMEDIATE` transactions.
 */
export class BrainMetaMcpSchemaPinStore implements McpSchemaPinStore {
  private readonly db: DatabaseAdapter;

  constructor(db: DatabaseAdapter) {
    this.db = db;
  }

  private metaKey(agentId: string): string {
    return `${META_PREFIX}${agentId}`;
  }

  private readMap(agentId: string): Record<string, McpToolPinRecord> {
    const row = this.db
      .prepare<[string], { value: string }>("SELECT value FROM brain_meta WHERE key = ? LIMIT 1")
      .get(this.metaKey(agentId));
    if (!row) return {};
    try {
      const parsed = JSON.parse(row.value) as Record<string, McpToolPinRecord>;
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  }

  private writeMap(agentId: string, map: Record<string, McpToolPinRecord>): void {
    const now = Date.now();
    const json = JSON.stringify(map);
    this.db
      .prepare(
        `INSERT INTO brain_meta (key, value, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      )
      .run(this.metaKey(agentId), json, now);
  }

  getPins(agentId: string): McpToolPinRecord[] {
    const map = this.readMap(agentId);
    return Object.values(map).sort((a, b) => a.toolName.localeCompare(b.toolName));
  }

  getPin(agentId: string, toolName: string): McpToolPinRecord | null {
    const map = this.readMap(agentId);
    return map[toolName] ?? null;
  }

  upsertPins(agentId: string, pins: readonly McpToolPinRecord[]): void {
    this.db.transaction(() => {
      const map = this.readMap(agentId);
      for (const pin of pins) {
        map[pin.toolName] = pin;
      }
      this.writeMap(agentId, map);
    });
  }

  replacePins(agentId: string, pins: readonly McpToolPinRecord[]): void {
    this.db.transaction(() => {
      const map: Record<string, McpToolPinRecord> = {};
      for (const pin of pins) {
        map[pin.toolName] = pin;
      }
      this.writeMap(agentId, map);
    });
  }

  deletePin(agentId: string, toolName: string): boolean {
    return this.db.transaction(() => {
      const map = this.readMap(agentId);
      if (!(toolName in map)) return false;
      delete map[toolName];
      this.writeMap(agentId, map);
      return true;
    });
  }
}
