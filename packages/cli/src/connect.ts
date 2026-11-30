/**
 * `blackveil connect <client>` / `blackveil disconnect <client>`
 *
 * Atomic MCP client configuration for Claude Desktop, Cursor, Cline, and VS Code.
 * Creates an atomic timestamped `.bak` backup before writing, merges `blackveil`
 * preserving all existing user servers, configures absolute resolved paths to
 * `node.exe` and the `blackveil mcp-stdio` entrypoint, and injects `BLACKVEIL_HOME`
 * whenever non-default.
 */

import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { atomicWriteFile } from "@blackveil/core";
import { type McpProfile, resolveBlackveilHome } from "@blackveil/daemon";

export type McpClient = "claude-desktop" | "cursor" | "cline" | "vscode";

export const SUPPORTED_MCP_CLIENTS: readonly McpClient[] = [
  "claude-desktop",
  "cursor",
  "cline",
  "vscode",
] as const;

export function isSupportedClient(name: string): name is McpClient {
  return (SUPPORTED_MCP_CLIENTS as readonly string[]).includes(name);
}

/**
 * Resolves the absolute built `@blackveil/cli` JS entrypoint (`packages/cli/dist/index.js`)
 * for spawning `node <entrypoint> mcp-stdio`.
 */
export function resolveCliEntrypoint(): string {
  const selfDir = path.dirname(fileURLToPath(import.meta.url));
  const candidateSameDir = path.join(selfDir, "index.js");
  const candidateDistDir = path.resolve(selfDir, "..", "dist", "index.js");

  // When running from `src/connect.ts` (e.g. vitest), prefer `dist/index.js` if built.
  if (path.basename(selfDir) === "src") {
    return fsSync.existsSync(candidateDistDir) ? candidateDistDir : path.join(selfDir, "index.ts");
  }
  return fsSync.existsSync(candidateSameDir) ? candidateSameDir : candidateDistDir;
}

function resolveUserHome(env: NodeJS.ProcessEnv): string {
  const fromEnv = env.USERPROFILE?.trim() || env.HOME?.trim();
  return fromEnv && fromEnv.length > 0 ? path.resolve(fromEnv) : os.homedir();
}

function resolveAppData(env: NodeJS.ProcessEnv, userHome: string): string {
  const fromEnv = env.APPDATA?.trim();
  return fromEnv && fromEnv.length > 0
    ? path.resolve(fromEnv)
    : path.join(userHome, "AppData", "Roaming");
}

/**
 * Returns the absolute MCP configuration file path for each supported client.
 */
export function resolveClientConfigPath(
  client: McpClient,
  options: {
    cwd?: string;
    workspace?: boolean;
    configPath?: string;
    env?: NodeJS.ProcessEnv;
  } = {},
): string {
  if (options.configPath && options.configPath.trim().length > 0) {
    return path.resolve(options.configPath.trim());
  }

  const env = options.env ?? process.env;
  const userHome = resolveUserHome(env);
  const appData = resolveAppData(env, userHome);
  const cwd = options.cwd ? path.resolve(options.cwd) : process.cwd();

  switch (client) {
    case "claude-desktop":
      return path.join(appData, "Claude", "claude_desktop_config.json");
    case "cursor": {
      const workspacePath = path.join(cwd, ".cursor", "mcp.json");
      if (options.workspace || (options.cwd !== undefined && fsSync.existsSync(workspacePath))) {
        return workspacePath;
      }
      return path.join(userHome, ".cursor", "mcp.json");
    }
    case "cline":
      return path.join(
        appData,
        "Code",
        "User",
        "globalStorage",
        "saoudrizwan.claude-dev",
        "settings",
        "cline_mcp_settings.json",
      );
    case "vscode":
      if (options.workspace) {
        return path.join(cwd, ".vscode", "mcp.json");
      }
      return path.join(appData, "Code", "User", "mcp.json");
  }
}

export interface BlackveilMcpServerConfigEntry {
  command: string;
  args: string[];
  type?: "stdio";
  env?: Record<string, string>;
}

/**
 * Builds the `blackveil` server entry using absolute `node.exe` and `blackveil mcp-stdio` paths,
 * injecting `BLACKVEIL_HOME` whenever a non-default home is active.
 */
export function buildBlackveilServerEntry(
  options: {
    client?: McpClient;
    blackveilHome?: string;
    profile?: McpProfile;
    cliEntrypoint?: string;
    nodeExecutable?: string;
    env?: NodeJS.ProcessEnv;
  } = {},
): BlackveilMcpServerConfigEntry {
  const env = options.env ?? process.env;
  const nodeExe = path.resolve(options.nodeExecutable ?? process.execPath);
  const cliEntry = path.resolve(options.cliEntrypoint ?? resolveCliEntrypoint());

  const args = [cliEntry, "mcp-stdio"];
  if (options.profile !== undefined) {
    args.push("--profile", options.profile);
  }
  if (options.client !== undefined) {
    args.push("--client", options.client);
  }

  const entry: BlackveilMcpServerConfigEntry = {
    ...(options.client === "vscode" ? { type: "stdio" as const } : {}),
    command: nodeExe,
    args,
  };

  const userHome = resolveUserHome(env);
  const resolvedHome = path.resolve(
    resolveBlackveilHome(options.blackveilHome ?? env.BLACKVEIL_HOME),
  );
  const defaultHome = path.resolve(path.join(userHome, ".blackveil"));
  if (resolvedHome.toLowerCase() !== defaultHome.toLowerCase()) {
    entry.env = { BLACKVEIL_HOME: resolvedHome };
  }

  return entry;
}

async function readJsonObjectConfig(filePath: string): Promise<{
  exists: boolean;
  rawText: string | null;
  data: Record<string, unknown>;
}> {
  let rawText: string;
  try {
    rawText = await fs.readFile(filePath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { exists: false, rawText: null, data: {} };
    }
    throw err;
  }

  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    return { exists: true, rawText, data: {} };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(
      `Refusing to modify non-JSON config file '${filePath}': ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Expected JSON object in MCP config file '${filePath}'`);
  }

  return { exists: true, rawText, data: parsed as Record<string, unknown> };
}

function getServersContainerKey(
  client: McpClient,
  config: Record<string, unknown>,
): "mcpServers" | "servers" {
  if (
    "mcpServers" in config &&
    typeof config.mcpServers === "object" &&
    config.mcpServers !== null
  ) {
    return "mcpServers";
  }
  if (client === "vscode") {
    return "servers";
  }
  return "mcpServers";
}

function readServersMap(
  config: Record<string, unknown>,
  key: "mcpServers" | "servers",
): Record<string, unknown> {
  const val = config[key];
  if (val === undefined || val === null) {
    return {};
  }
  if (typeof val !== "object" || Array.isArray(val)) {
    throw new Error(`Expected '${key}' to be a JSON object`);
  }
  return val as Record<string, unknown>;
}

async function writeWithTimestampedBackup(
  filePath: string,
  existingRawText: string | null,
  updatedData: Record<string, unknown>,
): Promise<string | null> {
  let backupPath: string | null = null;
  if (existingRawText !== null) {
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    backupPath = `${filePath}.${stamp}.bak`;
    await atomicWriteFile(backupPath, existingRawText);
  }

  await atomicWriteFile(filePath, `${JSON.stringify(updatedData, null, 2)}\n`);
  return backupPath;
}

export interface ConnectClientOptions {
  readonly blackveilHome?: string;
  readonly profile?: McpProfile;
  readonly cwd?: string;
  readonly workspace?: boolean;
  readonly configPath?: string;
  readonly cliEntrypoint?: string;
  readonly nodeExecutable?: string;
  readonly env?: NodeJS.ProcessEnv;
}

export interface ConnectResult {
  readonly client: McpClient;
  readonly configPath: string;
  readonly backupPath: string | null;
  readonly action: "connected" | "updated" | "disconnected" | "not_connected";
}

/**
 * Atomically backs up (if present) and merges the `blackveil` MCP entry into the client config
 * without modifying any existing user servers.
 */
export async function connectClient(
  client: McpClient,
  options: ConnectClientOptions = {},
): Promise<ConnectResult> {
  const configPath = resolveClientConfigPath(client, options);
  const { exists, rawText, data } = await readJsonObjectConfig(configPath);
  const containerKey = getServersContainerKey(client, data);
  const existingServers = readServersMap(data, containerKey);
  const hadBlackveil = "blackveil" in existingServers;

  const entry = buildBlackveilServerEntry({
    client,
    ...(options.blackveilHome !== undefined ? { blackveilHome: options.blackveilHome } : {}),
    ...(options.profile !== undefined ? { profile: options.profile } : {}),
    ...(options.cliEntrypoint !== undefined ? { cliEntrypoint: options.cliEntrypoint } : {}),
    ...(options.nodeExecutable !== undefined ? { nodeExecutable: options.nodeExecutable } : {}),
    ...(options.env !== undefined ? { env: options.env } : {}),
  });

  data[containerKey] = {
    ...existingServers,
    blackveil: entry,
  };

  const backupPath = await writeWithTimestampedBackup(configPath, exists ? rawText : null, data);

  return {
    client,
    configPath,
    backupPath,
    action: hadBlackveil ? "updated" : "connected",
  };
}

/**
 * Atomically backs up (if present) and removes only the `blackveil` entry from the client config,
 * leaving all remaining servers and config keys intact.
 */
export async function disconnectClient(
  client: McpClient,
  options: {
    cwd?: string;
    workspace?: boolean;
    configPath?: string;
    env?: NodeJS.ProcessEnv;
  } = {},
): Promise<ConnectResult> {
  const configPath = resolveClientConfigPath(client, options);
  const { exists, rawText, data } = await readJsonObjectConfig(configPath);
  if (!exists) {
    return {
      client,
      configPath,
      backupPath: null,
      action: "not_connected",
    };
  }

  const containerKey = getServersContainerKey(client, data);
  const existingServers = readServersMap(data, containerKey);
  if (!("blackveil" in existingServers)) {
    return {
      client,
      configPath,
      backupPath: null,
      action: "not_connected",
    };
  }

  const { blackveil: _removed, ...remainingServers } = existingServers;
  data[containerKey] = remainingServers;

  const backupPath = await writeWithTimestampedBackup(configPath, rawText, data);

  return {
    client,
    configPath,
    backupPath,
    action: "disconnected",
  };
}
