import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { atomicWriteFile } from "@blackveil/core";
import YAML from "yaml";
import {
  type AgentsYaml,
  AgentsYamlSchema,
  type ConfigYaml,
  ConfigYamlSchema,
  DEFAULT_AGENTS_YAML,
  DEFAULT_CONFIG_YAML,
  DEFAULT_POLICY_YAML,
  type PolicyYaml,
  PolicyYamlSchema,
} from "./config/schemas.js";
import { hardenOwnerOnlyAcl, verifyOwnerOnlyAcls } from "./security/acl.js";

export const BLACKVEIL_SUBDIRS = ["logs", "tmp", "backups", "snapshots", "worktrees"] as const;

export interface BlackveilHomePaths {
  homeDir: string;
  logsDir: string;
  tmpDir: string;
  backupsDir: string;
  snapshotsDir: string;
  worktreesDir: string;
  configPath: string;
  policyPath: string;
  agentsPath: string;
  dbPath: string;
  lockPath: string;
  daemonJsonPath: string;
  authTokenPath: string;
}

export interface BootstrapOptions {
  blackveilHome?: string;
  repairAcl?: boolean;
  createDefaults?: boolean;
}

export interface BootstrapResult {
  paths: BlackveilHomePaths;
  config: ConfigYaml;
  policy: PolicyYaml;
  agents: AgentsYaml;
  createdFiles: string[];
  sweptTmpEntries: number;
}

/**
 * Resolves `BLACKVEIL_HOME` (`override` -> `process.env.BLACKVEIL_HOME` -> `~/.blackveil`).
 */
export function resolveBlackveilHome(override?: string): string {
  const raw = override?.trim() || process.env.BLACKVEIL_HOME?.trim();
  if (raw && raw.length > 0) {
    return path.resolve(raw);
  }
  return path.join(os.homedir(), ".blackveil");
}

export function getBlackveilHomePaths(homeDir: string): BlackveilHomePaths {
  const resolved = path.resolve(homeDir);
  return {
    homeDir: resolved,
    logsDir: path.join(resolved, "logs"),
    tmpDir: path.join(resolved, "tmp"),
    backupsDir: path.join(resolved, "backups"),
    snapshotsDir: path.join(resolved, "snapshots"),
    worktreesDir: path.join(resolved, "worktrees"),
    configPath: path.join(resolved, "config.yaml"),
    policyPath: path.join(resolved, "policy.yaml"),
    agentsPath: path.join(resolved, "agents.yaml"),
    dbPath: path.join(resolved, "brain.db"),
    lockPath: path.join(resolved, "daemon.lock"),
    daemonJsonPath: path.join(resolved, "daemon.json"),
    authTokenPath: path.join(resolved, "auth.token"),
  };
}

/**
 * Unconditionally removes all entries inside `tmp/` on daemon startup (`docs/ARCHITECTURE.md` §9.1).
 */
export async function sweepTmpDir(tmpDir: string): Promise<number> {
  if (!fsSync.existsSync(tmpDir)) return 0;
  const entries = await fs.readdir(tmpDir, { withFileTypes: true });
  let removed = 0;
  for (const entry of entries) {
    const full = path.join(tmpDir, entry.name);
    await fs.rm(full, { recursive: true, force: true });
    removed += 1;
  }
  return removed;
}

async function ensureYamlConfigFile<T>(
  filePath: string,
  schema: { parse: (v: unknown) => T },
  defaultVal: T,
  createIfMissing: boolean,
  createdFiles: string[],
): Promise<T> {
  if (!fsSync.existsSync(filePath)) {
    if (!createIfMissing) {
      throw new Error(`Missing required config file: ${filePath}. Run 'blackveil init' first.`);
    }
    const content = YAML.stringify(defaultVal, { indent: 2 });
    await atomicWriteFile(filePath, content);
    await hardenOwnerOnlyAcl(filePath, false);
    createdFiles.push(filePath);
    return defaultVal;
  }

  const rawText = await fs.readFile(filePath, "utf8");
  const parsedYaml: unknown = YAML.parse(rawText);
  return schema.parse(parsedYaml);
}

/**
 * Bootstraps and hardens `BLACKVEIL_HOME` before creating child/temp files:
 * 1. Creates and hardens `BLACKVEIL_HOME` (`PROTECTED_DACL` via raw SIDs).
 * 2. Creates and hardens `logs/`, `tmp/`, `backups/`, `snapshots/`, `worktrees/`.
 * 3. Verifies ACLs on `BLACKVEIL_HOME`, `tmp/`, and `auth.token` (if present), auto-repairing when `repairAcl` is true or failing closed with `ACL_TAMPERED`.
 * 4. Unconditionally sweeps `tmp/`.
 * 5. Creates default `config.yaml`, `policy.yaml`, `agents.yaml` atomically if missing and Zod-validates them.
 */
export async function bootstrapBlackveilHome(
  options: BootstrapOptions = {},
): Promise<BootstrapResult> {
  const homeDir = resolveBlackveilHome(options.blackveilHome);
  const paths = getBlackveilHomePaths(homeDir);
  const repairAcl = options.repairAcl ?? false;
  const createDefaults = options.createDefaults ?? true;
  const createdFiles: string[] = [];

  const homeExisted = fsSync.existsSync(paths.homeDir);
  const alreadyInitialized =
    homeExisted &&
    fsSync.existsSync(paths.configPath) &&
    fsSync.existsSync(paths.logsDir) &&
    fsSync.existsSync(paths.tmpDir);

  if (!homeExisted) {
    await fs.mkdir(paths.homeDir, { recursive: true });
    // Harden root directory BEFORE creating any child directories or temp files.
    await hardenOwnerOnlyAcl(paths.homeDir, true);
  } else if (!alreadyInitialized || repairAcl) {
    await hardenOwnerOnlyAcl(paths.homeDir, true);
  }

  for (const sub of BLACKVEIL_SUBDIRS) {
    const subPath = path.join(paths.homeDir, sub);
    const subExisted = fsSync.existsSync(subPath);
    if (!subExisted) {
      await fs.mkdir(subPath, { recursive: true });
      await hardenOwnerOnlyAcl(subPath, true);
    } else if (!alreadyInitialized || repairAcl) {
      await hardenOwnerOnlyAcl(subPath, true);
    }
  }

  if (repairAcl && fsSync.existsSync(paths.authTokenPath)) {
    await hardenOwnerOnlyAcl(paths.authTokenPath, false);
  }

  // Boot-time DACL verification on BLACKVEIL_HOME, tmp/, and auth.token (if present).
  const pathsToVerify = [paths.homeDir, paths.tmpDir];
  if (fsSync.existsSync(paths.authTokenPath)) {
    pathsToVerify.push(paths.authTokenPath);
  }
  await verifyOwnerOnlyAcls(pathsToVerify);

  const sweptTmpEntries = await sweepTmpDir(paths.tmpDir);

  const config = await ensureYamlConfigFile(
    paths.configPath,
    ConfigYamlSchema,
    DEFAULT_CONFIG_YAML,
    createDefaults,
    createdFiles,
  );
  const policy = await ensureYamlConfigFile(
    paths.policyPath,
    PolicyYamlSchema,
    DEFAULT_POLICY_YAML,
    createDefaults,
    createdFiles,
  );
  const agents = await ensureYamlConfigFile(
    paths.agentsPath,
    AgentsYamlSchema,
    DEFAULT_AGENTS_YAML,
    createDefaults,
    createdFiles,
  );

  return {
    paths,
    config,
    policy,
    agents,
    createdFiles,
    sweptTmpEntries,
  };
}
