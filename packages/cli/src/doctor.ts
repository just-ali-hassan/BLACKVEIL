import { execFile } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { promisify } from "node:util";
import {
  RustDriverRpcClient,
  resolveDriverBinary,
  validateWindowsPeHeader,
} from "@blackveil/adapters";
import {
  canonicalizeTargetPath,
  inspectDatabaseHealth,
  isPathWithinRoot,
  type RedactionCategory,
  SecretRedactionFilter,
  validateAndCompilePolicy,
} from "@blackveil/core";
import {
  AclTamperedError,
  AgentsYamlSchema,
  assertNotSymlinkOrJunction,
  ConfigYamlSchema,
  getBlackveilHomePaths,
  PolicyYamlSchema,
  probeLiveDaemon,
  resolveBlackveilHome,
  resolveWebDistDir,
  verifyOwnerOnlyAcl,
  verifyOwnerOnlyAcls,
} from "@blackveil/daemon";
import YAML from "yaml";

const execFileAsync = promisify(execFile);

const LOG_TAIL_MAX_BYTES = 512 * 1024;
const LOG_TAIL_MAX_LINES = 500;
const HIGH_INTEGRITY_SID = "S-1-16-12288";
const SYSTEM_INTEGRITY_SID = "S-1-16-16384";

export type DoctorCheckStatus = "pass" | "warn" | "fail";

export type DoctorCheckCategory =
  | "filesystem_acl"
  | "privilege"
  | "config_policy"
  | "database"
  | "bundle"
  | "live_daemon"
  | "log_hygiene";

export interface DoctorCheckResult {
  readonly id: string;
  readonly category: DoctorCheckCategory;
  readonly title: string;
  readonly status: DoctorCheckStatus;
  readonly securityCritical: boolean;
  readonly message: string;
  readonly details?: Record<string, unknown>;
}

export interface DoctorReport {
  readonly ok: boolean;
  readonly overall_status: DoctorCheckStatus;
  readonly exit_code: 0 | 2;
  readonly security_mode: boolean;
  readonly blackveil_home: string;
  readonly checked_at: string;
  readonly summary: {
    readonly total: number;
    readonly pass: number;
    readonly warn: number;
    readonly fail: number;
  };
  readonly checks: readonly DoctorCheckResult[];
}

export interface RunDoctorOptions {
  readonly blackveilHome?: string;
  readonly security?: boolean;
  readonly env?: NodeJS.ProcessEnv;
}

export class DoctorSecurityFailureError extends Error {
  readonly exitCode = 2 as const;
  readonly report: DoctorReport;

  constructor(report: DoctorReport) {
    super(`blackveil doctor detected ${report.summary.fail} security/diagnostic failure(s)`);
    this.name = "DoctorSecurityFailureError";
    this.report = report;
  }
}

interface RawHttpProbeResult {
  status: number;
  headers: http.IncomingHttpHeaders;
  bodyText: string;
}

async function httpRequestRaw(options: {
  port: number;
  method: "GET" | "POST";
  path: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
}): Promise<RawHttpProbeResult> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    const req = http.request(
      {
        host: "127.0.0.1",
        port: options.port,
        method: options.method,
        path: options.path,
        agent: false,
        headers: {
          Host: `127.0.0.1:${options.port}`,
          Connection: "close",
          ...options.headers,
        },
      },
      (res) => {
        res.on("data", (chunk: Buffer | string) => {
          chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
        });
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            bodyText: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );

    req.setTimeout(options.timeoutMs ?? 4_000, () => {
      req.destroy(new Error(`HTTP probe timed out for ${options.method} ${options.path}`));
    });
    req.on("error", reject);
    req.end();
  });
}

function parseEnvFlag(raw: string | undefined): boolean {
  if (!raw) return false;
  const norm = raw.trim().toLowerCase();
  return norm === "1" || norm === "true";
}

async function checkWindowsIntegrityLevel(): Promise<DoctorCheckResult> {
  if (process.platform !== "win32") {
    const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
    return {
      id: "privilege.integrity_level",
      category: "privilege",
      title: "Process Integrity Level",
      status: isRoot ? "warn" : "pass",
      securityCritical: false,
      message: isRoot
        ? "Running as root; BLACKVEIL should run as a standard unprivileged user"
        : "Standard non-root user verified",
    };
  }

  try {
    const { stdout } = await execFileAsync("whoami", ["/groups", "/fo", "csv", "/nh"], {
      windowsHide: true,
      encoding: "utf8",
      timeout: 5_000,
    });
    const elevated = stdout.includes(HIGH_INTEGRITY_SID) || stdout.includes(SYSTEM_INTEGRITY_SID);
    return {
      id: "privilege.integrity_level",
      category: "privilege",
      title: "Windows Integrity Level",
      status: elevated ? "warn" : "pass",
      securityCritical: false,
      message: elevated
        ? "Running elevated (High/System integrity); run BLACKVEIL at Standard User (Medium) integrity"
        : "Standard User (Medium) integrity verified",
      details: { elevated },
    };
  } catch (err) {
    return {
      id: "privilege.integrity_level",
      category: "privilege",
      title: "Windows Integrity Level",
      status: "warn",
      securityCritical: false,
      message: `Unable to query process integrity level: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

async function checkFilesystemAndAcls(homeDir: string): Promise<{
  checks: DoctorCheckResult[];
  homeValid: boolean;
}> {
  const checks: DoctorCheckResult[] = [];
  const paths = getBlackveilHomePaths(homeDir);
  let homeValid = false;

  // 1. BLACKVEIL_HOME root directory (strict PROTECTED_DACL)
  if (!fsSync.existsSync(paths.homeDir)) {
    checks.push({
      id: "acl.blackveil_home",
      category: "filesystem_acl",
      title: "BLACKVEIL_HOME NTFS ACL",
      status: "fail",
      securityCritical: true,
      message: `BLACKVEIL_HOME does not exist at '${paths.homeDir}' (run 'blackveil init')`,
    });
    return { checks, homeValid: false };
  }

  try {
    await verifyOwnerOnlyAcl(paths.homeDir, { requireProtectedDacl: true });
    homeValid = true;
    checks.push({
      id: "acl.blackveil_home",
      category: "filesystem_acl",
      title: "BLACKVEIL_HOME NTFS ACL",
      status: "pass",
      securityCritical: true,
      message: "Owner-only PROTECTED_DACL verified with zero symlink/junction escapes",
      details: { path: paths.homeDir },
    });
  } catch (err) {
    checks.push({
      id: "acl.blackveil_home",
      category: "filesystem_acl",
      title: "BLACKVEIL_HOME NTFS ACL",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
      details: { path: paths.homeDir },
    });
  }

  // 2. auth.token (strict PROTECTED_DACL when present)
  try {
    await assertNotSymlinkOrJunction(paths.authTokenPath);
    if (!fsSync.existsSync(paths.authTokenPath)) {
      checks.push({
        id: "acl.auth_token",
        category: "filesystem_acl",
        title: "auth.token NTFS ACL",
        status: "pass",
        securityCritical: true,
        message: "auth.token not present (daemon offline)",
      });
    } else {
      await verifyOwnerOnlyAcl(paths.authTokenPath, { requireProtectedDacl: true });
      checks.push({
        id: "acl.auth_token",
        category: "filesystem_acl",
        title: "auth.token NTFS ACL",
        status: "pass",
        securityCritical: true,
        message: "auth.token holds strict owner-only PROTECTED_DACL",
        details: { path: paths.authTokenPath },
      });
    }
  } catch (err) {
    checks.push({
      id: "acl.auth_token",
      category: "filesystem_acl",
      title: "auth.token NTFS ACL",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
      details: { path: paths.authTokenPath },
    });
  }

  // 3. daemon.json (strict PROTECTED_DACL + containment check when present)
  try {
    await assertNotSymlinkOrJunction(paths.daemonJsonPath);
    if (!fsSync.existsSync(paths.daemonJsonPath)) {
      checks.push({
        id: "acl.daemon_json",
        category: "filesystem_acl",
        title: "daemon.json NTFS ACL",
        status: "pass",
        securityCritical: true,
        message: "daemon.json not present (daemon offline)",
      });
    } else {
      await verifyOwnerOnlyAcl(paths.daemonJsonPath, { requireProtectedDacl: true });
      const rawJson = await fs.readFile(paths.daemonJsonPath, "utf8");
      const parsed = JSON.parse(rawJson) as { token_path?: unknown };
      if (typeof parsed.token_path === "string" && parsed.token_path.trim().length > 0) {
        const canonicalHome = canonicalizeTargetPath(paths.homeDir);
        const canonicalToken = canonicalizeTargetPath(parsed.token_path);
        if (
          canonicalToken.hadSymlinkOrJunction ||
          !isPathWithinRoot(canonicalToken, canonicalHome)
        ) {
          throw new AclTamperedError(
            parsed.token_path,
            `daemon.json token_path escapes BLACKVEIL_HOME (${paths.homeDir})`,
          );
        }
      }
      checks.push({
        id: "acl.daemon_json",
        category: "filesystem_acl",
        title: "daemon.json NTFS ACL",
        status: "pass",
        securityCritical: true,
        message: "daemon.json holds strict owner-only PROTECTED_DACL and contained token_path",
        details: { path: paths.daemonJsonPath },
      });
    }
  } catch (err) {
    checks.push({
      id: "acl.daemon_json",
      category: "filesystem_acl",
      title: "daemon.json NTFS ACL",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
      details: { path: paths.daemonJsonPath },
    });
  }

  // 4. brain.db (+ sidecars and core BLACKVEIL_HOME subdirectories)
  if (!fsSync.existsSync(paths.dbPath)) {
    checks.push({
      id: "acl.brain_db",
      category: "filesystem_acl",
      title: "brain.db & Subdirectory NTFS ACLs",
      status: "fail",
      securityCritical: true,
      message: `brain.db missing at '${paths.dbPath}' (run 'blackveil init')`,
    });
  } else {
    try {
      await verifyOwnerOnlyAcls([
        { path: paths.dbPath, requireProtectedDacl: false },
        { path: `${paths.dbPath}-wal`, requireProtectedDacl: false },
        { path: `${paths.dbPath}-shm`, requireProtectedDacl: false },
        { path: paths.logsDir, requireProtectedDacl: false },
        { path: paths.tmpDir, requireProtectedDacl: false },
        { path: paths.backupsDir, requireProtectedDacl: false },
        { path: paths.snapshotsDir, requireProtectedDacl: false },
        { path: paths.worktreesDir, requireProtectedDacl: false },
      ]);
      checks.push({
        id: "acl.brain_db",
        category: "filesystem_acl",
        title: "brain.db & Subdirectory NTFS ACLs",
        status: "pass",
        securityCritical: true,
        message: "brain.db and BLACKVEIL_HOME subdirectories hold owner-only ACLs",
      });
    } catch (err) {
      checks.push({
        id: "acl.brain_db",
        category: "filesystem_acl",
        title: "brain.db & Subdirectory NTFS ACLs",
        status: "fail",
        securityCritical: true,
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // 5. browser_profiles/ (if present, strict PROTECTED_DACL + zero symlinks/junctions)
  const browserProfilesDir = path.join(paths.homeDir, "browser_profiles");
  try {
    await assertNotSymlinkOrJunction(browserProfilesDir);
    if (!fsSync.existsSync(browserProfilesDir)) {
      checks.push({
        id: "acl.browser_profiles",
        category: "filesystem_acl",
        title: "browser_profiles/ NTFS ACL",
        status: "pass",
        securityCritical: true,
        message: "browser_profiles/ not present (no isolated browser sessions created)",
      });
    } else {
      const targets: Array<{ path: string; requireProtectedDacl: boolean }> = [
        { path: browserProfilesDir, requireProtectedDacl: true },
      ];
      const entries = await fs.readdir(browserProfilesDir, { withFileTypes: true });
      for (const entry of entries) {
        const sub = path.join(browserProfilesDir, entry.name);
        await assertNotSymlinkOrJunction(sub);
        if (entry.isDirectory()) {
          targets.push({ path: sub, requireProtectedDacl: true });
        }
      }
      await verifyOwnerOnlyAcls(targets);
      checks.push({
        id: "acl.browser_profiles",
        category: "filesystem_acl",
        title: "browser_profiles/ NTFS ACL",
        status: "pass",
        securityCritical: true,
        message: `Verified strict PROTECTED_DACL across browser_profiles/ (${targets.length} path(s))`,
      });
    }
  } catch (err) {
    checks.push({
      id: "acl.browser_profiles",
      category: "filesystem_acl",
      title: "browser_profiles/ NTFS ACL",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
      details: { path: browserProfilesDir },
    });
  }

  return { checks, homeValid };
}

function scanConfigTextForSecrets(rawText: string): {
  leaked: boolean;
  categories: Partial<Record<RedactionCategory, number>>;
} {
  // Strip safe secret_ref placeholders (`cred://blackveil/<key>` and `${ENV_VAR}`) before scanning.
  const sanitizedForScan = rawText
    .replace(/cred:\/\/blackveil\/[a-zA-Z0-9._-]+/g, "CRED_REF_OK")
    .replace(/\$\{[A-Z0-9_]+\}/g, "ENV_REF_OK");

  const redactor = new SecretRedactionFilter();
  const res = redactor.redactText(sanitizedForScan);
  return {
    leaked: res.count > 0,
    categories: res.categories,
  };
}

async function checkConfigsAndPolicy(homeDir: string): Promise<DoctorCheckResult[]> {
  const checks: DoctorCheckResult[] = [];
  const paths = getBlackveilHomePaths(homeDir);

  // 1. config.yaml
  try {
    await assertNotSymlinkOrJunction(paths.configPath);
    if (!fsSync.existsSync(paths.configPath)) {
      throw new Error(`Missing config.yaml at '${paths.configPath}'`);
    }
    const rawConfig = await fs.readFile(paths.configPath, "utf8");
    const parsed = ConfigYamlSchema.parse(YAML.parse(rawConfig));
    const secretScan = scanConfigTextForSecrets(rawConfig);
    if (secretScan.leaked) {
      throw new Error(
        `Plaintext secret pattern detected in config.yaml (${Object.keys(secretScan.categories).join(", ")})`,
      );
    }
    checks.push({
      id: "config.config_yaml",
      category: "config_policy",
      title: "config.yaml Schema & Secret Hygiene",
      status: "pass",
      securityCritical: true,
      message: `Valid config.yaml (v${parsed.version}, port=${parsed.port}, local_only=${parsed.local_only})`,
    });
  } catch (err) {
    checks.push({
      id: "config.config_yaml",
      category: "config_policy",
      title: "config.yaml Schema & Secret Hygiene",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    });
  }

  // 2. policy.yaml (strict Zod schema + zero monotonic blacklist negations)
  try {
    await assertNotSymlinkOrJunction(paths.policyPath);
    if (!fsSync.existsSync(paths.policyPath)) {
      throw new Error(`Missing policy.yaml at '${paths.policyPath}'`);
    }
    const rawPolicy = await fs.readFile(paths.policyPath, "utf8");
    const parsedPolicy = PolicyYamlSchema.parse(YAML.parse(rawPolicy));
    const compiled = validateAndCompilePolicy(parsedPolicy);
    checks.push({
      id: "config.policy_yaml",
      category: "config_policy",
      title: "policy.yaml Schema & Monotonic Blacklists",
      status: "pass",
      securityCritical: true,
      message: `Valid policy.yaml (preset=${compiled.defaultTrustPreset}, custom_rules=${compiled.customPaths.length + compiled.customWindows.length + compiled.customDomains.length})`,
    });
  } catch (err) {
    checks.push({
      id: "config.policy_yaml",
      category: "config_policy",
      title: "policy.yaml Schema & Monotonic Blacklists",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    });
  }

  // 3. agents.yaml (strict schema + cred://blackveil/<key> or ${ENV_VAR} enforcement)
  try {
    await assertNotSymlinkOrJunction(paths.agentsPath);
    if (!fsSync.existsSync(paths.agentsPath)) {
      throw new Error(`Missing agents.yaml at '${paths.agentsPath}'`);
    }
    const rawAgents = await fs.readFile(paths.agentsPath, "utf8");
    const parsedAgents = AgentsYamlSchema.parse(YAML.parse(rawAgents));
    const secretScan = scanConfigTextForSecrets(rawAgents);
    if (secretScan.leaked) {
      throw new Error(
        `Plaintext secret pattern detected in agents.yaml (${Object.keys(secretScan.categories).join(", ")})`,
      );
    }
    checks.push({
      id: "config.agents_yaml",
      category: "config_policy",
      title: "agents.yaml Schema & Secret Ref Hygiene",
      status: "pass",
      securityCritical: true,
      message: `Valid agents.yaml (v${parsedAgents.version}, agents=${parsedAgents.agents.length}, zero plaintext secrets)`,
    });
  } catch (err) {
    checks.push({
      id: "config.agents_yaml",
      category: "config_policy",
      title: "agents.yaml Schema & Secret Ref Hygiene",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    });
  }

  return checks;
}

function checkDatabaseHealth(homeDir: string): DoctorCheckResult {
  const paths = getBlackveilHomePaths(homeDir);
  if (!fsSync.existsSync(paths.dbPath)) {
    return {
      id: "database.brain_db",
      category: "database",
      title: "brain.db Integrity & Pragmas",
      status: "fail",
      securityCritical: true,
      message: `brain.db not found at '${paths.dbPath}'`,
    };
  }

  try {
    const report = inspectDatabaseHealth(paths.dbPath);
    const failures: string[] = [];
    if (!report.integrityOk) {
      failures.push(`integrity_check=${report.integrityMessage}`);
    }
    if (report.journalMode !== "wal") {
      failures.push(`journal_mode=${report.journalMode} (expected wal)`);
    }
    if (!report.foreignKeysEnabled) {
      failures.push("foreign_keys != 1");
    }
    if (report.foreignKeyViolationsCount > 0) {
      failures.push(`foreign_key_check found ${report.foreignKeyViolationsCount} violation(s)`);
    }
    if (!report.checksumsValid) {
      failures.push(report.checksumError ?? "migration checksum mismatch");
    }
    if (report.migrationVersion !== report.expectedMigrationVersion) {
      failures.push(
        `migration version ${report.migrationVersion} != expected ${report.expectedMigrationVersion}`,
      );
    }

    if (failures.length > 0) {
      return {
        id: "database.brain_db",
        category: "database",
        title: "brain.db Integrity & Pragmas",
        status: "fail",
        securityCritical: true,
        message: failures.join("; "),
        details: { ...report },
      };
    }

    return {
      id: "database.brain_db",
      category: "database",
      title: "brain.db Integrity & Pragmas",
      status: "pass",
      securityCritical: true,
      message: `integrity_check=ok, journal_mode=wal, foreign_keys=1, schema_v${report.migrationVersion}`,
      details: { ...report },
    };
  } catch (err) {
    return {
      id: "database.brain_db",
      category: "database",
      title: "brain.db Integrity & Pragmas",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    };
  }
}

function checkDriverAndWebBundles(env: NodeJS.ProcessEnv, security: boolean): DoctorCheckResult[] {
  const checks: DoctorCheckResult[] = [];

  // 1. Driver binary resolution, containment, full PE header, and SHA256SUMS.txt verification
  try {
    const resolved = resolveDriverBinary({ env });
    const peCheck = validateWindowsPeHeader(resolved.path);
    if (!peCheck.valid) {
      throw new Error(`Invalid driver PE binary at '${resolved.path}': ${peCheck.reason}`);
    }
    if (security && resolved.source === "packaged" && resolved.sha256Verified !== true) {
      throw new Error(
        `Packaged driver at '${resolved.path}' is missing SHA256SUMS.txt verification`,
      );
    }
    checks.push({
      id: "bundle.driver",
      category: "bundle",
      title: "Native Driver Binary & PE Validation",
      status: "pass",
      securityCritical: true,
      message: `Resolved ${resolved.source} (${resolved.profile}) at ${resolved.path}${resolved.sha256Verified ? " (SHA256SUMS.txt verified)" : ""}`,
      details: {
        path: resolved.path,
        profile: resolved.profile,
        source: resolved.source,
        sha256_verified: resolved.sha256Verified ?? false,
        ...(resolved.sha256 !== undefined ? { sha256: resolved.sha256 } : {}),
      },
    });
  } catch (err) {
    checks.push({
      id: "bundle.driver",
      category: "bundle",
      title: "Native Driver Binary & PE Validation",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    });
  }

  // 2. Web Control Center static bundle presence
  const webDistDir = resolveWebDistDir();
  if (!webDistDir) {
    checks.push({
      id: "bundle.web_dist",
      category: "bundle",
      title: "Web Control Center Bundle (web/dist)",
      status: "fail",
      securityCritical: true,
      message: "web/dist/index.html not found; run 'pnpm build' or reinstall blackveil-os",
    });
  } else {
    const indexPath = path.join(webDistDir, "index.html");
    checks.push({
      id: "bundle.web_dist",
      category: "bundle",
      title: "Web Control Center Bundle (web/dist)",
      status: "pass",
      securityCritical: true,
      message: `Resolved Control Center assets at ${webDistDir}`,
      details: { web_dist_dir: webDistDir, index_html: indexPath },
    });
  }

  return checks;
}

async function checkTmpOrphans(homeDir: string, daemonLive: boolean): Promise<DoctorCheckResult> {
  const paths = getBlackveilHomePaths(homeDir);
  if (!fsSync.existsSync(paths.tmpDir)) {
    return {
      id: "filesystem.tmp_orphans",
      category: "filesystem_acl",
      title: "Temporary Artifact Hygiene (tmp/)",
      status: "pass",
      securityCritical: false,
      message: "tmp/ directory not present",
    };
  }
  const entries = await fs.readdir(paths.tmpDir, { withFileTypes: true });
  if (entries.length > 0 && !daemonLive) {
    return {
      id: "filesystem.tmp_orphans",
      category: "filesystem_acl",
      title: "Temporary Artifact Hygiene (tmp/)",
      status: "warn",
      securityCritical: false,
      message: `Found ${entries.length} orphaned file(s)/dir(s) in tmp/ while daemon is offline (swept on next 'blackveil up')`,
      details: { count: entries.length },
    };
  }
  return {
    id: "filesystem.tmp_orphans",
    category: "filesystem_acl",
    title: "Temporary Artifact Hygiene (tmp/)",
    status: "pass",
    securityCritical: false,
    message: entries.length === 0 ? "tmp/ is clean" : `${entries.length} active tmp/ entry(s)`,
    details: { count: entries.length },
  };
}

async function runOfflineDriverSelfTest(env: NodeJS.ProcessEnv): Promise<DoctorCheckResult> {
  if (parseEnvFlag(env.BLACKVEIL_SAFE_MODE)) {
    return {
      id: "live.driver_self_test",
      category: "live_daemon",
      title: "Sidecar Protocol & Job Object Self-Test",
      status: "warn",
      securityCritical: false,
      message: "Skipped offline driver self-test because BLACKVEIL_SAFE_MODE=1",
    };
  }

  const client = new RustDriverRpcClient({
    resolveOptions: { env },
    autoRestart: false,
    pingIntervalMs: 0,
  });

  try {
    const caps = await client.start();
    if (caps.protocol_version !== 1) {
      return {
        id: "live.driver_self_test",
        category: "live_daemon",
        title: "Sidecar Protocol & Job Object Self-Test",
        status: "fail",
        securityCritical: true,
        message: `Unexpected driver protocol_version=${caps.protocol_version} (expected 1)`,
      };
    }

    // Spawn a benign short-lived child inside a Job Object and terminate via proc.killAll
    const spawned = await client.proc.spawn({
      span_id: "spn_01JZXDOCTOR0000000000000001",
      cmd: process.execPath,
      args: ["-e", "setInterval(() => {}, 1000);"],
      cwd: process.cwd(),
      env_allowlist: ["SYSTEMROOT", "WINDIR"],
      pty: false,
    });
    const killed = await client.proc.killAll({ reason: "doctor_self_test" });
    return {
      id: "live.driver_self_test",
      category: "live_daemon",
      title: "Sidecar Protocol & Job Object Self-Test",
      status: "pass",
      securityCritical: true,
      message: `protocol_version=${caps.protocol_version}, driver_version=${caps.driver_version}, Job Object spawn/kill verified (pid=${spawned.pid}, terminated=${killed.terminated_jobs})`,
      details: {
        protocol_version: caps.protocol_version,
        driver_version: caps.driver_version,
        terminated_jobs: killed.terminated_jobs,
      },
    };
  } catch (err) {
    return {
      id: "live.driver_self_test",
      category: "live_daemon",
      title: "Sidecar Protocol & Job Object Self-Test",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    };
  } finally {
    await client.shutdown(1_500).catch(() => {});
  }
}

async function checkLiveDaemonPosture(
  homeDir: string,
  security: boolean,
  env: NodeJS.ProcessEnv,
): Promise<{ checks: DoctorCheckResult[]; daemonLive: boolean }> {
  const paths = getBlackveilHomePaths(homeDir);
  const envLocalOnlyLocked = parseEnvFlag(env.BLACKVEIL_LOCAL_ONLY);

  let probe: Awaited<ReturnType<typeof probeLiveDaemon>>;
  try {
    probe = await probeLiveDaemon(paths.daemonJsonPath, 2_000);
  } catch (err) {
    return {
      daemonLive: false,
      checks: [
        {
          id: "live.daemon_posture",
          category: "live_daemon",
          title: "Live Daemon Security Posture",
          status: "fail",
          securityCritical: true,
          message: err instanceof Error ? err.message : String(err),
        },
      ],
    };
  }

  if (!probe.live) {
    const offlineChecks: DoctorCheckResult[] = [
      {
        id: "live.daemon_posture",
        category: "live_daemon",
        title: "Live Daemon Security Posture",
        status: "warn",
        securityCritical: false,
        message: "blackveild is offline (live HTTP/CSP/auth perimeter probes skipped)",
        details: {
          running: false,
          local_only_env_locked: envLocalOnlyLocked,
        },
      },
    ];
    if (security) {
      offlineChecks.push(await runOfflineDriverSelfTest(env));
    }
    return { checks: offlineChecks, daemonLive: false };
  }

  const port = probe.info.port;
  const checks: DoctorCheckResult[] = [];

  // 1. /healthz minimal response + zero CORS
  try {
    const healthz = await httpRequestRaw({ port, method: "GET", path: "/healthz" });
    const acao = healthz.headers["access-control-allow-origin"];
    const parsed = JSON.parse(healthz.bodyText) as Record<string, unknown>;
    const keys = Object.keys(parsed).sort();
    const isMinimal =
      healthz.status === 200 &&
      keys.length === 2 &&
      keys[0] === "ok" &&
      keys[1] === "status" &&
      parsed.ok === true &&
      parsed.status === "up";
    if (!isMinimal) {
      throw new Error(
        `/healthz returned non-minimal payload or unexpected status ${healthz.status}`,
      );
    }
    if (acao !== undefined) {
      throw new Error(`/healthz emitted forbidden Access-Control-Allow-Origin header`);
    }
    checks.push({
      id: "live.healthz_perimeter",
      category: "live_daemon",
      title: "Loopback /healthz & Zero-CORS Guard",
      status: "pass",
      securityCritical: true,
      message: `127.0.0.1:${port}/healthz minimal { ok: true, status: "up" } verified with zero CORS headers`,
      details: { port },
    });
  } catch (err) {
    checks.push({
      id: "live.healthz_perimeter",
      category: "live_daemon",
      title: "Loopback /healthz & Zero-CORS Guard",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    });
  }

  // 2. Unauthenticated /api/v1/status and /%61pi/v1/status must both return 401
  try {
    const [rawApi, encodedApi] = await Promise.all([
      httpRequestRaw({ port, method: "GET", path: "/api/v1/status" }),
      httpRequestRaw({ port, method: "GET", path: "/%61pi/v1/status" }),
    ]);
    if (rawApi.status !== 401) {
      throw new Error(
        `Unauthenticated GET /api/v1/status returned ${rawApi.status} (expected 401)`,
      );
    }
    if (encodedApi.status !== 401) {
      throw new Error(
        `Unauthenticated GET /%61pi/v1/status returned ${encodedApi.status} (expected 401)`,
      );
    }
    if (
      rawApi.headers["access-control-allow-origin"] !== undefined ||
      encodedApi.headers["access-control-allow-origin"] !== undefined
    ) {
      throw new Error("Unauthorized /api/v1/status response emitted forbidden CORS header");
    }
    checks.push({
      id: "live.auth_gate",
      category: "live_daemon",
      title: "Unauthenticated & Percent-Encoded Auth Gate",
      status: "pass",
      securityCritical: true,
      message: "Both /api/v1/status and /%61pi/v1/status fail closed with 401 and zero CORS",
    });
  } catch (err) {
    checks.push({
      id: "live.auth_gate",
      category: "live_daemon",
      title: "Unauthenticated & Percent-Encoded Auth Gate",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    });
  }

  // 3. UI GET / strict CSP + security headers
  try {
    const uiRes = await httpRequestRaw({ port, method: "GET", path: "/" });
    const csp = String(uiRes.headers["content-security-policy"] ?? "");
    const xfo = String(uiRes.headers["x-frame-options"] ?? "");
    const xcto = String(uiRes.headers["x-content-type-options"] ?? "");
    const acao = uiRes.headers["access-control-allow-origin"];

    const failures: string[] = [];
    const cspLower = csp.toLowerCase();
    if (uiRes.status !== 200) {
      failures.push(`GET / returned status ${uiRes.status}`);
    }
    if (!cspLower.includes("script-src 'self'")) {
      failures.push("CSP missing script-src 'self'");
    }
    if (!cspLower.includes("frame-ancestors 'none'")) {
      failures.push("CSP missing frame-ancestors 'none'");
    }
    if (!cspLower.includes("object-src 'none'")) {
      failures.push("CSP missing object-src 'none'");
    }
    if (cspLower.includes("'unsafe-inline'")) {
      failures.push("CSP contains forbidden 'unsafe-inline'");
    }
    if (xfo.toUpperCase() !== "DENY") {
      failures.push(`X-Frame-Options='${xfo}' (expected DENY)`);
    }
    if (xcto.toLowerCase() !== "nosniff") {
      failures.push(`X-Content-Type-Options='${xcto}' (expected nosniff)`);
    }
    if (acao !== undefined) {
      failures.push("UI response emitted forbidden Access-Control-Allow-Origin header");
    }

    if (failures.length > 0) {
      throw new Error(failures.join("; "));
    }

    checks.push({
      id: "live.ui_csp_headers",
      category: "live_daemon",
      title: "UI Strict CSP & Framing Headers",
      status: "pass",
      securityCritical: true,
      message:
        "GET / enforces script-src 'self', frame-ancestors 'none', object-src 'none', zero 'unsafe-inline', DENY, nosniff, zero CORS",
    });
  } catch (err) {
    checks.push({
      id: "live.ui_csp_headers",
      category: "live_daemon",
      title: "UI Strict CSP & Framing Headers",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    });
  }

  // 4. Authenticated /api/v1/status: driver_status + local_only / BLACKVEIL_LOCAL_ONLY lock state
  try {
    await verifyOwnerOnlyAcl(probe.info.token_path, { requireProtectedDacl: true });
    const token = (await fs.readFile(probe.info.token_path, "utf8")).trim();
    const statusRes = await httpRequestRaw({
      port,
      method: "GET",
      path: "/api/v1/status",
      headers: { Authorization: `Bearer ${token}` },
    });
    if (statusRes.status !== 200) {
      throw new Error(`Authenticated GET /api/v1/status returned ${statusRes.status}`);
    }
    const envelope = JSON.parse(statusRes.bodyText) as {
      ok: boolean;
      data?: {
        daemon_mode: string;
        driver_status: string;
        local_only: boolean;
        local_only_locked: boolean;
      };
    };
    const data = envelope.data;
    if (!envelope.ok || !data) {
      throw new Error("Invalid /api/v1/status response envelope");
    }

    const driverReady = data.driver_status === "ready";
    const driverWarn = data.driver_status === "safe_mode";
    checks.push({
      id: "live.driver_status",
      category: "live_daemon",
      title: "Live Driver & Daemon Mode",
      status: driverReady ? "pass" : driverWarn ? "warn" : "fail",
      securityCritical: !driverReady && !driverWarn,
      message: driverReady
        ? `driver_status=ready, daemon_mode=${data.daemon_mode}`
        : driverWarn
          ? `daemon_mode=${data.daemon_mode}, driver_status=safe_mode (desktop/process isolation degraded)`
          : `Unexpected driver_status=${data.driver_status}, daemon_mode=${data.daemon_mode}`,
      details: {
        driver_status: data.driver_status,
        daemon_mode: data.daemon_mode,
        pid: probe.info.pid,
      },
    });

    checks.push({
      id: "live.local_only_state",
      category: "live_daemon",
      title: "Local-Only & Env Lock State",
      status: "pass",
      securityCritical: false,
      message: `local_only=${data.local_only}, BLACKVEIL_LOCAL_ONLY_locked=${data.local_only_locked}`,
      details: {
        local_only: data.local_only,
        local_only_locked: data.local_only_locked,
        env_local_only: envLocalOnlyLocked,
      },
    });
  } catch (err) {
    checks.push({
      id: "live.driver_status",
      category: "live_daemon",
      title: "Live Driver & Local-Only State",
      status: "fail",
      securityCritical: true,
      message: err instanceof Error ? err.message : String(err),
    });
  }

  return { checks, daemonLive: true };
}

async function readTailLines(filePath: string): Promise<string[]> {
  const stat = await fs.stat(filePath);
  if (stat.size === 0) return [];
  const start = Math.max(0, stat.size - LOG_TAIL_MAX_BYTES);
  const length = stat.size - start;
  const handle = await fs.open(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(length);
    const { bytesRead } = await handle.read(buf, 0, length, start);
    const text = buf.subarray(0, bytesRead).toString("utf8");
    const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
    if (start > 0 && lines.length > 0) {
      // Discard potentially truncated first line from byte slice.
      lines.shift();
    }
    return lines.slice(-LOG_TAIL_MAX_LINES);
  } finally {
    await handle.close();
  }
}

async function checkLogRedactionHygiene(homeDir: string): Promise<DoctorCheckResult> {
  const paths = getBlackveilHomePaths(homeDir);
  const redactor = new SecretRedactionFilter();

  let rawAuthToken: string | null = null;
  if (fsSync.existsSync(paths.authTokenPath)) {
    try {
      await assertNotSymlinkOrJunction(paths.authTokenPath);
      const token = (await fs.readFile(paths.authTokenPath, "utf8")).trim();
      if (token.length > 0) {
        rawAuthToken = token;
        redactor.registerSecret(token, "auth.token");
      }
    } catch {
      // ACL/symlink check already handles unreadable/tampered auth.token
    }
  }

  const logFiles = ["daemon.jsonl", "driver.jsonl", "security.jsonl"];
  const scannedFiles: string[] = [];
  const leakFindings: Array<{
    file: string;
    leaked_lines: number;
    categories: string[];
  }> = [];
  const logAccessErrors: Array<{ file: string; reason: string }> = [];

  for (const filename of logFiles) {
    const fullPath = path.join(paths.logsDir, filename);
    let stat: fsSync.Stats | null = null;
    try {
      stat = await fs.lstat(fullPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      logAccessErrors.push({
        file: filename,
        reason: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    try {
      if (stat.isSymbolicLink()) {
        throw new AclTamperedError(
          fullPath,
          "symbolic link or NTFS junction is forbidden in BLACKVEIL_HOME",
        );
      }
      await assertNotSymlinkOrJunction(fullPath);
      scannedFiles.push(filename);
      const lines = await readTailLines(fullPath);

      let leakedCount = 0;
      const categoriesSet = new Set<string>();

      for (const line of lines) {
        if (rawAuthToken !== null && line.includes(rawAuthToken)) {
          leakedCount += 1;
          categoriesSet.add("AUTH_TOKEN");
          continue;
        }

        let parsed: unknown = null;
        let parsedOk = false;
        try {
          parsed = JSON.parse(line);
          parsedOk = true;
        } catch {
          parsedOk = false;
        }

        const scanRes =
          parsedOk && parsed !== null && typeof parsed === "object"
            ? redactor.redactValue(parsed)
            : redactor.redactText(line);

        if (scanRes.count > 0) {
          leakedCount += 1;
          for (const cat of Object.keys(scanRes.categories)) {
            categoriesSet.add(cat);
          }
        }
      }

      if (leakedCount > 0) {
        leakFindings.push({
          file: filename,
          leaked_lines: leakedCount,
          categories: [...categoriesSet],
        });
      }
    } catch (err) {
      logAccessErrors.push({
        file: filename,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  if (logAccessErrors.length > 0 || leakFindings.length > 0) {
    const parts: string[] = [];
    if (logAccessErrors.length > 0) {
      parts.push(
        `Unsafe or unreadable log file(s): ${logAccessErrors.map((e) => `${e.file} (${e.reason})`).join("; ")}`,
      );
    }
    if (leakFindings.length > 0) {
      parts.push(
        `Detected unredacted secret/token pattern(s) in ${leakFindings.map((f) => `${f.file} (${f.leaked_lines} line(s): ${f.categories.join(",")})`).join("; ")}`,
      );
    }
    return {
      id: "logs.redaction_hygiene",
      category: "log_hygiene",
      title: "Log Redaction Hygiene (daemon/driver/security)",
      status: "fail",
      securityCritical: true,
      message: parts.join("; "),
      details: {
        scanned_files: scannedFiles,
        findings: leakFindings,
        access_errors: logAccessErrors,
      },
    };
  }

  return {
    id: "logs.redaction_hygiene",
    category: "log_hygiene",
    title: "Log Redaction Hygiene (daemon/driver/security)",
    status: "pass",
    securityCritical: true,
    message:
      scannedFiles.length > 0
        ? `Scanned recent lines across ${scannedFiles.join(", ")}: zero leaked tokens or secret patterns`
        : "No JSONL log files present yet",
    details: { scanned_files: scannedFiles },
  };
}

/**
 * Executes comprehensive offline + live diagnostics for `blackveil doctor [--security] [--json]`.
 */
export async function runDoctorDiagnostics(options: RunDoctorOptions = {}): Promise<DoctorReport> {
  const env = options.env ?? process.env;
  const security = options.security ?? false;
  const homeDir = resolveBlackveilHome(options.blackveilHome ?? env.BLACKVEIL_HOME);

  const checks: DoctorCheckResult[] = [];
  const paths = getBlackveilHomePaths(homeDir);
  const homeExistsAndSafe =
    fsSync.existsSync(paths.homeDir) && !fsSync.lstatSync(paths.homeDir).isSymbolicLink();

  const aclResult = await checkFilesystemAndAcls(homeDir);
  checks.push(...aclResult.checks);

  checks.push(await checkWindowsIntegrityLevel());

  if (homeExistsAndSafe) {
    checks.push(...(await checkConfigsAndPolicy(homeDir)));
    checks.push(checkDatabaseHealth(homeDir));
  }

  checks.push(...checkDriverAndWebBundles(env, security));

  const liveResult = await checkLiveDaemonPosture(homeDir, security, env);
  checks.push(...liveResult.checks);

  if (homeExistsAndSafe) {
    checks.push(await checkTmpOrphans(homeDir, liveResult.daemonLive));
    if (security) {
      checks.push(await checkLogRedactionHygiene(homeDir));
    }
  }

  const pass = checks.filter((c) => c.status === "pass").length;
  const warn = checks.filter((c) => c.status === "warn").length;
  const fail = checks.filter((c) => c.status === "fail").length;
  const overallStatus: DoctorCheckStatus = fail > 0 ? "fail" : warn > 0 ? "warn" : "pass";
  const exitCode: 0 | 2 = fail > 0 ? 2 : 0;

  return {
    ok: fail === 0,
    overall_status: overallStatus,
    exit_code: exitCode,
    security_mode: security,
    blackveil_home: homeDir,
    checked_at: new Date().toISOString(),
    summary: {
      total: checks.length,
      pass,
      warn,
      fail,
    },
    checks,
  };
}

export function formatDoctorReportText(report: DoctorReport): string {
  const lines: string[] = [
    `BLACKVEIL Doctor (${report.security_mode ? "security" : "standard"}) — ${report.overall_status.toUpperCase()}`,
    `BLACKVEIL_HOME: ${report.blackveil_home}`,
    `Summary: ${report.summary.pass} pass, ${report.summary.warn} warn, ${report.summary.fail} fail (${report.summary.total} total)`,
    "",
  ];

  for (const chk of report.checks) {
    const tag = chk.status === "pass" ? "[PASS]" : chk.status === "warn" ? "[WARN]" : "[FAIL]";
    lines.push(`${tag} ${chk.id}: ${chk.message}`);
  }

  return `${lines.join("\n")}\n`;
}
