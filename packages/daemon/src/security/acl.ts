import { execFile } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const WELL_KNOWN_SYSTEM_SID = "S-1-5-18";
const FORBIDDEN_PUBLIC_SIDS = new Set([
  "S-1-1-0", // Everyone
  "S-1-5-32-545", // BUILTIN\Users
  "S-1-5-11", // Authenticated Users
]);

let cachedUserSid: string | null = null;

export class AclTamperedError extends Error {
  readonly code = "ACL_TAMPERED" as const;
  readonly httpStatus = 403 as const;
  readonly targetPath: string;

  constructor(targetPath: string, reason: string) {
    super(`Owner-only NTFS ACL verification failed on '${targetPath}': ${reason}`);
    this.name = "AclTamperedError";
    this.targetPath = targetPath;
  }
}

function escapePowerShellLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/**
 * Fails closed with `AclTamperedError` if `targetPath` is a symbolic link or NTFS junction.
 * Ignores `ENOENT` so callers can safely pre-check paths that do not exist yet.
 */
export async function assertNotSymlinkOrJunction(targetPath: string): Promise<void> {
  let stat: fsSync.Stats;
  try {
    stat = await fs.lstat(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return;
    }
    throw err;
  }
  if (stat.isSymbolicLink()) {
    throw new AclTamperedError(
      targetPath,
      "symbolic link or NTFS junction is forbidden in BLACKVEIL_HOME",
    );
  }
}

/**
 * Resolves the current Windows user's raw SID (`S-1-5-21-...`) via `whoami /user /fo csv /nh`.
 * Never relies on localized group/account names.
 */
export async function resolveCurrentUserSid(): Promise<string> {
  if (process.platform !== "win32") {
    return String(process.getuid?.() ?? 0);
  }
  if (cachedUserSid !== null) {
    return cachedUserSid;
  }

  const { stdout } = await execFileAsync("whoami", ["/user", "/fo", "csv", "/nh"], {
    windowsHide: true,
    encoding: "utf8",
  });

  const line = stdout.trim().split(/\r?\n/)[0] ?? "";
  const parts = line.split(",");
  const rawSid = (parts[parts.length - 1] ?? "").replace(/"/g, "").trim();
  if (!/^S-1-[0-9-]+$/.test(rawSid)) {
    throw new Error(`Unable to resolve current Windows user SID from whoami output: '${line}'`);
  }

  cachedUserSid = rawSid;
  return rawSid;
}

export interface AclRuleSnapshot {
  sid: string;
  rights: string;
  type: string;
  inherited: boolean;
}

export interface AclInspectionResult {
  path: string;
  protectedDacl: boolean;
  rules: AclRuleSnapshot[];
  error?: string;
}

async function inspectWindowsAcls(paths: readonly string[]): Promise<AclInspectionResult[]> {
  if (paths.length === 0) return [];
  const psPaths = paths.map((p) => escapePowerShellLiteral(p)).join(", ");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    `$targets = @(${psPaths})`,
    "$results = foreach ($t in $targets) {",
    "  try {",
    "    $acl = Get-Acl -LiteralPath $t",
    "    $rules = @($acl.Access | ForEach-Object {",
    "      @{",
    "        sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value",
    "        rights = $_.FileSystemRights.ToString()",
    "        type = $_.AccessControlType.ToString()",
    "        inherited = [bool]$_.IsInherited",
    "      }",
    "    })",
    "    @{ path = $t; protectedDacl = [bool]$acl.AreAccessRulesProtected; rules = $rules }",
    "  } catch {",
    "    @{ path = $t; protectedDacl = $false; rules = @(); error = $_.Exception.Message }",
    "  }",
    "}",
    "@($results) | ConvertTo-Json -Depth 5 -Compress",
  ].join("\n");

  const { stdout } = await execFileAsync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", script],
    {
      windowsHide: true,
      encoding: "utf8",
      maxBuffer: 1024 * 1024,
    },
  );

  const trimmed = stdout.trim();
  if (!trimmed) {
    throw new Error("PowerShell Get-Acl inspection returned empty output");
  }
  const parsed = JSON.parse(trimmed) as AclInspectionResult | AclInspectionResult[];
  return Array.isArray(parsed) ? parsed : [parsed];
}

export interface VerifyAclTarget {
  path: string;
  /**
   * When `true` (default), strictly requires `PROTECTED_DACL` (inheritance disabled and zero inherited ACEs).
   * Set to `false` only for child files/subdirectories inside an already-verified `PROTECTED_DACL` parent.
   */
  requireProtectedDacl?: boolean;
}

export interface VerifyAclOptions {
  /**
   * Default `PROTECTED_DACL` requirement for string targets or targets omitting `requireProtectedDacl`.
   * Defaults to `true`.
   */
  requireProtectedDacl?: boolean;
}

function validateInspection(
  inspection: AclInspectionResult,
  userSid: string,
  requireProtectedDacl = true,
): { ok: boolean; reason?: string; unexpectedSids: string[] } {
  if (inspection.error) {
    return { ok: false, reason: inspection.error, unexpectedSids: [] };
  }
  if (requireProtectedDacl && !inspection.protectedDacl) {
    return {
      ok: false,
      reason: "DACL inheritance is enabled (expected PROTECTED_DACL)",
      unexpectedSids: [],
    };
  }

  const allowedSids = new Set([userSid, WELL_KNOWN_SYSTEM_SID]);
  const unexpectedSids = new Set<string>();
  let hasOwnerFullControl = false;
  let hasSystemFullControl = false;

  for (const rule of inspection.rules) {
    if (requireProtectedDacl && rule.inherited) {
      return {
        ok: false,
        reason: `inherited ACE present for SID ${rule.sid}`,
        unexpectedSids: [],
      };
    }
    if (FORBIDDEN_PUBLIC_SIDS.has(rule.sid) || !allowedSids.has(rule.sid)) {
      unexpectedSids.add(rule.sid);
      continue;
    }
    if (rule.type !== "Allow") {
      return {
        ok: false,
        reason: `${rule.inherited ? "inherited" : "explicit"} ${rule.type} ACE present for SID ${rule.sid}`,
        unexpectedSids: [],
      };
    }
    if (rule.sid === userSid) {
      if (!rule.rights.includes("FullControl")) {
        return {
          ok: false,
          reason: `insufficient Allow rights '${rule.rights}' for owner SID ${userSid}`,
          unexpectedSids: [],
        };
      }
      hasOwnerFullControl = true;
    } else if (rule.sid === WELL_KNOWN_SYSTEM_SID) {
      if (!rule.rights.includes("FullControl")) {
        return {
          ok: false,
          reason: `insufficient Allow rights '${rule.rights}' for SYSTEM SID ${WELL_KNOWN_SYSTEM_SID}`,
          unexpectedSids: [],
        };
      }
      hasSystemFullControl = true;
    }
  }

  if (unexpectedSids.size > 0) {
    const list = [...unexpectedSids];
    return {
      ok: false,
      reason: `permissive or unexpected ACEs found for SID(s): ${list.join(", ")}`,
      unexpectedSids: list,
    };
  }

  if (!hasOwnerFullControl) {
    return {
      ok: false,
      reason: `missing FullControl Allow ACE for owner SID ${userSid}`,
      unexpectedSids: [],
    };
  }

  if (!hasSystemFullControl) {
    return {
      ok: false,
      reason: `missing FullControl Allow ACE for SYSTEM SID ${WELL_KNOWN_SYSTEM_SID}`,
      unexpectedSids: [],
    };
  }

  return { ok: true, unexpectedSids: [] };
}

/**
 * Verifies owner-only NTFS DACLs across one or more paths.
 * Strictly requires `PROTECTED_DACL` by default; callers may set `requireProtectedDacl: false`
 * on child paths inside an already-verified `PROTECTED_DACL` `BLACKVEIL_HOME`.
 * Fails closed with `AclTamperedError` (`ACL_TAMPERED`) if any symlink/junction,
 * permissive/foreign SID ACE, Deny ACE, or disallowed inheritance is detected.
 */
export async function verifyOwnerOnlyAcls(
  targetPaths: readonly (string | VerifyAclTarget)[],
  options: VerifyAclOptions = {},
): Promise<void> {
  const defaultProtected = options.requireProtectedDacl ?? true;
  const deduped = new Map<string, boolean>();
  for (const entry of targetPaths) {
    const targetPath = typeof entry === "string" ? entry : entry.path;
    const strict =
      typeof entry === "string"
        ? defaultProtected
        : (entry.requireProtectedDacl ?? defaultProtected);
    await assertNotSymlinkOrJunction(targetPath);
    if (fsSync.existsSync(targetPath)) {
      const prev = deduped.get(targetPath);
      deduped.set(targetPath, prev === undefined ? strict : prev || strict);
    }
  }

  const existing = [...deduped.entries()].map(([p, requireProtectedDacl]) => ({
    path: p,
    requireProtectedDacl,
  }));
  if (existing.length === 0) return;

  if (process.platform !== "win32") {
    const currentUid = process.getuid?.();
    for (const target of existing) {
      const stat = await fs.lstat(target.path);
      if (stat.isSymbolicLink()) {
        throw new AclTamperedError(target.path, "symbolic link is forbidden");
      }
      if (currentUid !== undefined && stat.uid !== currentUid) {
        throw new AclTamperedError(
          target.path,
          `POSIX owner uid ${stat.uid} does not match current uid ${currentUid}`,
        );
      }
      if ((stat.mode & 0o077) !== 0) {
        throw new AclTamperedError(
          target.path,
          `POSIX mode ${(stat.mode & 0o777).toString(8)} is permissive`,
        );
      }
    }
    return;
  }

  const userSid = await resolveCurrentUserSid();
  const inspections = await inspectWindowsAcls(existing.map((target) => target.path));
  if (inspections.length !== existing.length) {
    throw new AclTamperedError(
      existing[0]?.path ?? "",
      `unexpected Get-Acl inspection result count (${inspections.length} != ${existing.length})`,
    );
  }

  for (let i = 0; i < existing.length; i++) {
    const target = existing[i];
    const inspection = inspections[i];
    if (!target || !inspection) {
      throw new AclTamperedError(target?.path ?? "", "missing Get-Acl inspection entry");
    }
    const check = validateInspection(inspection, userSid, target.requireProtectedDacl);
    if (!check.ok) {
      throw new AclTamperedError(inspection.path, check.reason ?? "invalid DACL");
    }
  }
}

export async function verifyOwnerOnlyAcl(
  targetPath: string,
  options: VerifyAclOptions = {},
): Promise<void> {
  await verifyOwnerOnlyAcls([targetPath], options);
}

async function runIcaclsOrThrow(targetPath: string, args: readonly string[]): Promise<void> {
  try {
    await execFileAsync("icacls", args, { windowsHide: true, encoding: "utf8" });
  } catch (err) {
    throw new AclTamperedError(
      targetPath,
      `icacls failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

/**
 * Enforces owner-only `PROTECTED_DACL` using raw Windows SIDs (current user SID + `*S-1-5-18`).
 * Strips inheritance and removes `Everyone` (`S-1-1-0`), `Users` (`S-1-5-32-545`),
 * `Authenticated Users` (`S-1-5-11`), Deny ACEs, and any other unexpected explicit ACEs.
 */
export async function hardenOwnerOnlyAcl(targetPath: string, isDirectory: boolean): Promise<void> {
  await assertNotSymlinkOrJunction(targetPath);

  if (process.platform !== "win32") {
    await fs.chmod(targetPath, isDirectory ? 0o700 : 0o600);
    return;
  }

  const userSid = await resolveCurrentUserSid();
  const perm = isDirectory ? "(OI)(CI)F" : "F";

  await runIcaclsOrThrow(targetPath, [
    targetPath,
    "/inheritance:r",
    "/remove",
    "*S-1-1-0",
    "*S-1-5-32-545",
    "*S-1-5-11",
    `/remove:d`,
    `*${userSid}`,
    `/remove:d`,
    `*${WELL_KNOWN_SYSTEM_SID}`,
    "/grant:r",
    `*${userSid}:${perm}`,
    `*${WELL_KNOWN_SYSTEM_SID}:${perm}`,
  ]);

  // Inspect and strip any other unexpected explicit ACEs (e.g., BUILTIN\Administrators or extra accounts).
  const inspections = await inspectWindowsAcls([targetPath]);
  const inspection = inspections[0];
  if (!inspection) {
    throw new AclTamperedError(targetPath, "unable to inspect DACL after icacls");
  }

  const check = validateInspection(inspection, userSid);
  if (!check.ok && check.unexpectedSids.length > 0) {
    const removeArgs = check.unexpectedSids.flatMap((sid) => ["/remove", `*${sid}`]);
    await runIcaclsOrThrow(targetPath, [targetPath, ...removeArgs]);

    const recheck = (await inspectWindowsAcls([targetPath]))[0];
    if (!recheck) {
      throw new AclTamperedError(targetPath, "unable to re-inspect DACL");
    }
    const finalCheck = validateInspection(recheck, userSid);
    if (!finalCheck.ok) {
      throw new AclTamperedError(
        targetPath,
        finalCheck.reason ?? "failed to remove permissive ACE",
      );
    }
    return;
  }

  if (!check.ok) {
    throw new AclTamperedError(targetPath, check.reason ?? "failed to apply owner-only DACL");
  }
}

/**
 * Verifies DACLs and optionally repairs them (`--repair-acl`) before failing closed with `AclTamperedError`.
 */
export async function ensureOwnerOnlyAcl(
  targetPath: string,
  isDirectory: boolean,
  repairAcl: boolean,
  verifyOptions: VerifyAclOptions = {},
): Promise<void> {
  if (repairAcl) {
    await hardenOwnerOnlyAcl(targetPath, isDirectory);
    return;
  }
  await verifyOwnerOnlyAcl(targetPath, verifyOptions);
}
