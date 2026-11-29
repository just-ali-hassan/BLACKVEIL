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

function validateInspection(
  inspection: AclInspectionResult,
  userSid: string,
): { ok: boolean; reason?: string; unexpectedSids: string[] } {
  if (inspection.error) {
    return { ok: false, reason: inspection.error, unexpectedSids: [] };
  }
  if (!inspection.protectedDacl) {
    return {
      ok: false,
      reason: "DACL inheritance is enabled (expected PROTECTED_DACL)",
      unexpectedSids: [],
    };
  }

  const allowedSids = new Set([userSid, WELL_KNOWN_SYSTEM_SID]);
  const unexpectedSids = new Set<string>();
  let hasOwnerFullControl = false;

  for (const rule of inspection.rules) {
    if (rule.inherited) {
      return {
        ok: false,
        reason: `inherited ACE present for SID ${rule.sid}`,
        unexpectedSids: [],
      };
    }
    if (FORBIDDEN_PUBLIC_SIDS.has(rule.sid)) {
      unexpectedSids.add(rule.sid);
    } else if (!allowedSids.has(rule.sid)) {
      unexpectedSids.add(rule.sid);
    } else if (rule.sid === userSid && rule.type === "Allow") {
      if (rule.rights.includes("FullControl")) {
        hasOwnerFullControl = true;
      }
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

  return { ok: true, unexpectedSids: [] };
}

/**
 * Verifies owner-only `PROTECTED_DACL` across one or more paths.
 * Fails closed with `AclTamperedError` (`ACL_TAMPERED`) if any permissive ACE or inheritance is detected.
 */
export async function verifyOwnerOnlyAcls(targetPaths: readonly string[]): Promise<void> {
  const existing = targetPaths.filter((p) => fsSync.existsSync(p));
  if (existing.length === 0) return;

  if (process.platform !== "win32") {
    for (const p of existing) {
      const stat = await fs.stat(p);
      if ((stat.mode & 0o077) !== 0) {
        throw new AclTamperedError(
          p,
          `POSIX mode ${(stat.mode & 0o777).toString(8)} is permissive`,
        );
      }
    }
    return;
  }

  const userSid = await resolveCurrentUserSid();
  const inspections = await inspectWindowsAcls(existing);

  for (const inspection of inspections) {
    const check = validateInspection(inspection, userSid);
    if (!check.ok) {
      throw new AclTamperedError(inspection.path, check.reason ?? "invalid DACL");
    }
  }
}

export async function verifyOwnerOnlyAcl(targetPath: string): Promise<void> {
  await verifyOwnerOnlyAcls([targetPath]);
}

/**
 * Enforces owner-only `PROTECTED_DACL` using raw Windows SIDs (current user SID + `*S-1-5-18`).
 * Strips inheritance and removes `Everyone` (`S-1-1-0`), `Users` (`S-1-5-32-545`),
 * `Authenticated Users` (`S-1-5-11`), and any other unexpected explicit ACEs.
 */
export async function hardenOwnerOnlyAcl(targetPath: string, isDirectory: boolean): Promise<void> {
  if (process.platform !== "win32") {
    await fs.chmod(targetPath, isDirectory ? 0o700 : 0o600);
    return;
  }

  const userSid = await resolveCurrentUserSid();
  const perm = isDirectory ? "(OI)(CI)F" : "F";

  await execFileAsync(
    "icacls",
    [
      targetPath,
      "/inheritance:r",
      "/remove",
      "*S-1-1-0",
      "*S-1-5-32-545",
      "*S-1-5-11",
      "/grant:r",
      `*${userSid}:${perm}`,
      `*${WELL_KNOWN_SYSTEM_SID}:${perm}`,
    ],
    { windowsHide: true, encoding: "utf8" },
  );

  // Inspect and strip any other unexpected explicit ACEs (e.g., BUILTIN\Administrators or extra accounts).
  const inspections = await inspectWindowsAcls([targetPath]);
  const inspection = inspections[0];
  if (!inspection) {
    throw new AclTamperedError(targetPath, "unable to inspect DACL after icacls");
  }

  const check = validateInspection(inspection, userSid);
  if (!check.ok && check.unexpectedSids.length > 0) {
    const removeArgs = check.unexpectedSids.flatMap((sid) => ["/remove", `*${sid}`]);
    await execFileAsync("icacls", [targetPath, ...removeArgs], {
      windowsHide: true,
      encoding: "utf8",
    });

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
): Promise<void> {
  if (repairAcl) {
    await hardenOwnerOnlyAcl(targetPath, isDirectory);
    return;
  }
  await verifyOwnerOnlyAcl(targetPath);
}
