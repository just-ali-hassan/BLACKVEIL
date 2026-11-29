import { execFile } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const WELL_KNOWN_SYSTEM_SID = "S-1-5-18";
const FORBIDDEN_PUBLIC_SIDS = new Set([
  "S-1-1-0", // Everyone
  "S-1-5-32-545", // BUILTIN\Users
  "S-1-5-11", // Authenticated Users
]);

const SDDL_STATIC_SID_MAP: Record<string, string> = {
  SY: "S-1-5-18", // NT AUTHORITY\SYSTEM
  WD: "S-1-1-0", // Everyone
  BU: "S-1-5-32-545", // BUILTIN\Users
  AU: "S-1-5-11", // Authenticated Users
  BA: "S-1-5-32-544", // BUILTIN\Administrators
  BG: "S-1-5-32-546", // BUILTIN\Guests
  PU: "S-1-5-32-547", // Power Users
  AO: "S-1-5-32-548", // Account Operators
  SO: "S-1-5-32-549", // Server Operators
  PO: "S-1-5-32-550", // Printer Operators
  BO: "S-1-5-32-551", // Backup Operators
  RE: "S-1-5-32-552", // Replicators
  RU: "S-1-5-32-554", // Pre-Windows 2000 Compatible Access
  RD: "S-1-5-32-555", // Remote Desktop Users
  NO: "S-1-5-32-556", // Network Configuration Operators
  CY: "S-1-5-32-569", // Cryptographic Operators
  ER: "S-1-5-32-573", // Event Log Readers
  CD: "S-1-5-32-574", // Certificate Service DCOM Access
  RM: "S-1-5-32-577", // RDS Management Servers
  ES: "S-1-5-32-578", // RDS Endpoint Servers
  RA: "S-1-5-32-579", // RDS Remote Access Servers
  HA: "S-1-5-32-580", // Hyper-V Administrators
  AA: "S-1-5-32-582", // Access Control Assistance Operators
  CO: "S-1-3-0", // CREATOR OWNER
  CG: "S-1-3-1", // CREATOR GROUP
  OW: "S-1-3-4", // OWNER RIGHTS
  NU: "S-1-5-2", // Network
  IU: "S-1-5-4", // Interactive
  SU: "S-1-5-6", // Service
  AN: "S-1-5-7", // Anonymous
  ED: "S-1-5-9", // Enterprise Domain Controllers
  PS: "S-1-5-10", // Principal Self
  RC: "S-1-5-12", // Restricted Code
  IS: "S-1-5-17", // IUSR
  LS: "S-1-5-19", // Local Service
  NS: "S-1-5-20", // Network Service
  WR: "S-1-5-33", // Write Restricted Code
  AC: "S-1-15-2-1", // All Application Packages
};

const SDDL_DOMAIN_RID_MAP: Record<string, string> = {
  LA: "500", // Local Administrator
  LG: "501", // Local Guest
  DA: "512", // Domain Admins
  DU: "513", // Domain Users
  DG: "514", // Domain Guests
  DC: "515", // Domain Computers
  DD: "516", // Domain Controllers
  CA: "517", // Cert Publishers
  SA: "518", // Schema Admins
  EA: "519", // Enterprise Admins
  PA: "520", // Group Policy Creator Owners
  RS: "553", // RAS and IAS Servers
};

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
  inheritOnly?: boolean;
}

export interface AclInspectionResult {
  path: string;
  protectedDacl: boolean;
  rules: AclRuleSnapshot[];
  error?: string;
}

function resolveSddlSidToken(token: string, userSid?: string): string {
  const trimmed = token.trim();
  if (/^S-1-[0-9-]+$/i.test(trimmed)) {
    return trimmed;
  }
  const upper = trimmed.toUpperCase();
  const staticSid = SDDL_STATIC_SID_MAP[upper];
  if (staticSid) {
    return staticSid;
  }
  const domainRid = SDDL_DOMAIN_RID_MAP[upper];
  if (domainRid && userSid) {
    const match = /^(S-1-5-21-[0-9-]+)-[0-9]+$/.exec(userSid);
    if (match?.[1]) {
      return `${match[1]}-${domainRid}`;
    }
  }
  return trimmed;
}

function isFullControlRights(rightsRaw: string): boolean {
  const trimmed = rightsRaw.trim();
  if (!trimmed) return false;
  if (/^0x[0-9a-f]+$/i.test(trimmed)) {
    try {
      const mask = BigInt(trimmed);
      const FILE_ALL_ACCESS = 0x1f01ffn;
      const GENERIC_ALL = 0x10000000n;
      return (mask & FILE_ALL_ACCESS) === FILE_ALL_ACCESS || (mask & GENERIC_ALL) === GENERIC_ALL;
    } catch {
      return false;
    }
  }
  const tokens: readonly string[] = trimmed.toUpperCase().match(/.{1,2}/g) ?? [];
  return tokens.includes("FA") || tokens.includes("GA");
}

function extractDaclSectionFromSddl(sddl: string): string | null {
  let depth = 0;
  let activeSection: string | null = null;
  let sectionStart = -1;

  for (let i = 0; i < sddl.length; i++) {
    const ch = sddl[i];
    if (ch === "(") {
      depth += 1;
      continue;
    }
    if (ch === ")") {
      if (depth > 0) depth -= 1;
      continue;
    }
    if (
      depth === 0 &&
      i + 1 < sddl.length &&
      sddl[i + 1] === ":" &&
      (ch === "O" || ch === "G" || ch === "D" || ch === "S")
    ) {
      if (activeSection === "D" && sectionStart >= 0) {
        return sddl.slice(sectionStart, i);
      }
      activeSection = ch;
      sectionStart = i + 2;
      i += 1;
    }
  }

  if (activeSection === "D" && sectionStart >= 0) {
    return sddl.slice(sectionStart);
  }
  return null;
}

/**
 * Parses a Windows SDDL string produced by `icacls.exe <path> /save` into an `AclInspectionResult`.
 */
export function parseSddlAcl(
  targetPath: string,
  sddl: string,
  userSid?: string,
): AclInspectionResult {
  const daclSection = extractDaclSectionFromSddl(sddl.trim());
  if (daclSection === null) {
    return {
      path: targetPath,
      protectedDacl: false,
      rules: [],
      error: "missing DACL section in SDDL",
    };
  }

  const firstParen = daclSection.indexOf("(");
  const flagsPart = (firstParen >= 0 ? daclSection.slice(0, firstParen) : daclSection).trim();
  const acesPart = firstParen >= 0 ? daclSection.slice(firstParen) : "";

  if (flagsPart === "NO_ACCESS_CONTROL") {
    return {
      path: targetPath,
      protectedDacl: false,
      rules: [],
      error: "DACL is null (NO_ACCESS_CONTROL)",
    };
  }

  const protectedDacl = flagsPart.includes("P");
  const aceStrings: string[] = [];
  let aceDepth = 0;
  let aceStart = -1;
  for (let i = 0; i < acesPart.length; i++) {
    const ch = acesPart[i];
    if (ch === "(") {
      if (aceDepth === 0) aceStart = i + 1;
      aceDepth += 1;
    } else if (ch === ")") {
      aceDepth -= 1;
      if (aceDepth === 0 && aceStart >= 0) {
        aceStrings.push(acesPart.slice(aceStart, i));
        aceStart = -1;
      }
    }
  }
  if (aceDepth !== 0) {
    return {
      path: targetPath,
      protectedDacl,
      rules: [],
      error: "unbalanced parentheses in SDDL DACL",
    };
  }

  const rules: AclRuleSnapshot[] = [];
  for (const ace of aceStrings) {
    const fields = ace.split(";");
    if (fields.length < 6) {
      return {
        path: targetPath,
        protectedDacl,
        rules: [],
        error: `malformed SDDL ACE '${ace}'`,
      };
    }

    const rawType = (fields[0] ?? "").trim().toUpperCase();
    const aceFlagsRaw = (fields[1] ?? "").trim().toUpperCase();
    const rightsRaw = (fields[2] ?? "").trim();
    const rawSidToken = (fields[5] ?? "").trim();

    const flagTokens: readonly string[] = aceFlagsRaw.match(/.{1,2}/g) ?? [];
    const inherited = flagTokens.includes("ID");
    const inheritOnly = flagTokens.includes("IO");

    const type =
      rawType === "A" || rawType === "OA"
        ? "Allow"
        : rawType === "D" || rawType === "OD"
          ? "Deny"
          : rawType;

    const sid = resolveSddlSidToken(rawSidToken, userSid);
    const rights = isFullControlRights(rightsRaw) ? "FullControl" : rightsRaw;
    rules.push({
      sid,
      rights,
      type,
      inherited,
      ...(inheritOnly ? { inheritOnly: true } : {}),
    });
  }

  return {
    path: targetPath,
    protectedDacl,
    rules,
  };
}

/**
 * Inspects Windows NTFS DACLs purely via `icacls.exe <path> /save` SDDL export (no PowerShell `Get-Acl`).
 */
export async function inspectWindowsAcls(
  paths: readonly string[],
  resolvedUserSid?: string,
): Promise<AclInspectionResult[]> {
  if (paths.length === 0) return [];
  const userSid = resolvedUserSid ?? (await resolveCurrentUserSid());
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "bv-acl-inspect-"));

  try {
    return await Promise.all(
      paths.map(async (targetPath, index) => {
        const aclFile = path.join(tmpDir, `acl-${index}.txt`);
        try {
          await execFileAsync("icacls", [targetPath, "/save", aclFile, "/q"], {
            windowsHide: true,
            encoding: "utf8",
          });
          const raw = (await fs.readFile(aclFile, "utf16le")).replace(/^\uFEFF/, "");
          const lines = raw
            .split(/\r?\n/)
            .map((line) => line.trim())
            .filter((line) => line.length > 0);
          if (lines.length < 2) {
            return {
              path: targetPath,
              protectedDacl: false,
              rules: [],
              error: `icacls /save returned unexpected output for '${targetPath}'`,
            };
          }
          const sddl = lines[1] ?? "";
          return parseSddlAcl(targetPath, sddl, userSid);
        } catch (err) {
          return {
            path: targetPath,
            protectedDacl: false,
            rules: [],
            error: err instanceof Error ? err.message : String(err),
          };
        }
      }),
    );
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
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
      if (rule.inheritOnly) continue;
      if (!rule.rights.includes("FullControl")) {
        return {
          ok: false,
          reason: `insufficient Allow rights '${rule.rights}' for owner SID ${userSid}`,
          unexpectedSids: [],
        };
      }
      hasOwnerFullControl = true;
    } else if (rule.sid === WELL_KNOWN_SYSTEM_SID) {
      if (rule.inheritOnly) continue;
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
  const inspections = await inspectWindowsAcls(
    existing.map((target) => target.path),
    userSid,
  );
  if (inspections.length !== existing.length) {
    throw new AclTamperedError(
      existing[0]?.path ?? "",
      `unexpected icacls inspection result count (${inspections.length} != ${existing.length})`,
    );
  }

  for (let i = 0; i < existing.length; i++) {
    const target = existing[i];
    const inspection = inspections[i];
    if (!target || !inspection) {
      throw new AclTamperedError(target?.path ?? "", "missing icacls inspection entry");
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
  const inspections = await inspectWindowsAcls([targetPath], userSid);
  const inspection = inspections[0];
  if (!inspection) {
    throw new AclTamperedError(targetPath, "unable to inspect DACL after icacls");
  }

  const check = validateInspection(inspection, userSid);
  if (!check.ok && check.unexpectedSids.length > 0) {
    const removeArgs = check.unexpectedSids.flatMap((sid) => ["/remove", `*${sid}`]);
    await runIcaclsOrThrow(targetPath, [targetPath, ...removeArgs]);

    const recheck = (await inspectWindowsAcls([targetPath], userSid))[0];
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
