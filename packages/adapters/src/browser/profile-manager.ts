import { execFile } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { canonicalizeTargetPath, isPathWithinRoot, PolicyGuardError } from "@blackveil/core";

const execFileAsync = promisify(execFile);

const PROFILE_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const RESERVED_WINDOWS_NAMES = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "COM1",
  "COM2",
  "COM3",
  "COM4",
  "COM5",
  "COM6",
  "COM7",
  "COM8",
  "COM9",
  "LPT1",
  "LPT2",
  "LPT3",
  "LPT4",
  "LPT5",
  "LPT6",
  "LPT7",
  "LPT8",
  "LPT9",
]);

const FORBIDDEN_USER_BROWSER_SEGMENTS = [
  "/google/chrome/user data",
  "/microsoft/edge/user data",
  "/bravesoftware",
  "/mozilla/firefox/profiles",
  "/opera software",
  "/vivaldi/user data",
  "/chromium/user data",
] as const;

const WELL_KNOWN_SYSTEM_SID = "S-1-5-18";
const FORBIDDEN_PUBLIC_SIDS = new Set(["S-1-1-0", "S-1-5-32-545", "S-1-5-11"]);

const SDDL_STATIC_SID_MAP: Record<string, string> = {
  SY: "S-1-5-18",
  WD: "S-1-1-0",
  BU: "S-1-5-32-545",
  AU: "S-1-5-11",
  BA: "S-1-5-32-544",
  BG: "S-1-5-32-546",
  PU: "S-1-5-32-547",
  AO: "S-1-5-32-548",
  SO: "S-1-5-32-549",
  PO: "S-1-5-32-550",
  BO: "S-1-5-32-551",
  RE: "S-1-5-32-552",
  RU: "S-1-5-32-554",
  RD: "S-1-5-32-555",
  NO: "S-1-5-32-556",
  CY: "S-1-5-32-569",
  ER: "S-1-5-32-573",
  CD: "S-1-5-32-574",
  RM: "S-1-5-32-577",
  ES: "S-1-5-32-578",
  RA: "S-1-5-32-579",
  HA: "S-1-5-32-580",
  AA: "S-1-5-32-582",
  CO: "S-1-3-0",
  CG: "S-1-3-1",
  OW: "S-1-3-4",
  NU: "S-1-5-2",
  IU: "S-1-5-4",
  SU: "S-1-5-6",
  AN: "S-1-5-7",
  ED: "S-1-5-9",
  PS: "S-1-5-10",
  RC: "S-1-5-12",
  IS: "S-1-5-17",
  LS: "S-1-5-19",
  NS: "S-1-5-20",
  WR: "S-1-5-33",
  AC: "S-1-15-2-1",
};

const SDDL_DOMAIN_RID_MAP: Record<string, string> = {
  LA: "500",
  LG: "501",
  DA: "512",
  DU: "513",
  DG: "514",
  DC: "515",
  DD: "516",
  CA: "517",
  SA: "518",
  EA: "519",
  PA: "520",
  RS: "553",
};

let cachedUserSid: string | null = null;

export interface IsolatedProfilePaths {
  readonly blackveilHome: string;
  readonly profilesRoot: string;
  readonly profileId: string;
  readonly profileDir: string;
  readonly devToolsActivePortPath: string;
}

export interface AclCheckResult {
  readonly protectedDacl: boolean;
  readonly allowedSidsOnly: boolean;
  readonly unexpectedSids: readonly string[];
}

function validateProfileId(rawProfileId: string): string {
  const trimmed = rawProfileId.trim();
  if (
    !PROFILE_ID_REGEX.test(trimmed) ||
    trimmed === "." ||
    trimmed === ".." ||
    trimmed.includes("..")
  ) {
    throw new PolicyGuardError(
      "VALIDATION_ERROR",
      `Invalid browser profileId '${rawProfileId}' (must match ${PROFILE_ID_REGEX.source})`,
      { stage: 2 },
    );
  }
  const stem = (trimmed.split(".")[0] ?? trimmed).toUpperCase();
  if (RESERVED_WINDOWS_NAMES.has(stem)) {
    throw new PolicyGuardError(
      "VALIDATION_ERROR",
      `Reserved Windows device name '${rawProfileId}' cannot be used as profileId`,
      { stage: 2 },
    );
  }
  return trimmed;
}

function assertNotUserBrowserDataPath(targetPath: string): void {
  const posixLower = targetPath.replace(/\\/g, "/").toLowerCase();
  for (const seg of FORBIDDEN_USER_BROWSER_SEGMENTS) {
    if (posixLower.includes(seg)) {
      throw new PolicyGuardError(
        "BLACKLIST_DENIED",
        `Browser profile path '${targetPath}' overlaps forbidden user browser profile '${seg}'`,
        { stage: 4 },
      );
    }
  }
}

async function assertNotSymlinkOrJunction(targetPath: string): Promise<void> {
  try {
    const stat = await fs.lstat(targetPath);
    if (stat.isSymbolicLink()) {
      throw new PolicyGuardError(
        "BLACKLIST_DENIED",
        `Browser profile path '${targetPath}' must not be a symlink or NTFS junction`,
        { stage: 3 },
      );
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return;
    }
    throw err;
  }
}

/**
 * Verifies every existing ancestor segment of `targetPath` is free of symlinks/junctions
 * BEFORE creating any directories on disk.
 */
async function assertNoSymlinkedAncestors(targetPath: string): Promise<void> {
  const resolved = path.resolve(targetPath);
  const parsed = path.parse(resolved);
  const parts = resolved
    .slice(parsed.root.length)
    .split(/[\\/]+/)
    .filter((p) => p.length > 0);
  let cursor = parsed.root;
  for (const part of parts) {
    cursor = path.join(cursor, part);
    try {
      const stat = await fs.lstat(cursor);
      if (stat.isSymbolicLink()) {
        throw new PolicyGuardError(
          "BLACKLIST_DENIED",
          `Browser profile ancestor '${cursor}' must not be a symlink or NTFS junction`,
          { stage: 3 },
        );
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        break;
      }
      throw err;
    }
  }
}

async function resolveCurrentUserSid(): Promise<string> {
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
    throw new Error(`Unable to resolve current Windows user SID: '${line}'`);
  }
  cachedUserSid = rawSid;
  return rawSid;
}

function resolveSddlSidToken(token: string, userSid: string): string {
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
  if (domainRid) {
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

function parseSddlSummary(sddl: string, userSid: string): AclCheckResult {
  const dIdx = sddl.indexOf("D:");
  if (dIdx === -1) {
    return { protectedDacl: false, allowedSidsOnly: false, unexpectedSids: [] };
  }
  const afterD = sddl.slice(dIdx + 2);
  let daclSection = afterD;
  const sIdx = afterD.indexOf("S:");
  if (sIdx !== -1) {
    daclSection = afterD.slice(0, sIdx);
  }
  const firstParen = daclSection.indexOf("(");
  const flagsPart = (firstParen >= 0 ? daclSection.slice(0, firstParen) : daclSection).trim();
  if (flagsPart === "NO_ACCESS_CONTROL") {
    return { protectedDacl: false, allowedSidsOnly: false, unexpectedSids: [] };
  }
  const protectedDacl = flagsPart.includes("P");

  const acesPart = firstParen >= 0 ? daclSection.slice(firstParen) : "";
  const aceMatches = acesPart.match(/\([^)]*\)/g) ?? [];
  const allowedSids = new Set([userSid, WELL_KNOWN_SYSTEM_SID]);
  const unexpectedSids = new Set<string>();
  let hasOwner = false;
  let hasSystem = false;

  for (const rawAce of aceMatches) {
    const inner = rawAce.slice(1, -1);
    const fields = inner.split(";");
    if (fields.length < 6) continue;
    const rawType = (fields[0] ?? "").trim().toUpperCase();
    const aceFlags = (fields[1] ?? "").trim().toUpperCase();
    const rightsRaw = (fields[2] ?? "").trim();
    const rawSid = (fields[5] ?? "").trim();
    const flagTokens: readonly string[] = aceFlags.match(/.{1,2}/g) ?? [];
    const inherited = flagTokens.includes("ID");
    const inheritOnly = flagTokens.includes("IO");
    const sid = resolveSddlSidToken(rawSid, userSid);

    if (inherited) {
      return { protectedDacl: false, allowedSidsOnly: false, unexpectedSids: [] };
    }
    if (rawType !== "A" && rawType !== "OA") {
      return { protectedDacl, allowedSidsOnly: false, unexpectedSids: [sid] };
    }
    if (FORBIDDEN_PUBLIC_SIDS.has(sid) || !allowedSids.has(sid)) {
      unexpectedSids.add(sid);
    } else if (sid === userSid) {
      if (!inheritOnly && isFullControlRights(rightsRaw)) {
        hasOwner = true;
      }
    } else if (sid === WELL_KNOWN_SYSTEM_SID) {
      if (!inheritOnly && isFullControlRights(rightsRaw)) {
        hasSystem = true;
      }
    }
  }

  return {
    protectedDacl,
    allowedSidsOnly: unexpectedSids.size === 0 && hasOwner && hasSystem,
    unexpectedSids: [...unexpectedSids],
  };
}

async function inspectDirectorySddl(targetPath: string, userSid: string): Promise<AclCheckResult> {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "bv-browser-acl-"));
  const aclFile = path.join(tmpDir, "acl.txt");
  try {
    await execFileAsync("icacls", [targetPath, "/save", aclFile, "/q"], {
      windowsHide: true,
      encoding: "utf8",
    });
    const raw = (await fs.readFile(aclFile, "utf16le")).replace(/^\uFEFF/, "");
    const lines = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    const sddl = lines[1] ?? "";
    return parseSddlSummary(sddl, userSid);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}

/**
 * Enforces owner-only `PROTECTED_DACL` on a browser profile directory.
 */
export async function hardenBrowserProfileAcl(targetPath: string): Promise<void> {
  await assertNotSymlinkOrJunction(targetPath);

  if (process.platform !== "win32") {
    await fs.chmod(targetPath, 0o700);
    return;
  }

  const userSid = await resolveCurrentUserSid();
  await execFileAsync(
    "icacls",
    [
      targetPath,
      "/inheritance:r",
      "/remove",
      "*S-1-1-0",
      "*S-1-5-32-545",
      "*S-1-5-11",
      "/remove:d",
      `*${userSid}`,
      "/remove:d",
      `*${WELL_KNOWN_SYSTEM_SID}`,
      "/grant:r",
      `*${userSid}:(OI)(CI)F`,
      `*${WELL_KNOWN_SYSTEM_SID}:(OI)(CI)F`,
    ],
    { windowsHide: true, encoding: "utf8" },
  );

  const summary = await inspectDirectorySddl(targetPath, userSid);
  if (summary.unexpectedSids.length > 0) {
    const removableSids = summary.unexpectedSids.filter((sid) => /^S-1-[0-9-]+$/i.test(sid));
    if (removableSids.length > 0) {
      const removeArgs = removableSids.flatMap((sid) => ["/remove", `*${sid}`]);
      await execFileAsync("icacls", [targetPath, ...removeArgs], {
        windowsHide: true,
        encoding: "utf8",
      });
    }
    const recheck = await inspectDirectorySddl(targetPath, userSid);
    if (!recheck.protectedDacl || !recheck.allowedSidsOnly) {
      throw new PolicyGuardError(
        "ACL_TAMPERED",
        `Failed to enforce PROTECTED_DACL on '${targetPath}'`,
        { stage: 4 },
      );
    }
    return;
  }

  if (!summary.protectedDacl || !summary.allowedSidsOnly) {
    throw new PolicyGuardError(
      "ACL_TAMPERED",
      `Owner-only PROTECTED_DACL verification failed on '${targetPath}'`,
      { stage: 4 },
    );
  }
}

/**
 * Verifies owner-only `PROTECTED_DACL` on a browser profile directory without mutating it.
 */
export async function verifyBrowserProfileAcl(targetPath: string): Promise<AclCheckResult> {
  await assertNotSymlinkOrJunction(targetPath);
  if (process.platform !== "win32") {
    const stat = await fs.lstat(targetPath);
    const ok = (stat.mode & 0o077) === 0;
    return { protectedDacl: ok, allowedSidsOnly: ok, unexpectedSids: [] };
  }
  const userSid = await resolveCurrentUserSid();
  return inspectDirectorySddl(targetPath, userSid);
}

/**
 * Resolves, isolates, creates, and ACL-hardens `BLACKVEIL_HOME/browser_profiles/<profile_id>/`.
 * Validates and canonicalizes `blackveilHome` and all existing ancestors BEFORE creating any directories.
 */
export async function prepareIsolatedBrowserProfile(options: {
  readonly blackveilHome: string;
  readonly profileId?: string;
}): Promise<IsolatedProfilePaths> {
  if (!options.blackveilHome || options.blackveilHome.trim().length === 0) {
    throw new PolicyGuardError("VALIDATION_ERROR", "blackveilHome is required", { stage: 2 });
  }

  const profileId = validateProfileId(options.profileId ?? "default");
  assertNotUserBrowserDataPath(options.blackveilHome);

  // Verify existing ancestors are free of symlinks/junctions and canonicalize BEFORE mkdir
  await assertNoSymlinkedAncestors(options.blackveilHome);
  const preCanonicalHome = canonicalizeTargetPath(options.blackveilHome);
  assertNotUserBrowserDataPath(preCanonicalHome.canonicalPath);

  await fs.mkdir(preCanonicalHome.canonicalPath, { recursive: true });
  await assertNotSymlinkOrJunction(preCanonicalHome.canonicalPath);
  const canonicalHome = canonicalizeTargetPath(preCanonicalHome.canonicalPath);
  assertNotUserBrowserDataPath(canonicalHome.canonicalPath);

  const profilesRootRaw = path.join(canonicalHome.canonicalPath, "browser_profiles");
  await assertNotSymlinkOrJunction(profilesRootRaw);
  await fs.mkdir(profilesRootRaw, { recursive: true });
  await assertNotSymlinkOrJunction(profilesRootRaw);
  const canonicalProfilesRoot = canonicalizeTargetPath(profilesRootRaw);

  if (!isPathWithinRoot(canonicalProfilesRoot, canonicalHome)) {
    throw new PolicyGuardError(
      "BLACKLIST_DENIED",
      "browser_profiles root escaped BLACKVEIL_HOME containment",
      { stage: 4 },
    );
  }

  const profileDirRaw = path.join(canonicalProfilesRoot.canonicalPath, profileId);
  await assertNotSymlinkOrJunction(profileDirRaw);
  await fs.mkdir(profileDirRaw, { recursive: true });
  await assertNotSymlinkOrJunction(profileDirRaw);
  const canonicalProfileDir = canonicalizeTargetPath(profileDirRaw);
  assertNotUserBrowserDataPath(canonicalProfileDir.canonicalPath);

  if (!isPathWithinRoot(canonicalProfileDir, canonicalProfilesRoot)) {
    throw new PolicyGuardError(
      "BLACKLIST_DENIED",
      `Profile directory '${canonicalProfileDir.canonicalPath}' escaped browser_profiles root`,
      { stage: 4 },
    );
  }

  await hardenBrowserProfileAcl(canonicalProfilesRoot.canonicalPath);
  await hardenBrowserProfileAcl(canonicalProfileDir.canonicalPath);

  const devToolsActivePortPath = path.join(canonicalProfileDir.canonicalPath, "DevToolsActivePort");

  // Clean stale port/lock artifacts from crashed runs prior to launch.
  for (const staleName of [
    "DevToolsActivePort",
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
  ]) {
    await fs
      .rm(path.join(canonicalProfileDir.canonicalPath, staleName), { force: true })
      .catch(() => {});
  }

  return {
    blackveilHome: canonicalHome.canonicalPath,
    profilesRoot: canonicalProfilesRoot.canonicalPath,
    profileId,
    profileDir: canonicalProfileDir.canonicalPath,
    devToolsActivePortPath,
  };
}

/**
 * Atomically clears transient cookies, storage, history, preferences, cache, and DevToolsActivePort
 * artifacts inside the isolated profile.
 */
export async function clearIsolatedProfileTransientState(profileDir: string): Promise<void> {
  const transientTargets = [
    "DevToolsActivePort",
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
    path.join("Default", "Cookies"),
    path.join("Default", "Cookies-journal"),
    path.join("Default", "Network", "Cookies"),
    path.join("Default", "Network", "Cookies-journal"),
    path.join("Default", "History"),
    path.join("Default", "History-journal"),
    path.join("Default", "Preferences"),
    path.join("Default", "Visited Links"),
    path.join("Default", "Local Storage"),
    path.join("Default", "Session Storage"),
    path.join("Default", "IndexedDB"),
    path.join("Default", "Cache"),
    path.join("Default", "Code Cache"),
    path.join("Default", "Service Worker"),
  ];

  for (const rel of transientTargets) {
    const full = path.join(profileDir, rel);
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        await fs.rm(full, { recursive: true, force: true });
        break;
      } catch {
        if (attempt < 2) {
          await new Promise((r) => setTimeout(r, 50));
        }
      }
    }
  }
}

/**
 * Discovers system Edge/Chrome browser binaries without downloading browsers (`docs/INTEGRATIONS.md` §5).
 */
export function discoverBrowserExecutable(explicitPath?: string): string {
  if (explicitPath !== undefined) {
    const trimmed = explicitPath.trim();
    if (!trimmed || !fsSync.existsSync(trimmed)) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Configured browser executable not found: '${explicitPath}'`,
        { stage: 2 },
      );
    }
    return trimmed;
  }

  const candidates: string[] = [];
  if (process.platform === "win32") {
    const pf86 = process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)";
    const pf = process.env.ProgramFiles ?? "C:\\Program Files";
    const localAppData = process.env.LOCALAPPDATA ?? path.join(os.homedir(), "AppData", "Local");
    candidates.push(
      path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
      path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
      path.join(localAppData, "Microsoft", "Edge", "Application", "msedge.exe"),
      path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
      path.join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
      path.join(localAppData, "Google", "Chrome", "Application", "chrome.exe"),
    );
  } else if (process.platform === "darwin") {
    candidates.push(
      "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "/Applications/Chromium.app/Contents/MacOS/Chromium",
    );
  } else {
    candidates.push(
      "/usr/bin/microsoft-edge",
      "/usr/bin/google-chrome",
      "/usr/bin/chromium",
      "/usr/bin/chromium-browser",
    );
  }

  for (const candidate of candidates) {
    if (fsSync.existsSync(candidate)) {
      return candidate;
    }
  }

  throw new PolicyGuardError(
    "DRIVER_UNAVAILABLE",
    "No system Chromium/Edge browser binary found; install Microsoft Edge or Google Chrome or specify executablePath",
    { stage: 8 },
  );
}
