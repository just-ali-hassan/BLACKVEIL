import { createHash } from "node:crypto";
import fsSync from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface ResolvedDriverBinary {
  path: string;
  profile: "override" | "debug" | "release" | "packaged";
  source: "env_override" | "monorepo_dev" | "packaged";
  sha256?: string;
  sha256Verified?: boolean;
}

export interface ResolveDriverBinaryOptions {
  driverPath?: string;
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  platform?: NodeJS.Platform;
  arch?: string;
  resolveModuleFn?: (specifier: string) => string;
}

function driverExecutableName(platform: NodeJS.Platform): string {
  return platform === "win32" ? "blackveil-driver.exe" : "blackveil-driver";
}

function isRealPathInsideRoot(realTarget: string, realRoot: string): boolean {
  const normTarget = process.platform === "win32" ? realTarget.toLowerCase() : realTarget;
  const normRoot = process.platform === "win32" ? realRoot.toLowerCase() : realRoot;
  return normTarget === normRoot || normTarget.startsWith(`${normRoot}${path.sep}`);
}

export function validateWindowsPeHeader(
  filePath: string,
  platform: NodeJS.Platform = process.platform,
): { valid: boolean; reason?: string } {
  if (platform !== "win32" || !filePath.toLowerCase().endsWith(".exe")) {
    return { valid: true };
  }
  const fd = fsSync.openSync(filePath, "r");
  try {
    const stat = fsSync.fstatSync(fd);
    if (stat.size < 64) {
      return { valid: false, reason: "PE file too small (< 64 bytes)" };
    }
    const dosHeader = Buffer.alloc(64);
    const readDos = fsSync.readSync(fd, dosHeader, 0, 64, 0);
    if (readDos < 64 || dosHeader[0] !== 0x4d || dosHeader[1] !== 0x5a) {
      return { valid: false, reason: "Missing MZ DOS header" };
    }
    const peOffset = dosHeader.readUInt32LE(0x3c);
    if (peOffset < 0x40 || peOffset + 4 > stat.size) {
      return { valid: false, reason: "Invalid PE header offset (e_lfanew out of bounds)" };
    }
    const peSig = Buffer.alloc(4);
    const readPe = fsSync.readSync(fd, peSig, 0, 4, peOffset);
    if (
      readPe < 4 ||
      peSig[0] !== 0x50 ||
      peSig[1] !== 0x45 ||
      peSig[2] !== 0x00 ||
      peSig[3] !== 0x00
    ) {
      return { valid: false, reason: "Missing PE\\0\\0 COFF signature" };
    }
    return { valid: true };
  } finally {
    fsSync.closeSync(fd);
  }
}

function assertPathContainedWithoutEscape(
  targetPath: string,
  rootDir: string,
  label: string,
): void {
  const lstat = fsSync.lstatSync(targetPath);
  if (lstat.isSymbolicLink()) {
    throw new Error(`${label} must not be a symlink or NTFS junction: '${targetPath}'`);
  }
  const realRoot = fsSync.realpathSync.native(rootDir);
  const realTarget = fsSync.realpathSync.native(targetPath);
  if (!isRealPathInsideRoot(realTarget, realRoot)) {
    throw new Error(`${label} escapes allowed root '${realRoot}': '${realTarget}'`);
  }
}

export function assertExecutableFile(
  filePath: string,
  platform: NodeJS.Platform,
  containedRoot?: string,
): void {
  let lstat: fsSync.Stats;
  try {
    lstat = fsSync.lstatSync(filePath);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(`Driver binary not found at '${filePath}': ${reason}`);
  }

  if (lstat.isSymbolicLink()) {
    throw new Error(`Driver binary must not be a symlink or NTFS junction: '${filePath}'`);
  }

  if (containedRoot !== undefined) {
    assertPathContainedWithoutEscape(filePath, containedRoot, "Driver binary");
  }

  const stat = fsSync.statSync(filePath);
  if (!stat.isFile()) {
    throw new Error(`Driver binary path is not a regular file: '${filePath}'`);
  }

  if (stat.size === 0) {
    throw new Error(`Driver binary file is empty: '${filePath}'`);
  }

  try {
    fsSync.accessSync(filePath, fsSync.constants.X_OK);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(`Driver binary is not executable at '${filePath}': ${reason}`);
  }

  const peCheck = validateWindowsPeHeader(filePath, platform);
  if (!peCheck.valid) {
    throw new Error(
      `Driver binary '${filePath}' is not a valid Windows PE executable: ${peCheck.reason}`,
    );
  }
}

export function verifyPackagedDriverSha256(
  driverExePath: string,
  packageRootDir: string,
): { present: boolean; verified: boolean; sha256: string } {
  const realExePath = fsSync.realpathSync.native(driverExePath);
  const actualSha256 = createHash("sha256")
    .update(fsSync.readFileSync(realExePath))
    .digest("hex")
    .toLowerCase();

  const binDirShaPath = path.join(path.dirname(driverExePath), "SHA256SUMS.txt");
  const rootShaPath = path.join(packageRootDir, "SHA256SUMS.txt");
  const shaSumsPath = fsSync.existsSync(binDirShaPath)
    ? binDirShaPath
    : fsSync.existsSync(rootShaPath)
      ? rootShaPath
      : null;

  if (shaSumsPath === null) {
    return { present: false, verified: false, sha256: actualSha256 };
  }

  assertPathContainedWithoutEscape(shaSumsPath, packageRootDir, "Driver SHA256SUMS.txt");

  const raw = fsSync.readFileSync(shaSumsPath, "utf8");
  const exeName = path.basename(driverExePath).toLowerCase();
  const relFromRoot = path
    .relative(packageRootDir, driverExePath)
    .replace(/\\/g, "/")
    .toLowerCase();
  const relFromShaDir = path
    .relative(path.dirname(shaSumsPath), driverExePath)
    .replace(/\\/g, "/")
    .toLowerCase();

  let matchedExpected: string | null = null;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const match = /^([a-fA-F0-9]{64})\s+\*?(.+)$/.exec(trimmed);
    if (!match?.[1] || !match[2]) continue;
    const entryTarget = match[2].trim().replace(/\\/g, "/").toLowerCase();
    if (entryTarget === relFromRoot || entryTarget === relFromShaDir || entryTarget === exeName) {
      matchedExpected = match[1].toLowerCase();
      break;
    }
  }

  if (!matchedExpected) {
    throw new Error(
      `SHA256SUMS.txt at '${shaSumsPath}' does not contain a valid digest entry for '${relFromRoot}'`,
    );
  }

  if (matchedExpected !== actualSha256) {
    throw new Error(
      `Driver binary SHA-256 mismatch at '${driverExePath}': expected ${matchedExpected}, got ${actualSha256}`,
    );
  }

  return { present: true, verified: true, sha256: actualSha256 };
}

function isVerifiedBlackveilWorkspaceRoot(dir: string): boolean {
  const cargoTomlPath = path.join(dir, "drivers", "Cargo.toml");
  const rootPkgPath = path.join(dir, "package.json");
  if (!fsSync.existsSync(cargoTomlPath) || !fsSync.existsSync(rootPkgPath)) {
    return false;
  }
  try {
    if (
      fsSync.lstatSync(cargoTomlPath).isSymbolicLink() ||
      fsSync.lstatSync(rootPkgPath).isSymbolicLink()
    ) {
      return false;
    }
    const pkgRaw = fsSync.readFileSync(rootPkgPath, "utf8");
    const pkg = JSON.parse(pkgRaw) as { name?: unknown; private?: unknown };
    if (pkg.name !== "blackveil-workspace") {
      return false;
    }
    const cargoRaw = fsSync.readFileSync(cargoTomlPath, "utf8");
    return cargoRaw.includes("[workspace]") && cargoRaw.includes("windows");
  } catch {
    return false;
  }
}

function findWorkspaceRoot(startDirs: readonly string[]): string | null {
  for (const startDir of startDirs) {
    let current = path.resolve(startDir);
    while (true) {
      if (isVerifiedBlackveilWorkspaceRoot(current)) {
        return current;
      }
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
  }
  return null;
}

interface CandidateBinary {
  path: string;
  profile: "debug" | "release";
  mtimeMs: number;
}

function statCandidate(
  filePath: string,
  profile: "debug" | "release",
  workspaceRoot: string,
): CandidateBinary | null {
  try {
    const lstat = fsSync.lstatSync(filePath);
    if (lstat.isSymbolicLink()) return null;
    assertPathContainedWithoutEscape(filePath, workspaceRoot, "Monorepo driver binary");
    const stat = fsSync.statSync(filePath);
    if (!stat.isFile() || stat.size === 0) return null;
    return { path: filePath, profile, mtimeMs: stat.mtimeMs };
  } catch {
    return null;
  }
}

function resolveFromWorkspaceRoot(
  workspaceRoot: string,
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform,
  exeName: string,
): ResolvedDriverBinary | null {
  const requestedProfile = env.BLACKVEIL_DRIVER_PROFILE?.trim();
  if (requestedProfile !== undefined && requestedProfile.length > 0) {
    if (requestedProfile !== "debug" && requestedProfile !== "release") {
      throw new Error(
        `Invalid BLACKVEIL_DRIVER_PROFILE='${requestedProfile}': expected 'debug' or 'release'`,
      );
    }
    const profileCandidates = [
      path.join(workspaceRoot, "drivers", "target", requestedProfile, exeName),
      path.join(workspaceRoot, "drivers", "windows", "target", requestedProfile, exeName),
    ];
    for (const candidate of profileCandidates) {
      if (fsSync.existsSync(candidate)) {
        assertExecutableFile(candidate, platform, workspaceRoot);
        return {
          path: candidate,
          profile: requestedProfile,
          source: "monorepo_dev",
        };
      }
    }
    throw new Error(
      `BLACKVEIL_DRIVER_PROFILE=${requestedProfile} requested but binary not found at ${profileCandidates.join(" or ")}. Run pnpm driver:build${requestedProfile === "release" ? ":release" : ""}.`,
    );
  }

  const candidates: CandidateBinary[] = [];
  for (const profile of ["debug", "release"] as const) {
    for (const base of [
      path.join(workspaceRoot, "drivers", "target", profile, exeName),
      path.join(workspaceRoot, "drivers", "windows", "target", profile, exeName),
    ]) {
      const hit = statCandidate(base, profile, workspaceRoot);
      if (hit) candidates.push(hit);
    }
  }

  if (candidates.length > 0) {
    candidates.sort((a, b) => b.mtimeMs - a.mtimeMs);
    const newest = candidates[0];
    if (newest) {
      assertExecutableFile(newest.path, platform, workspaceRoot);
      return {
        path: newest.path,
        profile: newest.profile,
        source: "monorepo_dev",
      };
    }
  }

  return null;
}

function inferPackagedRootDir(packagedBinaryPath: string): string {
  const binDir = path.dirname(packagedBinaryPath);
  if (path.basename(binDir).toLowerCase() === "bin") {
    return path.resolve(binDir, "..");
  }
  return binDir;
}

/**
 * Resolves `blackveil-driver` following strict non-hijackable precedence:
 * 1. Explicit `options.driverPath` or `BLACKVEIL_DRIVER_PATH` override (fail closed)
 * 2. Packaged `@blackveil/driver-${platform}-${arch}/bin/blackveil-driver[.exe]` (resolved via `import.meta.url` + SHA256SUMS.txt verification)
 * 3. Verified BLACKVEIL monorepo workspace fallback (`drivers/target/...`), walked strictly from `moduleDir` (`import.meta.url`) — never arbitrary `process.cwd()` unless `options.cwd` is explicitly passed.
 */
export function resolveDriverBinary(
  options: ResolveDriverBinaryOptions = {},
): ResolvedDriverBinary {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const exeName = driverExecutableName(platform);
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));

  // 1. Explicit override (fail closed; never falls back)
  const explicitPath = options.driverPath?.trim() || env.BLACKVEIL_DRIVER_PATH?.trim();
  if (explicitPath !== undefined && explicitPath.length > 0) {
    const resolved = path.resolve(explicitPath);
    assertExecutableFile(resolved, platform);
    return {
      path: resolved,
      profile: "override",
      source: "env_override",
    };
  }

  // Optional explicit caller/test cwd (must still be a verified BLACKVEIL workspace root).
  if (options.cwd !== undefined) {
    const explicitWorkspace = findWorkspaceRoot([options.cwd]);
    if (explicitWorkspace !== null) {
      const wsResolved = resolveFromWorkspaceRoot(explicitWorkspace, env, platform, exeName);
      if (wsResolved !== null) {
        return wsResolved;
      }
    }
  }

  // 2. Packaged production binary resolved strictly relative to import.meta.url (never process.cwd())
  const specifier = `@blackveil/driver-${platform}-${arch}/bin/${exeName}`;
  let packagedPath: string | null = null;
  let resolveErrReason: string | null = null;

  if (options.resolveModuleFn === undefined) {
    const bundledSibling = path.resolve(moduleDir, "..", "bin", exeName);
    if (fsSync.existsSync(bundledSibling)) {
      packagedPath = bundledSibling;
    }
  }

  if (packagedPath === null) {
    const resolveFn = options.resolveModuleFn ?? createRequire(import.meta.url).resolve;
    try {
      packagedPath = resolveFn(specifier);
    } catch (err) {
      resolveErrReason = err instanceof Error ? err.message : String(err);
    }
  }

  if (packagedPath !== null && fsSync.existsSync(packagedPath)) {
    const packageRootDir = inferPackagedRootDir(packagedPath);
    assertExecutableFile(packagedPath, platform, packageRootDir);
    const shaResult = verifyPackagedDriverSha256(packagedPath, packageRootDir);
    return {
      path: packagedPath,
      profile: "packaged",
      source: "packaged",
      sha256: shaResult.sha256,
      sha256Verified: shaResult.verified,
    };
  }

  // 3. Monorepo dev fallback strictly from moduleDir (never arbitrary process.cwd())
  const moduleWorkspaceRoot = findWorkspaceRoot([moduleDir]);
  if (moduleWorkspaceRoot !== null) {
    const wsResolved = resolveFromWorkspaceRoot(moduleWorkspaceRoot, env, platform, exeName);
    if (wsResolved !== null) {
      return wsResolved;
    }
  }

  throw new Error(
    `Unable to resolve driver binary (${specifier}) and no verified monorepo dev build found` +
      (resolveErrReason ? `: ${resolveErrReason}` : ""),
  );
}
