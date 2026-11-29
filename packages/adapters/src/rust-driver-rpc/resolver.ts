import fsSync from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface ResolvedDriverBinary {
  path: string;
  profile: "override" | "debug" | "release" | "packaged";
  source: "env_override" | "monorepo_dev" | "packaged";
}

export interface ResolveDriverBinaryOptions {
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  platform?: NodeJS.Platform;
  arch?: string;
  resolveModuleFn?: (specifier: string) => string;
}

function driverExecutableName(platform: NodeJS.Platform): string {
  return platform === "win32" ? "blackveil-driver.exe" : "blackveil-driver";
}

function assertExecutableFile(filePath: string, platform: NodeJS.Platform): void {
  let stat: fsSync.Stats;
  try {
    stat = fsSync.statSync(filePath);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(`Driver binary not found at '${filePath}': ${reason}`);
  }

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

  if (platform === "win32" && filePath.toLowerCase().endsWith(".exe")) {
    const fd = fsSync.openSync(filePath, "r");
    try {
      const header = Buffer.alloc(2);
      const bytesRead = fsSync.readSync(fd, header, 0, 2, 0);
      if (bytesRead < 2 || header[0] !== 0x4d || header[1] !== 0x5a) {
        throw new Error(`Driver binary '${filePath}' is not a valid Windows PE executable`);
      }
    } finally {
      fsSync.closeSync(fd);
    }
  }
}

function findWorkspaceRoot(startDirs: readonly string[]): string | null {
  for (const startDir of startDirs) {
    let current = path.resolve(startDir);
    while (true) {
      const cargoToml = path.join(current, "drivers", "Cargo.toml");
      if (fsSync.existsSync(cargoToml)) {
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

function statCandidate(filePath: string, profile: "debug" | "release"): CandidateBinary | null {
  try {
    const stat = fsSync.statSync(filePath);
    if (!stat.isFile() || stat.size === 0) return null;
    return { path: filePath, profile, mtimeMs: stat.mtimeMs };
  } catch {
    return null;
  }
}

/**
 * Resolves `blackveil-driver` following `docs/SETUP.md` §4 strict 3-step priority:
 * 1. `BLACKVEIL_DRIVER_PATH` (fail closed if set and missing/unexecutable)
 * 2. Monorepo dev lookup (`BLACKVEIL_DRIVER_PROFILE=debug|release` or newest `mtime`)
 * 3. Packaged `@blackveil/driver-${platform}-${arch}/bin/blackveil-driver[.exe]`
 */
export function resolveDriverBinary(
  options: ResolveDriverBinaryOptions = {},
): ResolvedDriverBinary {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const exeName = driverExecutableName(platform);

  // 1. Explicit override (fail closed; never falls back)
  const explicitPath = env.BLACKVEIL_DRIVER_PATH?.trim();
  if (explicitPath !== undefined && explicitPath.length > 0) {
    const resolved = path.resolve(explicitPath);
    assertExecutableFile(resolved, platform);
    return {
      path: resolved,
      profile: "override",
      source: "env_override",
    };
  }

  // 2. Monorepo dev resolution (workspace checkout only)
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const searchRoots = options.cwd !== undefined ? [options.cwd] : [process.cwd(), moduleDir];
  const workspaceRoot = findWorkspaceRoot(searchRoots);
  if (workspaceRoot !== null) {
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
          assertExecutableFile(candidate, platform);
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
        const hit = statCandidate(base, profile);
        if (hit) candidates.push(hit);
      }
    }

    if (candidates.length > 0) {
      candidates.sort((a, b) => b.mtimeMs - a.mtimeMs);
      const newest = candidates[0];
      if (newest) {
        assertExecutableFile(newest.path, platform);
        return {
          path: newest.path,
          profile: newest.profile,
          source: "monorepo_dev",
        };
      }
    }
  }

  // 3. Packaged production binary
  const specifier = `@blackveil/driver-${platform}-${arch}/bin/${exeName}`;
  const resolveFn = options.resolveModuleFn ?? createRequire(import.meta.url).resolve;
  let packagedPath: string;
  try {
    packagedPath = resolveFn(specifier);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Unable to resolve driver binary (${specifier}) and no monorepo dev build found: ${reason}`,
    );
  }

  assertExecutableFile(packagedPath, platform);
  return {
    path: packagedPath,
    profile: "packaged",
    source: "packaged",
  };
}
