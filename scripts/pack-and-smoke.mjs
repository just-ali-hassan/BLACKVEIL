import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EXPECTED_VERSION = "1.0.0";

function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function allocateFreeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to allocate port")));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

async function stageReleaseAssets() {
  const webDistSrc = path.join(REPO_ROOT, "web", "dist");
  const webDistDst = path.join(REPO_ROOT, "packages", "cli", "web", "dist");
  if (!fsSync.existsSync(path.join(webDistSrc, "index.html"))) {
    throw new Error(`Missing built web/dist/index.html at ${webDistSrc}`);
  }
  await fs.rm(webDistDst, { recursive: true, force: true });
  await fs.mkdir(path.dirname(webDistDst), { recursive: true });
  await fs.cp(webDistSrc, webDistDst, { recursive: true });

  const exeName = process.platform === "win32" ? "blackveil-driver.exe" : "blackveil-driver";
  const driverReleaseSrc = path.join(REPO_ROOT, "drivers", "target", "release", exeName);
  if (!fsSync.existsSync(driverReleaseSrc)) {
    throw new Error(
      `Missing release driver binary at ${driverReleaseSrc}. Run 'pnpm driver:build:release' first.`,
    );
  }
  const cliBinDir = path.join(REPO_ROOT, "packages", "cli", "bin");
  const cliBinExe = path.join(cliBinDir, exeName);
  await fs.rm(cliBinDir, { recursive: true, force: true });
  await fs.mkdir(cliBinDir, { recursive: true });
  await fs.copyFile(driverReleaseSrc, cliBinExe);

  const driverBuf = await fs.readFile(cliBinExe);
  const sha256 = createHash("sha256").update(driverBuf).digest("hex");
  await fs.writeFile(path.join(cliBinDir, "SHA256SUMS.txt"), `${sha256}  ${exeName}\n`, "utf8");
}

async function assertVersionLockstep() {
  const pkgPaths = [
    path.join(REPO_ROOT, "package.json"),
    path.join(REPO_ROOT, "packages", "shared", "package.json"),
    path.join(REPO_ROOT, "packages", "core", "package.json"),
    path.join(REPO_ROOT, "packages", "adapters", "package.json"),
    path.join(REPO_ROOT, "packages", "daemon", "package.json"),
    path.join(REPO_ROOT, "packages", "cli", "package.json"),
    path.join(REPO_ROOT, "packages", "driver-win32-x64", "package.json"),
    path.join(REPO_ROOT, "web", "package.json"),
  ];

  for (const pkgPath of pkgPaths) {
    const pkg = JSON.parse(await fs.readFile(pkgPath, "utf8"));
    if (pkg.version !== EXPECTED_VERSION) {
      throw new Error(
        `Version mismatch in ${pkgPath}: expected ${EXPECTED_VERSION}, got ${pkg.version}`,
      );
    }
  }

  const mainPkg = JSON.parse(
    await fs.readFile(path.join(REPO_ROOT, "packages", "cli", "package.json"), "utf8"),
  );
  if (mainPkg.optionalDependencies?.["@blackveil/driver-win32-x64"] !== undefined) {
    throw new Error(
      "Unexpected @blackveil/driver-win32-x64 optionalDependency in single-package blackveil-os",
    );
  }

  const cargoToml = await fs.readFile(path.join(REPO_ROOT, "drivers", "Cargo.toml"), "utf8");
  if (!/^version\s*=\s*"1\.0\.0"/m.test(cargoToml)) {
    throw new Error(`Expected version = "${EXPECTED_VERSION}" in drivers/Cargo.toml`);
  }
}

function resolveCommand(cmd) {
  if (process.platform !== "win32") return cmd;
  if (path.isAbsolute(cmd) || cmd.includes("\\") || cmd.includes("/")) {
    return cmd;
  }
  try {
    const out = execFileSync("where.exe", [cmd], {
      windowsHide: true,
      encoding: "utf8",
    });
    const candidates = out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const preferred = candidates.find((c) => /\.(exe|cmd|bat)$/i.test(c)) ?? candidates[0];
    if (preferred) return preferred;
  } catch {
    // Fall back to cmd lookup below
  }
  return cmd;
}

async function execCommand(cmd, args, options = {}) {
  const resolved = resolveCommand(cmd);
  if (process.platform === "win32" && !resolved.toLowerCase().endsWith(".exe")) {
    const comspec = process.env.ComSpec || "cmd.exe";
    return execFileAsync(comspec, ["/d", "/c", resolved, ...args], {
      ...options,
      windowsHide: true,
      encoding: "utf8",
    });
  }
  return execFileAsync(resolved, args, {
    ...options,
    windowsHide: true,
    encoding: "utf8",
  });
}

async function runNpm(args, cwd) {
  return execCommand("npm", args, {
    cwd,
    maxBuffer: 16 * 1024 * 1024,
  });
}

async function runInstalledBlackveil(binPath, args, cwd, env) {
  return execCommand(binPath, args, {
    cwd,
    env,
    maxBuffer: 16 * 1024 * 1024,
  });
}

function findChildDriverPidsWindows(parentPid) {
  if (process.platform !== "win32" || !parentPid) return [];
  const out = execFileSync(
    "powershell.exe",
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      `@(Get-CimInstance Win32_Process -Filter "ParentProcessId = ${parentPid} AND Name = 'blackveil-driver.exe'" | Select-Object -ExpandProperty ProcessId) -join ','`,
    ],
    { windowsHide: true, encoding: "utf8" },
  ).trim();
  if (!out) return [];
  return out
    .split(",")
    .map((s) => Number.parseInt(s.trim(), 10))
    .filter((n) => Number.isInteger(n) && n > 0);
}

async function runPackAndSmoke(options) {
  if (!options.skipBuild) {
    await execCommand("pnpm", ["build"], {
      cwd: REPO_ROOT,
      maxBuffer: 32 * 1024 * 1024,
    });
  } else {
    await stageReleaseAssets();
  }

  await assertVersionLockstep();

  const rawTmp = await fs.mkdtemp(path.join(os.tmpdir(), "bv-release-smoke-"));
  const tmpRoot = fsSync.realpathSync.native(rawTmp);
  const packDir = path.join(tmpRoot, "tarballs");
  const npmCacheDir = path.join(tmpRoot, "npm-cache");
  const cleanroom = path.join(tmpRoot, "cleanroom");
  const blackveilHome = path.join(tmpRoot, "blackveil-home");
  const workDir = path.join(tmpRoot, "outside-cwd");

  await fs.mkdir(packDir, { recursive: true });
  await fs.mkdir(npmCacheDir, { recursive: true });
  await fs.mkdir(cleanroom, { recursive: true });
  await fs.mkdir(workDir, { recursive: true });

  let trackedDaemonPid = 0;
  let trackedDriverPids = [];

  try {
    const mainPack = await runNpm(
      ["pack", "--json", "--pack-destination", packDir],
      path.join(REPO_ROOT, "packages", "cli"),
    );
    const mainPackMeta = JSON.parse(mainPack.stdout.trim());
    const mainTgzName = mainPackMeta?.[0]?.filename;
    const mainFiles = (mainPackMeta?.[0]?.files ?? []).map((f) => String(f.path));
    if (!mainTgzName) throw new Error("Failed to pack blackveil-os");

    for (const relPath of mainFiles) {
      if (
        /\.tsbuildinfo$/i.test(relPath) ||
        /\.map$/i.test(relPath) ||
        /(?:^|\/)\.env(?:\.|$)/i.test(relPath) ||
        /(?:^|\/)\.blackveil-dev(?:\/|$)/i.test(relPath)
      ) {
        throw new Error(`Forbidden artifact packed inside blackveil-os tarball: ${relPath}`);
      }
    }

    const exeName = process.platform === "win32" ? "blackveil-driver.exe" : "blackveil-driver";
    for (const requiredFile of [
      `bin/${exeName}`,
      "bin/SHA256SUMS.txt",
      "dist/index.js",
      "dist/daemon.js",
      "dist/migrations/0001_initial.sql",
      "web/dist/index.html",
    ]) {
      if (!mainFiles.includes(requiredFile)) {
        throw new Error(`Missing required file in blackveil-os tarball: ${requiredFile}`);
      }
    }

    const mainTgz = path.join(packDir, mainTgzName);

    await runNpm(
      [
        "install",
        "--prefix",
        cleanroom,
        "--cache",
        npmCacheDir,
        "--no-audit",
        "--no-fund",
        mainTgz,
      ],
      workDir,
    );

    const installedMainDir = path.join(cleanroom, "node_modules", "blackveil-os");
    const installedDriverExe = path.join(installedMainDir, "bin", exeName);
    const installedShaSums = path.join(installedMainDir, "bin", "SHA256SUMS.txt");
    const installedPkg = JSON.parse(
      await fs.readFile(path.join(installedMainDir, "package.json"), "utf8"),
    );
    for (const depMap of [
      installedPkg.dependencies ?? {},
      installedPkg.optionalDependencies ?? {},
    ]) {
      for (const [depName, depVer] of Object.entries(depMap)) {
        if (String(depVer).startsWith("workspace:")) {
          throw new Error(
            `Broken workspace:* specifier found in installed package: ${depName}=${depVer}`,
          );
        }
      }
    }

    if (!fsSync.existsSync(installedDriverExe)) {
      throw new Error(`Bundled driver binary missing in cleanroom install: ${installedDriverExe}`);
    }
    if (!fsSync.existsSync(installedShaSums)) {
      throw new Error(
        `Bundled driver SHA256SUMS.txt missing in cleanroom install: ${installedShaSums}`,
      );
    }
    if (!fsSync.existsSync(path.join(installedMainDir, "web", "dist", "index.html"))) {
      throw new Error("Bundled web/dist/index.html missing in cleanroom install");
    }
    if (!fsSync.existsSync(path.join(installedMainDir, "dist", "migrations", "0001_initial.sql"))) {
      throw new Error("Bundled migrations/0001_initial.sql missing in cleanroom install");
    }

    const binPath = path.join(
      cleanroom,
      "node_modules",
      ".bin",
      process.platform === "win32" ? "blackveil.cmd" : "blackveil",
    );
    const daemonBinPath = path.join(
      cleanroom,
      "node_modules",
      ".bin",
      process.platform === "win32" ? "blackveild.cmd" : "blackveild",
    );
    if (!fsSync.existsSync(binPath)) {
      throw new Error(`Installed blackveil bin missing at ${binPath}`);
    }
    if (!fsSync.existsSync(daemonBinPath)) {
      throw new Error(`Installed blackveild bin missing at ${daemonBinPath}`);
    }

    const cleanEnv = {
      ...process.env,
      BLACKVEIL_HOME: blackveilHome,
    };
    delete cleanEnv.BLACKVEIL_DRIVER_PATH;
    delete cleanEnv.BLACKVEIL_DRIVER_PROFILE;
    delete cleanEnv.BLACKVEIL_SAFE_MODE;

    const port = await allocateFreeLoopbackPort();

    const verRes = await runInstalledBlackveil(binPath, ["--version"], workDir, cleanEnv);
    if (verRes.stdout.trim() !== EXPECTED_VERSION) {
      throw new Error(`Expected --version=${EXPECTED_VERSION}, got '${verRes.stdout.trim()}'`);
    }

    await runInstalledBlackveil(binPath, ["init"], workDir, cleanEnv);
    await runInstalledBlackveil(binPath, ["up", "--port", String(port)], workDir, cleanEnv);

    const statusRes = await runInstalledBlackveil(binPath, ["status", "--json"], workDir, cleanEnv);
    const statusJson = JSON.parse(statusRes.stdout.trim());
    if (!statusJson.running || statusJson.status?.driver_status !== "ready") {
      throw new Error(`Unexpected cleanroom status: ${statusRes.stdout}`);
    }
    trackedDaemonPid = Number(statusJson.health?.pid ?? 0);
    if (trackedDaemonPid <= 0) {
      throw new Error("Missing daemon PID from status --json");
    }
    trackedDriverPids = findChildDriverPidsWindows(trackedDaemonPid);

    const docRes = await runInstalledBlackveil(
      binPath,
      ["doctor", "--security", "--json"],
      workDir,
      cleanEnv,
    );
    const docJson = JSON.parse(docRes.stdout.trim());
    if (!docJson.ok || docJson.exit_code !== 0) {
      throw new Error(`Cleanroom doctor --security failed: ${docRes.stdout}`);
    }
    const driverCheck = docJson.checks.find((c) => c.id === "bundle.driver");
    const webCheck = docJson.checks.find((c) => c.id === "bundle.web_dist");
    if (
      driverCheck?.details?.source !== "packaged" ||
      driverCheck?.details?.sha256_verified !== true
    ) {
      throw new Error(
        `Expected packaged SHA256-verified driver resolution, got: ${JSON.stringify(driverCheck)}`,
      );
    }
    const resolvedDriverPath = String(driverCheck?.details?.path ?? "");
    const cleanroomNorm = process.platform === "win32" ? cleanroom.toLowerCase() : cleanroom;
    const driverPathNorm =
      process.platform === "win32" ? resolvedDriverPath.toLowerCase() : resolvedDriverPath;
    if (!driverPathNorm.startsWith(cleanroomNorm)) {
      throw new Error(`Expected cleanroom driver resolution, got: ${JSON.stringify(driverCheck)}`);
    }
    const resolvedWebDir = String(webCheck?.details?.web_dist_dir ?? "");
    const webDirNorm = process.platform === "win32" ? resolvedWebDir.toLowerCase() : resolvedWebDir;
    if (!webDirNorm.startsWith(cleanroomNorm)) {
      throw new Error(`Expected cleanroom web_dist resolution, got: ${JSON.stringify(webCheck)}`);
    }

    const uiRes = await runInstalledBlackveil(
      binPath,
      ["ui", "--no-open", "--json"],
      workDir,
      cleanEnv,
    );
    const uiJson = JSON.parse(uiRes.stdout.trim());
    if (!uiJson.ticket || !String(uiJson.url).includes(`127.0.0.1:${port}`)) {
      throw new Error(`Unexpected ui --no-open output: ${uiRes.stdout}`);
    }

    const killRes = await runInstalledBlackveil(binPath, ["kill"], workDir, cleanEnv);
    if (!killRes.stdout.includes("PANIC KILL EXECUTED")) {
      throw new Error(`Unexpected kill output: ${killRes.stdout}`);
    }

    const downRes = await runInstalledBlackveil(binPath, ["down"], workDir, cleanEnv);
    if (!downRes.stdout.includes("blackveild stopped")) {
      throw new Error(`Unexpected down output: ${downRes.stdout}`);
    }

    // Verify 0 orphan processes remain
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline) {
      const anyAlive =
        isPidAlive(trackedDaemonPid) || trackedDriverPids.some((pid) => isPidAlive(pid));
      if (!anyAlive) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    if (isPidAlive(trackedDaemonPid) || trackedDriverPids.some((pid) => isPidAlive(pid))) {
      throw new Error("Orphan process survived clean-room blackveil down");
    }

    process.stdout.write(
      `CLEANROOM_SMOKE_OK version=${EXPECTED_VERSION} main=${mainTgzName} ` +
        `doctor_checks=${docJson.summary.pass}/${docJson.summary.total} driver_source=${driverCheck.details.source} sha256_verified=${driverCheck.details.sha256_verified} orphans=0\n`,
    );
  } finally {
    if (trackedDaemonPid > 0 && isPidAlive(trackedDaemonPid)) {
      try {
        process.kill(trackedDaemonPid, "SIGKILL");
      } catch {
        // ignore
      }
    }
    for (const dpid of trackedDriverPids) {
      if (isPidAlive(dpid)) {
        try {
          process.kill(dpid, "SIGKILL");
        } catch {
          // ignore
        }
      }
    }
    for (let i = 0; i < 6; i++) {
      try {
        await fs.rm(tmpRoot, { recursive: true, force: true });
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
  }
}

const args = process.argv.slice(2);
if (args.includes("--stage-only")) {
  stageReleaseAssets().catch((err) => {
    process.stderr.write(
      `Error staging release assets: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exit(1);
  });
} else {
  runPackAndSmoke({ skipBuild: args.includes("--skip-build") }).catch((err) => {
    process.stderr.write(
      `Clean-room smoke test failed: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exit(1);
  });
}
