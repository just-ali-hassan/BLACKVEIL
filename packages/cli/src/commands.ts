import { spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { RustDriverRpcClient } from "@blackveil/adapters";
import {
  canonicalizeTargetPath,
  DatabaseAdapter,
  isPathWithinRoot,
  SecretRedactionFilter,
} from "@blackveil/core";
import {
  AclTamperedError,
  assertNotSymlinkOrJunction,
  BlackveilDaemon,
  bootstrapBlackveilHome,
  defaultOpenBrowserUrl,
  getBlackveilHomePaths,
  hardenOwnerOnlyAcl,
  MCP_PROFILES,
  type McpProfile,
  probeLiveDaemon,
  resolveBlackveilHome,
  verifyOwnerOnlyAcl,
} from "@blackveil/daemon";
import { Command } from "commander";
import { disableAutostart, enableAutostart, queryAutostartStatus } from "./autostart.js";
import {
  connectClient,
  disconnectClient,
  isSupportedClient,
  SUPPORTED_MCP_CLIENTS,
} from "./connect.js";
import {
  DoctorSecurityFailureError,
  formatDoctorReportText,
  runDoctorDiagnostics,
} from "./doctor.js";
import { runMcpStdioBridge } from "./mcp-stdio.js";

export interface CliIo {
  stdin: Readable & { isTTY?: boolean; setRawMode?: (mode: boolean) => void };
  stdout: Writable;
  stderr: Writable;
  env: NodeJS.ProcessEnv;
  openUrl?: (url: string) => void | Promise<void>;
}

function readCliVersion(): string {
  try {
    const require = createRequire(import.meta.url);
    const pkg = require("../package.json") as { version?: string };
    return pkg.version ?? "0.0.1";
  } catch {
    return "0.0.1";
  }
}

/**
 * Resolves the absolute `blackveild` entrypoint (`dist/daemon.js` when packaged, or `@blackveil/daemon` in monorepo).
 */
export function resolveDaemonEntrypoint(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const bundledSibling = path.join(here, "daemon.js");
  if (fsSync.existsSync(bundledSibling)) {
    return bundledSibling;
  }
  return fileURLToPath(import.meta.resolve("@blackveil/daemon"));
}

async function readBearerContext(
  blackveilHome?: string,
): Promise<{ port: number; token: string; pid: number; instanceId: string } | null> {
  const home = resolveBlackveilHome(blackveilHome);
  const paths = getBlackveilHomePaths(home);
  if (!fsSync.existsSync(paths.daemonJsonPath)) {
    return null;
  }

  // Verify owner-only PROTECTED_DACL on daemon.json & auth.token BEFORE probing or reading token.
  await verifyOwnerOnlyAcl(paths.daemonJsonPath, { requireProtectedDacl: true });
  if (fsSync.existsSync(paths.authTokenPath)) {
    await verifyOwnerOnlyAcl(paths.authTokenPath, { requireProtectedDacl: true });
  }

  const probe = await probeLiveDaemon(paths.daemonJsonPath);
  if (!probe.live) return null;

  const canonicalHome = canonicalizeTargetPath(home);
  const canonicalToken = canonicalizeTargetPath(probe.info.token_path);
  const canonicalExpected = canonicalizeTargetPath(paths.authTokenPath);
  const tokenNorm =
    process.platform === "win32"
      ? canonicalToken.canonicalPath.toLowerCase()
      : canonicalToken.canonicalPath;
  const expectedNorm =
    process.platform === "win32"
      ? canonicalExpected.canonicalPath.toLowerCase()
      : canonicalExpected.canonicalPath;

  if (
    canonicalToken.hadSymlinkOrJunction ||
    !isPathWithinRoot(canonicalToken, canonicalHome) ||
    tokenNorm !== expectedNorm
  ) {
    throw new AclTamperedError(
      probe.info.token_path,
      `daemon.json token_path '${probe.info.token_path}' escapes BLACKVEIL_HOME (${home})`,
    );
  }

  await verifyOwnerOnlyAcl(probe.info.token_path, { requireProtectedDacl: true });
  const token = (await fs.readFile(probe.info.token_path, "utf8")).trim();
  return {
    port: probe.info.port,
    token,
    pid: probe.info.pid,
    instanceId: probe.info.instance_id,
  };
}

async function requireBearerContext(
  blackveilHome?: string,
): Promise<{ port: number; token: string; pid: number; instanceId: string }> {
  const ctx = await readBearerContext(blackveilHome);
  if (!ctx) {
    throw new Error("blackveild is not running");
  }
  return ctx;
}

async function readSecretFromStdin(
  stdin: CliIo["stdin"],
  stdout: Writable,
  keyName: string,
): Promise<string> {
  if (stdin.isTTY && typeof stdin.setRawMode === "function") {
    stdout.write(`Enter secret value for '${keyName}' (input masked): `);
    return new Promise<string>((resolve, reject) => {
      const chunks: string[] = [];
      const wasRaw = false;
      stdin.setRawMode?.(true);
      stdin.resume();
      stdin.setEncoding("utf8");

      const cleanup = () => {
        stdin.removeListener("data", onData);
        stdin.removeListener("error", onError);
        stdin.setRawMode?.(wasRaw);
        stdin.pause();
      };

      const onError = (err: Error) => {
        cleanup();
        reject(err);
      };

      const onData = (chunk: string) => {
        for (const ch of chunk) {
          if (ch === "\r" || ch === "\n") {
            stdout.write("\n");
            cleanup();
            resolve(chunks.join(""));
            return;
          }
          if (ch === "\u0003") {
            stdout.write("\n");
            cleanup();
            reject(new Error("Secret entry cancelled"));
            return;
          }
          if (ch === "\u007f" || ch === "\b") {
            chunks.pop();
          } else {
            chunks.push(ch);
          }
        }
      };

      stdin.on("data", onData);
      stdin.on("error", onError);
    });
  }

  // Piped stdin
  const chunks: Buffer[] = [];
  for await (const chunk of stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : (chunk as Buffer));
  }
  const raw = Buffer.concat(chunks)
    .toString("utf8")
    .replace(/\r?\n$/, "");
  return raw;
}

async function runSecretDriverOp<T>(
  env: NodeJS.ProcessEnv,
  fn: (client: RustDriverRpcClient) => Promise<T>,
): Promise<T> {
  const client = new RustDriverRpcClient({
    resolveOptions: { env },
    autoRestart: false,
    pingIntervalMs: 0,
  });
  await client.start();
  try {
    return await fn(client);
  } finally {
    await client.shutdown(1_000).catch(() => {});
  }
}

async function daemonHttpRequest<T>(
  port: number,
  token: string,
  method: "GET" | "POST" | "PATCH" | "DELETE",
  pathname: string,
  body?: unknown,
): Promise<{
  status: number;
  json: {
    ok: boolean;
    data?: T;
    meta?: { has_more?: boolean; next_cursor?: string; latency_ms?: number };
    error?: { code: string; message: string };
  };
}> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
  };
  const init: RequestInit = { method, headers };
  if (method === "POST" || method === "PATCH") {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body ?? {});
  }

  const res = await fetch(`http://127.0.0.1:${port}${pathname}`, init);
  const json = (await res.json()) as {
    ok: boolean;
    data?: T;
    meta?: { has_more?: boolean; next_cursor?: string; latency_ms?: number };
    error?: { code: string; message: string };
  };
  return { status: res.status, json };
}

function writeRedactedOutput(
  stdout: Writable,
  redactor: SecretRedactionFilter,
  payload: string,
): void {
  stdout.write(redactor.redactText(payload).text);
}

function writeRedactedJson(
  stdout: Writable,
  redactor: SecretRedactionFilter,
  value: unknown,
): void {
  const redacted = redactor.redactValue(value).value;
  stdout.write(`${redactor.redactText(JSON.stringify(redacted)).text}\n`);
}

async function registerVerifiedAuthToken(
  redactor: SecretRedactionFilter,
  blackveilHome?: string,
): Promise<void> {
  try {
    const home = resolveBlackveilHome(blackveilHome);
    const paths = getBlackveilHomePaths(home);
    if (!fsSync.existsSync(paths.authTokenPath)) return;
    await assertNotSymlinkOrJunction(paths.authTokenPath);
    await verifyOwnerOnlyAcl(paths.authTokenPath, { requireProtectedDacl: true });
    const token = (await fs.readFile(paths.authTokenPath, "utf8")).trim();
    if (token.length > 0) {
      redactor.registerSecret(token, "daemon.auth.token");
    }
  } catch {
    // Missing or tampered auth.token is validated explicitly by ACL / doctor checks.
  }
}

export function createCliProgram(
  io: CliIo,
  redactor: SecretRedactionFilter = new SecretRedactionFilter(),
): Command {
  const program = new Command();
  program
    .name("blackveil")
    .description("BLACKVEIL local-first AI governance OS CLI")
    .version(readCliVersion());

  program.configureOutput({
    writeOut: (str) => io.stdout.write(str),
    writeErr: (str) => io.stderr.write(str),
  });

  // 1. blackveil init [--repair-acl]
  program
    .command("init")
    .description("Initialize and ACL-harden BLACKVEIL_HOME, default configs, and brain.db")
    .option("--repair-acl", "Re-apply owner-only PROTECTED_DACL on BLACKVEIL_HOME", false)
    .action(async (opts: { repairAcl: boolean }) => {
      const homeOverride = io.env.BLACKVEIL_HOME;
      const bootstrap = await bootstrapBlackveilHome({
        ...(homeOverride !== undefined ? { blackveilHome: homeOverride } : {}),
        repairAcl: opts.repairAcl,
        createDefaults: true,
      });

      const liveProbe = await probeLiveDaemon(bootstrap.paths.daemonJsonPath);
      if (!liveProbe.live) {
        const db = await DatabaseAdapter.open({
          dbPath: bootstrap.paths.dbPath,
          backupsDir: bootstrap.paths.backupsDir,
          runMigrations: true,
          runCrashRecovery: false,
        });
        db.close();
        await hardenOwnerOnlyAcl(bootstrap.paths.dbPath, false);
      }

      io.stdout.write(`BLACKVEIL initialized at ${bootstrap.paths.homeDir}\n`);
      if (bootstrap.createdFiles.length > 0) {
        io.stdout.write(`Created configs: ${bootstrap.createdFiles.join(", ")}\n`);
      }
      io.stdout.write(`Database ready: ${bootstrap.paths.dbPath}\n`);
    });

  // 2. blackveil up [--port <port>] [--foreground] [--autostart]
  program
    .command("up")
    .description("Start blackveild loopback daemon")
    .option("--port <port>", "Loopback TCP port (1024..65535)")
    .option("--foreground", "Run daemon in the foreground instead of detaching", false)
    .option("--autostart", "Register Windows Task Scheduler login autostart", false)
    .action(async (opts: { port?: string; foreground: boolean; autostart: boolean }) => {
      const homeOverride = io.env.BLACKVEIL_HOME;
      const homeDir = resolveBlackveilHome(homeOverride);
      const paths = getBlackveilHomePaths(homeDir);

      let parsedPort: number | undefined;
      if (opts.port !== undefined) {
        parsedPort = Number.parseInt(opts.port, 10);
        if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
          throw new Error(`Invalid --port '${opts.port}': expected integer 1024..65535`);
        }
      }

      if (opts.autostart) {
        await enableAutostart(resolveDaemonEntrypoint(), { blackveilHome: homeDir });
        io.stdout.write(
          "Registered Windows Task Scheduler autostart (\\BlackveilOS\\BlackveilDaemon)\n",
        );
      }

      const existing = await probeLiveDaemon(paths.daemonJsonPath);
      if (existing.live) {
        io.stdout.write(
          `blackveild already running (pid=${existing.info.pid}, url=http://127.0.0.1:${existing.info.port})\n`,
        );
        return;
      }

      if (opts.foreground) {
        const daemon = await BlackveilDaemon.start({
          blackveilHome: homeDir,
          ...(parsedPort !== undefined ? { port: parsedPort } : {}),
        });
        io.stdout.write(
          `blackveild listening on http://127.0.0.1:${daemon.port} (pid=${process.pid}, mode=${daemon.mode})\n`,
        );

        await new Promise<void>((resolve) => {
          const stop = () => {
            void daemon.stop().finally(resolve);
          };
          process.once("SIGINT", stop);
          process.once("SIGTERM", stop);
        });
        return;
      }

      const entrypoint = resolveDaemonEntrypoint();
      const childEnv: NodeJS.ProcessEnv = {
        ...io.env,
        BLACKVEIL_HOME: homeDir,
      };
      if (parsedPort !== undefined) {
        childEnv.BLACKVEIL_PORT = String(parsedPort);
      }

      const child = spawn(process.execPath, [entrypoint], {
        detached: true,
        stdio: "ignore",
        windowsHide: true,
        env: childEnv,
      });

      let earlyExitCode: number | null = null;
      child.once("exit", (code) => {
        earlyExitCode = code ?? 1;
      });
      child.unref();

      const deadline = Date.now() + 15_000;
      while (Date.now() < deadline) {
        if (earlyExitCode !== null) {
          throw new Error(`blackveild exited prematurely with code ${earlyExitCode}`);
        }
        const live = await probeLiveDaemon(paths.daemonJsonPath, 1_000);
        if (live.live) {
          io.stdout.write(
            `blackveild started (pid=${live.info.pid}, url=http://127.0.0.1:${live.info.port})\n`,
          );
          return;
        }
        await new Promise((r) => setTimeout(r, 150));
      }

      throw new Error("Timed out waiting for blackveild health probe after 15 s");
    });

  // 3. blackveil down [--disable-autostart]
  program
    .command("down")
    .description("Gracefully shut down blackveild")
    .option("--disable-autostart", "Also remove Windows Task Scheduler autostart entry", false)
    .action(async (opts: { disableAutostart: boolean }) => {
      if (opts.disableAutostart) {
        const removed = await disableAutostart();
        io.stdout.write(
          removed
            ? "Removed Windows Task Scheduler autostart (\\BlackveilOS\\BlackveilDaemon)\n"
            : "Autostart task was not registered\n",
        );
      }

      const homeOverride = io.env.BLACKVEIL_HOME;
      const homeDir = resolveBlackveilHome(homeOverride);
      const paths = getBlackveilHomePaths(homeDir);
      const ctx = await readBearerContext(homeDir);
      if (!ctx) {
        io.stdout.write("blackveild is not running\n");
        return;
      }

      const res = await daemonHttpRequest<{ shutting_down: boolean }>(
        ctx.port,
        ctx.token,
        "POST",
        "/api/v1/shutdown",
      );
      if (!res.json.ok) {
        throw new Error(res.json.error?.message ?? `Shutdown failed (${res.status})`);
      }

      const deadline = Date.now() + 5_000;
      while (Date.now() < deadline) {
        if (!fsSync.existsSync(paths.daemonJsonPath)) {
          break;
        }
        await new Promise((r) => setTimeout(r, 100));
      }

      io.stdout.write(`blackveild stopped (pid=${ctx.pid})\n`);
    });

  // 4. blackveil autostart <on|off|status>
  program
    .command("autostart")
    .description("Manage Windows login autostart (\\BlackveilOS\\BlackveilDaemon)")
    .argument("<action>", "on | off | status")
    .action(async (action: string) => {
      const normalized = action.trim().toLowerCase();
      const homeDir = resolveBlackveilHome(io.env.BLACKVEIL_HOME);

      if (normalized === "on") {
        const spec = await enableAutostart(resolveDaemonEntrypoint(), { blackveilHome: homeDir });
        io.stdout.write(
          `Autostart enabled (${spec.taskPath} -> ${spec.nodeExecutable} ${spec.daemonEntrypoint})\n`,
        );
        return;
      }
      if (normalized === "off") {
        const removed = await disableAutostart();
        io.stdout.write(removed ? "Autostart disabled\n" : "Autostart was not registered\n");
        return;
      }
      if (normalized === "status") {
        const status = await queryAutostartStatus();
        io.stdout.write(`${JSON.stringify(status, null, 2)}\n`);
        return;
      }
      throw new Error(`Unknown autostart action '${action}'. Expected on | off | status.`);
    });

  // 5. blackveil status [--json]
  program
    .command("status")
    .description("Inspect live blackveild health and safety status")
    .option("--json", "Output structured JSON", false)
    .action(async (opts: { json: boolean }) => {
      const ctx = await readBearerContext(io.env.BLACKVEIL_HOME);
      if (!ctx) {
        if (opts.json) {
          io.stdout.write(`${JSON.stringify({ running: false, daemon_mode: "offline" })}\n`);
        } else {
          io.stdout.write("blackveild: offline\n");
        }
        return;
      }

      const [healthRes, statusRes] = await Promise.all([
        daemonHttpRequest<Record<string, unknown>>(ctx.port, ctx.token, "GET", "/api/v1/health"),
        daemonHttpRequest<Record<string, unknown>>(ctx.port, ctx.token, "GET", "/api/v1/status"),
      ]);

      const payload = {
        running: true,
        port: ctx.port,
        health: healthRes.json.data ?? null,
        status: statusRes.json.data ?? null,
      };

      if (opts.json) {
        io.stdout.write(`${JSON.stringify(payload)}\n`);
      } else {
        const mode = String(statusRes.json.data?.daemon_mode ?? "unknown");
        const driver = String(statusRes.json.data?.driver_status ?? "unknown");
        const handoff = statusRes.json.data?.active_handoff as
          | { handoff_id?: string; state?: string; hwnd?: string }
          | null
          | undefined;
        const browsersCount = Number(statusRes.json.data?.active_browsers_count ?? 0);
        const handoffText = handoff?.handoff_id
          ? `, handoff=${handoff.handoff_id}(${handoff.state ?? "active"})`
          : "";
        const browserText = browsersCount > 0 ? `, browsers=${browsersCount}` : "";
        io.stdout.write(
          `blackveild: running (pid=${ctx.pid}, port=127.0.0.1:${ctx.port}, mode=${mode}, driver=${driver}${handoffText}${browserText})\n`,
        );
      }
    });

  // 6. blackveil kill
  program
    .command("kill")
    .description("Immediately trigger panic kill-switch across all active driver jobs")
    .action(async () => {
      const ctx = await readBearerContext(io.env.BLACKVEIL_HOME);
      if (!ctx) {
        throw new Error("blackveild is not running");
      }

      const res = await daemonHttpRequest<{
        daemon_mode: string;
        terminated_jobs: number;
        revoked_approvals: number;
        released_locks: number;
      }>(ctx.port, ctx.token, "POST", "/api/v1/panic/kill");

      if (!res.json.ok || !res.json.data) {
        throw new Error(res.json.error?.message ?? `Panic kill failed (${res.status})`);
      }

      io.stdout.write(
        `PANIC KILL EXECUTED (mode=${res.json.data.daemon_mode}, terminated_jobs=${res.json.data.terminated_jobs}, revoked_approvals=${res.json.data.revoked_approvals}, released_locks=${res.json.data.released_locks})\n`,
      );
    });

  // 7. blackveil secret <set|list|delete> [name]
  const secretCmd = program
    .command("secret")
    .description("Manage BYOK secrets in Windows Credential Manager via blackveil-driver");

  secretCmd
    .command("set")
    .description("Store a secret from masked prompt or piped stdin (never as a CLI argument)")
    .argument("<name>", "Secret key name (stored under blackveil/<name>)")
    .action(async (name: string) => {
      const value = await readSecretFromStdin(io.stdin, io.stdout, name);
      if (value.length === 0) {
        throw new Error("Secret value cannot be empty");
      }

      await runSecretDriverOp(io.env, async (client) => {
        await client.secret.set({ key: name, value });
      });
      io.stdout.write(
        `Secret '${name}' stored in Windows Credential Manager (cred://blackveil/${name})\n`,
      );
    });

  secretCmd
    .command("list")
    .description("List stored secret key names (values are never displayed)")
    .action(async () => {
      const res = await runSecretDriverOp(io.env, (client) => client.secret.listKeys());
      for (const key of res.keys) {
        io.stdout.write(`${key}\n`);
      }
    });

  secretCmd
    .command("delete")
    .description("Delete a stored secret key")
    .argument("<name>", "Secret key name")
    .action(async (name: string) => {
      const res = await runSecretDriverOp(io.env, (client) => client.secret.delete({ key: name }));
      io.stdout.write(res.deleted ? `Secret '${name}' deleted\n` : `Secret '${name}' not found\n`);
    });

  // 8. blackveil mcp-stdio [--port <port>] [--profile <profile>] [--client <client>] [--workspace <path>]
  program
    .command("mcp-stdio")
    .description("Relay MCP JSON-RPC 2.0 over stdin/stdout to local blackveild /mcp")
    .option("--port <port>", "Override daemon HTTP port")
    .option("--profile <profile>", `Tool visibility profile (${MCP_PROFILES.join(" | ")})`)
    .option("--client <client>", "Explicit caller client identity")
    .option("--workspace <path>", "Workspace path hint for X-Blackveil-Cwd binding")
    .action(
      async (opts: { port?: string; profile?: string; client?: string; workspace?: string }) => {
        let parsedPort: number | undefined;
        if (opts.port !== undefined) {
          parsedPort = Number.parseInt(opts.port, 10);
          if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
            throw new Error(`Invalid --port '${opts.port}': expected integer 1..65535`);
          }
        }

        let parsedProfile: McpProfile | undefined;
        if (opts.profile !== undefined) {
          const normalized = opts.profile.trim().toLowerCase();
          if (!(MCP_PROFILES as readonly string[]).includes(normalized)) {
            throw new Error(
              `Invalid --profile '${opts.profile}': expected ${MCP_PROFILES.join(" | ")}`,
            );
          }
          parsedProfile = normalized as McpProfile;
        }

        await runMcpStdioBridge({
          ...(parsedPort !== undefined ? { port: parsedPort } : {}),
          ...(parsedProfile !== undefined ? { profile: parsedProfile } : {}),
          ...(opts.client !== undefined ? { client: opts.client } : {}),
          ...(opts.workspace !== undefined ? { workspace: opts.workspace } : {}),
          ...(io.env.BLACKVEIL_HOME !== undefined ? { blackveilHome: io.env.BLACKVEIL_HOME } : {}),
          stdin: io.stdin,
          stdout: io.stdout,
          stderr: io.stderr,
          env: io.env,
        });
      },
    );

  // 9. blackveil connect <client>
  program
    .command("connect")
    .description(`Configure MCP client integration (${SUPPORTED_MCP_CLIENTS.join(" | ")})`)
    .argument("<client>", `Target client (${SUPPORTED_MCP_CLIENTS.join(" | ")})`)
    .option("--profile <profile>", `MCP tool profile (${MCP_PROFILES.join(" | ")})`)
    .option("--workspace", "Write project-local MCP config (e.g. .cursor/mcp.json)", false)
    .option("--config <path>", "Explicit client config file path")
    .action(
      async (client: string, opts: { profile?: string; workspace: boolean; config?: string }) => {
        const normalized = client.trim().toLowerCase();
        if (!isSupportedClient(normalized)) {
          throw new Error(
            `Unsupported MCP client '${client}'. Supported: ${SUPPORTED_MCP_CLIENTS.join(", ")}`,
          );
        }

        let parsedProfile: McpProfile | undefined;
        if (opts.profile !== undefined) {
          const pNorm = opts.profile.trim().toLowerCase();
          if (!(MCP_PROFILES as readonly string[]).includes(pNorm)) {
            throw new Error(
              `Invalid --profile '${opts.profile}': expected ${MCP_PROFILES.join(" | ")}`,
            );
          }
          parsedProfile = pNorm as McpProfile;
        }

        const result = await connectClient(normalized, {
          ...(io.env.BLACKVEIL_HOME !== undefined ? { blackveilHome: io.env.BLACKVEIL_HOME } : {}),
          ...(parsedProfile !== undefined ? { profile: parsedProfile } : {}),
          workspace: opts.workspace,
          ...(opts.config !== undefined ? { configPath: opts.config } : {}),
          env: io.env,
        });

        io.stdout.write(
          `${result.action === "updated" ? "Updated" : "Connected"} blackveil MCP in ${result.configPath}` +
            (result.backupPath ? ` (backup: ${result.backupPath})` : "") +
            "\n",
        );
      },
    );

  // 10. blackveil disconnect <client>
  program
    .command("disconnect")
    .description(
      `Remove BLACKVEIL MCP entry from client config (${SUPPORTED_MCP_CLIENTS.join(" | ")})`,
    )
    .argument("<client>", `Target client (${SUPPORTED_MCP_CLIENTS.join(" | ")})`)
    .option("--workspace", "Modify project-local MCP config (e.g. .cursor/mcp.json)", false)
    .option("--config <path>", "Explicit client config file path")
    .action(async (client: string, opts: { workspace: boolean; config?: string }) => {
      const normalized = client.trim().toLowerCase();
      if (!isSupportedClient(normalized)) {
        throw new Error(
          `Unsupported MCP client '${client}'. Supported: ${SUPPORTED_MCP_CLIENTS.join(", ")}`,
        );
      }

      const result = await disconnectClient(normalized, {
        workspace: opts.workspace,
        ...(opts.config !== undefined ? { configPath: opts.config } : {}),
        env: io.env,
      });

      if (result.action === "not_connected") {
        io.stdout.write(`blackveil MCP was not configured in ${result.configPath}\n`);
      } else {
        io.stdout.write(
          `Disconnected blackveil MCP from ${result.configPath}` +
            (result.backupPath ? ` (backup: ${result.backupPath})` : "") +
            "\n",
        );
      }
    });

  // 11. blackveil agents <list|test|enable|disable|pins>
  const agentsCmd = program
    .command("agents")
    .description("Inspect, health-check, and manage configured AI agents");

  agentsCmd
    .command("list")
    .description("List configured built-in and custom agents")
    .option("--json", "Output structured JSON", false)
    .action(async (opts: { json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        agents: Array<{
          agent_id: string;
          name: string;
          tier: string;
          transport: string;
          enabled: boolean;
          network_scope: string;
          status: string;
          secret_status: string;
        }>;
        count: number;
        local_only: boolean;
      }>(ctx.port, ctx.token, "GET", "/api/v1/agents");
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Failed (${res.status})`).text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      const lines = [
        `Agents (${res.json.data.count}, local_only=${res.json.data.local_only}):`,
        ...res.json.data.agents.map(
          (a) =>
            `  ${a.agent_id}\tenabled=${a.enabled}\tstatus=${a.status}\ttransport=${a.transport}\tscope=${a.network_scope}\tsecret=${a.secret_status}`,
        ),
      ];
      writeRedactedOutput(io.stdout, redactor, `${lines.join("\n")}\n`);
    });

  agentsCmd
    .command("test")
    .description("Run live health check for one or all enabled agents")
    .argument("[id]", "Optional agent ID")
    .option("--accept-tools", "Re-pin external MCP tool schemas after drift review", false)
    .option("--json", "Output structured JSON", false)
    .action(async (id: string | undefined, opts: { acceptTools: boolean; json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      if (id) {
        const res = await daemonHttpRequest<{
          agent_id: string;
          status: string;
          latency_ms: number;
          detected_version: string | null;
          error_code: string | null;
          message: string | null;
        }>(ctx.port, ctx.token, "POST", `/api/v1/agents/${encodeURIComponent(id)}/health`);
        if (!res.json.ok || !res.json.data) {
          throw new Error(
            redactor.redactText(res.json.error?.message ?? `Health check failed (${res.status})`)
              .text,
          );
        }
        let repinned: unknown = null;
        if (opts.acceptTools) {
          const pinRes = await daemonHttpRequest<unknown>(
            ctx.port,
            ctx.token,
            "POST",
            `/api/v1/agents/${encodeURIComponent(id)}/pins/repin`,
            {},
          );
          if (!pinRes.json.ok) {
            throw new Error(
              redactor.redactText(pinRes.json.error?.message ?? `Repin failed (${pinRes.status})`)
                .text,
            );
          }
          repinned = pinRes.json.data;
        }
        if (opts.json) {
          writeRedactedJson(
            io.stdout,
            redactor,
            repinned !== null ? { health: res.json.data, repin: repinned } : res.json.data,
          );
          return;
        }
        writeRedactedOutput(
          io.stdout,
          redactor,
          `${res.json.data.agent_id}: ${res.json.data.status} (${res.json.data.latency_ms} ms)${res.json.data.message ? ` — ${res.json.data.message}` : ""}\n`,
        );
        return;
      }

      const res = await daemonHttpRequest<{
        results: Array<{
          agent_id: string;
          status: string;
          latency_ms: number;
          message: string | null;
        }>;
        count: number;
      }>(ctx.port, ctx.token, "POST", "/api/v1/agents/health");
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Health check failed (${res.status})`)
            .text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      const lines = res.json.data.results.map(
        (r) =>
          `${r.agent_id}: ${r.status} (${r.latency_ms} ms)${r.message ? ` — ${r.message}` : ""}`,
      );
      writeRedactedOutput(io.stdout, redactor, `${lines.join("\n")}\n`);
    });

  agentsCmd
    .command("enable")
    .description("Enable an agent in agents.yaml")
    .argument("<id>", "Agent ID")
    .option("--json", "Output structured JSON", false)
    .action(async (id: string, opts: { json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{ agent_id: string; enabled: boolean }>(
        ctx.port,
        ctx.token,
        "PATCH",
        `/api/v1/agents/${encodeURIComponent(id)}`,
        { enabled: true },
      );
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Enable failed (${res.status})`).text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      writeRedactedOutput(io.stdout, redactor, `Agent '${res.json.data.agent_id}' enabled\n`);
    });

  agentsCmd
    .command("disable")
    .description("Disable an agent in agents.yaml")
    .argument("<id>", "Agent ID")
    .option("--json", "Output structured JSON", false)
    .action(async (id: string, opts: { json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{ agent_id: string; enabled: boolean }>(
        ctx.port,
        ctx.token,
        "PATCH",
        `/api/v1/agents/${encodeURIComponent(id)}`,
        { enabled: false },
      );
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Disable failed (${res.status})`).text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      writeRedactedOutput(io.stdout, redactor, `Agent '${res.json.data.agent_id}' disabled\n`);
    });

  // 12. blackveil traces <list|show|cancel>
  const tracesCmd = program
    .command("traces")
    .description("Inspect and manage multi-agent delegation Call-Tree traces");

  tracesCmd
    .command("list")
    .description("List recent delegation traces (keyset paginated)")
    .option("--workspace <id>", "Filter by workspace ID")
    .option("--status <status>", "Filter by trace status")
    .option("--limit <n>", "Max traces per page (1..200)")
    .option("--cursor <cursor>", "Keyset pagination cursor")
    .option("--json", "Output structured JSON", false)
    .action(
      async (opts: {
        workspace?: string;
        status?: string;
        limit?: string;
        cursor?: string;
        json: boolean;
      }) => {
        const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
        const params = new URLSearchParams();
        if (opts.workspace) params.set("workspace_id", opts.workspace);
        if (opts.status) params.set("status", opts.status);
        if (opts.limit) params.set("limit", opts.limit);
        if (opts.cursor) params.set("cursor", opts.cursor);
        const qs = params.toString();
        const res = await daemonHttpRequest<{
          traces: Array<{
            trace_id: string;
            workspace_id: string;
            root_agent: string;
            status: string;
            span_count: number;
            tokens_used: number;
            usd_used: number;
            started_at: string;
          }>;
          count: number;
        }>(ctx.port, ctx.token, "GET", `/api/v1/traces${qs ? `?${qs}` : ""}`);
        if (!res.json.ok || !res.json.data) {
          throw new Error(
            redactor.redactText(res.json.error?.message ?? `Failed (${res.status})`).text,
          );
        }
        if (opts.json) {
          writeRedactedJson(io.stdout, redactor, {
            ...res.json.data,
            has_more: res.json.meta?.has_more ?? false,
            ...(res.json.meta?.next_cursor ? { next_cursor: res.json.meta.next_cursor } : {}),
          });
          return;
        }
        const lines = [
          `Traces (${res.json.data.count}):`,
          ...res.json.data.traces.map(
            (t) =>
              `  ${t.trace_id}\tstatus=${t.status}\troot=${t.root_agent}\tspans=${t.span_count}\ttokens=${t.tokens_used}`,
          ),
        ];
        writeRedactedOutput(io.stdout, redactor, `${lines.join("\n")}\n`);
      },
    );

  tracesCmd
    .command("show")
    .description("Show a delegation trace and its Call-Tree spans")
    .argument("<traceId>", "Trace ID (trc_<ulid>)")
    .option("--json", "Output structured JSON", false)
    .action(async (traceId: string, opts: { json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        trace: {
          trace_id: string;
          status: string;
          root_agent: string;
          span_count: number;
          tokens_used: number;
          usd_used: number;
        };
        spans: Array<{
          span_id: string;
          depth: number;
          agent_id: string;
          tool_name: string;
          status: string;
          duration_ms: number;
        }>;
      }>(ctx.port, ctx.token, "GET", `/api/v1/traces/${encodeURIComponent(traceId)}`);
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Trace lookup failed (${res.status})`)
            .text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      const { trace, spans } = res.json.data;
      const lines = [
        `Trace ${trace.trace_id} status=${trace.status} root=${trace.root_agent} spans=${trace.span_count} tokens=${trace.tokens_used}`,
        ...spans.map(
          (s) =>
            `${"  ".repeat(s.depth + 1)}${s.span_id} [${s.agent_id}] ${s.tool_name} status=${s.status} (${s.duration_ms} ms)`,
        ),
      ];
      writeRedactedOutput(io.stdout, redactor, `${lines.join("\n")}\n`);
    });

  tracesCmd
    .command("cancel")
    .description("Cancel an active delegation trace and reconcile its worktrees")
    .argument("<traceId>", "Trace ID (trc_<ulid>)")
    .option("--json", "Output structured JSON", false)
    .action(async (traceId: string, opts: { json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        trace: { trace_id: string; status: string };
        cancelled_spans: number;
        aborted_controllers: number;
      }>(ctx.port, ctx.token, "POST", `/api/v1/traces/${encodeURIComponent(traceId)}/cancel`);
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Cancel failed (${res.status})`).text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      writeRedactedOutput(
        io.stdout,
        redactor,
        `Cancelled trace ${res.json.data.trace.trace_id} (status=${res.json.data.trace.status}, cancelled_spans=${res.json.data.cancelled_spans})\n`,
      );
    });

  // 13. blackveil memory <search|status|rebuild-index>
  const memoryCmd = program
    .command("memory")
    .description("Search shared brain.db memory and inspect hybrid vector index status");

  memoryCmd
    .command("search")
    .description("Search shared memories via Hybrid RRF or FTS5 fallback")
    .argument("<query>", "Search query")
    .option("--scope <scope>", "global | workspace")
    .option("--workspace <id>", "Workspace ID")
    .option("--type <type>", "ADR | task | summary | preference")
    .option("--pinned", "Only pinned memories")
    .option("--limit <n>", "Max results (1..200)")
    .option("--cursor <cursor>", "Keyset pagination cursor")
    .option("--json", "Output structured JSON", false)
    .action(
      async (
        query: string,
        opts: {
          scope?: string;
          workspace?: string;
          type?: string;
          pinned?: boolean;
          limit?: string;
          cursor?: string;
          json: boolean;
        },
      ) => {
        const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
        const params = new URLSearchParams({ q: query });
        if (opts.scope) params.set("scope", opts.scope);
        if (opts.workspace) params.set("workspace_id", opts.workspace);
        if (opts.type) params.set("type", opts.type);
        if (opts.pinned) params.set("pinned", "true");
        if (opts.limit) params.set("limit", opts.limit);
        if (opts.cursor) params.set("cursor", opts.cursor);

        const res = await daemonHttpRequest<{
          items: Array<{
            id: string;
            type: string;
            scope: string;
            title: string;
            content: string;
            rrf_score?: number;
            bm25_score?: number;
          }>;
          count: number;
          mode: string;
          search_mode: string;
          fallback_reason: string | null;
          latency_ms: number;
          pending_vectors: number;
        }>(ctx.port, ctx.token, "GET", `/api/v1/memories/search?${params.toString()}`);

        if (!res.json.ok || !res.json.data) {
          throw new Error(
            redactor.redactText(res.json.error?.message ?? `Memory search failed (${res.status})`)
              .text,
          );
        }
        if (opts.json) {
          writeRedactedJson(io.stdout, redactor, {
            ...res.json.data,
            has_more: res.json.meta?.has_more ?? false,
            ...(res.json.meta?.next_cursor ? { next_cursor: res.json.meta.next_cursor } : {}),
          });
          return;
        }
        const lines = [
          `Search (${res.json.data.search_mode}, count=${res.json.data.count}, latency=${res.json.data.latency_ms}ms):`,
          ...res.json.data.items.map(
            (m) => `  ${m.id} [${m.type}/${m.scope}] ${m.title} — ${m.content.slice(0, 120)}`,
          ),
        ];
        writeRedactedOutput(io.stdout, redactor, `${lines.join("\n")}\n`);
      },
    );

  memoryCmd
    .command("status")
    .description("Inspect hybrid vector index, embedding provider, and queue status")
    .option("--json", "Output structured JSON", false)
    .action(async (opts: { json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        search_mode: string;
        mode: string;
        hybrid_enabled: boolean;
        sqlite_vec_loaded: boolean;
        fallback_reason: string | null;
        provider: string;
        model: string;
        dimensions: number | null;
        total_memories: number;
        indexed_vectors: number;
        pending_vectors: number;
        failed_vectors: number;
      }>(ctx.port, ctx.token, "GET", "/api/v1/memories/status");
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Memory status failed (${res.status})`)
            .text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      const d = res.json.data;
      writeRedactedOutput(
        io.stdout,
        redactor,
        `memory: search_mode=${d.search_mode}, provider=${d.provider}, model=${d.model}, sqlite_vec=${d.sqlite_vec_loaded}, indexed=${d.indexed_vectors}/${d.total_memories}, pending=${d.pending_vectors}\n`,
      );
    });

  memoryCmd
    .command("rebuild-index")
    .description("Rebuild FTS5 index and re-enqueue durable memories for vector indexing")
    .option("--json", "Output structured JSON", false)
    .action(async (opts: { json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        fts_rebuilt: boolean;
        total_memories: number;
        enqueued_memories: number;
        pending_vectors: number;
      }>(ctx.port, ctx.token, "POST", "/api/v1/db/rebuild-index", {});
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Rebuild failed (${res.status})`).text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      writeRedactedOutput(
        io.stdout,
        redactor,
        `Rebuilt index: total=${res.json.data.total_memories}, enqueued=${res.json.data.enqueued_memories}, pending=${res.json.data.pending_vectors}\n`,
      );
    });

  // 14. blackveil db rebuild-index
  const dbCmd = program.command("db").description("Database maintenance commands for brain.db");

  dbCmd
    .command("rebuild-index")
    .description("Rebuild FTS5 index and re-enqueue durable memories into embedding_jobs")
    .option("--json", "Output structured JSON", false)
    .action(async (opts: { json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        fts_rebuilt: boolean;
        total_memories: number;
        enqueued_memories: number;
        pending_vectors: number;
      }>(ctx.port, ctx.token, "POST", "/api/v1/db/rebuild-index", {});
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Rebuild failed (${res.status})`).text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      writeRedactedOutput(
        io.stdout,
        redactor,
        `Rebuilt index: total=${res.json.data.total_memories}, enqueued=${res.json.data.enqueued_memories}, pending=${res.json.data.pending_vectors}\n`,
      );
    });

  // 15. blackveil handoff abort
  const handoffCmd = program
    .command("handoff")
    .description("Inspect or abort active foreground CURSOR_HANDOFF sessions");

  handoffCmd
    .command("abort")
    .description("Abort an active Tier-3 CURSOR_HANDOFF and reset modifiers")
    .option("--handoff-id <id>", "Specific handoff ID to abort")
    .option("--reason <text>", "Reason recorded in audit log", "cli_abort")
    .option("--json", "Output structured JSON", false)
    .action(async (opts: { handoffId?: string; reason: string; json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        aborted: boolean;
        handoff_id: string | null;
        released_keys: string[];
      }>(ctx.port, ctx.token, "POST", "/api/v1/handoff/abort", {
        ...(opts.handoffId !== undefined ? { handoff_id: opts.handoffId } : {}),
        reason: opts.reason,
      });
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Handoff abort failed (${res.status})`)
            .text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      writeRedactedOutput(
        io.stdout,
        redactor,
        `handoff abort: aborted=${res.json.data.aborted}, handoff_id=${res.json.data.handoff_id ?? "none"}, released_keys=${res.json.data.released_keys.join(",") || "none"}\n`,
      );
    });

  // 16. blackveil policy show | local-only <on|off>
  const policyCmd = program
    .command("policy")
    .description("Inspect effective policy, blacklists, feature flags, and local-only mode");

  policyCmd
    .command("show")
    .description("Show active trust preset, kernel blacklist summary, and feature flags")
    .option("--json", "Output structured JSON", false)
    .action(async (opts: { json: boolean }) => {
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        version: number;
        default_trust_preset: string;
        approval_ttl_ms: number;
        local_only: boolean;
        local_only_locked: boolean;
        features: Record<string, boolean>;
        kernel_immutable_summary: {
          sensitive_paths_count: number;
          sensitive_windows_count: number;
          sensitive_domains_count: number;
        };
      }>(ctx.port, ctx.token, "GET", "/api/v1/policy");
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Policy fetch failed (${res.status})`)
            .text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      const d = res.json.data;
      writeRedactedOutput(
        io.stdout,
        redactor,
        `policy: preset=${d.default_trust_preset}, local_only=${d.local_only}, locked=${d.local_only_locked}, kernel_rules=paths:${d.kernel_immutable_summary.sensitive_paths_count}/windows:${d.kernel_immutable_summary.sensitive_windows_count}/domains:${d.kernel_immutable_summary.sensitive_domains_count}\n`,
      );
    });

  policyCmd
    .command("local-only <mode>")
    .description("Enable or disable local_only mode (on | off)")
    .option("--json", "Output structured JSON", false)
    .action(async (mode: string, opts: { json: boolean }) => {
      const normalized = mode.trim().toLowerCase();
      if (!["on", "off", "true", "false", "1", "0"].includes(normalized)) {
        throw new Error(`Invalid local-only mode '${mode}': expected on | off`);
      }
      const nextLocalOnly = normalized === "on" || normalized === "true" || normalized === "1";
      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        local_only: boolean;
        local_only_locked: boolean;
      }>(ctx.port, ctx.token, "PATCH", "/api/v1/policy/local-only", {
        local_only: nextLocalOnly,
      });
      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(
            res.json.error?.message ?? `Failed to update local_only (${res.status})`,
          ).text,
        );
      }
      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, res.json.data);
        return;
      }
      writeRedactedOutput(
        io.stdout,
        redactor,
        `local_only=${res.json.data.local_only} (locked=${res.json.data.local_only_locked})\n`,
      );
    });

  // 17. blackveil ui / blackveil open
  program
    .command("ui")
    .alias("open")
    .description("Mint a 30s single-use ticket and open the BLACKVEIL Web Control Center")
    .option("--no-open", "Print the authenticated launch URL without launching a browser")
    .option("--print-url", "Print the authenticated launch URL to stdout", false)
    .option("--next <path>", "Target SPA route path (e.g. /, /traces, /memory)", "/")
    .option("--json", "Output structured JSON", false)
    .action(async (opts: { open: boolean; printUrl: boolean; next: string; json: boolean }) => {
      const nextTarget = opts.next.trim() || "/";
      if (
        nextTarget.includes("\0") ||
        nextTarget.includes("\r") ||
        nextTarget.includes("\n") ||
        nextTarget.includes("\\") ||
        nextTarget.includes("://") ||
        !nextTarget.startsWith("/") ||
        nextTarget.startsWith("//")
      ) {
        throw new Error(`Invalid --next path '${opts.next}': expected internal relative path`);
      }

      const ctx = await requireBearerContext(io.env.BLACKVEIL_HOME);
      const res = await daemonHttpRequest<{
        ticket: string;
        expires_at: string;
        ttl_ms: number;
        callback_url: string;
      }>(ctx.port, ctx.token, "POST", "/api/v1/auth/ticket", { next: nextTarget });

      if (!res.json.ok || !res.json.data) {
        throw new Error(
          redactor.redactText(res.json.error?.message ?? `Ticket mint failed (${res.status})`).text,
        );
      }

      const launchUrl = new URL(nextTarget, `http://127.0.0.1:${ctx.port}`);
      launchUrl.searchParams.set("ticket", res.json.data.ticket);
      const urlString = launchUrl.toString();

      if (opts.open) {
        const opener = io.openUrl ?? defaultOpenBrowserUrl;
        await Promise.resolve(opener(urlString));
      }

      if (opts.json) {
        io.stdout.write(
          `${JSON.stringify({
            url: urlString,
            ticket: res.json.data.ticket,
            expires_at: res.json.data.expires_at,
            ttl_ms: res.json.data.ttl_ms,
            opened: opts.open,
          })}\n`,
        );
        return;
      }

      if (!opts.open || opts.printUrl) {
        io.stdout.write(`${urlString}\n`);
        return;
      }

      io.stdout.write(
        `Opened BLACKVEIL Control Center (http://127.0.0.1:${ctx.port}${nextTarget}, ticket TTL ${Math.round(res.json.data.ttl_ms / 1000)}s)\n`,
      );
    });

  // 18. blackveil doctor [--security] [--json]
  program
    .command("doctor")
    .description(
      "Run fail-closed filesystem ACL, config/policy, DB, bundle, and live security diagnostics",
    )
    .option("--security", "Include deep log redaction hygiene and sidecar self-tests", false)
    .option("--json", "Output structured JSON", false)
    .action(async (opts: { security: boolean; json: boolean }) => {
      const report = await runDoctorDiagnostics({
        ...(io.env.BLACKVEIL_HOME !== undefined ? { blackveilHome: io.env.BLACKVEIL_HOME } : {}),
        security: opts.security,
        env: io.env,
      });

      if (opts.json) {
        writeRedactedJson(io.stdout, redactor, report);
      } else {
        writeRedactedOutput(io.stdout, redactor, formatDoctorReportText(report));
      }

      if (!report.ok) {
        throw new DoctorSecurityFailureError(report);
      }
    });

  return program;
}

export async function runCli(
  argv: readonly string[] = process.argv,
  io: CliIo = {
    stdin: process.stdin,
    stdout: process.stdout,
    stderr: process.stderr,
    env: process.env,
  },
): Promise<void> {
  const redactor = new SecretRedactionFilter();
  await registerVerifiedAuthToken(redactor, io.env.BLACKVEIL_HOME);
  const program = createCliProgram(io, redactor);
  program.exitOverride();
  try {
    await program.parseAsync([...argv]);
  } catch (err) {
    await registerVerifiedAuthToken(redactor, io.env.BLACKVEIL_HOME);
    const commanderErr = err as { code?: string; exitCode?: number };
    if (
      commanderErr?.code !== "commander.helpDisplayed" &&
      commanderErr?.code !== "commander.version" &&
      err instanceof Error
    ) {
      err.message = redactor.redactText(err.message).text;
    }
    throw err;
  }
}
