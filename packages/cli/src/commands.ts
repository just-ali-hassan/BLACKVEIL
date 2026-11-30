import { spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import { createRequire } from "node:module";
import type { Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { RustDriverRpcClient } from "@blackveil/adapters";
import { DatabaseAdapter } from "@blackveil/core";
import {
  BlackveilDaemon,
  bootstrapBlackveilHome,
  getBlackveilHomePaths,
  hardenOwnerOnlyAcl,
  MCP_PROFILES,
  type McpProfile,
  probeLiveDaemon,
  resolveBlackveilHome,
} from "@blackveil/daemon";
import { Command } from "commander";
import { disableAutostart, enableAutostart, queryAutostartStatus } from "./autostart.js";
import {
  connectClient,
  disconnectClient,
  isSupportedClient,
  SUPPORTED_MCP_CLIENTS,
} from "./connect.js";
import { runMcpStdioBridge } from "./mcp-stdio.js";

export interface CliIo {
  stdin: Readable & { isTTY?: boolean; setRawMode?: (mode: boolean) => void };
  stdout: Writable;
  stderr: Writable;
  env: NodeJS.ProcessEnv;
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
 * Resolves the absolute `blackveild` entrypoint (`packages/daemon/dist/index.js`).
 */
export function resolveDaemonEntrypoint(): string {
  return fileURLToPath(import.meta.resolve("@blackveil/daemon"));
}

async function readBearerContext(
  blackveilHome?: string,
): Promise<{ port: number; token: string; pid: number; instanceId: string } | null> {
  const home = resolveBlackveilHome(blackveilHome);
  const paths = getBlackveilHomePaths(home);
  const probe = await probeLiveDaemon(paths.daemonJsonPath);
  if (!probe.live) return null;

  const token = (await fs.readFile(probe.info.token_path, "utf8")).trim();
  return {
    port: probe.info.port,
    token,
    pid: probe.info.pid,
    instanceId: probe.info.instance_id,
  };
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
  method: "GET" | "POST",
  pathname: string,
  body?: unknown,
): Promise<{
  status: number;
  json: { ok: boolean; data?: T; error?: { code: string; message: string } };
}> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
  };
  const init: RequestInit = { method, headers };
  if (method === "POST") {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body ?? {});
  }

  const res = await fetch(`http://127.0.0.1:${port}${pathname}`, init);
  const json = (await res.json()) as {
    ok: boolean;
    data?: T;
    error?: { code: string; message: string };
  };
  return { status: res.status, json };
}

export function createCliProgram(io: CliIo): Command {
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
        io.stdout.write(
          `blackveild: running (pid=${ctx.pid}, port=127.0.0.1:${ctx.port}, mode=${mode}, driver=${driver})\n`,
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
  const program = createCliProgram(io);
  program.exitOverride();
  await program.parseAsync([...argv]);
}
