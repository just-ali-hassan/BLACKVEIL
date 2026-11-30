import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import type { JobExitedNotification, ProcOutputNotification } from "@blackveil/adapters";
import { PolicyGuardError } from "@blackveil/core";
import { z } from "@blackveil/shared";
import { buildMcpInputJsonSchema, type McpToolDefinition } from "./types.js";

const MAX_COMMAND_OUTPUT_BYTES = 256 * 1024;

const SAFE_ENV_ALLOWLIST = [
  "PATH",
  "SYSTEMROOT",
  "WINDIR",
  "PATHEXT",
  "COMSPEC",
  "TEMP",
  "TMP",
  "USERPROFILE",
  "HOME",
  "SYSTEMDRIVE",
] as const;

const ExecuteCommandInputSchema = z
  .object({
    command: z
      .string()
      .min(1)
      .max(8192)
      .describe("Command line to classify via shell-classifier and execute inside a Job Object"),
    cwd: z.string().min(1).optional().describe("Working directory (defaults to workspace root)"),
    timeout_ms: z
      .number()
      .int()
      .min(100)
      .max(300_000)
      .default(30_000)
      .describe("Hard execution timeout in ms (max 300,000)"),
    idle_timeout_ms: z
      .number()
      .int()
      .min(100)
      .max(300_000)
      .default(90_000)
      .describe("Idle output watchdog timeout in ms (default 90,000)"),
  })
  .strict();

type ExecuteCommandInput = z.infer<typeof ExecuteCommandInputSchema>;

export type DirectArgvResolution =
  | { readonly kind: "native"; readonly path: string }
  | { readonly kind: "batch_shim"; readonly path: string }
  | { readonly kind: "path_qualified"; readonly path: string }
  | { readonly kind: "not_found"; readonly path: string };

/**
 * Resolves a Tier-1/2 bare command against `PATH` without ever accepting relative/path-qualified
 * executables or silently routing `.cmd`/`.bat` shims through `cmd.exe` at Tier 1/2.
 */
export function resolveDirectArgvExecutable(
  rawCmd: string,
  options: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv } = {},
): DirectArgvResolution {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;

  if (
    rawCmd.includes("/") ||
    rawCmd.includes("\\") ||
    rawCmd.includes(":") ||
    rawCmd.startsWith(".")
  ) {
    return { kind: "path_qualified", path: rawCmd };
  }

  const pathEnv = env.PATH ?? env.Path ?? "";
  const dirs = pathEnv.split(path.delimiter).filter((d) => d.length > 0);
  const extList =
    platform === "win32"
      ? (env.PATHEXT ?? ".EXE;.COM;.CMD;.BAT")
          .split(";")
          .map((e) => e.trim())
          .filter((e) => e.length > 0)
      : [""];

  const hasExt = path.extname(rawCmd).length > 0;
  for (const dir of dirs) {
    if (hasExt) {
      const candidate = path.join(dir, rawCmd);
      if (fsSync.existsSync(candidate)) {
        if (platform === "win32" && /\.(cmd|bat|ps1|vbs|wsf)$/i.test(candidate)) {
          return { kind: "batch_shim", path: candidate };
        }
        return { kind: "native", path: candidate };
      }
    } else {
      for (const ext of extList) {
        const candidate = path.join(dir, `${rawCmd}${ext}`);
        if (fsSync.existsSync(candidate)) {
          if (platform === "win32" && /\.(cmd|bat|ps1|vbs|wsf)$/i.test(candidate)) {
            return { kind: "batch_shim", path: candidate };
          }
          if (platform === "win32" && !/\.(exe|com)$/i.test(candidate)) {
            return { kind: "batch_shim", path: candidate };
          }
          return { kind: "native", path: candidate };
        }
      }
    }
  }

  return { kind: "not_found", path: rawCmd };
}

export function createShellTools(): McpToolDefinition[] {
  const executeCommand: McpToolDefinition<ExecuteCommandInput, Record<string, unknown>> = {
    name: "execute_command",
    aliases: ["blackveil_shell_exec"],
    description:
      "Execute a shell/CLI command classified deterministically by shell-classifier.ts inside a zero-orphan blackveil-driver Windows Job Object.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: true,
    },
    profiles: ["coding", "full"],
    inputZodSchema: ExecuteCommandInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, ExecuteCommandInputSchema),
    policyDescriptor: {
      toolName: "execute_command",
      category: "shell",
      operation: "exec",
      isMutation: true,
      reversibility: "irreversible",
      requiresDriver: true,
      inputSchema: ExecuteCommandInputSchema,
      extractTargets: (input) => ({
        shellCommand: input.command,
        ...(input.cwd !== undefined
          ? { paths: [{ raw: input.cwd, lockMode: "read", acquireLock: false }] }
          : {}),
      }),
      classifyRisk: ({ shell }) => {
        if (!shell) {
          return {
            baseTier: 3,
            riskTrigger: "SHELL_MISSING_AST",
            reversibility: "irreversible",
            reason: "Missing parsed shell AST",
          };
        }
        if (shell.riskTier === 3 || shell.directArgv === null) {
          return {
            baseTier: 3,
            riskTrigger: shell.triggers[0] ?? "SHELL_TIER3",
            reversibility: "irreversible",
            reason: shell.reason,
            directArgv: null,
          };
        }
        const resolution = resolveDirectArgvExecutable(shell.directArgv.command);
        if (resolution.kind === "path_qualified") {
          return {
            baseTier: 3,
            riskTrigger: "PATH_QUALIFIED_EXECUTABLE",
            reversibility: "irreversible",
            reason: `Path-qualified executable '${shell.directArgv.command}' requires Tier 3 approval`,
            directArgv: null,
          };
        }
        if (resolution.kind === "batch_shim") {
          return {
            baseTier: 3,
            riskTrigger: "BATCH_SHIM_TIER3",
            reversibility: "irreversible",
            reason: `Batch/script shim '${resolution.path}' requires Tier 3 approval (zero intermediate shell at Tier 1/2)`,
            directArgv: null,
          };
        }
        return {
          baseTier: shell.riskTier,
          reversibility: "reversible_snapshot",
          reason: shell.reason,
          directArgv: {
            command: resolution.kind === "native" ? resolution.path : shell.directArgv.command,
            args: shell.directArgv.args,
          },
        };
      },
      taintOutputOnSuccess: ({ output, shell }) => {
        const isTier3 =
          shell?.executionMode === "shell_tier3" || output.execution_mode === "shell_tier3";
        if (!isTier3) return null;
        const stdout = typeof output.stdout === "string" ? output.stdout : "";
        const stderr = typeof output.stderr === "string" ? output.stderr : "";
        const combined = stderr.length > 0 ? `${stdout}\n${stderr}` : stdout;
        return {
          untrustedSource: "shell:tier3",
          contentToWrap: combined,
        };
      },
    },
    execute: async (execCtx, runtime) => {
      const driver = runtime.getDriverClient();
      if (driver?.currentStatus !== "ready") {
        throw new PolicyGuardError(
          "SAFE_MODE_ACTIVE",
          "blackveil-driver is unavailable or in Safe Mode; execute_command cannot run without Job Object containment",
          { stage: 8, retryable: true },
        );
      }

      if (!execCtx.shell) {
        throw new PolicyGuardError("VALIDATION_ERROR", "Missing parsed shell classification", {
          stage: 8,
        });
      }

      const cwd =
        execCtx.input.cwd !== undefined
          ? (execCtx.canonicalPaths[0]?.canonicalPath ?? execCtx.input.cwd)
          : (execCtx.workspaceRoot ?? process.cwd());

      let cwdStat: fsSync.Stats;
      try {
        cwdStat = await fs.stat(cwd);
      } catch {
        throw new PolicyGuardError("NOT_FOUND", `Working directory not found: ${cwd}`, {
          stage: 8,
        });
      }
      if (!cwdStat.isDirectory()) {
        throw new PolicyGuardError("VALIDATION_ERROR", `cwd is not a directory: ${cwd}`, {
          stage: 8,
        });
      }

      let spawnCmd: string;
      let spawnArgs: string[];

      if (execCtx.directArgv !== null) {
        if (
          execCtx.directArgv.command.includes("..") ||
          /\.(cmd|bat|ps1|vbs|wsf)$/i.test(execCtx.directArgv.command)
        ) {
          throw new PolicyGuardError(
            "POLICY_DENIED",
            `Direct-argv execution blocked for batch/script shim: ${execCtx.directArgv.command}`,
            { stage: 8 },
          );
        }
        spawnCmd = execCtx.directArgv.command;
        spawnArgs = [...execCtx.directArgv.args];
      } else {
        if (process.platform === "win32") {
          spawnCmd = process.env.ComSpec ?? "C:\\Windows\\System32\\cmd.exe";
          spawnArgs = ["/d", "/s", "/c", execCtx.shell.ast.rawCommand];
        } else {
          spawnCmd = "/bin/sh";
          spawnArgs = ["-c", execCtx.shell.ast.rawCommand];
        }
      }

      const spanId = execCtx.context.span_id;
      const stdoutChunks: Buffer[] = [];
      const stderrChunks: Buffer[] = [];
      let totalBytes = 0;
      let truncated = false;

      let jobId: string | null = null;
      let settled = false;
      let hardTimer: ReturnType<typeof setTimeout> | null = null;
      let idleTimer: ReturnType<typeof setTimeout> | null = null;

      let resolveExit!: (evt: JobExitedNotification) => void;
      let rejectExit!: (err: Error) => void;
      const exitPromise = new Promise<JobExitedNotification>((resolve, reject) => {
        resolveExit = resolve;
        rejectExit = reject;
      });

      const resetIdleTimer = (): void => {
        if (idleTimer !== null) {
          clearTimeout(idleTimer);
        }
        idleTimer = setTimeout(() => {
          if (settled) return;
          settled = true;
          if (jobId !== null) {
            void driver.proc.killJob({ job_id: jobId, reason: "idle_timeout" }).catch(() => {});
          }
          rejectExit(
            new PolicyGuardError(
              "IDLE_TIMEOUT",
              `Command exceeded ${execCtx.input.idle_timeout_ms} ms idle output watchdog`,
              { stage: 8 },
            ),
          );
        }, execCtx.input.idle_timeout_ms);
        idleTimer.unref();
      };

      const onOutput = (evt: ProcOutputNotification): void => {
        if (evt.span_id !== spanId) return;
        if (jobId !== null && evt.job_id !== jobId) return;

        resetIdleTimer();

        const rawBuf =
          evt.encoding === "base64"
            ? Buffer.from(evt.chunk, "base64")
            : Buffer.from(evt.chunk, "utf8");

        const remaining = MAX_COMMAND_OUTPUT_BYTES - totalBytes;
        if (remaining > 0) {
          const accepted = rawBuf.byteLength <= remaining ? rawBuf : rawBuf.subarray(0, remaining);
          totalBytes += accepted.byteLength;
          if (accepted.byteLength < rawBuf.byteLength || evt.truncated) {
            truncated = true;
          }
          if (evt.stream === "stderr") {
            stderrChunks.push(accepted);
          } else {
            stdoutChunks.push(accepted);
          }
        } else {
          truncated = true;
        }

        if (runtime.onProgress) {
          const safeChunk = runtime.redactor.redactText(rawBuf.toString("utf8")).text;
          runtime.onProgress({
            message: safeChunk,
            stream: evt.stream,
            chunk: safeChunk,
          });
        }
      };

      const onExited = (evt: JobExitedNotification): void => {
        if (evt.span_id !== spanId) return;
        if (jobId !== null && evt.job_id !== jobId) return;
        if (settled) return;
        settled = true;
        resolveExit(evt);
      };

      const onAbort = (): void => {
        if (settled) return;
        settled = true;
        if (jobId !== null) {
          void driver.proc.killJob({ job_id: jobId, reason: "aborted" }).catch(() => {});
        }
        rejectExit(new PolicyGuardError("IDLE_TIMEOUT", "Command execution aborted", { stage: 8 }));
      };

      const offOutput = driver.on("proc_output", onOutput);
      const offExited = driver.on("job_exited", onExited);
      execCtx.signal.addEventListener("abort", onAbort, { once: true });

      try {
        if (execCtx.signal.aborted) {
          throw new PolicyGuardError("IDLE_TIMEOUT", "Command execution aborted", { stage: 8 });
        }

        hardTimer = setTimeout(() => {
          if (settled) return;
          settled = true;
          if (jobId !== null) {
            void driver.proc.killJob({ job_id: jobId, reason: "timeout" }).catch(() => {});
          }
          rejectExit(
            new PolicyGuardError(
              "IDLE_TIMEOUT",
              `Command timed out after ${execCtx.input.timeout_ms} ms`,
              { stage: 8 },
            ),
          );
        }, execCtx.input.timeout_ms);
        hardTimer.unref();

        resetIdleTimer();

        const spawned = await driver.proc.spawn({
          span_id: spanId,
          cmd: spawnCmd,
          args: spawnArgs,
          cwd,
          env_allowlist: [...SAFE_ENV_ALLOWLIST],
          pty: false,
        });
        jobId = spawned.job_id;

        // Close stdin immediately so commands reading EOF do not block.
        void driver.proc
          .writeStdin({
            job_id: spawned.job_id,
            data: "",
            encoding: "utf8",
            close_stdin: true,
          })
          .catch(() => {});

        const exitEvent = await exitPromise;
        const stdoutText = Buffer.concat(stdoutChunks).toString("utf8");
        const stderrText = Buffer.concat(stderrChunks).toString("utf8");

        return {
          command: execCtx.shell.ast.rawCommand,
          execution_mode: execCtx.directArgv !== null ? "direct_argv" : "shell_tier3",
          cwd,
          job_id: spawned.job_id,
          pid: spawned.pid,
          exit_code: exitEvent.exit_code,
          killed_by: exitEvent.killed_by,
          duration_ms: exitEvent.duration_ms,
          stdout: stdoutText,
          stderr: stderrText,
          truncated,
        };
      } finally {
        if (hardTimer !== null) clearTimeout(hardTimer);
        if (idleTimer !== null) clearTimeout(idleTimer);
        offOutput();
        offExited();
        execCtx.signal.removeEventListener("abort", onAbort);
      }
    },
  };

  return [executeCommand] as McpToolDefinition[];
}
