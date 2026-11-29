import fsSync from "node:fs";
import fs from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import {
  type DriverCapabilitiesResult,
  type DriverClientStatus,
  type KillTriggeredNotification,
  RustDriverRpcClient,
} from "@blackveil/adapters";
import {
  ActionLogRepository,
  ContextSyncer,
  DatabaseAdapter,
  type EffectivePolicy,
  FileLockManager,
  MemoryRepository,
  PolicyPipeline,
  PruningScheduler,
  SecretRedactionFilter,
  WorkspaceRepository,
} from "@blackveil/core";
import { generateId, LocksQuerySchema } from "@blackveil/shared";
import Fastify, { type FastifyInstance } from "fastify";
import {
  buildSuccessEnvelope,
  HttpApiError,
  registerPerimeterAndAuth,
  resolveDevOrigin,
} from "./auth/perimeter.js";
import { type BlackveilHomePaths, bootstrapBlackveilHome } from "./bootstrap.js";
import type { AgentsYaml, ConfigYaml, PolicyYaml } from "./config/schemas.js";
import {
  acquireDaemonLock,
  DaemonAlreadyRunningError,
  type DaemonLockHandle,
  generateAuthToken,
  probeLiveDaemon,
  writeAuthTokenFile,
  writeDaemonDiscoveryFile,
} from "./lock.js";
import { DaemonLogger, type LogLevel, resolveLogLevel } from "./logging/logger.js";
import { hardenOwnerOnlyAcl } from "./security/acl.js";

const BODY_LIMIT_BYTES = 1024 * 1024; // 1 MB

export type DaemonMode = "active" | "safe_mode" | "panic_halt";

export interface PanicReceipt {
  ts: string;
  source: "api" | "hotkey";
  terminated_jobs: number;
  revoked_approvals: number;
  released_locks: number;
  retained_dirty_worktrees: number;
  chord?: string;
}

export interface StartDaemonOptions {
  blackveilHome?: string;
  port?: number;
  repairAcl?: boolean;
  safeMode?: boolean;
  localOnly?: boolean;
  logLevel?: LogLevel;
  driverPath?: string;
  expectedDriverVersion?: string;
  driverPingIntervalMs?: number;
  driverPingTimeoutMs?: number;
  registerHotkey?: boolean;
  onShutdownRequested?: () => void;
}

function parseEnvFlag(raw: string | undefined): boolean {
  if (!raw) return false;
  const norm = raw.trim().toLowerCase();
  return norm === "1" || norm === "true";
}

function parseEnvPort(raw: string | undefined): number | undefined {
  if (!raw || raw.trim().length === 0) return undefined;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isInteger(parsed) || parsed < 1024 || parsed > 65535) {
    throw new Error(`Invalid BLACKVEIL_PORT='${raw}': expected integer 1024..65535`);
  }
  return parsed;
}

function readPackageVersion(): string {
  try {
    const require = createRequire(import.meta.url);
    const pkg = require("../package.json") as { version?: string };
    return pkg.version ?? "0.0.1";
  } catch {
    return "0.0.1";
  }
}

/**
 * `blackveild` — Loopback-only local governance daemon (`127.0.0.1`).
 */
export class BlackveilDaemon {
  readonly instanceId: string;
  readonly version: string;
  readonly paths: BlackveilHomePaths;
  readonly startedAtMs: number;
  readonly startedAtIso: string;
  readonly config: ConfigYaml;
  readonly policy: PolicyYaml;
  readonly effectivePolicy: EffectivePolicy;
  readonly agents: AgentsYaml;
  readonly redactor: SecretRedactionFilter;
  readonly logger: DaemonLogger;
  readonly db: DatabaseAdapter;
  readonly workspaceRepo: WorkspaceRepository;
  readonly memoryRepo: MemoryRepository;
  readonly actionLogRepo: ActionLogRepository;
  readonly fileLockManager: FileLockManager;
  readonly policyPipeline: PolicyPipeline;
  readonly syncer: ContextSyncer;
  readonly pruner: PruningScheduler;
  readonly authToken: string;
  readonly localOnlyLocked: boolean;
  readonly app: FastifyInstance;

  private readonly lockHandle: DaemonLockHandle;
  private readonly options: StartDaemonOptions;
  private driverClient: RustDriverRpcClient | null;
  private boundPort = 0;
  private daemonMode: DaemonMode;
  private localOnly: boolean;
  private lastPanicReceipt: PanicReceipt | null = null;
  private stopped = false;
  private stopPromise: Promise<void> | null = null;

  private constructor(params: {
    instanceId: string;
    version: string;
    paths: BlackveilHomePaths;
    startedAtMs: number;
    config: ConfigYaml;
    policy: PolicyYaml;
    effectivePolicy: EffectivePolicy;
    agents: AgentsYaml;
    redactor: SecretRedactionFilter;
    logger: DaemonLogger;
    db: DatabaseAdapter;
    workspaceRepo: WorkspaceRepository;
    memoryRepo: MemoryRepository;
    actionLogRepo: ActionLogRepository;
    fileLockManager: FileLockManager;
    syncer: ContextSyncer;
    pruner: PruningScheduler;
    authToken: string;
    lockHandle: DaemonLockHandle;
    driverClient: RustDriverRpcClient | null;
    daemonMode: DaemonMode;
    localOnly: boolean;
    localOnlyLocked: boolean;
    app: FastifyInstance;
    options: StartDaemonOptions;
  }) {
    this.instanceId = params.instanceId;
    this.version = params.version;
    this.paths = params.paths;
    this.startedAtMs = params.startedAtMs;
    this.startedAtIso = new Date(params.startedAtMs).toISOString();
    this.config = params.config;
    this.policy = params.policy;
    this.effectivePolicy = params.effectivePolicy;
    this.agents = params.agents;
    this.redactor = params.redactor;
    this.logger = params.logger;
    this.db = params.db;
    this.workspaceRepo = params.workspaceRepo;
    this.memoryRepo = params.memoryRepo;
    this.actionLogRepo = params.actionLogRepo;
    this.fileLockManager = params.fileLockManager;
    this.syncer = params.syncer;
    this.pruner = params.pruner;
    this.authToken = params.authToken;
    this.lockHandle = params.lockHandle;
    this.driverClient = params.driverClient;
    this.daemonMode = params.daemonMode;
    this.localOnly = params.localOnly;
    this.localOnlyLocked = params.localOnlyLocked;
    this.app = params.app;
    this.options = params.options;
    this.policyPipeline = new PolicyPipeline({
      fileLockManager: params.fileLockManager,
      redactor: params.redactor,
      actionLogRepo: params.actionLogRepo,
      getDaemonState: () => ({
        mode: this.daemonMode,
        localOnly: this.localOnly,
        daemonPort: this.boundPort,
        blackveilHome: this.paths.homeDir,
        features: this.config.features,
      }),
      getEffectivePolicy: () => this.effectivePolicy,
      getWorkspace: (workspaceId) => this.workspaceRepo.getById(workspaceId),
    });
  }

  get port(): number {
    return this.boundPort;
  }

  get mode(): DaemonMode {
    return this.daemonMode;
  }

  get driverStatus(): DriverClientStatus | "disabled" {
    return this.driverClient?.currentStatus ?? "disabled";
  }

  static async start(options: StartDaemonOptions = {}): Promise<BlackveilDaemon> {
    const startedAtMs = Date.now();
    const instanceId = generateId("inst");
    const version = readPackageVersion();
    const redactor = new SecretRedactionFilter();
    const devOrigin = resolveDevOrigin(process.env);
    const safeMode = options.safeMode ?? parseEnvFlag(process.env.BLACKVEIL_SAFE_MODE);
    const envLocalOnly = parseEnvFlag(process.env.BLACKVEIL_LOCAL_ONLY);
    const localOnlyLocked = options.localOnly === true || envLocalOnly;

    const bootstrap = await bootstrapBlackveilHome({
      ...(options.blackveilHome !== undefined ? { blackveilHome: options.blackveilHome } : {}),
      ...(options.repairAcl !== undefined ? { repairAcl: options.repairAcl } : {}),
      createDefaults: true,
    });

    const probe = await probeLiveDaemon(bootstrap.paths.daemonJsonPath);
    if (probe.live) {
      throw new DaemonAlreadyRunningError(probe.info);
    }

    const lockHandle = await acquireDaemonLock(bootstrap.paths.lockPath, instanceId);

    let logger: DaemonLogger | null = null;
    let db: DatabaseAdapter | null = null;
    let driverClient: RustDriverRpcClient | null = null;
    let pruner: PruningScheduler | null = null;
    let syncer: ContextSyncer | null = null;
    let app: FastifyInstance | null = null;

    try {
      const logLevel = options.logLevel ?? resolveLogLevel(process.env.BLACKVEIL_LOG_LEVEL);
      logger = await DaemonLogger.create({
        logsDir: bootstrap.paths.logsDir,
        instanceId,
        redactor,
        level: logLevel,
      });

      if (devOrigin) {
        logger.warn("auth.perimeter", "[DEV ORIGIN ACTIVE] Allowing dev Vite HMR origin", {
          dev_origin: devOrigin,
        });
      }

      db = await DatabaseAdapter.open({
        dbPath: bootstrap.paths.dbPath,
        backupsDir: bootstrap.paths.backupsDir,
        redactor,
      });
      await hardenOwnerOnlyAcl(bootstrap.paths.dbPath, false);

      const workspaceRepo = new WorkspaceRepository(db);
      const memoryRepo = new MemoryRepository(db);
      const actionLogRepo = new ActionLogRepository(db);
      const fileLockManager = new FileLockManager(db);
      logger.attachActionLogRepository(actionLogRepo);

      syncer = new ContextSyncer(db, workspaceRepo);
      pruner = new PruningScheduler(db, memoryRepo);
      pruner.start(true);

      const authToken = generateAuthToken();
      await writeAuthTokenFile(bootstrap.paths.authTokenPath, authToken, redactor);

      const requestedPort =
        options.port ?? parseEnvPort(process.env.BLACKVEIL_PORT) ?? bootstrap.config.port ?? 4242;

      const fastifyApp = Fastify({
        logger: false,
        bodyLimit: BODY_LIMIT_BYTES,
        trustProxy: false,
      });
      app = fastifyApp;

      const daemon = new BlackveilDaemon({
        instanceId,
        version,
        paths: bootstrap.paths,
        startedAtMs,
        config: bootstrap.config,
        policy: bootstrap.policy,
        effectivePolicy: bootstrap.effectivePolicy,
        agents: bootstrap.agents,
        redactor,
        logger,
        db,
        workspaceRepo,
        memoryRepo,
        actionLogRepo,
        fileLockManager,
        syncer,
        pruner,
        authToken,
        lockHandle,
        driverClient: null,
        daemonMode: safeMode ? "safe_mode" : "active",
        localOnly: localOnlyLocked ? true : bootstrap.config.local_only,
        localOnlyLocked,
        app: fastifyApp,
        options,
      });

      registerPerimeterAndAuth(fastifyApp, {
        getBoundPort: () => daemon.boundPort,
        authToken,
        devOrigin,
        redactor,
        logger,
      });

      daemon.registerRoutes();

      if (!safeMode) {
        driverClient = daemon.createDriverClient(logLevel);
        daemon.driverClient = driverClient;
        try {
          const caps = await driverClient.start();
          logger.info("driver.lifecycle", "blackveil-driver started and verified", {
            driver_pid: caps.pid,
            protocol_version: caps.protocol_version,
            driver_version: caps.driver_version,
            driver_path: driverClient.binaryInfo.path,
            driver_profile: driverClient.binaryInfo.profile,
          });
          await daemon.registerDriverHotkey(driverClient);
        } catch (err) {
          if (driverClient.currentStatus === "safe_mode") {
            daemon.daemonMode = "safe_mode";
            logger.error(
              "driver.lifecycle",
              "Driver failed handshake; entering Safe / Memory-Only Mode",
              {
                error_code: "PROTOCOL_MISMATCH",
                error_message: err instanceof Error ? err.message : String(err),
              },
            );
          } else {
            throw err;
          }
        }
      } else {
        logger.warn(
          "daemon.lifecycle",
          "BLACKVEIL_SAFE_MODE active: skipping blackveil-driver spawn",
        );
      }

      // Bind strictly to 127.0.0.1 (zero 0.0.0.0 support).
      await fastifyApp.listen({ host: "127.0.0.1", port: requestedPort });
      const addr = fastifyApp.server.address();
      if (!addr || typeof addr === "string") {
        throw new Error("Failed to resolve bound loopback TCP port");
      }
      daemon.boundPort = addr.port;

      await writeDaemonDiscoveryFile(bootstrap.paths.daemonJsonPath, {
        pid: process.pid,
        instance_id: instanceId,
        port: daemon.boundPort,
        version,
        started_at: daemon.startedAtIso,
        token_path: bootstrap.paths.authTokenPath,
      });

      logger.info("daemon.lifecycle", "blackveild listening on loopback", {
        port: daemon.boundPort,
        daemon_mode: daemon.daemonMode,
        local_only: daemon.localOnly,
        swept_tmp_entries: bootstrap.sweptTmpEntries,
      });

      return daemon;
    } catch (err) {
      await app?.close().catch(() => {});
      await driverClient?.shutdown(1_000).catch(() => {});
      await pruner?.stop().catch(() => {});
      await syncer?.dispose().catch(() => {});
      if (db && !db.isClosed) {
        try {
          db.close();
        } catch {
          // ignore
        }
      }
      await fs.unlink(bootstrap.paths.authTokenPath).catch(() => {});
      await fs.unlink(bootstrap.paths.daemonJsonPath).catch(() => {});
      await lockHandle.release().catch(() => {});
      redactor.wipeVault();
      await logger?.close().catch(() => {});
      throw err;
    }
  }

  private createDriverClient(logLevel: LogLevel): RustDriverRpcClient {
    const client = new RustDriverRpcClient({
      ...(this.options.driverPath !== undefined ? { driverPath: this.options.driverPath } : {}),
      ...(this.options.expectedDriverVersion !== undefined
        ? { expectedDriverVersion: this.options.expectedDriverVersion }
        : {}),
      ...(this.options.driverPingIntervalMs !== undefined
        ? { pingIntervalMs: this.options.driverPingIntervalMs }
        : {}),
      ...(this.options.driverPingTimeoutMs !== undefined
        ? { pingTimeoutMs: this.options.driverPingTimeoutMs }
        : {}),
      redactor: this.redactor,
      logLevel,
      onDriverLog: (record) => {
        const parsedLevel =
          typeof record.parsed?.level === "string" ? resolveLogLevel(record.parsed.level) : "info";
        const parsedMsg =
          typeof record.parsed?.fields === "object" &&
          record.parsed.fields !== null &&
          typeof (record.parsed.fields as Record<string, unknown>).message === "string"
            ? ((record.parsed.fields as Record<string, unknown>).message as string)
            : typeof record.parsed?.msg === "string"
              ? record.parsed.msg
              : record.raw;

        this.logger.writeDriverLine({
          level: parsedLevel,
          component: "driver.sidecar",
          msg: parsedMsg,
          ...(record.truncated ? { truncated: true } : {}),
          ...(record.parsed ? { driver_event: record.parsed } : { raw: record.raw }),
        });
      },
      onRpcLog: (entry) => {
        this.logger.log(
          entry.phase === "error" ? "warn" : "debug",
          {
            component: "driver.rpc",
            rpc_id: entry.rpcId,
            method: entry.method,
            phase: entry.phase,
            ...(entry.durationMs !== undefined ? { duration_ms: entry.durationMs } : {}),
            ...(entry.errorCode !== undefined ? { rpc_error_code: entry.errorCode } : {}),
            ...(entry.errorMessage !== undefined ? { error_message: entry.errorMessage } : {}),
          },
          `driver rpc ${entry.method} ${entry.phase}`,
        );
      },
    });

    client.on("kill_triggered", (notif) => {
      void this.handleDriverKillTriggered(notif);
    });

    client.on("safe_mode", ({ reason, restartsInWindow }) => {
      if (this.daemonMode !== "panic_halt") {
        this.daemonMode = "safe_mode";
      }
      this.logger.auditSecurity({
        eventType: "SAFE_MODE_ENTERED",
        actor: "system:supervisor",
        status: "entered",
        level: "error",
        component: "driver.supervisor",
        errorCode: "SAFE_MODE_ACTIVE",
        summary: `blackveil-driver entered Safe / Memory-Only Mode after ${restartsInWindow} restarts: ${reason}`,
        meta: { restarts_in_window: restartsInWindow, reason },
      });
    });

    client.on("error", (err) => {
      this.logger.warn("driver.rpc", "Driver RPC stream warning", {
        error_message: err.message,
      });
    });

    return client;
  }

  private async registerDriverHotkey(client: RustDriverRpcClient): Promise<void> {
    if (this.options.registerHotkey === false) return;
    try {
      const res = await client.hotkey.register({
        chord: this.config.hotkey.panic_chord,
        fallbacks: this.config.hotkey.fallbacks,
      });
      this.logger.info("driver.hotkey", "Registered emergency kill-switch hotkey", {
        registered: res.registered,
        active_chord: res.active_chord,
      });
    } catch (err) {
      this.logger.warn("driver.hotkey", "Emergency hotkey registration unavailable", {
        error_message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private async handleDriverKillTriggered(notif: KillTriggeredNotification): Promise<void> {
    this.latchPanicHalt({
      source: "hotkey",
      terminatedJobs: notif.terminated_jobs,
      chord: notif.chord,
    });
  }

  private latchPanicHalt(params: {
    source: "api" | "hotkey";
    terminatedJobs: number;
    chord?: string;
  }): PanicReceipt {
    const now = Date.now();
    const dbCleanup = this.db.transaction(() => {
      this.db.raw
        .prepare(
          "UPDATE traces SET status = 'halted_kill', ended_at = COALESCE(ended_at, ?) WHERE status = 'running'",
        )
        .run(now);
      this.db.raw
        .prepare(
          "UPDATE spans SET status = 'halted_kill', ended_at = COALESCE(ended_at, ?) WHERE status IN ('running', 'waiting_approval')",
        )
        .run(now);
      const approvalsRes = this.db.raw
        .prepare(
          "UPDATE approvals SET status = 'revoked_kill', decided_at = COALESCE(decided_at, ?) WHERE status = 'pending'",
        )
        .run(now);
      const locksRes = this.db.raw.prepare("DELETE FROM file_locks").run();
      const dirtyRow = this.db.raw
        .prepare<[], { cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM worktrees WHERE status = 'retained_dirty'",
        )
        .get();

      return {
        revokedApprovals: approvalsRes.changes,
        releasedLocks: locksRes.changes,
        retainedDirtyWorktrees: dirtyRow?.cnt ?? 0,
      };
    });

    this.daemonMode = "panic_halt";

    const receipt: PanicReceipt = {
      ts: new Date(now).toISOString(),
      source: params.source,
      terminated_jobs: params.terminatedJobs,
      revoked_approvals: dbCleanup.revokedApprovals,
      released_locks: dbCleanup.releasedLocks,
      retained_dirty_worktrees: dbCleanup.retainedDirtyWorktrees,
      ...(params.chord !== undefined ? { chord: params.chord } : {}),
    };
    this.lastPanicReceipt = receipt;

    this.logger.auditSecurity({
      eventType: "PANIC_HALT_ACTIVE",
      actor: params.source === "hotkey" ? "hotkey:kill_switch" : "api:panic_kill",
      status: "halted",
      level: "warn",
      component: "panic.latch",
      errorCode: "PANIC_HALT_ACTIVE",
      summary: `Panic halt latched via ${params.source}: terminated_jobs=${receipt.terminated_jobs}, revoked_approvals=${receipt.revoked_approvals}, released_locks=${receipt.released_locks}`,
      meta: { ...receipt },
    });

    return receipt;
  }

  private queryStatusCounts(): {
    activeLocksCount: number;
    pendingApprovalsCount: number;
    retainedDirtyWorktreesCount: number;
  } {
    const now = Date.now();
    const locksRow = this.db
      .prepare<[number], { cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM file_locks WHERE expires_at > ?",
      )
      .get(now);
    const approvalsRow = this.db
      .prepare<[], { cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM approvals WHERE status = 'pending'",
      )
      .get();
    const worktreesRow = this.db
      .prepare<[], { cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM worktrees WHERE status = 'retained_dirty'",
      )
      .get();

    return {
      activeLocksCount: locksRow?.cnt ?? 0,
      pendingApprovalsCount: approvalsRow?.cnt ?? 0,
      retainedDirtyWorktreesCount: worktreesRow?.cnt ?? 0,
    };
  }

  private registerRoutes(): void {
    // 1. Unauthenticated minimal liveness check (zero PID, workspace, or secret data)
    this.app.get("/healthz", async () => {
      return { ok: true, status: "up" };
    });

    // 2. Authenticated diagnostics
    this.app.get("/api/v1/health", async (request) => {
      return buildSuccessEnvelope(request, {
        pid: process.pid,
        instance_id: this.instanceId,
        version: this.version,
        uptime_ms: Math.max(0, Date.now() - this.startedAtMs),
        driver_status: this.driverStatus,
        db_status: this.db.isClosed ? "closed" : "ok",
        ws_clients: 0,
      });
    });

    // 3. Authenticated full daemon status
    this.app.get("/api/v1/status", async (request) => {
      const counts = this.queryStatusCounts();
      return buildSuccessEnvelope(request, {
        daemon_mode: this.daemonMode,
        driver_status: this.driverStatus,
        active_locks_count: counts.activeLocksCount,
        pending_approvals_count: counts.pendingApprovalsCount,
        retained_dirty_worktrees_count: counts.retainedDirtyWorktreesCount,
        active_handoff: null,
        session_tokens: 0,
        session_usd: 0,
        local_only: this.localOnly,
        local_only_locked: this.localOnlyLocked,
        last_panic_receipt: this.lastPanicReceipt,
      });
    });

    // 3b. Active unexpired file lease locks (Web / CLI)
    this.app.get("/api/v1/locks", async (request) => {
      const queryParse = LocksQuerySchema.safeParse(request.query ?? {});
      if (!queryParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid query parameters: ${queryParse.error.message}`,
        );
      }

      const now = Date.now();
      const active = this.fileLockManager.listActiveLocks({
        ...(queryParse.data.workspace_id !== undefined
          ? { workspaceId: queryParse.data.workspace_id }
          : {}),
        now,
      });

      const locks = active.map((lock) => ({
        canonical_path: lock.canonicalPath,
        span_id: lock.spanId,
        workspace_id: lock.workspaceId,
        agent_id: lock.agentId,
        mode: lock.mode,
        acquired_at: new Date(lock.acquiredAt).toISOString(),
        expires_at: new Date(lock.expiresAt).toISOString(),
        expires_in_ms: Math.max(0, lock.expiresAt - now),
      }));

      return buildSuccessEnvelope(request, {
        locks,
        count: locks.length,
      });
    });

    // 4. Panic Kill (idempotent)
    this.app.post("/api/v1/panic/kill", async (request) => {
      if (this.daemonMode === "panic_halt" && this.lastPanicReceipt !== null) {
        return buildSuccessEnvelope(request, {
          daemon_mode: this.daemonMode,
          ...this.lastPanicReceipt,
        });
      }

      let terminatedJobs = 0;
      if (this.driverClient && this.driverClient.currentStatus === "ready") {
        const killRes = await this.driverClient.proc.killAll({ reason: "api_panic_kill" });
        terminatedJobs = killRes.terminated_jobs;
        await this.driverClient.input.resetModifiers().catch(() => {});
      }

      const receipt = this.latchPanicHalt({
        source: "api",
        terminatedJobs,
      });

      return buildSuccessEnvelope(request, {
        daemon_mode: this.daemonMode,
        ...receipt,
      });
    });

    // 5. Panic Resume (idempotent)
    this.app.post("/api/v1/panic/resume", async (request) => {
      const targetMode: DaemonMode =
        this.driverClient?.currentStatus === "safe_mode" ? "safe_mode" : "active";

      if (this.daemonMode !== "panic_halt") {
        return buildSuccessEnvelope(request, {
          daemon_mode: this.daemonMode,
          resumed: false,
        });
      }

      this.daemonMode = targetMode;
      const resumedAt = new Date().toISOString();
      this.logger.auditSecurity({
        eventType: "PANIC_RESUMED",
        actor: "api:panic_resume",
        status: "resumed",
        level: "info",
        component: "panic.latch",
        requestId: request.bvContext.requestId,
        summary: `Panic halt cleared; daemon_mode=${this.daemonMode}`,
        meta: { resumed_at: resumedAt, daemon_mode: this.daemonMode },
      });

      return buildSuccessEnvelope(request, {
        daemon_mode: this.daemonMode,
        resumed: true,
        resumed_at: resumedAt,
      });
    });

    // 6. Manual Driver Restart (clears restart counter and respawns from Safe Mode)
    this.app.post("/api/v1/driver/restart", async (request) => {
      const logLevel = this.options.logLevel ?? resolveLogLevel(process.env.BLACKVEIL_LOG_LEVEL);
      if (!this.driverClient) {
        this.driverClient = this.createDriverClient(logLevel);
      }

      let caps: DriverCapabilitiesResult;
      try {
        caps = await this.driverClient.restart();
      } catch (err) {
        if (err instanceof Error && "code" in err && err.code === "PROTOCOL_MISMATCH") {
          throw new HttpApiError("PROTOCOL_MISMATCH", err.message);
        }
        throw new HttpApiError(
          "DRIVER_UNAVAILABLE",
          err instanceof Error ? err.message : String(err),
          { retryable: true, retryAfterSeconds: 2 },
        );
      }

      await this.registerDriverHotkey(this.driverClient);
      if (this.daemonMode === "safe_mode") {
        this.daemonMode = "active";
      }

      this.logger.auditSecurity({
        eventType: "DRIVER_RESTART",
        actor: "api:driver_restart",
        status: "restarted",
        level: "info",
        component: "driver.supervisor",
        requestId: request.bvContext.requestId,
        summary: `blackveil-driver restarted cleanly (pid=${caps.pid})`,
        meta: { driver_pid: caps.pid, protocol_version: caps.protocol_version },
      });

      return buildSuccessEnvelope(request, {
        daemon_mode: this.daemonMode,
        driver_status: this.driverStatus,
        capabilities: caps,
      });
    });

    // 7. Graceful Shutdown (CLI Bearer)
    this.app.post("/api/v1/shutdown", async (request) => {
      this.logger.info("daemon.lifecycle", "Graceful shutdown requested via /api/v1/shutdown", {
        request_id: request.bvContext.requestId,
      });

      setImmediate(() => {
        void this.stop().finally(() => {
          this.options.onShutdownRequested?.();
        });
      });

      return buildSuccessEnvelope(request, {
        shutting_down: true,
        instance_id: this.instanceId,
      });
    });
  }

  /**
   * Direct reference to the active driver RPC client (for Phase 1 tests / diagnostics).
   */
  getDriverClient(): RustDriverRpcClient | null {
    return this.driverClient;
  }

  /**
   * Gracefully shuts down HTTP, ContextSyncer, PruningScheduler, blackveil-driver,
   * brain.db (TRUNCATE WAL checkpoint), discovery/token files, daemon.lock, redaction vault, and logger.
   */
  async stop(): Promise<void> {
    if (this.stopPromise) {
      return this.stopPromise;
    }
    this.stopPromise = this.performStop();
    return this.stopPromise;
  }

  private async performStop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;

    await this.app.close().catch(() => {});
    await this.syncer.dispose().catch(() => {});
    await this.pruner.stop().catch(() => {});

    if (this.driverClient) {
      await this.driverClient.shutdown(2_000).catch(() => {});
      this.driverClient = null;
    }

    if (!this.db.isClosed) {
      try {
        this.db.close();
      } catch {
        // ignore
      }
    }

    await fs.unlink(this.paths.authTokenPath).catch(() => {});
    await fs.unlink(this.paths.daemonJsonPath).catch(() => {});
    await this.lockHandle.release().catch(() => {});
    this.redactor.wipeVault();
    await this.logger.close().catch(() => {});
  }
}

export function isMainDaemonRun(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return fsSync.existsSync(entry) && path.basename(entry).includes("index");
}
