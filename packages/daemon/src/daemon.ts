import { randomBytes } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import type { ServerResponse } from "node:http";
import { createRequire } from "node:module";
import path from "node:path";
import {
  createAgentAdapter,
  type DelegationSigPayloadInput,
  type DriverCapabilitiesResult,
  type DriverClientStatus,
  type HandoffUserAbortNotification,
  type InputArmingNotification,
  type KillTriggeredNotification,
  type McpClientAdapter,
  RustDriverRpcClient,
} from "@blackveil/adapters";
import {
  ActionLogRepository,
  AgentRegistry,
  ApprovalManager,
  type ApprovalRecord,
  atomicWriteFile,
  BrainMetaMcpSchemaPinStore,
  ContextSyncer,
  canonicalizeTargetPath,
  DatabaseAdapter,
  DelegationControllerRegistry,
  type EffectivePolicy,
  type EmbeddingProvider,
  EmbeddingQueue,
  EnvAndStoreSecretResolver,
  FileLockManager,
  type HybridMemorySearchItem,
  HybridMemorySearchService,
  isPathWithinRoot,
  type MemoryRecord,
  MemoryRepository,
  OllamaEmbeddingProvider,
  OnnxEmbeddingProvider,
  PolicyGuardError,
  PolicyPipeline,
  PruningScheduler,
  SecretRedactionFilter,
  SnapshotManager,
  type SnapshotRecord,
  type SqliteVecLoader,
  TraceRepository,
  toAgentHealthResultDto,
  toMcpToolPinDto,
  toSpanDetailDto,
  toSpanSummaryDto,
  toTraceSummaryDto,
  toWorktreeDto,
  WorkspaceRepository,
  WorktreeManager,
} from "@blackveil/core";
import {
  AgentPatchBodySchema,
  ApprovalDecideBodySchema,
  type ApprovalDto,
  ApprovalsQuerySchema,
  AuthCallbackQuerySchema,
  AuthSessionExchangeBodySchema,
  AuthTicketMintBodySchema,
  generateId,
  LocksQuerySchema,
  McpRepinBodySchema,
  MemoriesListQuerySchema,
  MemoryCreateBodySchema,
  type MemoryDto,
  MemoryIdSchema,
  MemoryPatchBodySchema,
  MemorySearchQuerySchema,
  type MemoryStatusDto,
  type SnapshotDto,
  SnapshotPinBodySchema,
  SnapshotRollbackBodySchema,
  SnapshotsQuerySchema,
  SpanIdSchema,
  TraceIdSchema,
  TracesQuerySchema,
  WorktreeIdSchema,
  WorktreesQuerySchema,
  z,
} from "@blackveil/shared";
import Fastify, { type FastifyInstance } from "fastify";
import YAML from "yaml";
import { ApprovalToastBridge, type BrowserUrlOpener } from "./approvals/toast-bridge.js";
import {
  buildSuccessEnvelope,
  HttpApiError,
  registerPerimeterAndAuth,
  requireCliBearer,
  resolveDevOrigin,
} from "./auth/perimeter.js";
import { LoopbackAuthService } from "./auth/session.js";
import { type BlackveilHomePaths, bootstrapBlackveilHome } from "./bootstrap.js";
import { DaemonBrowserManager } from "./browser-manager.js";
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
import { BlackveilMcpServer, signDelegationCallSigWithMeta } from "./mcp/server.js";
import { mapDriverRpcErrorToPolicyError } from "./mcp/tools/desktop-tools.js";
import type { ActiveHandoffInfo } from "./mcp/tools/types.js";
import { hardenOwnerOnlyAcl } from "./security/acl.js";

const BODY_LIMIT_BYTES = 1024 * 1024; // 1 MB

const HandoffAbortBodySchema = z
  .object({
    handoff_id: z.string().min(1).max(128).optional(),
    reason: z.string().max(256).optional(),
  })
  .strict();

const LocalOnlyPatchBodySchema = z
  .object({
    local_only: z.boolean(),
  })
  .strict();

export type DaemonMode = "active" | "safe_mode" | "panic_halt";

export interface DaemonStreamEvent {
  readonly v: 1;
  readonly ts: string;
  readonly type: string;
  readonly payload: Record<string, unknown>;
}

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
  ticketTtlMs?: number;
  approvalTtlMs?: number;
  sessionRateLimitPerMin?: number;
  callbackRateLimitPerMin?: number;
  openBrowserUrl?: BrowserUrlOpener;
  onShutdownRequested?: () => void;
  sqliteVecLoader?: SqliteVecLoader;
  embeddingProvider?: EmbeddingProvider;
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

function toApprovalDto(rec: ApprovalRecord): ApprovalDto {
  return {
    approval_id: rec.approvalId,
    trace_id: rec.traceId,
    span_id: rec.spanId,
    agent_id: rec.agentId,
    risk_trigger: rec.riskTrigger,
    reversibility: rec.reversibility,
    untrusted_source: rec.untrustedSource,
    action_hash: rec.actionHash,
    allow_approve_for_trace: rec.allowApproveForTrace,
    payload_preview: rec.payloadPreview,
    scope_grant: rec.scopeGrant ? { ...rec.scopeGrant } : null,
    status: rec.status,
    decision_note: rec.decisionNote,
    expires_at: new Date(rec.expiresAt).toISOString(),
    created_at: new Date(rec.createdAt).toISOString(),
    decided_at: rec.decidedAt !== null ? new Date(rec.decidedAt).toISOString() : null,
  };
}

function toSnapshotDto(rec: SnapshotRecord): SnapshotDto {
  return {
    snapshot_id: rec.snapshotId,
    trace_id: rec.traceId,
    span_id: rec.spanId,
    workspace_id: rec.workspaceId,
    agent_id: rec.agentId,
    kind: rec.kind,
    manifest_path: rec.manifestPath,
    git_head: rec.gitHead,
    file_count: rec.fileCount,
    size_bytes: rec.sizeBytes,
    pinned: rec.pinned,
    restored_at: rec.restoredAt !== null ? new Date(rec.restoredAt).toISOString() : null,
    created_at: new Date(rec.createdAt).toISOString(),
  };
}

function toMemoryDto(
  rec: MemoryRecord | HybridMemorySearchItem,
  redactor: SecretRedactionFilter,
): MemoryDto {
  const hybrid = rec as HybridMemorySearchItem;
  return {
    id: rec.id,
    scope: rec.scope,
    workspace_id: rec.workspaceId,
    type: rec.type,
    title: redactor.redactText(rec.title).text,
    content: redactor.redactText(rec.content).text,
    tags: redactor.redactValue([...rec.tags]).value,
    source_agent: redactor.redactText(rec.sourceAgent).text,
    pinned: rec.pinned,
    ttl_expires_at: rec.ttlExpiresAt !== null ? new Date(rec.ttlExpiresAt).toISOString() : null,
    created_at: new Date(rec.createdAt).toISOString(),
    updated_at: new Date(rec.updatedAt).toISOString(),
    ...(hybrid.bm25Score !== undefined ? { bm25_score: hybrid.bm25Score } : {}),
    ...(hybrid.vecDistance !== undefined ? { vec_distance: hybrid.vecDistance } : {}),
    ...(hybrid.rrfScore !== undefined ? { rrf_score: hybrid.rrfScore } : {}),
  };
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
  readonly embeddingProvider: EmbeddingProvider | null;
  readonly embeddingQueue: EmbeddingQueue;
  readonly hybridSearch: HybridMemorySearchService;
  readonly actionLogRepo: ActionLogRepository;
  readonly fileLockManager: FileLockManager;
  readonly snapshotManager: SnapshotManager;
  readonly approvalManager: ApprovalManager;
  readonly traceRepo: TraceRepository;
  readonly worktreeManager: WorktreeManager;
  readonly delegationControllers: DelegationControllerRegistry;
  readonly authService: LoopbackAuthService;
  readonly toastBridge: ApprovalToastBridge;
  readonly policyPipeline: PolicyPipeline;
  readonly mcpPinStore: BrainMetaMcpSchemaPinStore;
  readonly secretResolver: EnvAndStoreSecretResolver;
  readonly agentRegistry: AgentRegistry;
  readonly syncer: ContextSyncer;
  readonly pruner: PruningScheduler;
  readonly authToken: string;
  readonly localOnlyLocked: boolean;
  readonly app: FastifyInstance;
  readonly browserManager: DaemonBrowserManager;
  private readonly mcpServer: BlackveilMcpServer;
  private readonly callSigKey = randomBytes(32);

  private readonly lockHandle: DaemonLockHandle;
  private readonly options: StartDaemonOptions;
  private driverClient: RustDriverRpcClient | null;
  private boundPort = 0;
  private daemonMode: DaemonMode;
  private localOnly: boolean;
  private activeHandoff: ActiveHandoffInfo | null = null;
  private lastPanicReceipt: PanicReceipt | null = null;
  private panicTeardownPromise: Promise<void> | null = null;
  private readonly sseEventClients = new Set<{
    res: ServerResponse;
    keepaliveTimer: ReturnType<typeof setInterval>;
  }>();
  private readonly daemonEventListeners = new Set<(evt: DaemonStreamEvent) => void>();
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
    embeddingProvider: EmbeddingProvider | null;
    embeddingQueue: EmbeddingQueue;
    hybridSearch: HybridMemorySearchService;
    actionLogRepo: ActionLogRepository;
    fileLockManager: FileLockManager;
    snapshotManager: SnapshotManager;
    approvalManager: ApprovalManager;
    traceRepo: TraceRepository;
    worktreeManager: WorktreeManager;
    delegationControllers: DelegationControllerRegistry;
    authService: LoopbackAuthService;
    toastBridge: ApprovalToastBridge;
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
    this.embeddingProvider = params.embeddingProvider;
    this.embeddingQueue = params.embeddingQueue;
    this.hybridSearch = params.hybridSearch;
    this.actionLogRepo = params.actionLogRepo;
    this.fileLockManager = params.fileLockManager;
    this.snapshotManager = params.snapshotManager;
    this.approvalManager = params.approvalManager;
    this.traceRepo = params.traceRepo;
    this.worktreeManager = params.worktreeManager;
    this.delegationControllers = params.delegationControllers;
    this.authService = params.authService;
    this.toastBridge = params.toastBridge;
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
    this.mcpPinStore = new BrainMetaMcpSchemaPinStore(params.db);
    this.secretResolver = new EnvAndStoreSecretResolver({
      getStore: () => {
        const client = this.driverClient;
        if (client?.currentStatus !== "ready") return null;
        return {
          get: (key: string) => client.secret.get({ key }),
          listKeys: () => client.secret.listKeys(),
        };
      },
      redactor: params.redactor,
    });
    this.agentRegistry = new AgentRegistry({
      yaml: params.agents,
      filePath: params.paths.agentsPath,
      yamlCodec: {
        parse: (raw: string) => YAML.parse(raw),
        stringify: (val: unknown) => YAML.stringify(val, { indent: 2 }),
      },
      secretResolver: this.secretResolver,
      redactor: params.redactor,
      getLocalOnly: () => this.localOnly,
      pinStore: this.mcpPinStore,
      adapterFactory: (entry) =>
        createAgentAdapter(entry, {
          getDriverClient: () => this.driverClient,
          secretResolver: this.secretResolver,
          redactor: this.redactor,
          pinStore: this.mcpPinStore,
          tmpDir: this.paths.tmpDir,
          getLocalOnly: () => this.localOnly,
          getDaemonPort: () => this.boundPort,
          signDelegationCallSig: (payload) => this.signDelegationHeaders(payload),
          onSecurityAudit: (evt) => {
            this.logger.auditSecurity({
              eventType: evt.eventType,
              actor: `agent:${entry.id}`,
              status: evt.status ?? "blocked",
              level: evt.level ?? "warn",
              component: "agent.adapter",
              ...(evt.errorCode !== undefined ? { errorCode: evt.errorCode } : {}),
              summary: evt.summary,
              ...(evt.meta !== undefined ? { meta: evt.meta } : {}),
            });
          },
        }),
    });
    this.browserManager = new DaemonBrowserManager({
      blackveilHome: params.paths.homeDir,
      getLocalOnly: () => this.localOnly,
      getDaemonPort: () => this.boundPort,
      getEffectivePolicy: () => this.effectivePolicy,
      redactor: params.redactor,
      getDriverClient: () => this.driverClient,
      isPanicHalted: () => this.daemonMode === "panic_halt" || this.stopped,
      onSecurityAudit: (evt) => {
        this.logger.auditSecurity({
          eventType: evt.eventType,
          actor: "browser:cdp",
          status: evt.status,
          level: evt.level,
          component: "browser.guard",
          ...(evt.errorCode !== undefined ? { errorCode: evt.errorCode } : {}),
          summary: evt.summary,
          ...(evt.meta !== undefined ? { meta: evt.meta } : {}),
        });
      },
    });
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
      driverWindowMetaResolver: async (hwnd) => {
        const client = this.driverClient;
        if (client?.currentStatus !== "ready") {
          throw new PolicyGuardError(
            "SAFE_MODE_ACTIVE",
            "blackveil-driver is unavailable; cannot resolve target window metadata",
            { stage: 3, retryable: true },
          );
        }
        try {
          const meta = await client.uia.getWindowMeta({ hwnd });
          return {
            hwnd: meta.hwnd,
            pid: meta.pid,
            exe_name: meta.exe_name,
            exe_path: meta.exe_path,
            title: meta.title,
            class_name: meta.class_name,
            is_elevated: meta.is_elevated,
          };
        } catch (err) {
          throw mapDriverRpcErrorToPolicyError(err, 3);
        }
      },
      isLiveBrowserSession: (traceId) => this.browserManager.isLiveTrace(traceId),
      resolveActiveBrowserUrl: (traceId, pageId) =>
        this.browserManager.getActivePageUrl(traceId, pageId),
      hasTraceGrant: ({
        context,
        toolName,
        canonicalPaths,
        canonicalUrls,
        shellCommand,
        actionHash,
      }) =>
        this.approvalManager.hasApprovedTraceGrant({
          traceId: context.trace_id,
          toolName,
          canonicalPaths,
          canonicalUrls,
          workspaceId: context.workspace_id,
          shellCommand,
          actionHash,
        }),
      tier3GateHook: async (req) =>
        this.approvalManager.requestApprovalAndWait({
          traceId: req.context.trace_id,
          spanId: req.context.span_id,
          agentId: req.context.agent_id,
          workspaceId: req.context.workspace_id,
          toolName: req.toolName,
          args: req.args,
          riskTrigger: req.riskTrigger,
          reversibility: req.reversibility,
          untrustedSource: req.untrustedSource,
          reason: req.reason,
          canonicalPaths: req.canonicalPaths,
          canonicalUrls: req.canonicalUrls,
          shellCommand: req.shellCommand,
          actionHash: req.actionHash,
        }),
      snapshotHook: async (snapCtx) => {
        if (snapCtx.context.workspace_id === null || snapCtx.canonicalPaths.length === 0) {
          return null;
        }
        const ws = this.workspaceRepo.getById(snapCtx.context.workspace_id);
        if (!ws) return null;
        const canonicalWsRoot = canonicalizeTargetPath(ws.rootPath);
        const inWsPaths = snapCtx.canonicalPaths
          .filter((p) => isPathWithinRoot(p, canonicalWsRoot))
          .map((p) => p.canonicalPath);
        if (inWsPaths.length === 0) return null;
        const snapshot = await this.snapshotManager.capture({
          workspaceId: snapCtx.context.workspace_id,
          traceId: snapCtx.context.trace_id,
          spanId: snapCtx.context.span_id,
          agentId: snapCtx.context.agent_id,
          kind: "tier2_pre_mutation",
          targetPaths: inWsPaths,
        });
        return snapshot.snapshotId;
      },
      onAuditError: (err, ctx) => {
        this.logger.warn("audit.log", `action_logs ${ctx.stage} write failed`, {
          tool_name: ctx.toolName,
          trace_id: ctx.traceId,
          span_id: ctx.spanId,
          error_message: err instanceof Error ? err.message : String(err),
        });
      },
    });

    this.mcpServer = new BlackveilMcpServer({
      instanceId: params.instanceId,
      version: params.version,
      db: params.db,
      workspaceRepo: params.workspaceRepo,
      memoryRepo: params.memoryRepo,
      hybridSearch: params.hybridSearch,
      embeddingQueue: params.embeddingQueue,
      actionLogRepo: params.actionLogRepo,
      fileLockManager: params.fileLockManager,
      snapshotManager: params.snapshotManager,
      approvalManager: params.approvalManager,
      policyPipeline: this.policyPipeline,
      agentRegistry: this.agentRegistry,
      traceRepo: params.traceRepo,
      worktreeManager: params.worktreeManager,
      delegationControllers: params.delegationControllers,
      syncer: params.syncer,
      redactor: params.redactor,
      logger: params.logger,
      callSigKey: this.callSigKey,
      getDriverClient: () => this.driverClient,
      browserManager: this.browserManager,
      tmpDir: params.paths.tmpDir,
      onHandoffStateChange: (update) => {
        if (update.action === "claim") {
          const prev = this.activeHandoff;
          if (prev !== null && prev.handoff_id !== update.state.handoff_id) {
            throw new PolicyGuardError(
              "POLICY_DENIED",
              `CONFLICT: Foreground CURSOR_HANDOFF '${prev.handoff_id}' is already active`,
              {
                stage: 8,
                details: { conflict: true, active_handoff_id: prev.handoff_id },
              },
            );
          }
          this.activeHandoff = update.state;
          this.emitDaemonEvent({
            type: "cursor_handoff.state",
            payload: {
              state: update.state.state,
              handoff_id: update.state.handoff_id,
              hwnd: update.state.hwnd,
              expected_pid: update.state.expected_pid,
              action_type: update.state.action_type ?? null,
              arming_ms: update.state.arming_delay_ms,
              started_at: update.state.started_at,
            },
          });
          return;
        }

        const prev = this.activeHandoff;
        if (prev !== null && prev.handoff_id === update.handoff_id) {
          this.activeHandoff = null;
          this.emitDaemonEvent({
            type: "cursor_handoff.state",
            payload: {
              state: "completed",
              handoff_id: prev.handoff_id,
              hwnd: prev.hwnd,
              expected_pid: prev.expected_pid,
              action_type: prev.action_type ?? null,
              started_at: prev.started_at,
            },
          });
        }
      },
      getEffectivePolicy: () => this.effectivePolicy,
      getLocalOnly: () => this.localOnly,
      getDaemonMode: () => this.daemonMode,
      getConfig: () => this.config,
      getAgents: () => this.agentRegistry.getRawYaml(),
    });
  }

  /**
   * Issues an ephemeral HMAC-SHA256 `BLACKVEIL_CALL_SIG` for daemon-authorized child delegations.
   */
  signDelegationHeaders(payload: DelegationSigPayloadInput): string {
    const defaults = this.agentRegistry.getDefaults();
    const signed = signDelegationCallSigWithMeta(this.callSigKey, {
      traceId: payload.traceId,
      parentSpanId: payload.spanId,
      depth: payload.depth,
      parentAgent: payload.parentAgent,
      clientId: payload.clientId,
      callChain: payload.callChain ?? [payload.parentAgent],
      remainingTokens: payload.remainingTokens ?? defaults.max_trace_tokens,
      remainingUsd: payload.remainingUsd ?? defaults.max_trace_usd,
      untrustedSource: payload.untrustedSource ?? null,
      workspaceId: payload.workspaceId ?? null,
      ...(payload.scopePaths !== undefined ? { scopePaths: payload.scopePaths } : {}),
      ...(payload.worktreePath !== undefined ? { worktreePath: payload.worktreePath } : {}),
      ...(payload.ttlMs !== undefined ? { ttlMs: payload.ttlMs } : {}),
    });
    this.delegationControllers.attachNonce(payload.spanId, signed.nonce, signed.expMs);
    return signed.token;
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
    let embeddingProvider: EmbeddingProvider | null = null;
    let embeddingQueue: EmbeddingQueue | null = null;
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

      const hybridEnabled =
        bootstrap.config.features.hybrid_vector_search &&
        bootstrap.config.embeddings.provider !== "none";

      db = await DatabaseAdapter.open({
        dbPath: bootstrap.paths.dbPath,
        backupsDir: bootstrap.paths.backupsDir,
        redactor,
        enableVectorExtension: hybridEnabled,
        ...(options.sqliteVecLoader !== undefined
          ? { sqliteVecLoader: options.sqliteVecLoader }
          : {}),
        onVectorWarning: (msg, meta) => {
          logger?.warn("memory.vector", msg, meta);
        },
      });
      await hardenOwnerOnlyAcl(bootstrap.paths.dbPath, false);

      const workspaceRepo = new WorkspaceRepository(db);
      const memoryRepo = new MemoryRepository(db);
      const actionLogRepo = new ActionLogRepository(db);
      const fileLockManager = new FileLockManager(db);
      logger.attachActionLogRepository(actionLogRepo);

      let daemonRef: BlackveilDaemon | null = null;
      const initialLocalOnly = localOnlyLocked ? true : bootstrap.config.local_only;
      if (options.embeddingProvider !== undefined) {
        embeddingProvider = options.embeddingProvider;
      } else if (bootstrap.config.embeddings.provider === "ollama") {
        embeddingProvider = new OllamaEmbeddingProvider({
          baseUrl: bootstrap.config.embeddings.base_url,
          modelId: bootstrap.config.embeddings.model,
          redactor,
          ...(bootstrap.config.embeddings.dimensions !== undefined
            ? { dimensions: bootstrap.config.embeddings.dimensions }
            : {}),
          getLocalOnly: () => daemonRef?.localOnly ?? initialLocalOnly,
          getDaemonPort: () => daemonRef?.boundPort ?? 0,
          onBlocked: (code, reason, url) => {
            logger?.auditSecurity({
              eventType: code,
              actor: "embeddings:ollama",
              status: "blocked",
              level: "warn",
              component: "memory.embeddings",
              errorCode: code,
              summary: reason,
              meta: { url },
            });
          },
        });
      } else if (bootstrap.config.embeddings.provider === "onnx") {
        embeddingProvider = new OnnxEmbeddingProvider({
          modelId: bootstrap.config.embeddings.model,
          allowedModelsRoot: path.join(bootstrap.paths.homeDir, "models"),
          ...(bootstrap.config.embeddings.onnx_model_path !== undefined
            ? { modelPath: bootstrap.config.embeddings.onnx_model_path }
            : {}),
          redactor,
          ...(bootstrap.config.embeddings.dimensions !== undefined
            ? { dimensions: bootstrap.config.embeddings.dimensions }
            : {}),
          getLocalOnly: () => daemonRef?.localOnly ?? initialLocalOnly,
          onWarning: (msg, meta) => {
            logger?.warn("memory.embeddings", msg, meta);
          },
        });
      }

      embeddingQueue = new EmbeddingQueue({
        db,
        vectorIndex: db.vectorIndex,
        provider: embeddingProvider,
        batchSize: bootstrap.config.embeddings.batch_size,
        debounceMs: bootstrap.config.embeddings.debounce_ms,
        maxQueueSize: bootstrap.config.embeddings.max_queue_size,
        onError: (err, ctx) => {
          logger?.warn("memory.embeddings", `Embedding worker error (${ctx})`, {
            error_message: err instanceof Error ? err.message : String(err),
          });
        },
      });

      const hybridSearch = new HybridMemorySearchService({
        db,
        memoryRepo,
        vectorIndex: db.vectorIndex,
        getProvider: () => embeddingProvider,
        queryTimeoutMs: bootstrap.config.embeddings.query_timeout_ms,
      });

      const snapshotManager = new SnapshotManager(db, {
        snapshotsDir: bootstrap.paths.snapshotsDir,
        getBlackveilHome: () => bootstrap.paths.homeDir,
        getEffectivePolicy: () => bootstrap.effectivePolicy,
        workspaceRepo,
        actionLogRepo,
      });

      let toastBridgeRef: ApprovalToastBridge | null = null;
      const approvalManager = new ApprovalManager(db, {
        defaultTtlMs: options.approvalTtlMs ?? bootstrap.effectivePolicy.approvalTtlMs,
        actionLogRepo,
        onApprovalCreated: (approval) => toastBridgeRef?.showApprovalToast(approval),
        onApprovalResolved: (approval) => toastBridgeRef?.dismissApprovalToast(approval.approvalId),
      });

      const traceRepo = new TraceRepository(db);
      const worktreeManager = new WorktreeManager(db, {
        worktreesDir: bootstrap.paths.worktreesDir,
        workspaceRepo,
        actionLogRepo,
      });
      const delegationControllers = new DelegationControllerRegistry();
      await worktreeManager.sweepOrphanedWorktrees().catch((err) => {
        logger?.warn("worktrees.sweep", "Startup worktree sweep encountered a warning", {
          error_message: err instanceof Error ? err.message : String(err),
        });
      });

      syncer = new ContextSyncer(db, workspaceRepo);
      pruner = new PruningScheduler(db, memoryRepo, {
        onSnapshotPruned: (pruned) => {
          void snapshotManager.cleanupPrunedArtifacts(pruned);
        },
      });
      pruner.start(true);

      const authToken = generateAuthToken();
      await writeAuthTokenFile(bootstrap.paths.authTokenPath, authToken, redactor);

      const authService = new LoopbackAuthService({
        instanceId,
        authToken,
        redactor,
        ...(options.ticketTtlMs !== undefined ? { ticketTtlMs: options.ticketTtlMs } : {}),
        ...(options.sessionRateLimitPerMin !== undefined
          ? { sessionRateLimitPerMin: options.sessionRateLimitPerMin }
          : {}),
        ...(options.callbackRateLimitPerMin !== undefined
          ? { callbackRateLimitPerMin: options.callbackRateLimitPerMin }
          : {}),
      });

      const requestedPort =
        options.port ?? parseEnvPort(process.env.BLACKVEIL_PORT) ?? bootstrap.config.port ?? 4242;

      const fastifyApp = Fastify({
        logger: false,
        bodyLimit: BODY_LIMIT_BYTES,
        trustProxy: false,
      });
      app = fastifyApp;

      const toastBridge = new ApprovalToastBridge({
        approvalManager,
        authService,
        redactor,
        logger,
        getDriverClient: () => daemonRef?.driverClient ?? null,
        getBoundPort: () => daemonRef?.boundPort ?? 0,
        ...(options.openBrowserUrl !== undefined ? { openBrowserUrl: options.openBrowserUrl } : {}),
      });
      toastBridgeRef = toastBridge;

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
        embeddingProvider,
        embeddingQueue,
        hybridSearch,
        actionLogRepo,
        fileLockManager,
        snapshotManager,
        approvalManager,
        traceRepo,
        worktreeManager,
        delegationControllers,
        authService,
        toastBridge,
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
      daemonRef = daemon;

      registerPerimeterAndAuth(fastifyApp, {
        getBoundPort: () => daemon.boundPort,
        authService,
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
      if (daemon.embeddingQueue.isActive()) {
        daemon.embeddingQueue.notifyEnqueued();
      }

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
      await embeddingQueue?.close().catch(() => {});
      await Promise.resolve(embeddingProvider?.dispose?.()).catch(() => {});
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

    client.on("input_arming", (notif) => {
      this.handleDriverInputArming(notif);
    });

    client.on("handoff_user_abort", (notif) => {
      this.handleDriverHandoffUserAbort(notif);
    });

    client.on("toast_action", (notif) => {
      void this.toastBridge.handleToastAction(notif);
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

  onDaemonEvent(listener: (evt: DaemonStreamEvent) => void): () => void {
    this.daemonEventListeners.add(listener);
    return () => {
      this.daemonEventListeners.delete(listener);
    };
  }

  private emitDaemonEvent(params: { type: string; payload: Record<string, unknown> }): void {
    const redactedPayload = this.redactor.redactValue(params.payload).value as Record<
      string,
      unknown
    >;
    const event: DaemonStreamEvent = {
      v: 1,
      ts: new Date().toISOString(),
      type: params.type,
      payload: redactedPayload,
    };

    for (const listener of this.daemonEventListeners) {
      try {
        listener(event);
      } catch {
        // Listener errors must never crash daemon event broadcast
      }
    }

    if (this.sseEventClients.size > 0) {
      const frame = `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
      for (const client of [...this.sseEventClients]) {
        if (client.res.destroyed || client.res.writableEnded) {
          clearInterval(client.keepaliveTimer);
          this.sseEventClients.delete(client);
          continue;
        }
        try {
          client.res.write(frame);
        } catch {
          clearInterval(client.keepaliveTimer);
          this.sseEventClients.delete(client);
        }
      }
    }
  }

  private closeSseEventClients(): void {
    for (const client of this.sseEventClients) {
      clearInterval(client.keepaliveTimer);
      try {
        if (!client.res.destroyed && !client.res.writableEnded) {
          client.res.end();
        }
      } catch {
        // Ignore SSE close errors on shutdown
      }
    }
    this.sseEventClients.clear();
  }

  private handleDriverInputArming(notif: InputArmingNotification): void {
    const prev = this.activeHandoff;
    if (prev !== null && prev.handoff_id !== notif.handoff_id) {
      return;
    }
    const redactedHwnd = this.redactor.redactText(notif.hwnd).text;
    const armingDelayMs = notif.arming_delay_ms;
    const startedAt = new Date(notif.ts_ms).toISOString();
    this.activeHandoff = {
      handoff_id: notif.handoff_id,
      hwnd: redactedHwnd,
      expected_pid: notif.expected_pid,
      ...(prev?.action_type !== undefined ? { action_type: prev.action_type } : {}),
      state: "arming",
      arming_delay_ms: armingDelayMs,
      started_at: prev?.started_at ?? startedAt,
    };

    this.logger.info("desktop.handoff", "Cursor handoff arming window started", {
      handoff_id: notif.handoff_id,
      hwnd: redactedHwnd,
      expected_pid: notif.expected_pid,
      arming_delay_ms: armingDelayMs,
    });

    this.emitDaemonEvent({
      type: "cursor_handoff.state",
      payload: {
        state: "arming",
        handoff_id: notif.handoff_id,
        hwnd: redactedHwnd,
        expected_pid: notif.expected_pid,
        arming_ms: armingDelayMs,
        started_at: startedAt,
      },
    });
  }

  private handleDriverHandoffUserAbort(notif: HandoffUserAbortNotification): void {
    const prev = this.activeHandoff;
    if (prev && prev.handoff_id === notif.handoff_id) {
      this.activeHandoff = null;
    }

    this.logger.auditSecurity({
      eventType: "CURSOR_HANDOFF_USER_ABORT",
      actor: "user:physical_override",
      status: "aborted",
      level: "warn",
      component: "desktop.handoff",
      errorCode: "PHYSICAL_OVERRIDE_ABORT",
      summary: `Cursor handoff ${notif.handoff_id} aborted by trigger '${notif.trigger}'`,
      meta: {
        handoff_id: notif.handoff_id,
        trigger: notif.trigger,
        ts_ms: notif.ts_ms,
      },
    });

    this.emitDaemonEvent({
      type: "cursor_handoff.state",
      payload: {
        state: "user_aborted",
        handoff_id: notif.handoff_id,
        trigger: notif.trigger,
        started_at: new Date(notif.ts_ms).toISOString(),
      },
    });
  }

  private async abortActiveHandoff(params: {
    handoffId?: string;
    reason: string;
    actor: string;
  }): Promise<{
    aborted: boolean;
    handoff_id: string | null;
    released_keys: string[];
  }> {
    const targetId = params.handoffId ?? this.activeHandoff?.handoff_id;
    let aborted = false;
    let resolvedId: string | null = targetId ?? null;
    let releasedKeys: string[] = [];

    if (this.driverClient && this.driverClient.currentStatus === "ready") {
      try {
        const res = await this.driverClient.input.abort({
          ...(targetId !== undefined ? { handoff_id: targetId } : {}),
          reason: params.reason,
        });
        aborted = res.aborted;
        resolvedId = res.handoff_id ?? resolvedId;
        releasedKeys = [...res.released_keys];
      } catch (err) {
        this.logger.warn("desktop.handoff", "Failed to abort active handoff via driver", {
          error_message: err instanceof Error ? err.message : String(err),
        });
      }
    }

    if (
      this.activeHandoff !== null &&
      (targetId === undefined || this.activeHandoff.handoff_id === targetId || aborted)
    ) {
      const prev = this.activeHandoff;
      this.activeHandoff = null;
      this.emitDaemonEvent({
        type: "cursor_handoff.state",
        payload: {
          state: "user_aborted",
          handoff_id: resolvedId ?? prev.handoff_id,
          hwnd: prev.hwnd,
          expected_pid: prev.expected_pid,
          reason: params.reason,
          started_at: prev.started_at,
        },
      });
    }

    if (aborted || targetId !== undefined) {
      this.logger.auditSecurity({
        eventType: "CURSOR_HANDOFF_USER_ABORT",
        actor: params.actor,
        status: aborted ? "aborted" : "idle",
        level: "warn",
        component: "desktop.handoff",
        summary: `Handoff abort requested (${params.reason}): aborted=${aborted}`,
        meta: {
          handoff_id: resolvedId,
          aborted,
          released_keys: releasedKeys,
        },
      });
    }

    return {
      aborted,
      handoff_id: resolvedId,
      released_keys: releasedKeys,
    };
  }

  private async handleDriverKillTriggered(notif: KillTriggeredNotification): Promise<void> {
    this.activeHandoff = null;
    this.latchPanicHalt({
      source: "hotkey",
      terminatedJobs: notif.terminated_jobs,
      chord: notif.chord,
    });
    const priorTeardown = this.panicTeardownPromise;
    const teardown = (async () => {
      if (priorTeardown !== null) {
        await priorTeardown.catch(() => {});
      }
      await this.browserManager.closeAll("hotkey_kill_triggered").catch(() => 0);
      await this.worktreeManager.reconcileActiveWorktrees().catch(() => {});
    })();
    this.panicTeardownPromise = teardown;
    await teardown;
  }

  private latchPanicHalt(params: {
    source: "api" | "hotkey";
    terminatedJobs: number;
    chord?: string;
    now?: number;
    alreadyLatched?: { revokedApprovals: number; releasedLocks: number };
  }): PanicReceipt {
    const now = params.now ?? Date.now();
    this.daemonMode = "panic_halt";

    let revokedApprovals = params.alreadyLatched?.revokedApprovals ?? 0;
    let releasedLocks = params.alreadyLatched?.releasedLocks ?? 0;

    if (!params.alreadyLatched) {
      this.delegationControllers.abortAll(
        new PolicyGuardError("PANIC_HALT_ACTIVE", `Emergency panic halt (${params.source})`),
      );
      const revokedApprovalsList = this.approvalManager.revokeAllPending("PANIC_HALT_ACTIVE", now);
      this.traceRepo.markPanicKilled(now);
      const locksRes = this.db.transaction(() =>
        this.db.raw.prepare("DELETE FROM file_locks").run(),
      );
      revokedApprovals = revokedApprovalsList.length;
      releasedLocks = locksRes.changes;
    }

    const dirtyRow = this.db.raw
      .prepare<[], { cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM worktrees WHERE status = 'retained_dirty'",
      )
      .get();

    const receipt: PanicReceipt = {
      ts: new Date(now).toISOString(),
      source: params.source,
      terminated_jobs: params.terminatedJobs,
      revoked_approvals: revokedApprovals,
      released_locks: releasedLocks,
      retained_dirty_worktrees: dirtyRow?.cnt ?? 0,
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

    this.emitDaemonEvent({
      type: "panic.triggered",
      payload: { ...receipt },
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
    // MCP Streamable HTTP transport routes (POST/GET/DELETE /mcp)
    this.mcpServer.registerRoutes(this.app);

    // 1. Unauthenticated minimal liveness check (zero PID, workspace, or secret data)
    this.app.get("/healthz", async () => {
      return { ok: true, status: "up" };
    });

    // 2. Authenticated diagnostics
    this.app.get("/api/v1/health", async (request) => {
      const queueStats = this.embeddingQueue.getStats();
      const vecStatus = this.db.vectorIndex.getStatus();
      const hybridReady =
        this.config.features.hybrid_vector_search &&
        vecStatus.loaded &&
        this.embeddingProvider !== null &&
        this.embeddingProvider.providerName !== "none";

      return buildSuccessEnvelope(request, {
        pid: process.pid,
        instance_id: this.instanceId,
        version: this.version,
        uptime_ms: Math.max(0, Date.now() - this.startedAtMs),
        driver_status: this.driverStatus,
        db_status: this.db.isClosed ? "closed" : "ok",
        ws_clients: 0,
        memory_search_mode: hybridReady ? ("hybrid" as const) : ("fts_only" as const),
        sqlite_vec_loaded: vecStatus.loaded,
        pending_vectors: queueStats.totalUnfinished,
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
        active_handoff: this.activeHandoff,
        active_browsers_count: this.browserManager.activeCount,
        session_tokens: 0,
        session_usd: 0,
        local_only: this.localOnly,
        local_only_locked: this.localOnlyLocked,
        last_panic_receipt: this.lastPanicReceipt,
      });
    });

    // 3a. Authenticated loopback Server-Sent Events stream (driver.input_arming, handoff, panic)
    this.app.get("/api/v1/events", async (request, reply) => {
      reply.hijack();
      const raw = reply.raw;
      raw.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-store",
        connection: "keep-alive",
        "x-content-type-options": "nosniff",
      });

      const statusPayload = this.redactor.redactValue({
        daemon_mode: this.daemonMode,
        driver_status: this.driverStatus,
        local_only: this.localOnly,
        active_handoff: this.activeHandoff,
        active_browsers_count: this.browserManager.activeCount,
      }).value as Record<string, unknown>;
      const initialEvent: DaemonStreamEvent = {
        v: 1,
        ts: new Date().toISOString(),
        type: "daemon.status",
        payload: statusPayload,
      };
      raw.write(`event: ${initialEvent.type}\ndata: ${JSON.stringify(initialEvent)}\n\n`);

      const keepaliveTimer = setInterval(() => {
        if (!raw.destroyed && !raw.writableEnded) {
          raw.write(": keepalive\n\n");
        }
      }, 15_000);
      keepaliveTimer.unref();

      const clientEntry = { res: raw, keepaliveTimer };
      this.sseEventClients.add(clientEntry);

      request.raw.on("close", () => {
        clearInterval(keepaliveTimer);
        this.sseEventClients.delete(clientEntry);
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
      if (this.daemonMode === "panic_halt") {
        if (this.panicTeardownPromise !== null) {
          await this.panicTeardownPromise.catch(() => {});
        }
        if (this.lastPanicReceipt !== null) {
          return buildSuccessEnvelope(request, {
            daemon_mode: this.daemonMode,
            ...this.lastPanicReceipt,
          });
        }
      }

      // Latch panic_halt, abort controllers, revoke pending approvals, and mark DB killed
      // synchronously BEFORE any async driver/worktree teardown so zero new calls pass Stage 1.
      const now = Date.now();
      this.daemonMode = "panic_halt";
      this.activeHandoff = null;
      this.delegationControllers.abortAll(
        new PolicyGuardError("PANIC_HALT_ACTIVE", "Emergency panic halt (api)"),
      );
      const revokedApprovalsList = this.approvalManager.revokeAllPending("PANIC_HALT_ACTIVE", now);
      this.traceRepo.markPanicKilled(now);
      const locksRes = this.db.transaction(() =>
        this.db.raw.prepare("DELETE FROM file_locks").run(),
      );

      let receipt!: PanicReceipt;
      const priorTeardown = this.panicTeardownPromise;
      const teardown = (async () => {
        if (priorTeardown !== null) {
          await priorTeardown.catch(() => {});
        }
        let terminatedJobs = 0;
        if (this.driverClient && this.driverClient.currentStatus === "ready") {
          await this.driverClient.input.abort({ reason: "api_panic_kill" }).catch(() => {});
          const killRes = await this.driverClient.proc.killAll({ reason: "api_panic_kill" });
          terminatedJobs = killRes.terminated_jobs;
          await this.driverClient.input.resetModifiers().catch(() => {});
        }

        await this.browserManager.closeAll("api_panic_kill").catch(() => 0);
        await this.worktreeManager.reconcileActiveWorktrees().catch(() => {});

        receipt = this.latchPanicHalt({
          source: "api",
          terminatedJobs,
          now,
          alreadyLatched: {
            revokedApprovals: revokedApprovalsList.length,
            releasedLocks: locksRes.changes,
          },
        });
      })();

      this.panicTeardownPromise = teardown;
      await teardown;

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

      if (this.panicTeardownPromise !== null) {
        await this.panicTeardownPromise.catch(() => {});
      }
      this.panicTeardownPromise = null;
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
      requireCliBearer(request);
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

    // 8. Loopback Browser Auth & Bootstrap Tickets (Phase 2B)
    this.app.post("/api/v1/auth/ticket", async (request) => {
      requireCliBearer(request);
      const bodyParse = AuthTicketMintBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid ticket mint payload: ${bodyParse.error.message}`,
        );
      }

      const safeNext =
        bodyParse.data.next !== undefined
          ? this.authService.validateRedirectNext(bodyParse.data.next)
          : "/";

      const minted = this.authService.mintTicket();
      const callbackUrl = `http://127.0.0.1:${this.boundPort}/auth/callback?ticket=${encodeURIComponent(
        minted.ticket,
      )}&next=${encodeURIComponent(safeNext)}`;

      return buildSuccessEnvelope(request, {
        ticket: minted.ticket,
        expires_at: new Date(minted.expiresAt).toISOString(),
        ttl_ms: minted.ttlMs,
        callback_url: callbackUrl,
      });
    });

    this.app.get("/auth/callback", async (request, reply) => {
      this.authService.consumeRateLimit("auth_callback");
      const queryParse = AuthCallbackQuerySchema.safeParse(request.query ?? {});
      if (!queryParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid callback query: ${queryParse.error.message}`,
        );
      }

      const safeNext = this.authService.validateRedirectNext(queryParse.data.next);
      if (!this.authService.consumeTicket(queryParse.data.ticket)) {
        this.logger.auditSecurity({
          eventType: "AUTH_FAILED",
          actor: "browser_client",
          status: "denied",
          level: "warn",
          component: "auth.callback",
          requestId: request.bvContext.requestId,
          errorCode: "TICKET_INVALID",
          summary: "Rejected invalid, expired, or replayed bootstrap ticket on /auth/callback",
        });
        throw new HttpApiError("TICKET_INVALID", "Bootstrap ticket is invalid or expired");
      }

      const session = this.authService.createSession();
      this.logger.auditSecurity({
        eventType: "SESSION_CREATED",
        actor: "browser_client",
        status: "created",
        level: "info",
        component: "auth.callback",
        requestId: request.bvContext.requestId,
        summary: "Browser session created via single-use bootstrap ticket",
      });

      reply.header("Set-Cookie", session.setCookieHeader);
      reply.header("Referrer-Policy", "no-referrer");
      reply.header("Cache-Control", "no-store");
      reply.header("X-Blackveil-Csrf", session.csrfToken);
      reply.header("Location", safeNext);
      return reply.code(302).send("");
    });

    this.app.post("/api/v1/auth/session", async (request, reply) => {
      this.authService.consumeRateLimit("auth_session");
      const bodyParse = AuthSessionExchangeBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid session exchange payload: ${bodyParse.error.message}`,
        );
      }

      if (bodyParse.data.ticket !== undefined) {
        if (!this.authService.consumeTicket(bodyParse.data.ticket)) {
          this.logger.auditSecurity({
            eventType: "AUTH_FAILED",
            actor: "browser_client",
            status: "denied",
            level: "warn",
            component: "auth.session",
            requestId: request.bvContext.requestId,
            errorCode: "TICKET_INVALID",
            summary:
              "Rejected invalid, expired, or replayed bootstrap ticket on /api/v1/auth/session",
          });
          throw new HttpApiError("TICKET_INVALID", "Bootstrap ticket is invalid or expired");
        }
      } else if (bodyParse.data.token !== undefined) {
        if (!this.authService.verifyRawAuthToken(bodyParse.data.token)) {
          this.logger.auditSecurity({
            eventType: "AUTH_FAILED",
            actor: "browser_client",
            status: "denied",
            level: "warn",
            component: "auth.session",
            requestId: request.bvContext.requestId,
            errorCode: "UNAUTHORIZED",
            summary: "Rejected invalid manual unlock token on /api/v1/auth/session",
          });
          throw new HttpApiError("UNAUTHORIZED", "Invalid daemon token");
        }
      }

      const session = this.authService.createSession();
      this.logger.auditSecurity({
        eventType: "SESSION_CREATED",
        actor: "browser_client",
        status: "created",
        level: "info",
        component: "auth.session",
        requestId: request.bvContext.requestId,
        summary: "Browser session created via /api/v1/auth/session",
      });

      reply.header("Set-Cookie", session.setCookieHeader);
      return buildSuccessEnvelope(request, {
        authenticated: true as const,
        auth_mode: "session" as const,
        instance_id: this.instanceId,
        csrf_token: session.csrfToken,
        expires_at: new Date(session.expiresAtMs).toISOString(),
      });
    });

    this.app.get("/api/v1/auth/session", async (request) => {
      const session = request.bvContext.session;
      return buildSuccessEnvelope(request, {
        authenticated: true as const,
        auth_mode:
          request.bvContext.authMode === "session" ? ("session" as const) : ("bearer" as const),
        instance_id: this.instanceId,
        ...(session !== undefined
          ? {
              csrf_token: session.csrfToken,
              expires_at: new Date(session.expiresAtMs).toISOString(),
            }
          : {}),
      });
    });

    this.app.post("/api/v1/auth/logout", async (request, reply) => {
      if (request.bvContext.session) {
        const clearCookie = this.authService.revokeSession(request.bvContext.session.sessionId);
        reply.header("Set-Cookie", clearCookie);
      } else {
        reply.header("Set-Cookie", "bv_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
      }

      this.logger.auditSecurity({
        eventType: "SESSION_LOGOUT",
        actor: request.bvContext.authMode === "session" ? "browser_client" : "cli_client",
        status: "revoked",
        level: "info",
        component: "auth.logout",
        requestId: request.bvContext.requestId,
        summary: "Session logged out and revoked",
      });

      return buildSuccessEnvelope(request, { logged_out: true });
    });

    // 9. Tier-3 Approvals (Phase 2B)
    this.app.get("/api/v1/approvals", async (request) => {
      const queryParse = ApprovalsQuerySchema.safeParse(request.query ?? {});
      if (!queryParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid approvals query: ${queryParse.error.message}`,
        );
      }

      const result = this.approvalManager.list({
        ...(queryParse.data.status !== undefined ? { status: queryParse.data.status } : {}),
        ...(queryParse.data.trace_id !== undefined ? { traceId: queryParse.data.trace_id } : {}),
        ...(queryParse.data.cursor !== undefined ? { cursor: queryParse.data.cursor } : {}),
        limit: queryParse.data.limit,
      });

      const approvals = result.items.map(toApprovalDto);
      return buildSuccessEnvelope(
        request,
        {
          approvals,
          count: approvals.length,
        },
        { hasMore: result.hasMore, nextCursor: result.nextCursor },
      );
    });

    this.app.get("/api/v1/approvals/:id", async (request) => {
      const { id } = request.params as { id: string };
      const record = this.approvalManager.getById(id);
      if (!record) {
        throw new HttpApiError("NOT_FOUND", `Approval not found: ${id}`);
      }
      return buildSuccessEnvelope(request, toApprovalDto(record));
    });

    this.app.post("/api/v1/approvals/:id/decide", async (request) => {
      const { id } = request.params as { id: string };
      const bodyParse = ApprovalDecideBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid approval decision payload: ${bodyParse.error.message}`,
        );
      }

      const decided = this.approvalManager.decide(id, {
        decision: bodyParse.data.decision,
        ...(bodyParse.data.note !== undefined ? { note: bodyParse.data.note } : {}),
        actor: request.bvContext.authMode === "session" ? "web:control_center" : "cli:approve",
      });

      return buildSuccessEnvelope(request, toApprovalDto(decided));
    });

    // 10. Tier-2 Shadow Snapshots & Atomic Rollback (Phase 2B)
    this.app.get("/api/v1/snapshots", async (request) => {
      const queryParse = SnapshotsQuerySchema.safeParse(request.query ?? {});
      if (!queryParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid snapshots query: ${queryParse.error.message}`,
        );
      }

      const result = this.snapshotManager.list({
        ...(queryParse.data.workspace_id !== undefined
          ? { workspaceId: queryParse.data.workspace_id }
          : {}),
        ...(queryParse.data.trace_id !== undefined ? { traceId: queryParse.data.trace_id } : {}),
        ...(queryParse.data.span_id !== undefined ? { spanId: queryParse.data.span_id } : {}),
        ...(queryParse.data.pinned !== undefined ? { pinned: queryParse.data.pinned } : {}),
        ...(queryParse.data.cursor !== undefined ? { cursor: queryParse.data.cursor } : {}),
        limit: queryParse.data.limit,
      });

      const snapshots = result.items.map(toSnapshotDto);
      return buildSuccessEnvelope(
        request,
        {
          snapshots,
          count: snapshots.length,
          storage_used_bytes: result.storageUsedBytes,
          storage_cap_bytes: result.storageCapBytes,
        },
        { hasMore: result.hasMore, nextCursor: result.nextCursor },
      );
    });

    const handleRollback = async (request: {
      params: unknown;
      body: unknown;
      bvContext: {
        requestId: string;
        startedAtMs: number;
        authMode: "unauthenticated" | "bearer" | "session";
      };
    }) => {
      const { id } = request.params as { id: string };
      const bodyParse = SnapshotRollbackBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid snapshot rollback payload: ${bodyParse.error.message}`,
        );
      }

      const result = await this.snapshotManager.rollback(id, {
        createPreRestoreSnapshot: bodyParse.data.create_pre_restore_snapshot,
        forceOnDrift: bodyParse.data.force_on_drift,
        actor: request.bvContext.authMode === "session" ? "web:rollback" : "cli:rollback",
      });

      this.logger.auditSecurity({
        eventType: "SNAPSHOT_RESTORED",
        actor: request.bvContext.authMode === "session" ? "web:rollback" : "cli:rollback",
        status: "completed",
        level: "info",
        component: "snapshots.rollback",
        requestId: request.bvContext.requestId,
        workspaceId: result.workspaceId,
        summary: `Snapshot ${result.snapshotId} rolled back (restored=${result.restoredFiles}, unlinked=${result.unlinkedFiles})`,
        meta: {
          snapshot_id: result.snapshotId,
          restored_files: result.restoredFiles,
          unlinked_files: result.unlinkedFiles,
          pre_restore_snapshot_id: result.preRestoreSnapshotId,
        },
      });

      return buildSuccessEnvelope(request as Parameters<typeof buildSuccessEnvelope>[0], {
        snapshot_id: result.snapshotId,
        workspace_id: result.workspaceId,
        restored_at: new Date(result.restoredAt).toISOString(),
        restored_files: result.restoredFiles,
        unlinked_files: result.unlinkedFiles,
        pre_restore_snapshot_id: result.preRestoreSnapshotId,
      });
    };

    this.app.post("/api/v1/snapshots/:id/rollback", handleRollback);
    this.app.post("/api/v1/snapshots/:id/restore", handleRollback);

    const handlePin = async (request: {
      params: unknown;
      body: unknown;
      bvContext: { requestId: string; startedAtMs: number };
    }) => {
      const { id } = request.params as { id: string };
      const bodyParse = SnapshotPinBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid snapshot pin payload: ${bodyParse.error.message}`,
        );
      }

      const updated = this.snapshotManager.setPinned(id, bodyParse.data.pinned);
      return buildSuccessEnvelope(
        request as Parameters<typeof buildSuccessEnvelope>[0],
        toSnapshotDto(updated),
      );
    };

    this.app.post("/api/v1/snapshots/:id/pin", handlePin);
    this.app.patch("/api/v1/snapshots/:id", handlePin);

    // 11. Connected Agents Registry, Health Checks & MCP Schema Pinning (Phase 3A)
    this.app.get("/api/v1/agents", async (request) => {
      const agents = await this.agentRegistry.getAgentSummaries();
      return buildSuccessEnvelope(request, {
        agents,
        count: agents.length,
        local_only: this.localOnly,
      });
    });

    this.app.get("/api/v1/agents/config", async (request) => {
      const redactedConfig = await this.agentRegistry.getRedactedConfig();
      return buildSuccessEnvelope(request, redactedConfig);
    });

    this.app.post("/api/v1/agents/health", async (request) => {
      const results = await this.agentRegistry.checkAllHealth();
      return buildSuccessEnvelope(request, {
        results: results.map(toAgentHealthResultDto),
        count: results.length,
      });
    });

    this.app.patch("/api/v1/agents/:id", async (request) => {
      const { id } = request.params as { id: string };
      const bodyParse = AgentPatchBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid agent patch payload: ${bodyParse.error.message}`,
        );
      }

      await this.agentRegistry.setEnabled(id, bodyParse.data.enabled);
      const summaries = await this.agentRegistry.getAgentSummaries();
      const updated = summaries.find((a) => a.agent_id === id);
      if (!updated) {
        throw new HttpApiError("NOT_FOUND", `Agent not found: ${id}`);
      }

      this.logger.info("agents.registry", `Updated enabled=${bodyParse.data.enabled} for '${id}'`, {
        request_id: request.bvContext.requestId,
        agent_id: id,
      });

      return buildSuccessEnvelope(request, updated);
    });

    const handleSingleAgentHealth = async (request: {
      params: unknown;
      bvContext: { requestId: string; startedAtMs: number };
    }) => {
      const { id } = request.params as { id: string };
      const res = await this.agentRegistry.checkHealth(id);
      return buildSuccessEnvelope(
        request as Parameters<typeof buildSuccessEnvelope>[0],
        toAgentHealthResultDto(res),
      );
    };

    this.app.get("/api/v1/agents/:id/health", handleSingleAgentHealth);
    this.app.post("/api/v1/agents/:id/health", handleSingleAgentHealth);

    this.app.get("/api/v1/agents/:id/pins", async (request) => {
      const { id } = request.params as { id: string };
      const entry = this.agentRegistry.requireAgent(id);
      if (entry.config.transport !== "mcp") {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Agent '${id}' is transport='${entry.config.transport}', not 'mcp'`,
        );
      }
      const pins = this.mcpPinStore.getPins(id).map(toMcpToolPinDto);
      return buildSuccessEnvelope(request, {
        agent_id: id,
        pins,
        count: pins.length,
      });
    });

    this.app.post("/api/v1/agents/:id/pins/repin", async (request) => {
      const { id } = request.params as { id: string };
      const entry = this.agentRegistry.requireAgent(id);
      if (entry.config.transport !== "mcp") {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Agent '${id}' is transport='${entry.config.transport}', not 'mcp'`,
        );
      }
      const bodyParse = McpRepinBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid re-pin payload: ${bodyParse.error.message}`,
        );
      }

      const adapter = this.agentRegistry.createAdapter(id) as McpClientAdapter;
      try {
        const updated = await adapter.repinTools(bodyParse.data.tool_names);
        return buildSuccessEnvelope(request, {
          agent_id: id,
          pins: updated.map(toMcpToolPinDto),
          count: updated.length,
        });
      } finally {
        await adapter.dispose().catch(() => {});
      }
    });

    // 12. Call-Tree Traces, Spans & Scoped Worktrees (Phase 3B)
    this.app.get("/api/v1/traces", async (request) => {
      const queryParse = TracesQuerySchema.safeParse(request.query ?? {});
      if (!queryParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid traces query: ${queryParse.error.message}`,
        );
      }

      const result = this.traceRepo.listTraces({
        ...(queryParse.data.workspace_id !== undefined
          ? { workspaceId: queryParse.data.workspace_id }
          : {}),
        ...(queryParse.data.status !== undefined ? { status: queryParse.data.status } : {}),
        ...(queryParse.data.since !== undefined ? { since: queryParse.data.since } : {}),
        ...(queryParse.data.until !== undefined ? { until: queryParse.data.until } : {}),
        ...(queryParse.data.cursor !== undefined ? { cursor: queryParse.data.cursor } : {}),
        limit: queryParse.data.limit,
      });

      const traces = result.items.map(toTraceSummaryDto);
      return buildSuccessEnvelope(
        request,
        {
          traces,
          count: traces.length,
        },
        { hasMore: result.hasMore, nextCursor: result.nextCursor },
      );
    });

    this.app.get("/api/v1/traces/:id", async (request) => {
      const { id } = request.params as { id: string };
      const idParse = TraceIdSchema.safeParse(id);
      if (!idParse.success) {
        throw new HttpApiError("VALIDATION_ERROR", `Invalid trace ID format: ${id}`);
      }
      const tree = this.traceRepo.getTraceWithSpans(idParse.data);
      if (!tree) {
        throw new HttpApiError("NOT_FOUND", `Trace not found: ${idParse.data}`);
      }
      return buildSuccessEnvelope(request, {
        trace: toTraceSummaryDto(tree.trace),
        spans: tree.spans.map(toSpanSummaryDto),
      });
    });

    this.app.post("/api/v1/traces/:id/cancel", async (request) => {
      const { id } = request.params as { id: string };
      const idParse = TraceIdSchema.safeParse(id);
      if (!idParse.success) {
        throw new HttpApiError("VALIDATION_ERROR", `Invalid trace ID format: ${id}`);
      }
      const traceId = idParse.data;
      const existing = this.traceRepo.getTrace(traceId);
      if (!existing) {
        throw new HttpApiError("NOT_FOUND", `Trace not found: ${traceId}`);
      }

      const abortedControllers = this.delegationControllers.abortTrace(
        traceId,
        new PolicyGuardError("IDLE_TIMEOUT", `Trace '${traceId}' cancelled by operator`),
      );
      const cancelResult = this.traceRepo.cancelTrace(traceId);
      if (this.activeHandoff !== null) {
        const treeForHandoff = this.traceRepo.getTraceWithSpans(traceId);
        const matchesTrace = treeForHandoff?.spans.some((s) =>
          this.activeHandoff?.handoff_id.startsWith(`hnd_${s.spanId.replace(/^spn_/, "")}`),
        );
        if (matchesTrace) {
          await this.abortActiveHandoff({
            handoffId: this.activeHandoff.handoff_id,
            reason: "trace_cancelled",
            actor: request.bvContext.authMode === "session" ? "web:traces" : "cli:traces",
          }).catch(() => {});
        }
      }
      await this.browserManager.closeTrace(traceId, "trace_cancelled").catch(() => false);
      await this.worktreeManager.reconcileActiveWorktrees(traceId).catch(() => {});

      const updatedTrace = cancelResult.trace ?? existing;
      this.logger.auditSecurity({
        eventType: "TRACE_CANCELLED",
        actor: request.bvContext.authMode === "session" ? "web:traces" : "cli:traces",
        status: "cancelled",
        level: "info",
        component: "delegation.traces",
        requestId: request.bvContext.requestId,
        workspaceId: updatedTrace.workspaceId,
        summary: `Cancelled trace ${traceId} (aborted=${abortedControllers}, spans=${cancelResult.cancelledSpans})`,
        meta: {
          trace_id: traceId,
          aborted_controllers: abortedControllers,
          cancelled_spans: cancelResult.cancelledSpans,
        },
      });

      return buildSuccessEnvelope(request, {
        trace: toTraceSummaryDto(updatedTrace),
        cancelled_spans: cancelResult.cancelledSpans,
        aborted_controllers: abortedControllers,
      });
    });

    this.app.get("/api/v1/spans/:id", async (request) => {
      const { id } = request.params as { id: string };
      const idParse = SpanIdSchema.safeParse(id);
      if (!idParse.success) {
        throw new HttpApiError("VALIDATION_ERROR", `Invalid span ID format: ${id}`);
      }
      const span = this.traceRepo.getSpan(idParse.data);
      if (!span) {
        throw new HttpApiError("NOT_FOUND", `Span not found: ${idParse.data}`);
      }
      return buildSuccessEnvelope(request, toSpanDetailDto(span));
    });

    this.app.get("/api/v1/worktrees", async (request) => {
      const queryParse = WorktreesQuerySchema.safeParse(request.query ?? {});
      if (!queryParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid worktrees query: ${queryParse.error.message}`,
        );
      }
      const items = this.worktreeManager.listWorktrees({
        ...(queryParse.data.workspace_id !== undefined
          ? { workspaceId: queryParse.data.workspace_id }
          : {}),
        ...(queryParse.data.status !== undefined ? { status: queryParse.data.status } : {}),
      });
      const worktrees = items.map(toWorktreeDto);
      return buildSuccessEnvelope(request, {
        worktrees,
        count: worktrees.length,
      });
    });

    this.app.get("/api/v1/worktrees/:id/diff", async (request) => {
      const { id } = request.params as { id: string };
      const idParse = WorktreeIdSchema.safeParse(id);
      if (!idParse.success) {
        throw new HttpApiError("VALIDATION_ERROR", `Invalid worktree ID format: ${id}`);
      }
      const diff = await this.worktreeManager.captureDiffSummary(idParse.data);
      return buildSuccessEnvelope(request, {
        worktree_id: diff.worktreeId,
        branch_name: diff.branchName,
        base_head: diff.baseHead,
        is_dirty: diff.isDirty,
        commits_ahead: diff.commitsAhead,
        changed_files: diff.changedFiles,
        status_porcelain: diff.statusPorcelain,
        diff_text: diff.diffText,
        truncated: diff.truncated,
      });
    });

    this.app.post("/api/v1/worktrees/:id/discard", async (request) => {
      const { id } = request.params as { id: string };
      const idParse = WorktreeIdSchema.safeParse(id);
      if (!idParse.success) {
        throw new HttpApiError("VALIDATION_ERROR", `Invalid worktree ID format: ${id}`);
      }
      const actor = request.bvContext.authMode === "session" ? "web:worktrees" : "cli:worktrees";
      const updated = await this.worktreeManager.discardWorktree(idParse.data, actor);
      return buildSuccessEnvelope(request, toWorktreeDto(updated));
    });

    // 13. Shared Memory, Hybrid RRF Search & Vector Status/Rebuild (Phase 3C)
    this.app.get("/api/v1/memories", async (request) => {
      const queryParse = MemoriesListQuerySchema.safeParse(request.query ?? {});
      if (!queryParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid memories query: ${queryParse.error.message}`,
        );
      }

      const result = this.memoryRepo.list({
        ...(queryParse.data.scope !== undefined ? { scope: queryParse.data.scope } : {}),
        ...(queryParse.data.workspace_id !== undefined
          ? { workspaceId: queryParse.data.workspace_id }
          : {}),
        ...(queryParse.data.type !== undefined ? { type: queryParse.data.type } : {}),
        ...(queryParse.data.pinned !== undefined ? { pinned: queryParse.data.pinned } : {}),
        ...(queryParse.data.source_agent !== undefined
          ? { sourceAgent: queryParse.data.source_agent }
          : {}),
        ...(queryParse.data.cursor !== undefined ? { cursor: queryParse.data.cursor } : {}),
        limit: queryParse.data.limit,
      });

      const items = result.items.map((rec) => toMemoryDto(rec, this.redactor));
      return buildSuccessEnvelope(
        request,
        {
          items,
          count: items.length,
        },
        { hasMore: result.hasMore, nextCursor: result.nextCursor },
      );
    });

    this.app.get("/api/v1/memories/search", async (request) => {
      const queryParse = MemorySearchQuerySchema.safeParse(request.query ?? {});
      if (!queryParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid memory search query: ${queryParse.error.message}`,
        );
      }

      const res = await this.hybridSearch.search({
        query: queryParse.data.q,
        ...(queryParse.data.scope !== undefined ? { scope: queryParse.data.scope } : {}),
        ...(queryParse.data.workspace_id !== undefined
          ? { workspaceId: queryParse.data.workspace_id }
          : {}),
        ...(queryParse.data.type !== undefined ? { type: queryParse.data.type } : {}),
        ...(queryParse.data.pinned !== undefined ? { pinned: queryParse.data.pinned } : {}),
        ...(queryParse.data.source_agent !== undefined
          ? { sourceAgent: queryParse.data.source_agent }
          : {}),
        ...(queryParse.data.cursor !== undefined ? { cursor: queryParse.data.cursor } : {}),
        limit: queryParse.data.limit,
      });

      const items = res.items.map((rec) => toMemoryDto(rec, this.redactor));
      return buildSuccessEnvelope(
        request,
        {
          items,
          count: items.length,
          mode: res.mode,
          search_mode: res.search_mode,
          fallback_reason: res.fallback_reason,
          latency_ms: res.latency_ms,
          pending_vectors: res.pending_vectors,
        },
        { hasMore: res.hasMore, nextCursor: res.nextCursor },
      );
    });

    this.app.get("/api/v1/memories/status", async (request) => {
      const status = await this.getMemoryStatus();
      return buildSuccessEnvelope(request, status);
    });

    this.app.get("/api/v1/memories/:id", async (request) => {
      const { id } = request.params as { id: string };
      const idParse = MemoryIdSchema.safeParse(id);
      if (!idParse.success) {
        throw new HttpApiError("VALIDATION_ERROR", `Invalid memory ID format: ${id}`);
      }
      const record = this.memoryRepo.getById(idParse.data);
      if (!record) {
        throw new HttpApiError("NOT_FOUND", `Memory not found: ${idParse.data}`);
      }
      return buildSuccessEnvelope(request, { memory: toMemoryDto(record, this.redactor) });
    });

    this.app.post("/api/v1/memories", async (request) => {
      const bodyParse = MemoryCreateBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid memory create payload: ${bodyParse.error.message}`,
        );
      }

      const workspaceId =
        bodyParse.data.scope === "global" ? null : (bodyParse.data.workspace_id ?? null);
      if (workspaceId !== null && !this.workspaceRepo.getById(workspaceId)) {
        throw new HttpApiError("NOT_FOUND", `Workspace not found: ${workspaceId}`);
      }

      const ttlExpiresAt =
        bodyParse.data.ttl_ms !== undefined ? Date.now() + bodyParse.data.ttl_ms : null;

      const created = this.memoryRepo.create({
        scope: bodyParse.data.scope,
        workspaceId,
        type: bodyParse.data.type,
        title: bodyParse.data.title,
        content: bodyParse.data.content,
        tags: bodyParse.data.tags,
        sourceAgent: bodyParse.data.source_agent,
        pinned: bodyParse.data.pinned,
        ttlExpiresAt,
      });

      if (workspaceId !== null) {
        this.syncer.scheduleSync(workspaceId);
      }
      this.embeddingQueue.notifyEnqueued();

      return buildSuccessEnvelope(request, { memory: toMemoryDto(created, this.redactor) });
    });

    this.app.patch("/api/v1/memories/:id", async (request) => {
      const { id } = request.params as { id: string };
      const idParse = MemoryIdSchema.safeParse(id);
      if (!idParse.success) {
        throw new HttpApiError("VALIDATION_ERROR", `Invalid memory ID format: ${id}`);
      }
      const bodyParse = MemoryPatchBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid memory patch payload: ${bodyParse.error.message}`,
        );
      }

      const existing = this.memoryRepo.getById(idParse.data);
      if (!existing) {
        throw new HttpApiError("NOT_FOUND", `Memory not found: ${idParse.data}`);
      }

      const ttlExpiresAt =
        bodyParse.data.ttl_ms === undefined
          ? undefined
          : bodyParse.data.ttl_ms === null
            ? null
            : Date.now() + bodyParse.data.ttl_ms;

      const updated = this.memoryRepo.update(idParse.data, {
        ...(bodyParse.data.title !== undefined ? { title: bodyParse.data.title } : {}),
        ...(bodyParse.data.content !== undefined ? { content: bodyParse.data.content } : {}),
        ...(bodyParse.data.tags !== undefined ? { tags: bodyParse.data.tags } : {}),
        ...(bodyParse.data.type !== undefined ? { type: bodyParse.data.type } : {}),
        ...(bodyParse.data.pinned !== undefined ? { pinned: bodyParse.data.pinned } : {}),
        ...(ttlExpiresAt !== undefined ? { ttlExpiresAt } : {}),
      });

      if (updated.workspaceId !== null) {
        this.syncer.scheduleSync(updated.workspaceId);
      }
      if (updated.contentHash !== existing.contentHash) {
        this.embeddingQueue.notifyEnqueued();
      }

      return buildSuccessEnvelope(request, { memory: toMemoryDto(updated, this.redactor) });
    });

    this.app.delete("/api/v1/memories/:id", async (request) => {
      const { id } = request.params as { id: string };
      const idParse = MemoryIdSchema.safeParse(id);
      if (!idParse.success) {
        throw new HttpApiError("VALIDATION_ERROR", `Invalid memory ID format: ${id}`);
      }

      const existing = this.memoryRepo.getById(idParse.data);
      if (!existing) {
        throw new HttpApiError("NOT_FOUND", `Memory not found: ${idParse.data}`);
      }

      const actor = request.bvContext.authMode === "session" ? "web:memory" : "cli:memory";
      const deleted = this.memoryRepo.delete(idParse.data, actor, "user");
      if (deleted && existing.workspaceId !== null) {
        this.syncer.scheduleSync(existing.workspaceId);
      }

      return buildSuccessEnvelope(request, { deleted, id: idParse.data });
    });

    this.app.post("/api/v1/db/rebuild-index", async (request) => {
      requireCliBearer(request);
      const { totalMemories } = this.memoryRepo.rebuildFtsIndex();
      const { enqueued, backpressured } = this.embeddingQueue.enqueueMissingMemories(true);
      const queueStats = this.embeddingQueue.getStats();

      return buildSuccessEnvelope(request, {
        fts_rebuilt: true,
        total_memories: totalMemories,
        enqueued_memories: enqueued,
        pending_vectors: queueStats.totalUnfinished,
        backpressured,
      });
    });

    // 13. Phase 4 — Cursor Handoff Abort & Policy Inspection / Local-Only Toggle
    this.app.post("/api/v1/handoff/abort", async (request) => {
      const bodyParse = HandoffAbortBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid handoff abort payload: ${bodyParse.error.message}`,
        );
      }

      const actor = request.bvContext.authMode === "session" ? "web:handoff" : "cli:handoff";
      const result = await this.abortActiveHandoff({
        ...(bodyParse.data.handoff_id !== undefined
          ? { handoffId: bodyParse.data.handoff_id }
          : {}),
        reason: bodyParse.data.reason ?? "api_abort",
        actor,
      });

      return buildSuccessEnvelope(request, result);
    });

    this.app.get("/api/v1/policy", async (request) => {
      return buildSuccessEnvelope(request, {
        version: this.effectivePolicy.version,
        default_trust_preset: this.effectivePolicy.defaultTrustPreset,
        approval_ttl_ms: this.effectivePolicy.approvalTtlMs,
        local_only: this.localOnly,
        local_only_locked: this.localOnlyLocked,
        features: { ...this.config.features },
        kernel_immutable_summary: {
          sensitive_paths_count: this.effectivePolicy.kernelImmutableSummary.sensitivePathsCount,
          sensitive_windows_count:
            this.effectivePolicy.kernelImmutableSummary.sensitiveWindowsCount,
          sensitive_domains_count:
            this.effectivePolicy.kernelImmutableSummary.sensitiveDomainsCount,
        },
        custom_blacklists: {
          paths: [...this.effectivePolicy.customPaths],
          windows: [...this.effectivePolicy.customWindows],
          domains: [...this.effectivePolicy.customDomains],
        },
      });
    });

    this.app.patch("/api/v1/policy/local-only", async (request) => {
      const bodyParse = LocalOnlyPatchBodySchema.safeParse(request.body ?? {});
      if (!bodyParse.success) {
        throw new HttpApiError(
          "VALIDATION_ERROR",
          `Invalid local-only payload: ${bodyParse.error.message}`,
        );
      }

      const nextLocalOnly = bodyParse.data.local_only;
      if (this.localOnlyLocked && !nextLocalOnly) {
        throw new PolicyGuardError(
          "POLICY_DENIED",
          "Cannot disable local_only while BLACKVEIL_LOCAL_ONLY=1 lock is active",
          { details: { local_only_locked: true } },
        );
      }

      const rawYamlText = await fs.readFile(this.paths.configPath, "utf8");
      const parsedObj = (YAML.parse(rawYamlText) ?? {}) as Record<string, unknown>;
      parsedObj.local_only = nextLocalOnly;
      await atomicWriteFile(this.paths.configPath, YAML.stringify(parsedObj));

      this.localOnly = nextLocalOnly;
      (this.config as { local_only: boolean }).local_only = nextLocalOnly;

      const actor = request.bvContext.authMode === "session" ? "web:policy" : "cli:policy";
      this.logger.auditSecurity({
        eventType: nextLocalOnly ? "LOCAL_ONLY_ENABLED" : "LOCAL_ONLY_DISABLED",
        actor,
        status: "updated",
        level: "info",
        component: "policy.local_only",
        requestId: request.bvContext.requestId,
        summary: `Updated local_only=${nextLocalOnly} (persisted to config.yaml)`,
        meta: {
          local_only: nextLocalOnly,
          local_only_locked: this.localOnlyLocked,
        },
      });

      this.emitDaemonEvent({
        type: "daemon.status",
        payload: {
          daemon_mode: this.daemonMode,
          driver_status: this.driverStatus,
          local_only: this.localOnly,
          active_handoff: this.activeHandoff,
          active_browsers_count: this.browserManager.activeCount,
        },
      });

      return buildSuccessEnvelope(request, {
        local_only: this.localOnly,
        local_only_locked: this.localOnlyLocked,
      });
    });
  }

  async getMemoryStatus(): Promise<MemoryStatusDto> {
    const vecStatus = this.db.vectorIndex.getStatus();
    const queueStats = this.embeddingQueue.getStats();
    const totalMemories = this.memoryRepo.countTotalMemories();

    const providerHealth = this.embeddingProvider
      ? await this.embeddingProvider.healthCheck()
      : {
          status: "unavailable" as const,
          provider: "none" as const,
          modelId: this.config.embeddings.model,
          dimensions: null,
          reason: "Embedding provider disabled (provider=none)",
          latencyMs: 0,
        };

    const hybridEnabled =
      this.config.features.hybrid_vector_search && this.config.embeddings.provider !== "none";
    const hybridReady =
      hybridEnabled &&
      vecStatus.loaded &&
      this.embeddingProvider !== null &&
      this.embeddingProvider.providerName !== "none" &&
      providerHealth.status === "ready";

    let fallbackReason: string | null = null;
    if (!hybridEnabled) {
      fallbackReason = "hybrid_vector_search_disabled";
    } else if (!vecStatus.loaded) {
      fallbackReason = vecStatus.loadReason ?? "sqlite_vec_unavailable";
    } else if (providerHealth.status !== "ready") {
      fallbackReason = providerHealth.reason ?? "provider_unavailable";
    }

    return {
      search_mode: hybridReady ? "hybrid" : "fts_only",
      mode: hybridReady ? "hybrid_rrf" : "fts5_only",
      hybrid_enabled: hybridEnabled,
      sqlite_vec_loaded: vecStatus.loaded,
      fallback_reason: fallbackReason,
      provider: providerHealth.provider,
      model: providerHealth.modelId,
      dimensions: vecStatus.dimensions ?? providerHealth.dimensions,
      provider_health: {
        status: providerHealth.status,
        provider: providerHealth.provider,
        model_id: providerHealth.modelId,
        dimensions: providerHealth.dimensions,
        reason: providerHealth.reason,
        latency_ms: providerHealth.latencyMs,
      },
      total_memories: totalMemories,
      indexed_vectors: vecStatus.indexedVectors,
      pending_vectors: queueStats.totalUnfinished,
      failed_vectors: queueStats.failedJobs,
    };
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

    this.delegationControllers.abortAll(
      new PolicyGuardError("IDLE_TIMEOUT", "Daemon shutting down"),
    );
    this.approvalManager.dispose();
    this.mcpServer.dispose();
    this.authService.dispose();
    this.closeSseEventClients();
    await this.app.close().catch(() => {});

    if (this.activeHandoff !== null) {
      await this.abortActiveHandoff({
        reason: "daemon_shutdown",
        actor: "daemon:shutdown",
      }).catch(() => {});
    }
    await this.browserManager.closeAll("daemon_shutdown").catch(() => 0);

    await this.embeddingQueue.close().catch(() => {});
    await Promise.resolve(this.embeddingProvider?.dispose?.()).catch(() => {});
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
