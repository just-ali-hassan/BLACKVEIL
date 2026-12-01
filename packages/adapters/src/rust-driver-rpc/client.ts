import { type ChildProcessWithoutNullStreams, spawn } from "node:child_process";
import { SecretRedactionFilter } from "@blackveil/core";
import {
  CaptureWindowOcrParamsSchema,
  CaptureWindowOcrResultSchema,
  CaptureWindowPngTmpParamsSchema,
  CaptureWindowPngTmpResultSchema,
  DESKTOP_LIMITS,
  DRIVER_DESKTOP_RPC_CODE_MAP,
  GetWindowMetaParamsSchema,
  InputAbortParamsSchema,
  InputAbortResultSchema,
  InputActionParamsSchema,
  InputArmingNotificationSchema,
  InputHandoffParamsSchema,
  InputHandoffResultSchema,
  InspectTreeParamsSchema,
  InspectTreeResultSchema,
  InvokePatternParamsSchema,
  ListWindowsParamsSchema,
  ListWindowsResultSchema,
  ScreenCaptureParamsSchema,
  ScreenCaptureResultSchema,
  ScreenOcrParamsSchema,
  StartHandoffMonitorParamsSchema,
  StartHandoffMonitorResultSchema,
  StopHandoffMonitorParamsSchema,
  WindowMetaSchema,
} from "@blackveil/shared";
import { type ResolveDriverBinaryOptions, resolveDriverBinary } from "./resolver.js";
import {
  type CaptureWindowOcrParams,
  type CaptureWindowOcrResult,
  type CaptureWindowPngTmpParams,
  type CaptureWindowPngTmpResult,
  DRIVER_MAX_FRAME_BYTES,
  DRIVER_PROTOCOL_VERSION,
  DRIVER_STDERR_MAX_LINE_BYTES,
  type DriverCapabilitiesResult,
  type DriverClientStatus,
  type DriverPingResult,
  DriverProtocolMismatchError,
  DriverRpcError,
  type DriverRpcLogEntry,
  type DriverShutdownResult,
  type DriverStderrRecord,
  DriverTimeoutError,
  DriverUnavailableError,
  type GetWindowMetaParams,
  type HandoffUserAbortNotification,
  type HotkeyRegisterParams,
  type HotkeyRegisterResult,
  type InputAbortParams,
  type InputAbortResult,
  type InputActionParams,
  type InputArmingNotification,
  type InputHandoffParams,
  type InputHandoffResult,
  type InspectTreeParams,
  type InspectTreeResult,
  type InvokePatternParams,
  type JobExitedNotification,
  type JsonRpcNotificationFrame,
  type JsonRpcResponseFrame,
  type KillTriggeredNotification,
  type ListWindowsParams,
  type ListWindowsResult,
  type OkResult,
  type ProcKillAllParams,
  type ProcKillAllResult,
  type ProcKillJobParams,
  type ProcKillJobResult,
  type ProcOutputNotification,
  type ProcResizePtyParams,
  type ProcSpawnParams,
  type ProcSpawnResult,
  type ProcWriteStdinParams,
  type ProcWriteStdinResult,
  type ResetModifiersResult,
  type ScreenCaptureParams,
  type ScreenCaptureResult,
  type ScreenOcrParams,
  type SecretDeleteParams,
  type SecretDeleteResult,
  type SecretGetParams,
  type SecretGetResult,
  type SecretListKeysResult,
  type SecretSetParams,
  type StartHandoffMonitorParams,
  type StartHandoffMonitorResult,
  type StopHandoffMonitorParams,
  type ToastActionNotification,
  type ToastDismissParams,
  type ToastShowApprovalParams,
  type ToastShowApprovalResult,
  type WindowMeta,
} from "./types.js";

const DEFAULT_PING_INTERVAL_MS = 5_000;
const DEFAULT_PING_TIMEOUT_MS = 3_000;
const DEFAULT_MAX_MISSED_PINGS = 3;
const DEFAULT_RESTART_WINDOW_MS = 60_000;
const DEFAULT_MAX_RESTARTS_IN_WINDOW = 3;
const DEFAULT_BASE_BACKOFF_MS = 250;
const DEFAULT_RPC_TIMEOUT_MS = 5_000;
const KILL_RPC_TIMEOUT_MS = 2_000;
const CAPTURE_RPC_TIMEOUT_MS = 10_000;
const HANDOFF_RPC_TIMEOUT_MS = 15_000;

export interface DriverEventMap {
  kill_triggered: KillTriggeredNotification;
  toast_action: ToastActionNotification;
  proc_output: ProcOutputNotification;
  job_exited: JobExitedNotification;
  handoff_user_abort: HandoffUserAbortNotification;
  input_arming: InputArmingNotification;
  status_changed: { status: DriverClientStatus; reason?: string };
  safe_mode: { reason: string; restartsInWindow: number };
  error: Error;
}

export interface HandoffCallOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

export type DriverEventName = keyof DriverEventMap;
export type DriverEventListener<K extends DriverEventName> = (payload: DriverEventMap[K]) => void;

export interface RustDriverRpcClientOptions {
  driverPath?: string;
  resolveOptions?: ResolveDriverBinaryOptions;
  expectedDriverVersion?: string;
  redactor?: SecretRedactionFilter;
  logLevel?: string;
  pingIntervalMs?: number;
  pingTimeoutMs?: number;
  maxMissedPings?: number;
  restartWindowMs?: number;
  maxRestartsInWindow?: number;
  baseBackoffMs?: number;
  autoRestart?: boolean;
  onDriverLog?: (record: DriverStderrRecord) => void;
  onRpcLog?: (entry: DriverRpcLogEntry) => void;
  spawnFn?: typeof spawn;
}

interface PendingRequest {
  method: string;
  rpcId: string;
  startedAt: number;
  timer: ReturnType<typeof setTimeout>;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

function getMethodTimeoutMs(method: string, overrideMs?: number): number {
  if (overrideMs !== undefined && overrideMs > 0) {
    return overrideMs;
  }
  if (method === "driver.ping") return DEFAULT_PING_TIMEOUT_MS;
  if (method === "proc.kill_job" || method === "proc.kill_all" || method === "input.abort") {
    return KILL_RPC_TIMEOUT_MS;
  }
  if (method.startsWith("capture.") || method.startsWith("screen.")) return CAPTURE_RPC_TIMEOUT_MS;
  if (method === "input.handoff") return HANDOFF_RPC_TIMEOUT_MS;
  if (method === "uia.inspect_tree") return CAPTURE_RPC_TIMEOUT_MS;
  return DEFAULT_RPC_TIMEOUT_MS;
}

function sanitizeRpcParamsForLog(method: string, params: unknown): unknown {
  if (method === "secret.get" || method === "secret.set") {
    return "[SUPPRESSED]";
  }
  if (method === "proc.spawn" && params !== null && typeof params === "object") {
    const clone = { ...(params as Record<string, unknown>) };
    if ("env_overrides" in clone && clone.env_overrides !== undefined) {
      const overrideKeys =
        clone.env_overrides !== null && typeof clone.env_overrides === "object"
          ? Object.keys(clone.env_overrides as Record<string, unknown>).length
          : 0;
      clone.env_overrides = `[SUPPRESSED:${overrideKeys}_KEYS]`;
    }
    return clone;
  }
  return params;
}

function sanitizeRpcResultForLog(method: string, result: unknown): unknown {
  if (method === "secret.get" || method === "secret.set") {
    return "[SUPPRESSED]";
  }
  return result;
}

function clampUtf8Bytes(input: string, maxBytes: number): { text: string; truncated: boolean } {
  const byteLen = Buffer.byteLength(input, "utf8");
  if (byteLen <= maxBytes) {
    return { text: input, truncated: false };
  }
  const buf = Buffer.from(input, "utf8").subarray(0, maxBytes);
  // Decode truncated UTF-8 safely (Node replaces incomplete trailing multi-byte sequences).
  return { text: buf.toString("utf8"), truncated: true };
}

/**
 * Typed NDJSON JSON-RPC 2.0 client and supervisor for the `blackveil-driver` native sidecar.
 */
export class RustDriverRpcClient {
  private readonly options: RustDriverRpcClientOptions;
  private readonly redactor: SecretRedactionFilter;
  private readonly pingIntervalMs: number;
  private readonly pingTimeoutMs: number;
  private readonly maxMissedPings: number;
  private readonly restartWindowMs: number;
  private readonly maxRestartsInWindow: number;
  private readonly baseBackoffMs: number;
  private readonly autoRestart: boolean;
  private readonly spawnFn: typeof spawn;

  private readonly listeners: {
    [K in DriverEventName]: Set<DriverEventListener<K>>;
  } = {
    kill_triggered: new Set(),
    toast_action: new Set(),
    proc_output: new Set(),
    job_exited: new Set(),
    handoff_user_abort: new Set(),
    input_arming: new Set(),
    status_changed: new Set(),
    safe_mode: new Set(),
    error: new Set(),
  };

  private child: ChildProcessWithoutNullStreams | null = null;
  private status: DriverClientStatus = "stopped";
  private capabilitiesCache: DriverCapabilitiesResult | null = null;
  private resolvedPath: string | null = null;
  private resolvedProfile: string | null = null;
  private stdoutBuffer = "";
  private stderrBuffer = "";
  private nextRpcSeq = 1;
  private pending = new Map<string, PendingRequest>();
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private pingInFlight = false;
  private consecutivePingMisses = 0;
  private restartTimestamps: number[] = [];
  private restartTimer: ReturnType<typeof setTimeout> | null = null;
  private intentionalShutdown = false;
  private startPromise: Promise<DriverCapabilitiesResult> | null = null;

  readonly proc = {
    spawn: (params: ProcSpawnParams, timeoutMs?: number): Promise<ProcSpawnResult> =>
      this.call<ProcSpawnResult>("proc.spawn", params, timeoutMs),
    writeStdin: (params: ProcWriteStdinParams, timeoutMs?: number): Promise<ProcWriteStdinResult> =>
      this.call<ProcWriteStdinResult>("proc.write_stdin", params, timeoutMs),
    resizePty: (params: ProcResizePtyParams, timeoutMs?: number): Promise<OkResult> =>
      this.call<OkResult>("proc.resize_pty", params, timeoutMs),
    killJob: (params: ProcKillJobParams, timeoutMs?: number): Promise<ProcKillJobResult> =>
      this.call<ProcKillJobResult>("proc.kill_job", params, timeoutMs),
    killAll: (params: ProcKillAllParams, timeoutMs?: number): Promise<ProcKillAllResult> =>
      this.call<ProcKillAllResult>("proc.kill_all", params, timeoutMs),
  };

  readonly hotkey = {
    register: (
      params: HotkeyRegisterParams = {},
      timeoutMs?: number,
    ): Promise<HotkeyRegisterResult> =>
      this.call<HotkeyRegisterResult>("hotkey.register", params, timeoutMs),
    unregister: (timeoutMs?: number): Promise<OkResult> =>
      this.call<OkResult>("hotkey.unregister", {}, timeoutMs),
  };

  readonly input = {
    startHandoffMonitor: async (
      params: StartHandoffMonitorParams,
      timeoutMs?: number,
    ): Promise<StartHandoffMonitorResult> => {
      const parsed = StartHandoffMonitorParamsSchema.parse(params);
      const effectiveArming = Math.max(
        parsed.arming_delay_ms ?? DESKTOP_LIMITS.MIN_HANDOFF_ARMING_DELAY_MS,
        DESKTOP_LIMITS.MIN_HANDOFF_ARMING_DELAY_MS,
      );
      const raw = await this.call<StartHandoffMonitorResult>(
        "input.start_handoff_monitor",
        parsed,
        timeoutMs ?? effectiveArming + 3_000,
      );
      return this.parseSchema("input.start_handoff_monitor", StartHandoffMonitorResultSchema, raw);
    },
    sendAction: async (params: InputActionParams, timeoutMs?: number): Promise<OkResult> => {
      const parsed = InputActionParamsSchema.parse(params);
      return this.call<OkResult>("input.send_action", parsed, timeoutMs);
    },
    stopHandoffMonitor: async (
      params: StopHandoffMonitorParams,
      timeoutMs?: number,
    ): Promise<OkResult> => {
      const parsed = StopHandoffMonitorParamsSchema.parse(params);
      return this.call<OkResult>("input.stop_handoff_monitor", parsed, timeoutMs);
    },
    handoff: async (
      params: InputHandoffParams,
      options?: HandoffCallOptions,
    ): Promise<InputHandoffResult> => {
      const parsed = InputHandoffParamsSchema.parse(params);
      const signal = options?.signal;
      if (signal?.aborted) {
        throw new Error(
          this.redactor.redactText(
            `CURSOR_HANDOFF '${parsed.handoff_id}' aborted prior to dispatch`,
          ).text,
        );
      }

      const effectiveArming = Math.max(
        parsed.arming_delay_ms ?? DESKTOP_LIMITS.MIN_HANDOFF_ARMING_DELAY_MS,
        DESKTOP_LIMITS.MIN_HANDOFF_ARMING_DELAY_MS,
      );
      const effectiveTimeout =
        options?.timeoutMs ??
        Math.max(
          parsed.timeout_ms ?? DESKTOP_LIMITS.DEFAULT_HANDOFF_TIMEOUT_MS,
          effectiveArming + 2_000,
        );

      let onAbort: (() => void) | null = null;
      const rpcPromise = this.call<InputHandoffResult>("input.handoff", parsed, effectiveTimeout);

      const racePromise = signal
        ? new Promise<InputHandoffResult>((resolve, reject) => {
            onAbort = () => {
              void this.call<InputAbortResult>("input.abort", {
                handoff_id: parsed.handoff_id,
                reason: "abort_signal",
              }).catch(() => {});
              reject(
                new Error(
                  this.redactor.redactText(
                    `CURSOR_HANDOFF '${parsed.handoff_id}' aborted via AbortSignal`,
                  ).text,
                ),
              );
            };
            signal.addEventListener("abort", onAbort, { once: true });
            rpcPromise.then(resolve, reject);
          })
        : rpcPromise;

      try {
        const raw = await racePromise;
        return this.parseSchema("input.handoff", InputHandoffResultSchema, raw);
      } finally {
        if (signal && onAbort) {
          signal.removeEventListener("abort", onAbort);
        }
      }
    },
    abort: async (params: InputAbortParams = {}, timeoutMs?: number): Promise<InputAbortResult> => {
      const parsed = InputAbortParamsSchema.parse(params);
      const raw = await this.call<InputAbortResult>("input.abort", parsed, timeoutMs);
      return this.parseSchema("input.abort", InputAbortResultSchema, raw);
    },
    resetModifiers: (timeoutMs?: number): Promise<ResetModifiersResult> =>
      this.call<ResetModifiersResult>("input.reset_modifiers", {}, timeoutMs),
  };

  readonly uia = {
    listWindows: async (
      params: ListWindowsParams = {},
      timeoutMs?: number,
    ): Promise<ListWindowsResult> => {
      const parsed = ListWindowsParamsSchema.parse(params);
      const raw = await this.call<ListWindowsResult>("uia.list_windows", parsed, timeoutMs);
      return this.parseSchema("uia.list_windows", ListWindowsResultSchema, raw);
    },
    getWindowMeta: async (params: GetWindowMetaParams, timeoutMs?: number): Promise<WindowMeta> => {
      const parsed = GetWindowMetaParamsSchema.parse(params);
      const raw = await this.call<WindowMeta>("uia.get_window_meta", parsed, timeoutMs);
      return this.parseSchema("uia.get_window_meta", WindowMetaSchema, raw);
    },
    inspectTree: async (
      params: InspectTreeParams,
      timeoutMs?: number,
    ): Promise<InspectTreeResult> => {
      const parsed = InspectTreeParamsSchema.parse(params);
      const effectiveTimeout =
        timeoutMs ??
        Math.max(
          (parsed.timeout_ms ?? DESKTOP_LIMITS.DEFAULT_UIA_TIMEOUT_MS) + 2_000,
          CAPTURE_RPC_TIMEOUT_MS,
        );
      const raw = await this.call<InspectTreeResult>("uia.inspect_tree", parsed, effectiveTimeout);
      return this.parseSchema("uia.inspect_tree", InspectTreeResultSchema, raw);
    },
    invokePattern: async (params: InvokePatternParams, timeoutMs?: number): Promise<OkResult> => {
      const parsed = InvokePatternParamsSchema.parse(params);
      return this.call<OkResult>("uia.invoke_pattern", parsed, timeoutMs);
    },
  };

  readonly screen = {
    capture: async (
      params: ScreenCaptureParams,
      timeoutMs?: number,
    ): Promise<ScreenCaptureResult> => {
      const parsed = ScreenCaptureParamsSchema.parse(params);
      const raw = await this.call<ScreenCaptureResult>("screen.capture", parsed, timeoutMs);
      return this.parseSchema("screen.capture", ScreenCaptureResultSchema, raw);
    },
    ocr: async (params: ScreenOcrParams, timeoutMs?: number): Promise<CaptureWindowOcrResult> => {
      const parsed = ScreenOcrParamsSchema.parse(params);
      const raw = await this.call<CaptureWindowOcrResult>("screen.ocr", parsed, timeoutMs);
      return this.parseSchema("screen.ocr", CaptureWindowOcrResultSchema, raw);
    },
  };

  readonly capture = {
    windowPngTmp: async (
      params: CaptureWindowPngTmpParams,
      timeoutMs?: number,
    ): Promise<CaptureWindowPngTmpResult> => {
      const parsed = CaptureWindowPngTmpParamsSchema.parse(params);
      const raw = await this.call<CaptureWindowPngTmpResult>(
        "capture.window_png_tmp",
        parsed,
        timeoutMs,
      );
      return this.parseSchema("capture.window_png_tmp", CaptureWindowPngTmpResultSchema, raw);
    },
    windowOcr: async (
      params: CaptureWindowOcrParams,
      timeoutMs?: number,
    ): Promise<CaptureWindowOcrResult> => {
      const parsed = CaptureWindowOcrParamsSchema.parse(params);
      const raw = await this.call<CaptureWindowOcrResult>("capture.window_ocr", parsed, timeoutMs);
      return this.parseSchema("capture.window_ocr", CaptureWindowOcrResultSchema, raw);
    },
  };

  readonly secret = {
    get: (params: SecretGetParams, timeoutMs?: number): Promise<SecretGetResult> =>
      this.call<SecretGetResult>("secret.get", params, timeoutMs),
    set: (params: SecretSetParams, timeoutMs?: number): Promise<OkResult> =>
      this.call<OkResult>("secret.set", params, timeoutMs),
    delete: (params: SecretDeleteParams, timeoutMs?: number): Promise<SecretDeleteResult> =>
      this.call<SecretDeleteResult>("secret.delete", params, timeoutMs),
    listKeys: (timeoutMs?: number): Promise<SecretListKeysResult> =>
      this.call<SecretListKeysResult>("secret.list_keys", {}, timeoutMs),
  };

  readonly toast = {
    showApproval: (
      params: ToastShowApprovalParams,
      timeoutMs?: number,
    ): Promise<ToastShowApprovalResult> =>
      this.call<ToastShowApprovalResult>("toast.show_approval", params, timeoutMs),
    dismiss: (params: ToastDismissParams, timeoutMs?: number): Promise<OkResult> =>
      this.call<OkResult>("toast.dismiss", params, timeoutMs),
  };

  constructor(options: RustDriverRpcClientOptions = {}) {
    this.options = options;
    this.redactor = options.redactor ?? new SecretRedactionFilter();
    this.pingIntervalMs = options.pingIntervalMs ?? DEFAULT_PING_INTERVAL_MS;
    this.pingTimeoutMs = options.pingTimeoutMs ?? DEFAULT_PING_TIMEOUT_MS;
    this.maxMissedPings = options.maxMissedPings ?? DEFAULT_MAX_MISSED_PINGS;
    this.restartWindowMs = options.restartWindowMs ?? DEFAULT_RESTART_WINDOW_MS;
    this.maxRestartsInWindow = options.maxRestartsInWindow ?? DEFAULT_MAX_RESTARTS_IN_WINDOW;
    this.baseBackoffMs = options.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS;
    this.autoRestart = options.autoRestart ?? true;
    this.spawnFn = options.spawnFn ?? spawn;
  }

  get currentStatus(): DriverClientStatus {
    return this.status;
  }

  get capabilitiesInfo(): DriverCapabilitiesResult | null {
    return this.capabilitiesCache;
  }

  get binaryInfo(): { path: string | null; profile: string | null } {
    return { path: this.resolvedPath, profile: this.resolvedProfile };
  }

  get pid(): number | null {
    return this.child?.pid ?? null;
  }

  on<K extends DriverEventName>(event: K, listener: DriverEventListener<K>): () => void {
    this.listeners[event].add(listener);
    return () => {
      this.listeners[event].delete(listener);
    };
  }

  off<K extends DriverEventName>(event: K, listener: DriverEventListener<K>): void {
    this.listeners[event].delete(listener);
  }

  private emit<K extends DriverEventName>(event: K, payload: DriverEventMap[K]): void {
    for (const listener of this.listeners[event]) {
      try {
        listener(payload);
      } catch {
        // Keep sidecar RPC dispatcher isolated from listener errors.
      }
    }
  }

  private setStatus(next: DriverClientStatus, reason?: string): void {
    if (this.status === next && reason === undefined) return;
    this.status = next;
    this.emit("status_changed", reason !== undefined ? { status: next, reason } : { status: next });
  }

  async start(): Promise<DriverCapabilitiesResult> {
    if (this.status === "ready" && this.capabilitiesCache) {
      return this.capabilitiesCache;
    }
    if (this.startPromise) {
      return this.startPromise;
    }

    this.intentionalShutdown = false;
    this.startPromise = this.spawnAndHandshake().finally(() => {
      this.startPromise = null;
    });
    return this.startPromise;
  }

  /**
   * Resets bounded restart counters and manually respawns `blackveil-driver` (even from `safe_mode`).
   */
  async restart(): Promise<DriverCapabilitiesResult> {
    if (this.restartTimer) {
      clearTimeout(this.restartTimer);
      this.restartTimer = null;
    }
    this.restartTimestamps = [];
    this.consecutivePingMisses = 0;

    if (this.child) {
      await this.terminateChildProcess(KILL_RPC_TIMEOUT_MS);
    }

    this.setStatus("restarting", "manual_restart");
    return this.start();
  }

  async ping(tsMs = Date.now()): Promise<DriverPingResult> {
    return this.call<DriverPingResult>("driver.ping", { ts_ms: tsMs }, this.pingTimeoutMs);
  }

  async capabilities(timeoutMs?: number): Promise<DriverCapabilitiesResult> {
    return this.call<DriverCapabilitiesResult>("driver.capabilities", {}, timeoutMs);
  }

  async shutdown(timeoutMs = 3_000): Promise<DriverShutdownResult | null> {
    this.intentionalShutdown = true;
    this.stopHeartbeat();
    if (this.restartTimer) {
      clearTimeout(this.restartTimer);
      this.restartTimer = null;
    }

    let shutdownResult: DriverShutdownResult | null = null;
    const activeChild = this.child;
    if (activeChild && activeChild.exitCode === null && !activeChild.killed) {
      try {
        shutdownResult = await this.call<DriverShutdownResult>(
          "driver.shutdown",
          { timeout_ms: timeoutMs },
          Math.max(1_000, timeoutMs),
        );
      } catch {
        // Fall through to stdin EOF + termination.
      }
      await this.terminateChildProcess(timeoutMs);
    }

    this.rejectAllPending(new DriverUnavailableError("Driver shut down"));
    this.capabilitiesCache = null;
    this.setStatus("stopped", "shutdown");
    return shutdownResult;
  }

  private async spawnAndHandshake(): Promise<DriverCapabilitiesResult> {
    this.setStatus("starting");

    const resolved =
      this.options.driverPath !== undefined
        ? { path: this.options.driverPath, profile: "override" as const }
        : resolveDriverBinary(this.options.resolveOptions);

    this.resolvedPath = resolved.path;
    this.resolvedProfile = resolved.profile;

    const childEnv: NodeJS.ProcessEnv = {
      ...process.env,
      BLACKVEIL_LOG_LEVEL: this.options.logLevel ?? process.env.BLACKVEIL_LOG_LEVEL ?? "info",
    };

    const child = this.spawnFn(resolved.path, [], {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env: childEnv,
    });

    this.child = child;
    this.stdoutBuffer = "";
    this.stderrBuffer = "";
    this.consecutivePingMisses = 0;

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");

    child.stdout.on("data", (chunk: string) => {
      this.handleStdoutChunk(chunk);
    });

    child.stderr.on("data", (chunk: string) => {
      this.handleStderrChunk(chunk);
    });

    child.on("error", (err) => {
      this.emit("error", err);
    });

    child.once("exit", (code, signal) => {
      if (this.child === child) {
        this.handleChildExit(code, signal);
      }
    });

    try {
      const caps = await this.sendRawRequest<DriverCapabilitiesResult>(
        child,
        "driver.capabilities",
        {},
        DEFAULT_RPC_TIMEOUT_MS,
      );

      if (caps.protocol_version !== DRIVER_PROTOCOL_VERSION) {
        throw new DriverProtocolMismatchError(
          `Expected driver protocol_version=${DRIVER_PROTOCOL_VERSION}, received ${caps.protocol_version}`,
        );
      }

      if (typeof caps.driver_version !== "string" || caps.driver_version.trim().length === 0) {
        throw new DriverProtocolMismatchError("Driver returned empty driver_version");
      }

      if (
        this.options.expectedDriverVersion !== undefined &&
        caps.driver_version !== this.options.expectedDriverVersion
      ) {
        throw new DriverProtocolMismatchError(
          `Expected driver_version=${this.options.expectedDriverVersion}, received ${caps.driver_version}`,
        );
      }

      this.capabilitiesCache = caps;
      this.setStatus("ready");
      this.startHeartbeat();
      return caps;
    } catch (err) {
      this.stopHeartbeat();
      await this.forceKillChild(child);
      if (this.child === child) {
        this.child = null;
      }
      if (err instanceof DriverProtocolMismatchError) {
        this.setStatus("safe_mode", err.message);
      } else if (!this.intentionalShutdown && this.status !== "safe_mode") {
        this.setStatus("stopped", err instanceof Error ? err.message : String(err));
      }
      throw err;
    }
  }

  private async call<T>(method: string, params: unknown, timeoutOverrideMs?: number): Promise<T> {
    if (this.status === "safe_mode") {
      throw new DriverUnavailableError("Driver is in Safe / Memory-Only Mode");
    }
    const activeChild = this.child;
    if (!activeChild || this.status !== "ready") {
      throw new DriverUnavailableError(`Driver is not ready (status=${this.status})`);
    }
    return this.sendRawRequest<T>(
      activeChild,
      method,
      params,
      getMethodTimeoutMs(method, timeoutOverrideMs),
    );
  }

  private sendRawRequest<T>(
    targetChild: ChildProcessWithoutNullStreams,
    method: string,
    params: unknown,
    timeoutMs: number,
  ): Promise<T> {
    if (targetChild.exitCode !== null || targetChild.killed || !targetChild.stdin.writable) {
      return Promise.reject(new DriverUnavailableError("Driver stdin pipe is closed"));
    }

    const rpcId = `rpc_${this.nextRpcSeq++}`;
    const frame = JSON.stringify({
      jsonrpc: "2.0",
      id: rpcId,
      method,
      params: params ?? {},
    });

    if (Buffer.byteLength(frame, "utf8") + 1 > DRIVER_MAX_FRAME_BYTES) {
      return Promise.reject(
        new Error(
          `Outbound RPC frame for '${method}' exceeds ${DRIVER_MAX_FRAME_BYTES} byte limit`,
        ),
      );
    }

    const startedAt = Date.now();
    this.options.onRpcLog?.({
      rpcId,
      method,
      phase: "request",
      params: sanitizeRpcParamsForLog(method, params),
    });

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        const removed = this.pending.get(rpcId);
        if (!removed) return;
        this.pending.delete(rpcId);
        const err = new DriverTimeoutError(method, timeoutMs);
        this.options.onRpcLog?.({
          rpcId,
          method,
          phase: "error",
          durationMs: Date.now() - startedAt,
          errorMessage: err.message,
        });
        reject(err);
      }, timeoutMs);
      timer.unref();

      this.pending.set(rpcId, {
        method,
        rpcId,
        startedAt,
        timer,
        resolve: resolve as (value: unknown) => void,
        reject,
      });

      try {
        targetChild.stdin.write(`${frame}\n`, "utf8", (writeErr) => {
          if (writeErr) {
            const entry = this.pending.get(rpcId);
            if (!entry) return;
            this.pending.delete(rpcId);
            clearTimeout(entry.timer);
            const unavailable = new DriverUnavailableError(
              `Failed to write RPC frame '${method}': ${writeErr.message}`,
            );
            reject(unavailable);
          }
        });
      } catch (err) {
        const entry = this.pending.get(rpcId);
        if (entry) {
          this.pending.delete(rpcId);
          clearTimeout(entry.timer);
        }
        reject(
          new DriverUnavailableError(
            `Failed to write RPC frame '${method}': ${err instanceof Error ? err.message : String(err)}`,
          ),
        );
      }
    });
  }

  private handleStdoutChunk(chunk: string): void {
    this.stdoutBuffer += chunk;
    let newlineIdx = this.stdoutBuffer.indexOf("\n");
    while (newlineIdx !== -1) {
      const line = this.stdoutBuffer.slice(0, newlineIdx).replace(/\r$/, "");
      this.stdoutBuffer = this.stdoutBuffer.slice(newlineIdx + 1);
      if (line.trim().length > 0) {
        this.handleStdoutLine(line);
      }
      newlineIdx = this.stdoutBuffer.indexOf("\n");
    }

    if (Buffer.byteLength(this.stdoutBuffer, "utf8") > DRIVER_MAX_FRAME_BYTES) {
      this.stdoutBuffer = "";
      this.emit(
        "error",
        new Error(`Driver stdout buffer exceeded ${DRIVER_MAX_FRAME_BYTES} byte limit`),
      );
    }
  }

  private handleStdoutLine(line: string): void {
    if (Buffer.byteLength(line, "utf8") > DRIVER_MAX_FRAME_BYTES) {
      this.emit(
        "error",
        new Error(`Driver stdout frame exceeded ${DRIVER_MAX_FRAME_BYTES} byte limit`),
      );
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch (err) {
      this.emit(
        "error",
        new Error(
          `Invalid JSON frame from driver stdout: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
      return;
    }

    if (parsed === null || typeof parsed !== "object") return;
    const obj = parsed as Record<string, unknown>;

    if ("id" in obj && obj.id !== undefined && obj.id !== null) {
      const frame = parsed as JsonRpcResponseFrame;
      const rpcId = String(frame.id);
      const pending = this.pending.get(rpcId);
      if (!pending) return;

      this.pending.delete(rpcId);
      clearTimeout(pending.timer);
      const durationMs = Date.now() - pending.startedAt;

      if (frame.error) {
        const errorCodeName =
          frame.error.data !== null &&
          typeof frame.error.data === "object" &&
          "error_code" in frame.error.data &&
          typeof (frame.error.data as { error_code?: unknown }).error_code === "string"
            ? (frame.error.data as { error_code: string }).error_code
            : DRIVER_DESKTOP_RPC_CODE_MAP[frame.error.code];
        const sanitizedMsg = this.redactor.redactText(frame.error.message).text;
        this.options.onRpcLog?.({
          rpcId,
          method: pending.method,
          phase: "error",
          durationMs,
          errorCode: frame.error.code,
          errorMessage: sanitizedMsg,
        });
        pending.reject(
          new DriverRpcError(frame.error.code, sanitizedMsg, frame.error.data, errorCodeName),
        );
      } else {
        this.options.onRpcLog?.({
          rpcId,
          method: pending.method,
          phase: "response",
          durationMs,
          result: sanitizeRpcResultForLog(pending.method, frame.result),
        });
        pending.resolve(frame.result);
      }
      return;
    }

    if ("method" in obj && typeof obj.method === "string") {
      const notif = parsed as JsonRpcNotificationFrame;
      this.dispatchNotification(notif.method, notif.params);
    }
  }

  private dispatchNotification(method: string, params: unknown): void {
    switch (method) {
      case "driver.kill_triggered":
        this.emit("kill_triggered", params as KillTriggeredNotification);
        break;
      case "driver.toast_action":
        this.emit("toast_action", params as ToastActionNotification);
        break;
      case "driver.proc_output":
        this.emit("proc_output", params as ProcOutputNotification);
        break;
      case "driver.job_exited":
        this.emit("job_exited", params as JobExitedNotification);
        break;
      case "driver.handoff_user_abort":
        this.emit("handoff_user_abort", params as HandoffUserAbortNotification);
        break;
      case "driver.input_arming": {
        const parsed = InputArmingNotificationSchema.safeParse(params);
        if (parsed.success) {
          this.emit("input_arming", parsed.data);
        }
        break;
      }
      default:
        break;
    }
  }

  private parseSchema<T>(method: string, schema: { parse(val: unknown): T }, raw: unknown): T {
    try {
      return schema.parse(raw);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(
        this.redactor.redactText(`Invalid driver response for '${method}': ${msg}`).text,
      );
    }
  }

  private handleStderrChunk(chunk: string): void {
    this.stderrBuffer += chunk;
    let newlineIdx = this.stderrBuffer.indexOf("\n");
    while (newlineIdx !== -1) {
      const line = this.stderrBuffer.slice(0, newlineIdx).replace(/\r$/, "");
      this.stderrBuffer = this.stderrBuffer.slice(newlineIdx + 1);
      if (line.trim().length > 0) {
        this.processStderrLine(line);
      }
      newlineIdx = this.stderrBuffer.indexOf("\n");
    }

    if (Buffer.byteLength(this.stderrBuffer, "utf8") > DRIVER_STDERR_MAX_LINE_BYTES * 2) {
      const line = this.stderrBuffer;
      this.stderrBuffer = "";
      this.processStderrLine(line);
    }
  }

  private processStderrLine(line: string): void {
    const clamped = clampUtf8Bytes(line, DRIVER_STDERR_MAX_LINE_BYTES);
    const redactedText = this.redactor.redactText(clamped.text);
    let parsed: Record<string, unknown> | null = null;
    let totalRedactions = redactedText.count;

    try {
      const maybeObj = JSON.parse(clamped.text) as unknown;
      if (maybeObj !== null && typeof maybeObj === "object" && !Array.isArray(maybeObj)) {
        const redactedObj = this.redactor.redactValue(maybeObj as Record<string, unknown>);
        parsed = redactedObj.value;
        totalRedactions = redactedObj.count;
      }
    } catch {
      parsed = null;
    }

    this.options.onDriverLog?.({
      raw: redactedText.text,
      parsed,
      truncated: clamped.truncated,
      redactionCount: totalRedactions,
    });
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    if (this.pingIntervalMs <= 0) return;

    this.pingTimer = setInterval(() => {
      if (this.status !== "ready" || this.pingInFlight) return;
      this.pingInFlight = true;
      void this.ping()
        .then(() => {
          this.consecutivePingMisses = 0;
        })
        .catch(() => {
          this.consecutivePingMisses += 1;
          if (this.consecutivePingMisses >= this.maxMissedPings && this.status === "ready") {
            void this.handleHeartbeatFailure();
          }
        })
        .finally(() => {
          this.pingInFlight = false;
        });
    }, this.pingIntervalMs);
    this.pingTimer.unref();
  }

  private stopHeartbeat(): void {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    this.pingInFlight = false;
  }

  private async handleHeartbeatFailure(): Promise<void> {
    this.stopHeartbeat();
    this.rejectAllPending(
      new DriverUnavailableError(
        `Driver heartbeat missed ${this.consecutivePingMisses} consecutive pings`,
      ),
    );
    const child = this.child;
    this.child = null;
    if (child) {
      await this.forceKillChild(child);
    }
    this.scheduleRestart("heartbeat_timeout");
  }

  private handleChildExit(code: number | null, signal: NodeJS.Signals | null): void {
    this.stopHeartbeat();
    this.child = null;
    this.capabilitiesCache = null;

    if (this.intentionalShutdown) {
      return;
    }

    // If still in initial handshake (`starting`), spawnAndHandshake's catch handles the rejection.
    if (this.status === "starting") {
      this.rejectAllPending(
        new DriverUnavailableError(
          `Driver exited during startup (code=${code ?? "null"}, signal=${signal ?? "null"})`,
        ),
      );
      return;
    }

    this.rejectAllPending(
      new DriverUnavailableError(
        `Driver exited unexpectedly (code=${code ?? "null"}, signal=${signal ?? "null"})`,
      ),
    );
    this.scheduleRestart(`unexpected_exit(code=${code ?? "null"},signal=${signal ?? "null"})`);
  }

  private scheduleRestart(reason: string): void {
    if (this.intentionalShutdown || !this.autoRestart) {
      this.setStatus("stopped", reason);
      return;
    }

    const now = Date.now();
    this.restartTimestamps = this.restartTimestamps.filter(
      (ts) => now - ts <= this.restartWindowMs,
    );

    if (this.restartTimestamps.length >= this.maxRestartsInWindow) {
      this.setStatus("safe_mode", reason);
      this.emit("safe_mode", {
        reason,
        restartsInWindow: this.restartTimestamps.length,
      });
      return;
    }

    this.restartTimestamps.push(now);
    const attempt = this.restartTimestamps.length;
    const backoffMs = this.baseBackoffMs * 2 ** (attempt - 1);
    this.setStatus("restarting", reason);

    this.restartTimer = setTimeout(() => {
      this.restartTimer = null;
      if (this.intentionalShutdown) return;
      void this.start().catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        if (err instanceof DriverProtocolMismatchError) {
          this.setStatus("safe_mode", msg);
          this.emit("safe_mode", {
            reason: msg,
            restartsInWindow: this.restartTimestamps.length,
          });
          return;
        }
        this.scheduleRestart(`restart_failed(${msg})`);
      });
    }, backoffMs);
    this.restartTimer.unref();
  }

  private rejectAllPending(err: Error): void {
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    this.pending.clear();
  }

  private async terminateChildProcess(timeoutMs: number): Promise<void> {
    const child = this.child;
    if (!child) return;

    this.child = null;

    if (child.exitCode !== null || child.killed) {
      return;
    }

    await new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(killTimer);
        resolve();
      };

      child.once("exit", done);

      try {
        if (child.stdin.writable) {
          child.stdin.end();
        }
      } catch {
        // ignore stdin close error
      }

      const killTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore kill error
        }
        done();
      }, timeoutMs);
      killTimer.unref();
    });
  }

  private async forceKillChild(child: ChildProcessWithoutNullStreams): Promise<void> {
    if (child.exitCode !== null) return;
    await new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve();
      };
      child.once("exit", done);
      try {
        child.stdin.end();
      } catch {
        // ignore
      }
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      const timer = setTimeout(done, 500);
      timer.unref();
    });
  }
}
