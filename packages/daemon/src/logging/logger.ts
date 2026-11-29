import fsSync from "node:fs";
import fs from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import type {
  ActionLogRepository,
  AppendActionLogInput,
  SecretRedactionFilter,
} from "@blackveil/core";
import pino, { type DestinationStream, type Logger as PinoLogger } from "pino";

const TEN_MB = 10 * 1024 * 1024;
const DRIVER_LINE_CAP_BYTES = 16 * 1024;

export type LogLevel = "trace" | "debug" | "info" | "warn" | "error";

export interface StructuredLogFields {
  component: string;
  request_id?: string;
  rpc_id?: string;
  trace_id?: string;
  span_id?: string;
  agent_id?: string;
  error_code?: string;
  [key: string]: unknown;
}

export interface RotatingJsonlSinkOptions {
  filePath: string;
  maxFileBytes?: number;
  maxFiles?: number;
  maxLineBytes?: number;
  redactor: SecretRedactionFilter;
}

/**
 * Synchronous size-rotating JSONL writer (`driver.jsonl` 10MBx2, `security.jsonl` 10MBx5)
 * with mandatory pre-write `SecretRedactionFilter` and optional line-byte cap.
 */
export class RotatingJsonlSink {
  private readonly filePath: string;
  private readonly maxFileBytes: number;
  private readonly maxFiles: number;
  private readonly maxLineBytes: number | null;
  private readonly redactor: SecretRedactionFilter;
  private currentBytes = 0;

  constructor(options: RotatingJsonlSinkOptions) {
    this.filePath = path.resolve(options.filePath);
    this.maxFileBytes = options.maxFileBytes ?? TEN_MB;
    this.maxFiles = Math.max(1, options.maxFiles ?? 2);
    this.maxLineBytes = options.maxLineBytes ?? null;
    this.redactor = options.redactor;

    fsSync.mkdirSync(path.dirname(this.filePath), { recursive: true });
    if (fsSync.existsSync(this.filePath)) {
      try {
        this.currentBytes = fsSync.statSync(this.filePath).size;
      } catch {
        this.currentBytes = 0;
      }
    }
  }

  writeRecord(record: Record<string, unknown>): void {
    const redactedObj = this.redactor.redactValue(record).value;
    let serialized = JSON.stringify(redactedObj);

    if (this.maxLineBytes !== null) {
      const budget = Math.max(256, this.maxLineBytes - 1);
      if (Buffer.byteLength(serialized, "utf8") > budget) {
        const msgVal =
          typeof redactedObj.msg === "string"
            ? redactedObj.msg
            : typeof redactedObj.raw === "string"
              ? redactedObj.raw
              : serialized;
        const maxMsgBytes = Math.max(64, budget - 256);
        const truncatedMsg = Buffer.from(msgVal, "utf8").subarray(0, maxMsgBytes).toString("utf8");
        const compact = this.redactor.redactValue({
          ts: redactedObj.ts,
          ts_ms: redactedObj.ts_ms,
          level: redactedObj.level,
          component: redactedObj.component,
          instance_id: redactedObj.instance_id,
          ...(redactedObj.request_id !== undefined ? { request_id: redactedObj.request_id } : {}),
          ...(redactedObj.rpc_id !== undefined ? { rpc_id: redactedObj.rpc_id } : {}),
          ...(redactedObj.error_code !== undefined ? { error_code: redactedObj.error_code } : {}),
          truncated: true,
          msg: truncatedMsg,
        }).value;
        serialized = JSON.stringify(compact);
      }
    }

    const line = `${serialized}\n`;
    const lineBytes = Buffer.byteLength(line, "utf8");

    if (this.currentBytes + lineBytes > this.maxFileBytes && this.currentBytes > 0) {
      this.rotate();
    }

    fsSync.appendFileSync(this.filePath, line, "utf8");
    this.currentBytes += lineBytes;
  }

  private rotate(): void {
    const ext = path.extname(this.filePath);
    const stem = ext ? this.filePath.slice(0, -ext.length) : this.filePath;
    const maxArchives = Math.max(0, this.maxFiles - 1);

    if (maxArchives === 0) {
      fsSync.truncateSync(this.filePath, 0);
      this.currentBytes = 0;
      return;
    }

    const oldest = `${stem}.${maxArchives}${ext}`;
    if (fsSync.existsSync(oldest)) {
      fsSync.rmSync(oldest, { force: true });
    }

    for (let i = maxArchives - 1; i >= 1; i--) {
      const src = `${stem}.${i}${ext}`;
      const dst = `${stem}.${i + 1}${ext}`;
      if (fsSync.existsSync(src)) {
        fsSync.renameSync(src, dst);
      }
    }

    if (fsSync.existsSync(this.filePath)) {
      fsSync.renameSync(this.filePath, `${stem}.1${ext}`);
    }
    this.currentBytes = 0;
  }
}

export interface SecurityAuditInput {
  eventType: string;
  actor: string;
  status: string;
  summary: string;
  component?: string;
  level?: LogLevel;
  riskTier?: 1 | 2 | 3 | null;
  requestId?: string;
  rpcId?: string;
  traceId?: string | null;
  spanId?: string | null;
  workspaceId?: string | null;
  errorCode?: string;
  meta?: Record<string, unknown> | null;
}

export interface DaemonLoggerOptions {
  logsDir: string;
  instanceId: string;
  redactor: SecretRedactionFilter;
  level?: LogLevel;
  actionLogRepo?: ActionLogRepository;
  maxFileBytes?: number;
}

/**
 * 3-stream redacted JSONL logger (`docs/DEBUGGING.md` §2–§3):
 * - `daemon.jsonl` (`10 MB x 3` via `pino` + `pino-roll`, sync redaction in `hooks.logMethod`)
 * - `driver.jsonl` (`10 MB x 2`, `16 KB` line cap + sync redaction)
 * - `security.jsonl` (`10 MB x 5`, redacted audit mirror + optional `action_logs` dual-sink)
 */
export class DaemonLogger {
  readonly logsDir: string;
  readonly instanceId: string;
  readonly pino: PinoLogger;
  readonly driverSink: RotatingJsonlSink;
  readonly securitySink: RotatingJsonlSink;

  private readonly redactor: SecretRedactionFilter;
  private readonly transportStream: DestinationStream & {
    end?: () => void;
    flushSync?: () => void;
    on?: (event: string, cb: () => void) => void;
  };
  private actionLogRepo: ActionLogRepository | null;
  private closed = false;

  private constructor(
    logsDir: string,
    instanceId: string,
    redactor: SecretRedactionFilter,
    pinoInstance: PinoLogger,
    transportStream: DestinationStream & {
      end?: () => void;
      flushSync?: () => void;
      on?: (event: string, cb: () => void) => void;
    },
    driverSink: RotatingJsonlSink,
    securitySink: RotatingJsonlSink,
    actionLogRepo: ActionLogRepository | null,
  ) {
    this.logsDir = logsDir;
    this.instanceId = instanceId;
    this.redactor = redactor;
    this.pino = pinoInstance;
    this.transportStream = transportStream;
    this.driverSink = driverSink;
    this.securitySink = securitySink;
    this.actionLogRepo = actionLogRepo;
  }

  static async create(options: DaemonLoggerOptions): Promise<DaemonLogger> {
    const logsDir = path.resolve(options.logsDir);
    await fs.mkdir(logsDir, { recursive: true });

    const level = options.level ?? resolveLogLevel(process.env.BLACKVEIL_LOG_LEVEL);
    const maxFileBytes = options.maxFileBytes ?? TEN_MB;
    const redactor = options.redactor;

    const require = createRequire(import.meta.url);
    const pinoRollPath = require.resolve("pino-roll");

    const transport = pino.transport({
      target: pinoRollPath,
      options: {
        file: path.join(logsDir, "daemon.jsonl"),
        size: maxFileBytes,
        limit: { count: 2 },
        mkdir: true,
      },
    }) as DestinationStream & {
      end?: () => void;
      flushSync?: () => void;
      on?: (event: string, cb: () => void) => void;
    };

    // Wait briefly for the worker thread transport to be ready so early logs flush cleanly.
    await new Promise<void>((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        resolve();
      };
      transport.on?.("ready", finish);
      const t = setTimeout(finish, 250);
      t.unref();
    });

    const pinoInstance = pino(
      {
        level,
        base: {
          instance_id: options.instanceId,
        },
        messageKey: "msg",
        timestamp: () => {
          const now = Date.now();
          return `,"ts":"${new Date(now).toISOString()}","ts_ms":${now}`;
        },
        formatters: {
          level: (label) => ({ level: label }),
        },
        hooks: {
          // Redact synchronously BEFORE Pino serializes and posts to the worker-thread transport.
          logMethod(inputArgs, method) {
            const redactedArgs = inputArgs.map((arg) => {
              if (typeof arg === "string") {
                return redactor.redactText(arg).text;
              }
              if (arg !== null && typeof arg === "object") {
                return redactor.redactValue(arg).value;
              }
              return arg;
            });
            method.apply(this, redactedArgs as Parameters<typeof method>);
          },
        },
      },
      transport,
    );

    const driverSink = new RotatingJsonlSink({
      filePath: path.join(logsDir, "driver.jsonl"),
      maxFileBytes,
      maxFiles: 2,
      maxLineBytes: DRIVER_LINE_CAP_BYTES,
      redactor,
    });

    const securitySink = new RotatingJsonlSink({
      filePath: path.join(logsDir, "security.jsonl"),
      maxFileBytes,
      maxFiles: 5,
      redactor,
    });

    return new DaemonLogger(
      logsDir,
      options.instanceId,
      redactor,
      pinoInstance,
      transport,
      driverSink,
      securitySink,
      options.actionLogRepo ?? null,
    );
  }

  attachActionLogRepository(repo: ActionLogRepository): void {
    this.actionLogRepo = repo;
  }

  log(level: LogLevel, fields: StructuredLogFields, msg: string): void {
    if (this.closed) return;
    const redactedFields = this.redactor.redactValue(fields).value;
    const redactedMsg = this.redactor.redactText(msg).text;
    this.pino[level](redactedFields, redactedMsg);
  }

  info(component: string, msg: string, extra: Record<string, unknown> = {}): void {
    this.log("info", { component, ...extra }, msg);
  }

  warn(component: string, msg: string, extra: Record<string, unknown> = {}): void {
    this.log("warn", { component, ...extra }, msg);
  }

  error(component: string, msg: string, extra: Record<string, unknown> = {}): void {
    this.log("error", { component, ...extra }, msg);
  }

  writeDriverLine(record: {
    level?: LogLevel;
    component: string;
    msg: string;
    request_id?: string;
    rpc_id?: string;
    error_code?: string;
    raw?: string;
    [key: string]: unknown;
  }): void {
    if (this.closed) return;
    const now = Date.now();
    this.driverSink.writeRecord({
      ts: new Date(now).toISOString(),
      ts_ms: now,
      level: record.level ?? "info",
      instance_id: this.instanceId,
      ...record,
    });
  }

  auditSecurity(input: SecurityAuditInput): void {
    if (this.closed) return;
    const now = Date.now();
    const record: Record<string, unknown> = {
      ts: new Date(now).toISOString(),
      ts_ms: now,
      level: input.level ?? "info",
      component: input.component ?? "security",
      instance_id: this.instanceId,
      event_type: input.eventType,
      actor: input.actor,
      status: input.status,
      msg: input.summary,
      ...(input.requestId !== undefined ? { request_id: input.requestId } : {}),
      ...(input.rpcId !== undefined ? { rpc_id: input.rpcId } : {}),
      ...(input.traceId !== undefined && input.traceId !== null ? { trace_id: input.traceId } : {}),
      ...(input.spanId !== undefined && input.spanId !== null ? { span_id: input.spanId } : {}),
      ...(input.errorCode !== undefined ? { error_code: input.errorCode } : {}),
      ...(input.meta !== undefined && input.meta !== null ? { meta: input.meta } : {}),
    };

    this.securitySink.writeRecord(record);

    if (this.actionLogRepo) {
      try {
        const logInput: AppendActionLogInput = {
          eventType: input.eventType,
          actor: input.actor,
          status: input.status,
          summary: input.summary,
          createdAt: now,
          ...(input.traceId !== undefined ? { traceId: input.traceId } : {}),
          ...(input.spanId !== undefined ? { spanId: input.spanId } : {}),
          ...(input.workspaceId !== undefined ? { workspaceId: input.workspaceId } : {}),
          ...(input.riskTier !== undefined ? { riskTier: input.riskTier } : {}),
          ...(input.meta !== undefined ? { meta: input.meta } : {}),
        };
        this.actionLogRepo.append(logInput);
      } catch {
        // Never allow DB audit failure to drop security.jsonl record.
      }
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    await new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(done, 1500);
      timer.unref();

      try {
        this.transportStream.on?.("close", done);
        this.transportStream.flushSync?.();
        this.transportStream.end?.();
        if (!this.transportStream.end) {
          done();
        }
      } catch {
        done();
      }
    });
  }
}

export function resolveLogLevel(raw?: string): LogLevel {
  const normalized = raw?.trim().toLowerCase();
  if (
    normalized === "trace" ||
    normalized === "debug" ||
    normalized === "info" ||
    normalized === "warn" ||
    normalized === "error"
  ) {
    return normalized;
  }
  return "info";
}
