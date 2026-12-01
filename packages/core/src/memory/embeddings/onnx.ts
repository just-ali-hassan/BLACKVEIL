import fsSync from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Worker } from "node:worker_threads";
import { PolicyGuardError } from "../../policy/errors.js";
import type { SecretRedactionFilter } from "../../redaction/filter.js";
import type { EmbeddingProvider, EmbeddingProviderHealth } from "./types.js";

const DEFAULT_IDLE_TERMINATE_MS = 5 * 60 * 1000;

export interface OnnxLocalRunner {
  embedBatch(texts: readonly string[], modelFilePath: string): Promise<Float32Array[]>;
  dispose?: () => Promise<void> | void;
}

export interface OnnxEmbeddingProviderOptions {
  readonly modelId: string;
  readonly modelPath?: string;
  readonly allowedModelsRoot?: string;
  readonly redactor: SecretRedactionFilter;
  readonly getLocalOnly?: () => boolean;
  readonly dimensions?: number;
  readonly idleTimeoutMs?: number;
  readonly runnerFactory?: (modelFilePath: string) => Promise<OnnxLocalRunner>;
  readonly onWarning?: (message: string, meta?: Record<string, unknown>) => void;
}

function defaultModelsRoot(): string {
  const home = process.env.BLACKVEIL_HOME?.trim() || path.join(os.homedir(), ".blackveil");
  return path.join(path.resolve(home), "models");
}

function isRemoteSpec(raw: string): boolean {
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw.trim());
}

function isUncOrDevicePath(raw: string): boolean {
  const trimmed = raw.trim();
  return (
    trimmed.startsWith("\\\\") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("\\\\?\\") ||
    trimmed.startsWith("\\\\.\\")
  );
}

function isWithinDirectory(candidatePath: string, rootPath: string): boolean {
  const cmpCandidate = process.platform === "win32" ? candidatePath.toLowerCase() : candidatePath;
  const cmpRoot = process.platform === "win32" ? rootPath.toLowerCase() : rootPath;
  const rel = path.relative(cmpRoot, cmpCandidate);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function resolveLocalModelFilePath(
  rawModelPath: string | undefined,
  rawAllowedRoot: string,
): {
  ok: boolean;
  filePath: string | null;
  reason: string | null;
} {
  if (!rawModelPath || rawModelPath.trim().length === 0) {
    return {
      ok: false,
      filePath: null,
      reason: "ONNX local model path not configured (zero silent downloads enforced)",
    };
  }

  const trimmed = rawModelPath.trim();
  if (trimmed.includes("\0") || rawAllowedRoot.includes("\0")) {
    return {
      ok: false,
      filePath: null,
      reason: "Null byte rejected in ONNX model path",
    };
  }
  if (isRemoteSpec(trimmed)) {
    return {
      ok: false,
      filePath: null,
      reason: "Remote ONNX model URLs are forbidden (zero silent downloads enforced)",
    };
  }
  if (isUncOrDevicePath(trimmed) || isUncOrDevicePath(rawAllowedRoot)) {
    return {
      ok: false,
      filePath: null,
      reason: "UNC and Win32 device paths are forbidden for ONNX models",
    };
  }

  const resolvedRoot = path.resolve(rawAllowedRoot);
  if (isUncOrDevicePath(resolvedRoot)) {
    return {
      ok: false,
      filePath: null,
      reason: "Allowed ONNX models root cannot be a UNC or device path",
    };
  }

  // Resolve relative model paths inside allowedModelsRoot; absolute paths must still stay inside allowedModelsRoot.
  const resolvedCandidate = path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(resolvedRoot, trimmed);

  if (isUncOrDevicePath(resolvedCandidate)) {
    return {
      ok: false,
      filePath: null,
      reason: "Resolved ONNX model path cannot be a UNC or device path",
    };
  }

  if (!isWithinDirectory(resolvedCandidate, resolvedRoot)) {
    return {
      ok: false,
      filePath: null,
      reason: `ONNX model path '${resolvedCandidate}' escapes allowed models directory '${resolvedRoot}'`,
    };
  }

  try {
    const rootStat = fsSync.lstatSync(resolvedRoot);
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      return {
        ok: false,
        filePath: null,
        reason: `Allowed ONNX models root must be a non-symlink directory: ${resolvedRoot}`,
      };
    }

    const rel = path.relative(resolvedRoot, resolvedCandidate);
    const segments = rel.split(/[\\/]+/).filter((s) => s.length > 0);
    if (segments.length === 0) {
      return {
        ok: false,
        filePath: null,
        reason: `Invalid ONNX model path inside models root: ${resolvedCandidate}`,
      };
    }

    let current = resolvedRoot;
    let lastStat: fsSync.Stats = rootStat;
    for (const seg of segments) {
      if (seg === "." || seg === "..") {
        return {
          ok: false,
          filePath: null,
          reason: `Path traversal segment rejected in ONNX model path: ${trimmed}`,
        };
      }
      current = path.join(current, seg);
      lastStat = fsSync.lstatSync(current);
      if (lastStat.isSymbolicLink()) {
        return {
          ok: false,
          filePath: null,
          reason: `Symlink or NTFS junction rejected in ONNX model path: ${current}`,
        };
      }
    }

    let finalFile = current;
    if (lastStat.isDirectory()) {
      finalFile = path.join(current, "model.onnx");
      const modelStat = fsSync.lstatSync(finalFile);
      if (modelStat.isSymbolicLink() || !modelStat.isFile()) {
        return {
          ok: false,
          filePath: null,
          reason: `ONNX model entry must be a regular non-symlink file: ${finalFile}`,
        };
      }
    } else if (!lastStat.isFile()) {
      return {
        ok: false,
        filePath: null,
        reason: `ONNX model target is not a regular file: ${finalFile}`,
      };
    }

    const realRoot = fsSync.realpathSync.native(resolvedRoot);
    const realFile = fsSync.realpathSync.native(finalFile);
    if (!isWithinDirectory(realFile, realRoot)) {
      return {
        ok: false,
        filePath: null,
        reason: `Canonical ONNX model path '${realFile}' escapes models root '${realRoot}'`,
      };
    }

    return { ok: true, filePath: realFile, reason: null };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT") {
      return {
        ok: false,
        filePath: null,
        reason: `Local ONNX model path not found on disk: ${resolvedCandidate}`,
      };
    }
    return {
      ok: false,
      filePath: null,
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Offline local ONNX embedding fallback provider (`docs/ARCHITECTURE.md` §8.2).
 *
 * Security & Memory Invariants:
 * - **Zero Silent Downloads:** Never downloads models from Hugging Face or any URL.
 *   When `local_only` is enabled or local ONNX model files/runtime are absent, fails
 *   closed to `"unavailable"` so `brain.db` degrades cleanly to FTS5-only mode.
 * - **Pre-Embedding Redaction:** Runs `SecretRedactionFilter` synchronously before
 *   entering any model or worker thread.
 * - **Idle Worker Reclaim:** Lazy worker/runner terminates after `idleTimeoutMs` (5 min default).
 */
export class OnnxEmbeddingProvider implements EmbeddingProvider {
  readonly providerName = "onnx" as const;
  readonly modelId: string;

  private readonly modelPath: string | undefined;
  private readonly allowedModelsRoot: string;
  private readonly redactor: SecretRedactionFilter;
  private readonly getLocalOnly: () => boolean;
  private readonly idleTimeoutMs: number;
  private readonly runnerFactory: OnnxEmbeddingProviderOptions["runnerFactory"];
  private readonly onWarning: OnnxEmbeddingProviderOptions["onWarning"];
  private resolvedDimensions: number | null;
  private activeRunner: OnnxLocalRunner | null = null;
  private activeWorker: Worker | null = null;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  private disposed = false;

  constructor(options: OnnxEmbeddingProviderOptions) {
    this.modelId = options.modelId;
    this.modelPath = options.modelPath;
    this.allowedModelsRoot = options.allowedModelsRoot ?? defaultModelsRoot();
    this.redactor = options.redactor;
    this.getLocalOnly = options.getLocalOnly ?? (() => false);
    this.resolvedDimensions = options.dimensions ?? null;
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TERMINATE_MS;
    this.runnerFactory = options.runnerFactory;
    this.onWarning = options.onWarning;
  }

  get dimensions(): number | null {
    return this.resolvedDimensions;
  }

  private resetIdleTimer(): void {
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    if (this.disposed || this.idleTimeoutMs <= 0) return;
    this.idleTimer = setTimeout(() => {
      this.idleTimer = null;
      void this.disposeWorkerOnly().catch(() => {});
    }, this.idleTimeoutMs);
    this.idleTimer.unref();
  }

  private async disposeWorkerOnly(): Promise<void> {
    if (this.activeRunner?.dispose) {
      await Promise.resolve(this.activeRunner.dispose()).catch(() => {});
    }
    this.activeRunner = null;
    if (this.activeWorker) {
      await this.activeWorker.terminate().catch(() => {});
      this.activeWorker = null;
    }
  }

  private async getOrCreateRunner(): Promise<{ runner: OnnxLocalRunner; modelFilePath: string }> {
    if (this.disposed) {
      throw new Error("OnnxEmbeddingProvider is disposed");
    }

    const fileCheck = resolveLocalModelFilePath(this.modelPath, this.allowedModelsRoot);
    if (!fileCheck.ok || !fileCheck.filePath) {
      const safeReason = this.redactor.redactText(
        fileCheck.reason ?? "Local ONNX model unavailable",
      ).text;
      this.onWarning?.("ONNX local model validation failed closed", { reason: safeReason });
      throw new PolicyGuardError(
        this.getLocalOnly() ? "LOCAL_ONLY_BLOCKED" : "FEATURE_DISABLED",
        safeReason,
        { stage: 8 },
      );
    }

    if (this.activeRunner) {
      this.resetIdleTimer();
      return { runner: this.activeRunner, modelFilePath: fileCheck.filePath };
    }

    if (this.runnerFactory) {
      const runner = await this.runnerFactory(fileCheck.filePath);
      this.activeRunner = runner;
      this.resetIdleTimer();
      return { runner, modelFilePath: fileCheck.filePath };
    }

    // Check optional onnxruntime-node presence via dynamic import without ever downloading anything.
    const runtimeModName = "onnxruntime-node";
    try {
      await import(runtimeModName);
    } catch {
      throw new Error(
        "Optional 'onnxruntime-node' runtime is not installed; falling back to fts_only mode",
      );
    }

    throw new Error(
      `Local ONNX tokenizer pipeline not configured for '${fileCheck.filePath}'; falling back to fts_only mode`,
    );
  }

  async embedBatch(texts: string[], signal?: AbortSignal): Promise<Float32Array[]> {
    // Synchronously redact ALL inputs BEFORE touching any model or worker.
    const redactedTexts = texts.map((text) => this.redactor.redactText(text).text);
    if (redactedTexts.length === 0) {
      return [];
    }
    if (signal?.aborted) {
      throw signal.reason ?? new Error("ONNX embedding aborted");
    }

    const { runner, modelFilePath } = await this.getOrCreateRunner();
    const vectors = await runner.embedBatch(redactedTexts, modelFilePath);
    if (vectors.length !== redactedTexts.length) {
      throw new Error(
        `ONNX embedBatch count mismatch: expected ${redactedTexts.length}, got ${vectors.length}`,
      );
    }
    for (const vec of vectors) {
      if (this.resolvedDimensions === null) {
        this.resolvedDimensions = vec.length;
      } else if (vec.length !== this.resolvedDimensions) {
        throw new Error(
          `ONNX embedding dimension mismatch: expected ${this.resolvedDimensions}, got ${vec.length}`,
        );
      }
    }
    this.resetIdleTimer();
    return vectors;
  }

  async healthCheck(_signal?: AbortSignal): Promise<EmbeddingProviderHealth> {
    const t0 = performance.now();
    const fileCheck = resolveLocalModelFilePath(this.modelPath, this.allowedModelsRoot);
    if (!fileCheck.ok || !fileCheck.filePath) {
      const safeReason = fileCheck.reason ? this.redactor.redactText(fileCheck.reason).text : null;
      if (safeReason) {
        this.onWarning?.("ONNX local model unavailable", { reason: safeReason });
      }
      return {
        status: "unavailable",
        provider: "onnx",
        modelId: this.modelId,
        dimensions: this.resolvedDimensions,
        reason: safeReason,
        latencyMs: Math.max(0, Math.round(performance.now() - t0)),
      };
    }

    if (this.runnerFactory) {
      return {
        status: "ready",
        provider: "onnx",
        modelId: this.modelId,
        dimensions: this.resolvedDimensions,
        reason: null,
        latencyMs: Math.max(0, Math.round(performance.now() - t0)),
      };
    }

    const runtimeModName = "onnxruntime-node";
    try {
      await import(runtimeModName);
    } catch {
      return {
        status: "unavailable",
        provider: "onnx",
        modelId: this.modelId,
        dimensions: this.resolvedDimensions,
        reason: "Optional 'onnxruntime-node' package not installed",
        latencyMs: Math.max(0, Math.round(performance.now() - t0)),
      };
    }

    return {
      status: "unavailable",
      provider: "onnx",
      modelId: this.modelId,
      dimensions: this.resolvedDimensions,
      reason: "ONNX tokenizer/model pipeline unavailable",
      latencyMs: Math.max(0, Math.round(performance.now() - t0)),
    };
  }

  async dispose(): Promise<void> {
    this.disposed = true;
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    await this.disposeWorkerOnly();
  }
}
