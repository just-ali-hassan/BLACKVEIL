import {
  type CallContext,
  CallContextSchema,
  type ConfigYaml,
  deriveShortId,
  type ErrorCode,
  type FileLockMode,
  type Reversibility,
  type RiskTier,
  type TrustPreset,
} from "@blackveil/shared";
import { computeApprovalActionHash } from "../approvals/action-hash.js";
import type { FileLockManager, FileLockRecord } from "../locks/file-lock-manager.js";
import type { ActionLogRepository } from "../memory/repositories/action-log-repository.js";
import {
  computeWorkspaceHash10,
  type WorkspaceRecord,
} from "../memory/repositories/workspace-repository.js";
import type { SecretRedactionFilter } from "../redaction/filter.js";
import {
  checkDomainBlacklist,
  checkPathBlacklist,
  checkWindowBlacklist,
  type EffectivePolicy,
  type PathBlacklistContext,
  type PathOperation,
} from "./blacklists.js";
import {
  type CanonicalPathResult,
  type CanonicalUrlResult,
  type CanonicalWindowMeta,
  canonicalizeTargetPath,
  canonicalizeTargetUrl,
  canonicalizeWindowMeta,
  isPathWithinRoot,
  type WindowMetadataInput,
} from "./canonicalizer.js";
import { PolicyGuardError } from "./errors.js";
import { classifyShellCommand, type ShellClassificationResult } from "./shell-classifier.js";
import {
  assertApproveForTraceAllowed,
  evaluateTaintAndTraceGrantPolicy,
  isContextTainted,
  tagUntrustedIngress,
} from "./taint.js";

/**
 * Minimal structural schema contract satisfied by Zod v4 schemas from `@blackveil/shared`
 * without requiring a direct `zod` dependency inside `@blackveil/core`.
 */
export interface InputValidationSchema<TInput> {
  safeParse(
    data: unknown,
  ):
    | { success: true; data: TInput }
    | { success: false; error: { message: string; issues: unknown[] } };
}

export type DaemonRuntimeMode = "active" | "safe_mode" | "panic_halt";

export interface PolicyDaemonState {
  readonly mode: DaemonRuntimeMode;
  readonly localOnly: boolean;
  readonly daemonPort?: number;
  readonly blackveilHome?: string;
  readonly homeDir?: string;
  readonly features?: ConfigYaml["features"];
}

export interface TargetPathSpec {
  readonly raw: string;
  readonly lockMode?: FileLockMode;
  readonly acquireLock?: boolean;
}

export interface ExtractedTargets {
  readonly paths?: readonly TargetPathSpec[];
  readonly urls?: readonly string[];
  readonly windows?: readonly (WindowMetadataInput | { hwnd: string })[];
  readonly shellCommand?: string;
}

export interface RiskClassificationInput<TInput> {
  readonly input: TInput;
  readonly trustPreset: TrustPreset;
  readonly workspaceRoot?: string;
  readonly canonicalPaths: readonly CanonicalPathResult[];
  readonly canonicalUrls: readonly CanonicalUrlResult[];
  readonly canonicalWindows: readonly CanonicalWindowMeta[];
  readonly shell: ShellClassificationResult | null;
  readonly isOutsideWorkspace: boolean;
  readonly isLiveBrowserSession?: boolean;
}

export interface RiskClassificationDecision {
  readonly baseTier: RiskTier;
  readonly riskTrigger?: string;
  readonly reversibility?: Reversibility;
  readonly reason: string;
  readonly directArgv?: { command: string; args: readonly string[] } | null;
}

export interface PolicyToolDescriptor<TInput, TOutput> {
  readonly toolName: string;
  readonly category:
    | "memory"
    | "delegation"
    | "fs"
    | "shell"
    | "browser"
    | "desktop"
    | "workspace"
    | "external_mcp";
  readonly operation: PathOperation;
  readonly isMutation: boolean;
  readonly reversibility: Reversibility;
  readonly requiresDriver?: boolean;
  readonly requiresCloud?: boolean;
  readonly requiredFeatureFlag?: keyof ConfigYaml["features"];
  readonly defaultLockMode?: FileLockMode;
  readonly lockTtlMs?: number;
  readonly inputSchema: InputValidationSchema<TInput>;
  readonly assertRuntimePermits?: (input: TInput, state: PolicyDaemonState, stage: number) => void;
  readonly extractTargets?: (
    input: TInput,
    ctx?: {
      readonly context: CallContext;
      readonly resolveActiveBrowserUrl?: (traceId: string, pageId?: string) => string | null;
    },
  ) => ExtractedTargets;
  readonly validateResolvedTargets?: (ctx: {
    input: TInput;
    canonicalPaths: readonly CanonicalPathResult[];
    canonicalUrls: readonly CanonicalUrlResult[];
    canonicalWindows: readonly CanonicalWindowMeta[];
    trustPreset: TrustPreset;
    stage: number;
  }) => void;
  readonly classifyRisk: (ctx: RiskClassificationInput<TInput>) => RiskClassificationDecision;
  readonly taintOutputOnSuccess?: (params: {
    input: TInput;
    output: TOutput;
    isOutsideWorkspace: boolean;
    shell: ShellClassificationResult | null;
  }) => { untrustedSource: string; contentToWrap?: string; preWrappedText?: string } | null;
}

export interface Tier3GateRequest {
  readonly toolName: string;
  readonly args: unknown;
  readonly actionHash: string;
  readonly context: CallContext;
  readonly riskTrigger: string;
  readonly reversibility: Reversibility;
  readonly allowApproveForTrace: boolean;
  readonly untrustedSource: string | null;
  readonly reason: string;
  readonly canonicalPaths: readonly string[];
  readonly canonicalUrls: readonly string[];
  readonly shellCommand: string | null;
}

export type Tier3GateDecision =
  | { readonly decision: "approved_once"; readonly approvedActionHash?: string }
  | { readonly decision: "approved_for_trace"; readonly approvedActionHash?: string }
  | { readonly decision: "denied"; readonly note?: string }
  | { readonly decision: "timeout" }
  | { readonly decision: "revoked" };

export type Tier3GateHook = (req: Tier3GateRequest) => Promise<Tier3GateDecision>;

export type TraceGrantLookup = (params: {
  readonly context: CallContext;
  readonly toolName: string;
  readonly canonicalPaths: readonly CanonicalPathResult[];
  readonly canonicalUrls: readonly CanonicalUrlResult[];
  readonly shellCommand: string | null;
  readonly actionHash: string;
}) => boolean;

export interface PreMutationSnapshotContext {
  readonly toolName: string;
  readonly context: CallContext;
  readonly riskTier: RiskTier;
  readonly workspaceRoot?: string;
  readonly canonicalPaths: readonly CanonicalPathResult[];
  readonly acquiredLocks: readonly FileLockRecord[];
}

export type SnapshotHook = (ctx: PreMutationSnapshotContext) => Promise<string | null>;

export type DriverWindowMetaResolver = (hwnd: string) => Promise<WindowMetadataInput>;

export interface SpanFinalizeReceipt {
  readonly toolName: string;
  readonly context: CallContext;
  readonly riskTier: RiskTier;
  readonly status: "completed" | "denied" | "blocked" | "timeout" | "failed";
  readonly guardCode: ErrorCode | null;
  readonly untrustedSource: string | null;
  readonly durationMs: number;
  readonly lockWaitMs: number;
  readonly snapshotId: string | null;
}

export interface PolicyPipelineDeps {
  readonly fileLockManager: FileLockManager;
  readonly redactor: SecretRedactionFilter;
  readonly actionLogRepo?: ActionLogRepository;
  readonly getDaemonState: () => PolicyDaemonState;
  readonly getEffectivePolicy: () => EffectivePolicy;
  readonly getWorkspace?: (workspaceId: string) => WorkspaceRecord | null;
  readonly tier3GateHook?: Tier3GateHook;
  readonly hasTraceGrant?: TraceGrantLookup;
  readonly snapshotHook?: SnapshotHook;
  readonly driverWindowMetaResolver?: DriverWindowMetaResolver;
  readonly isLiveBrowserSession?: (traceId: string) => boolean;
  readonly resolveActiveBrowserUrl?: (traceId: string, pageId?: string) => string | null;
  readonly onSpanFinalize?: (receipt: SpanFinalizeReceipt) => void;
  readonly onAuditError?: (
    err: unknown,
    context: {
      stage: "primary" | "fallback";
      traceId: string | null;
      spanId: string | null;
      toolName: string;
    },
  ) => void;
  readonly now?: () => number;
}

export interface ExecutorContext<TInput> {
  readonly input: TInput;
  readonly context: CallContext;
  readonly trustPreset: TrustPreset;
  readonly workspaceRoot?: string;
  readonly canonicalPaths: readonly CanonicalPathResult[];
  readonly canonicalUrls: readonly CanonicalUrlResult[];
  readonly canonicalWindows: readonly CanonicalWindowMeta[];
  readonly shell: ShellClassificationResult | null;
  readonly riskTier: RiskTier;
  readonly directArgv: { command: string; args: readonly string[] } | null;
  readonly acquiredLocks: readonly FileLockRecord[];
  readonly snapshotId: string | null;
  readonly signal: AbortSignal;
}

export interface PipelineExecutionResult<TOutput> {
  readonly output: TOutput;
  readonly riskTier: RiskTier;
  readonly untrustedSource: string | null;
  readonly wrappedUntrustedText: string | null;
  readonly snapshotId: string | null;
  readonly durationMs: number;
}

interface CanonicalizedStage3Result {
  readonly workspaceRoot?: string;
  readonly canonicalWorkspaceRoot?: CanonicalPathResult;
  readonly workspaceHash10?: string;
  readonly canonicalPaths: CanonicalPathResult[];
  readonly lockTargets: Array<{ canonicalPath: CanonicalPathResult; lockMode: FileLockMode }>;
  readonly canonicalUrls: CanonicalUrlResult[];
  readonly canonicalWindows: CanonicalWindowMeta[];
  readonly shell: ShellClassificationResult | null;
}

/**
 * Deterministic 10-Stage Fail-Closed Policy & Execution Pipeline (`docs/ARCHITECTURE.md` §6):
 * 1. Daemon state, Local-Only & CallContext pre-check (cycle, depth, fan-out, budget)
 * 2. Zod v4 input schema validation
 * 3. Target canonicalization (symlinks, NTFS junctions, URLs, Windows, shell AST)
 * 4. Hard/custom blacklist & workspace scope check
 * 5. 3-tier policy classifier + taint escalation
 * 6. Tier-3 approval gate (zero locks held) + immediate post-approval TOCTOU re-check
 * 7. File lease lock acquisition + pre-mutation snapshot hook (under lock)
 * 8. Executor dispatch
 * 9. Secret redaction filter & untrusted-data provenance tagging
 * 10. Guaranteed `finally` audit log commit & unconditional lease lock release
 */
export class PolicyPipeline {
  private readonly deps: PolicyPipelineDeps;

  constructor(deps: PolicyPipelineDeps) {
    this.deps = deps;
  }

  async execute<TInput, TOutput>(
    descriptor: PolicyToolDescriptor<TInput, TOutput>,
    rawInput: unknown,
    rawContext: CallContext,
    executor: (execCtx: ExecutorContext<TInput>) => Promise<TOutput>,
    options: { signal?: AbortSignal } = {},
  ): Promise<PipelineExecutionResult<TOutput>> {
    const startPerf = performance.now();
    const nowFn = this.deps.now ?? (() => Date.now());
    const acquiredLocks: FileLockRecord[] = [];
    const controller = new AbortController();

    if (options.signal) {
      if (options.signal.aborted) {
        controller.abort(options.signal.reason);
      } else {
        options.signal.addEventListener("abort", () => controller.abort(options.signal?.reason), {
          once: true,
        });
      }
    }

    let finalTier: RiskTier = 3;
    let finalStatus: SpanFinalizeReceipt["status"] = "failed";
    let guardCode: ErrorCode | null = null;
    let finalUntrustedSource: string | null = rawContext?.untrusted_source ?? null;
    let snapshotId: string | null = null;
    let lockWaitMs = 0;
    let parsedContext: CallContext = rawContext;

    try {
      // Stage 1: Daemon State, Auth & CallContext Pre-Check
      parsedContext = this.runStage1PreCheck(descriptor, rawContext);

      // Stage 2: Zod v4 Schema Validation
      const validatedInput = this.runStage2Validation(descriptor, rawInput);

      // Resolve workspace & preset
      let { workspace, effectivePreset } = this.resolveWorkspaceAndPreset(parsedContext);
      const effectivePolicy = this.deps.getEffectivePolicy();
      const daemonState = this.deps.getDaemonState();
      descriptor.assertRuntimePermits?.(validatedInput, daemonState, 2);

      const extractTargetsCtx = {
        context: parsedContext,
        ...(this.deps.resolveActiveBrowserUrl !== undefined
          ? { resolveActiveBrowserUrl: this.deps.resolveActiveBrowserUrl }
          : {}),
      };
      const rawTargets = descriptor.extractTargets
        ? descriptor.extractTargets(validatedInput, extractTargetsCtx)
        : {};

      // Stage 3: Target Canonicalization
      let stage3 = await this.runStage3Canonicalization(
        descriptor,
        rawTargets,
        workspace,
        effectivePreset,
        parsedContext.effective_workspace_root,
      );

      // Stage 4: Hard/Custom Blacklist & Workspace Scope Check
      let { isOutsideWorkspace } = this.runStage4BlacklistAndScope(
        descriptor,
        stage3,
        parsedContext,
        effectivePolicy,
        daemonState,
      );
      descriptor.validateResolvedTargets?.({
        input: validatedInput,
        canonicalPaths: stage3.canonicalPaths,
        canonicalUrls: stage3.canonicalUrls,
        canonicalWindows: stage3.canonicalWindows,
        trustPreset: effectivePreset,
        stage: 4,
      });

      // Stage 5: 3-Tier Policy Classifier + Taint Escalation
      let stage5 = this.runStage5Classification(
        descriptor,
        validatedInput,
        effectivePreset,
        stage3,
        isOutsideWorkspace,
        parsedContext,
      );
      let rawDecision = stage5.rawDecision;
      let riskTrigger = stage5.riskTrigger;
      const preReversibility = stage5.reversibility;
      let taintEval = stage5.taintEval;
      finalTier = stage5.finalTier;

      // Stage 6: Tier-3 Approval Gate (Zero Locks Held) + Fast TOCTOU Re-Check
      if (finalTier === 3) {
        const preCanonicalPathStrings = stage3.canonicalPaths.map((p) => p.canonicalPath);
        const preCanonicalUrlStrings = stage3.canonicalUrls.map((u) => u.href);
        const preShellCommand = stage3.shell?.ast.rawCommand ?? null;
        const preActionHash = computeApprovalActionHash({
          toolName: descriptor.toolName,
          args: validatedInput,
          canonicalPaths: preCanonicalPathStrings,
          canonicalUrls: preCanonicalUrlStrings,
          workspaceId: parsedContext.workspace_id,
          canonicalWindows: stage3.canonicalWindows,
          trustPreset: effectivePreset,
        });

        const coveredByTraceGrant =
          taintEval.allowApproveForTrace &&
          (this.hasMatchingTraceGrant(
            parsedContext,
            descriptor.toolName,
            stage3.canonicalPaths,
            stage3.canonicalUrls,
          ) ||
            (this.deps.hasTraceGrant?.({
              context: parsedContext,
              toolName: descriptor.toolName,
              canonicalPaths: stage3.canonicalPaths,
              canonicalUrls: stage3.canonicalUrls,
              shellCommand: preShellCommand,
              actionHash: preActionHash,
            }) ??
              false));

        if (!coveredByTraceGrant) {
          if (!this.deps.tier3GateHook) {
            throw new PolicyGuardError(
              "POLICY_DENIED",
              `Tier 3 approval required for '${descriptor.toolName}' (${riskTrigger ?? rawDecision.reason})`,
              {
                stage: 6,
                details: {
                  tool_name: descriptor.toolName,
                  risk_trigger: riskTrigger ?? "TIER3_POLICY",
                  allow_approve_for_trace: taintEval.allowApproveForTrace,
                },
              },
            );
          }

          const gateDecision = await this.deps.tier3GateHook({
            toolName: descriptor.toolName,
            args: validatedInput,
            actionHash: preActionHash,
            context: parsedContext,
            riskTrigger: riskTrigger ?? "TIER3_POLICY",
            reversibility: preReversibility,
            allowApproveForTrace: taintEval.allowApproveForTrace,
            untrustedSource: taintEval.untrustedSource,
            reason: rawDecision.reason,
            canonicalPaths: preCanonicalPathStrings,
            canonicalUrls: stage3.canonicalUrls.map((u) => u.href),
            shellCommand: preShellCommand,
          });

          if (gateDecision.decision === "revoked") {
            throw new PolicyGuardError(
              "PANIC_HALT_ACTIVE",
              `Tier 3 approval revoked by panic halt for '${descriptor.toolName}'`,
              { stage: 6 },
            );
          }
          if (gateDecision.decision === "denied") {
            finalStatus = "denied";
            throw new PolicyGuardError(
              "POLICY_DENIED",
              gateDecision.note
                ? `Tier 3 request denied by human: ${gateDecision.note}`
                : `Tier 3 request denied by human for '${descriptor.toolName}'`,
              { stage: 6 },
            );
          }
          if (gateDecision.decision === "timeout") {
            finalStatus = "timeout";
            throw new PolicyGuardError(
              "APPROVAL_TIMEOUT",
              `Tier 3 approval timed out for '${descriptor.toolName}'`,
              { stage: 6 },
            );
          }
          if (gateDecision.decision === "approved_for_trace") {
            assertApproveForTraceAllowed({
              context: parsedContext,
              reversibility: preReversibility,
              ...(riskTrigger !== undefined ? { riskTrigger } : {}),
            });
          }

          // Fast Post-Approval TOCTOU Re-Check (Stages 1 state + Workspace + Stages 3-5 + action_hash drift)
          const preWindows = stage3.canonicalWindows;
          const postState = this.deps.getDaemonState();
          this.assertDaemonRuntimePermits(descriptor, postState, 6);
          descriptor.assertRuntimePermits?.(validatedInput, postState, 6);
          const postWorkspaceResolved = this.resolveWorkspaceAndPreset(parsedContext);
          workspace = postWorkspaceResolved.workspace;
          effectivePreset = postWorkspaceResolved.effectivePreset;
          const postPolicy = this.deps.getEffectivePolicy();
          const postExtractCtx = {
            context: parsedContext,
            ...(this.deps.resolveActiveBrowserUrl !== undefined
              ? { resolveActiveBrowserUrl: this.deps.resolveActiveBrowserUrl }
              : {}),
          };
          const postRawTargets = descriptor.extractTargets
            ? descriptor.extractTargets(validatedInput, postExtractCtx)
            : {};
          stage3 = await this.runStage3Canonicalization(
            descriptor,
            postRawTargets,
            workspace,
            effectivePreset,
            parsedContext.effective_workspace_root,
          );
          const postScope = this.runStage4BlacklistAndScope(
            descriptor,
            stage3,
            parsedContext,
            postPolicy,
            postState,
          );
          descriptor.validateResolvedTargets?.({
            input: validatedInput,
            canonicalPaths: stage3.canonicalPaths,
            canonicalUrls: stage3.canonicalUrls,
            canonicalWindows: stage3.canonicalWindows,
            trustPreset: effectivePreset,
            stage: 6,
          });
          isOutsideWorkspace = postScope.isOutsideWorkspace;

          stage5 = this.runStage5Classification(
            descriptor,
            validatedInput,
            effectivePreset,
            stage3,
            isOutsideWorkspace,
            parsedContext,
          );
          rawDecision = stage5.rawDecision;
          riskTrigger = stage5.riskTrigger;
          taintEval = stage5.taintEval;
          finalTier = stage5.finalTier;

          if (stage5.reversibility !== preReversibility) {
            throw new PolicyGuardError(
              "POLICY_DENIED",
              `Post-approval TOCTOU drift detected for '${descriptor.toolName}': reversibility changed`,
              { stage: 6 },
            );
          }
          if (gateDecision.decision === "approved_for_trace") {
            assertApproveForTraceAllowed({
              context: parsedContext,
              reversibility: stage5.reversibility,
              ...(riskTrigger !== undefined ? { riskTrigger } : {}),
            });
          }

          const postCanonicalPathStrings = stage3.canonicalPaths.map((p) => p.canonicalPath);
          const postCanonicalUrlStrings = stage3.canonicalUrls.map((u) => u.href);
          const postActionHash = computeApprovalActionHash({
            toolName: descriptor.toolName,
            args: validatedInput,
            canonicalPaths: postCanonicalPathStrings,
            canonicalUrls: postCanonicalUrlStrings,
            workspaceId: parsedContext.workspace_id,
            canonicalWindows: stage3.canonicalWindows,
            trustPreset: effectivePreset,
          });
          if (
            postActionHash !== preActionHash ||
            (gateDecision.approvedActionHash !== undefined &&
              gateDecision.approvedActionHash !== postActionHash)
          ) {
            const windowDrifted = preWindows.some((preW, idx) => {
              const postW = stage3.canonicalWindows[idx];
              return (
                postW === undefined ||
                postW.hwnd !== preW.hwnd ||
                postW.pid !== preW.pid ||
                postW.exeNameLower !== preW.exeNameLower
              );
            });
            throw new PolicyGuardError(
              "POLICY_DENIED",
              windowDrifted
                ? `Post-approval TOCTOU drift detected for '${descriptor.toolName}': WINDOW_CHANGED / action_hash mismatch`
                : `Post-approval TOCTOU drift detected for '${descriptor.toolName}': action_hash mismatch`,
              {
                stage: 6,
                details: {
                  expected_action_hash: preActionHash,
                  actual_action_hash: postActionHash,
                  ...(windowDrifted ? { driver_error_code: "WINDOW_CHANGED" } : {}),
                },
              },
            );
          }
        }
      }

      // Stage 7: File Lease Lock + Pre-Mutation Snapshot Hook (under lock)
      const lockStart = performance.now();
      if (stage3.lockTargets.length > 0) {
        const now = nowFn();
        for (const target of stage3.lockTargets) {
          const acquired = this.deps.fileLockManager.acquire({
            path: target.canonicalPath.canonicalPath,
            spanId: parsedContext.span_id,
            workspaceId: parsedContext.workspace_id,
            agentId: parsedContext.agent_id,
            mode: target.lockMode,
            ...(descriptor.lockTtlMs !== undefined ? { ttlMs: descriptor.lockTtlMs } : {}),
            now,
          });
          acquiredLocks.push(acquired);
        }
      }
      lockWaitMs = Math.max(0, Math.round(performance.now() - lockStart));

      if (
        (finalTier === 2 || descriptor.isMutation) &&
        this.deps.snapshotHook &&
        stage3.canonicalPaths.length > 0
      ) {
        snapshotId = await this.deps.snapshotHook({
          toolName: descriptor.toolName,
          context: parsedContext,
          riskTier: finalTier,
          ...(stage3.workspaceRoot !== undefined ? { workspaceRoot: stage3.workspaceRoot } : {}),
          canonicalPaths: stage3.canonicalPaths,
          acquiredLocks,
        });
      }

      // Stage 8: Executor Dispatch
      const directArgv =
        rawDecision.directArgv !== undefined
          ? rawDecision.directArgv
          : (stage3.shell?.directArgv ?? null);

      const rawOutput = await executor({
        input: validatedInput,
        context: parsedContext,
        trustPreset: effectivePreset,
        ...(stage3.workspaceRoot !== undefined ? { workspaceRoot: stage3.workspaceRoot } : {}),
        canonicalPaths: stage3.canonicalPaths,
        canonicalUrls: stage3.canonicalUrls,
        canonicalWindows: stage3.canonicalWindows,
        shell: stage3.shell,
        riskTier: finalTier,
        directArgv,
        acquiredLocks,
        snapshotId,
        signal: controller.signal,
      });

      // Stage 9: Synchronous Secret Redaction Filter & Untrusted Provenance Tagging
      const redactedOutput = this.deps.redactor.redactValue(rawOutput).value;
      let wrappedUntrustedText: string | null = null;
      const ingressTag = descriptor.taintOutputOnSuccess?.({
        input: validatedInput,
        output: redactedOutput,
        isOutsideWorkspace,
        shell: stage3.shell,
      });

      if (ingressTag) {
        finalUntrustedSource = parsedContext.untrusted_source ?? ingressTag.untrustedSource;
        if (ingressTag.preWrappedText !== undefined) {
          wrappedUntrustedText = this.deps.redactor.redactText(ingressTag.preWrappedText).text;
        } else if (ingressTag.contentToWrap !== undefined) {
          const safeContent = this.deps.redactor.redactText(ingressTag.contentToWrap).text;
          wrappedUntrustedText = tagUntrustedIngress({
            content: safeContent,
            source: ingressTag.untrustedSource,
            spanId: parsedContext.span_id,
          }).wrapped;
        }
      }

      finalStatus = "completed";
      return {
        output: redactedOutput,
        riskTier: finalTier,
        untrustedSource: finalUntrustedSource,
        wrappedUntrustedText,
        snapshotId,
        durationMs: Math.max(0, Math.round(performance.now() - startPerf)),
      };
    } catch (err) {
      if (err instanceof PolicyGuardError) {
        guardCode = err.code;
        if (err.code === "APPROVAL_TIMEOUT" || err.code === "IDLE_TIMEOUT") {
          finalStatus = "timeout";
        } else if (
          err.code === "BLACKLIST_DENIED" ||
          err.code === "LOCAL_ONLY_BLOCKED" ||
          err.code === "UIPI_ELEVATED_WINDOW" ||
          err.code === "LOOP_BLOCKED" ||
          err.code === "DEPTH_CAP" ||
          err.code === "BUDGET_CAP" ||
          err.code === "PANIC_HALT_ACTIVE"
        ) {
          finalStatus = "blocked";
        } else if (finalStatus !== "denied") {
          finalStatus = "denied";
        }
      } else {
        guardCode = "INTERNAL_ERROR";
        finalStatus = "failed";
      }
      throw err;
    } finally {
      // Stage 10: Guaranteed finally — unconditionally release lease locks and write redacted audit log
      for (const lock of acquiredLocks) {
        try {
          this.deps.fileLockManager.release(lock.spanId, lock.canonicalPath);
        } catch {
          // Ensure all locks and audit writes still run even if one release fails
        }
      }

      const durationMs = Math.max(0, Math.round(performance.now() - startPerf));
      const traceId = parsedContext?.trace_id ?? null;
      const spanId = parsedContext?.span_id ?? null;
      const workspaceId = parsedContext?.workspace_id ?? null;
      const agentId = parsedContext?.agent_id ?? "unknown";

      if (this.deps.actionLogRepo) {
        try {
          this.deps.actionLogRepo.append({
            traceId,
            spanId,
            workspaceId,
            eventType: guardCode ?? `TOOL_${descriptor.toolName.toUpperCase()}`,
            actor: agentId,
            riskTier: finalTier,
            status: finalStatus,
            summary: `${descriptor.toolName} ${finalStatus}${guardCode ? ` (${guardCode})` : ""}`,
            meta: {
              tool_name: descriptor.toolName,
              guard_code: guardCode,
              untrusted_source: finalUntrustedSource,
              duration_ms: durationMs,
              lock_wait_ms: lockWaitMs,
              snapshot_id: snapshotId,
            },
            createdAt: nowFn(),
          });
        } catch (primaryErr) {
          if (isSqliteForeignKeyError(primaryErr)) {
            // Unbound global spans lack rows in `traces`/`spans`; retry with null FKs while
            // preserving trace_id/span_id inside redacted meta so audit entries are not lost.
            try {
              this.deps.actionLogRepo.append({
                traceId: null,
                spanId: null,
                workspaceId,
                eventType: guardCode ?? `TOOL_${descriptor.toolName.toUpperCase()}`,
                actor: agentId,
                riskTier: finalTier,
                status: finalStatus,
                summary: `${descriptor.toolName} ${finalStatus}${guardCode ? ` (${guardCode})` : ""}`,
                meta: {
                  tool_name: descriptor.toolName,
                  trace_id: traceId,
                  span_id: spanId,
                  guard_code: guardCode,
                  untrusted_source: finalUntrustedSource,
                  duration_ms: durationMs,
                  lock_wait_ms: lockWaitMs,
                  snapshot_id: snapshotId,
                },
                createdAt: nowFn(),
              });
            } catch (fallbackErr) {
              this.reportAuditWriteError(fallbackErr, {
                stage: "fallback",
                traceId,
                spanId,
                toolName: descriptor.toolName,
              });
            }
          } else {
            this.reportAuditWriteError(primaryErr, {
              stage: "primary",
              traceId,
              spanId,
              toolName: descriptor.toolName,
            });
          }
        }
      }

      if (parsedContext && this.deps.onSpanFinalize) {
        try {
          this.deps.onSpanFinalize({
            toolName: descriptor.toolName,
            context: parsedContext,
            riskTier: finalTier,
            status: finalStatus,
            guardCode,
            untrustedSource: finalUntrustedSource,
            durationMs,
            lockWaitMs,
            snapshotId,
          });
        } catch {
          // ignore
        }
      }
    }
  }

  private assertDaemonRuntimePermits<TInput, TOutput>(
    descriptor: PolicyToolDescriptor<TInput, TOutput>,
    state: PolicyDaemonState,
    stage: number,
  ): void {
    if (state.mode === "panic_halt") {
      throw new PolicyGuardError(
        "PANIC_HALT_ACTIVE",
        "Panic halt is active; all agent tool calls are blocked until human resume",
        { stage },
      );
    }
    if (descriptor.requiresCloud && state.localOnly) {
      throw new PolicyGuardError(
        "LOCAL_ONLY_BLOCKED",
        `Tool '${descriptor.toolName}' requires cloud access while Local-Only Mode is active`,
        { stage },
      );
    }
    if (descriptor.requiresDriver && state.mode === "safe_mode") {
      throw new PolicyGuardError(
        "SAFE_MODE_ACTIVE",
        `Tool '${descriptor.toolName}' is unavailable in Safe / Memory-Only Mode`,
        { stage, retryable: true },
      );
    }
    if (
      descriptor.requiredFeatureFlag !== undefined &&
      state.features?.[descriptor.requiredFeatureFlag] === false
    ) {
      throw new PolicyGuardError(
        "FEATURE_DISABLED",
        `Feature '${descriptor.requiredFeatureFlag}' is disabled in config.yaml`,
        { stage },
      );
    }
  }

  private runStage1PreCheck<TInput, TOutput>(
    descriptor: PolicyToolDescriptor<TInput, TOutput>,
    rawContext: CallContext,
  ): CallContext {
    const state = this.deps.getDaemonState();
    this.assertDaemonRuntimePermits(descriptor, state, 1);

    const parsed = CallContextSchema.safeParse(rawContext);
    if (!parsed.success) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Invalid CallContext: ${parsed.error.message}`,
        { stage: 1, details: { issues: parsed.error.issues } },
      );
    }
    const ctx = parsed.data;

    if (
      ctx.worktree_span_id !== undefined &&
      ctx.worktree_span_id !== ctx.span_id &&
      ctx.worktree_span_id !== ctx.parent_span_id
    ) {
      throw new PolicyGuardError(
        "BLACKLIST_DENIED",
        "CallContext worktree_span_id must match active span_id or parent_span_id",
        { stage: 1 },
      );
    }

    // Loop / cycle guard (`A -> B -> A` exceeding `max_revisits`)
    const priorOccurrences = ctx.call_chain
      .slice(0, -1)
      .filter((entry) => entry === ctx.agent_id).length;
    if (priorOccurrences > ctx.max_revisits) {
      throw new PolicyGuardError(
        "LOOP_BLOCKED",
        `Delegation cycle detected for '${ctx.agent_id}' (${ctx.call_chain.join(" -> ")}; max_revisits=${ctx.max_revisits})`,
        {
          stage: 1,
          details: { call_chain: ctx.call_chain, max_revisits: ctx.max_revisits },
        },
      );
    }

    // Depth cap (`max_depth`, hard ceiling 5)
    const effectiveMaxDepth = Math.min(ctx.max_depth, 5);
    if (ctx.depth > effectiveMaxDepth) {
      throw new PolicyGuardError(
        "DEPTH_CAP",
        `Call depth ${ctx.depth} exceeds max_depth=${effectiveMaxDepth}`,
        {
          stage: 1,
          details: { depth: ctx.depth, max_depth: effectiveMaxDepth },
        },
      );
    }

    // Concurrent child fan-out cap
    if (ctx.active_children_count > ctx.max_concurrent_children) {
      throw new PolicyGuardError(
        "POLICY_DENIED",
        `Active child span count ${ctx.active_children_count} exceeds max_concurrent_children=${ctx.max_concurrent_children}`,
        { stage: 1 },
      );
    }

    // Trace token/USD budget pre-check
    if (
      ctx.remaining_tokens <= 0 ||
      ctx.remaining_usd < 0 ||
      (descriptor.requiresCloud && ctx.remaining_usd <= 0)
    ) {
      throw new PolicyGuardError(
        "BUDGET_CAP",
        `Trace budget exhausted (remaining_tokens=${ctx.remaining_tokens}, remaining_usd=${ctx.remaining_usd})`,
        {
          stage: 1,
          details: {
            remaining_tokens: ctx.remaining_tokens,
            remaining_usd: ctx.remaining_usd,
          },
        },
      );
    }

    return ctx;
  }

  private runStage2Validation<TInput, TOutput>(
    descriptor: PolicyToolDescriptor<TInput, TOutput>,
    rawInput: unknown,
  ): TInput {
    const parsed = descriptor.inputSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Invalid arguments for '${descriptor.toolName}': ${parsed.error.message}`,
        { stage: 2, details: { issues: parsed.error.issues } },
      );
    }
    return parsed.data;
  }

  private async runStage3Canonicalization<TInput, TOutput>(
    descriptor: PolicyToolDescriptor<TInput, TOutput>,
    targets: ExtractedTargets,
    workspace: WorkspaceRecord | null,
    trustPreset: TrustPreset,
    effectiveWorkspaceRootOverride?: string,
  ): Promise<CanonicalizedStage3Result> {
    const workspaceRoot = workspace?.rootPath;
    const effectiveResolutionRoot = effectiveWorkspaceRootOverride ?? workspaceRoot;
    const canonicalWorkspaceRoot =
      workspaceRoot !== undefined ? canonicalizeTargetPath(workspaceRoot) : undefined;
    const workspaceHash10 =
      workspace?.wsHash10 ??
      (canonicalWorkspaceRoot !== undefined
        ? computeWorkspaceHash10(canonicalWorkspaceRoot.canonicalPath)
        : undefined);

    const shell =
      targets.shellCommand !== undefined
        ? classifyShellCommand(targets.shellCommand, trustPreset)
        : null;

    const canonicalPaths: CanonicalPathResult[] = [];
    const lockTargetMap = new Map<
      string,
      { canonicalPath: CanonicalPathResult; lockMode: FileLockMode }
    >();

    for (const p of targets.paths ?? []) {
      const canonical = canonicalizeTargetPath(
        p.raw,
        effectiveResolutionRoot !== undefined ? { workspaceRoot: effectiveResolutionRoot } : {},
      );
      canonicalPaths.push(canonical);
      const shouldLock = p.acquireLock ?? descriptor.defaultLockMode !== undefined;
      if (shouldLock) {
        const requestedMode: FileLockMode =
          p.lockMode ?? descriptor.defaultLockMode ?? (descriptor.isMutation ? "write" : "read");
        const existing = lockTargetMap.get(canonical.normalizedLower);
        if (!existing) {
          lockTargetMap.set(canonical.normalizedLower, {
            canonicalPath: canonical,
            lockMode: requestedMode,
          });
        } else if (requestedMode === "write" && existing.lockMode !== "write") {
          lockTargetMap.set(canonical.normalizedLower, {
            canonicalPath: canonical,
            lockMode: "write",
          });
        }
      }
    }
    const lockTargets = Array.from(lockTargetMap.values());

    if (shell) {
      for (const candidate of shell.pathCandidates) {
        const canonical = canonicalizeTargetPath(
          candidate,
          effectiveResolutionRoot !== undefined ? { workspaceRoot: effectiveResolutionRoot } : {},
        );
        canonicalPaths.push(canonical);
      }
    }

    const canonicalUrls: CanonicalUrlResult[] = (targets.urls ?? []).map((u) =>
      canonicalizeTargetUrl(u),
    );

    const canonicalWindows: CanonicalWindowMeta[] = [];
    for (const w of targets.windows ?? []) {
      if ("exe_name" in w) {
        canonicalWindows.push(canonicalizeWindowMeta(w));
      } else {
        if (!this.deps.driverWindowMetaResolver) {
          throw new PolicyGuardError(
            "DRIVER_UNAVAILABLE",
            `Cannot resolve window metadata for '${w.hwnd}' without blackveil-driver`,
            { stage: 3, retryable: true },
          );
        }
        const liveMeta = await this.deps.driverWindowMetaResolver(w.hwnd);
        canonicalWindows.push(canonicalizeWindowMeta(liveMeta));
      }
    }

    return {
      ...(effectiveResolutionRoot !== undefined ? { workspaceRoot: effectiveResolutionRoot } : {}),
      ...(canonicalWorkspaceRoot !== undefined ? { canonicalWorkspaceRoot } : {}),
      ...(workspaceHash10 !== undefined ? { workspaceHash10 } : {}),
      canonicalPaths,
      lockTargets,
      canonicalUrls,
      canonicalWindows,
      shell,
    };
  }

  private runStage4BlacklistAndScope<TInput, TOutput>(
    descriptor: PolicyToolDescriptor<TInput, TOutput>,
    stage3: CanonicalizedStage3Result,
    ctx: CallContext,
    policy: EffectivePolicy,
    daemonState: PolicyDaemonState,
  ): { isOutsideWorkspace: boolean } {
    const worktreeAuthSpanId = ctx.worktree_span_id ?? ctx.span_id;
    const pathCtx: PathBlacklistContext = {
      operation: descriptor.operation,
      ...(daemonState.blackveilHome !== undefined
        ? { blackveilHome: daemonState.blackveilHome }
        : {}),
      ...(daemonState.homeDir !== undefined ? { homeDir: daemonState.homeDir } : {}),
      spanId: worktreeAuthSpanId,
      ...(stage3.workspaceHash10 !== undefined ? { workspaceHash10: stage3.workspaceHash10 } : {}),
    };

    let isOutsideWorkspace = false;

    const canonicalScopeRoots =
      ctx.scope_paths?.map((s) =>
        canonicalizeTargetPath(
          s,
          stage3.workspaceRoot !== undefined ? { workspaceRoot: stage3.workspaceRoot } : {},
        ),
      ) ?? null;

    let authorizedWorktreeRoot: CanonicalPathResult | null = null;
    if (daemonState.blackveilHome && stage3.workspaceHash10) {
      try {
        const spanShort = deriveShortId(worktreeAuthSpanId);
        authorizedWorktreeRoot = canonicalizeTargetPath(
          `${daemonState.blackveilHome}/worktrees/${stage3.workspaceHash10}/${spanShort}`,
        );
      } catch {
        authorizedWorktreeRoot = null;
      }
    }

    for (const target of stage3.canonicalPaths) {
      const hit = checkPathBlacklist(target, policy, pathCtx);
      if (hit.blocked) {
        throw new PolicyGuardError("BLACKLIST_DENIED", hit.reason ?? "Path blacklisted", {
          stage: 4,
          details: {
            source: hit.source,
            category: hit.category,
            rule: hit.rule,
            canonical_path: target.canonicalPath,
          },
        });
      }

      if (stage3.canonicalWorkspaceRoot) {
        const inWs = isPathWithinRoot(target, stage3.canonicalWorkspaceRoot);
        const inWorktree =
          authorizedWorktreeRoot !== null && isPathWithinRoot(target, authorizedWorktreeRoot);
        if (!inWs && !inWorktree) {
          isOutsideWorkspace = true;
        }
      } else {
        // Unbound session (`workspace_id === null`): fail closed and treat EVERY target path as outside-root.
        isOutsideWorkspace = true;
      }

      if (canonicalScopeRoots && canonicalScopeRoots.length > 0) {
        const inDelegatedScope = canonicalScopeRoots.some((root) => isPathWithinRoot(target, root));
        if (!inDelegatedScope) {
          throw new PolicyGuardError(
            "POLICY_DENIED",
            `Target path '${target.canonicalPath}' is outside delegated CallContext scope_paths`,
            {
              stage: 4,
              details: { canonical_path: target.canonicalPath },
            },
          );
        }
      }
    }

    for (const url of stage3.canonicalUrls) {
      const isAboutBlank = url.href === "about:blank";
      if (!isAboutBlank && url.protocol !== "http" && url.protocol !== "https") {
        throw new PolicyGuardError(
          "BLACKLIST_DENIED",
          `URL scheme '${url.protocol}:' is blocked by policy (only http:, https:, about:blank permitted)`,
          {
            stage: 4,
            details: { protocol: url.protocol, origin: url.origin },
          },
        );
      }

      const hit = checkDomainBlacklist(url, policy, {
        ...(daemonState.daemonPort !== undefined ? { daemonPort: daemonState.daemonPort } : {}),
      });
      if (hit.blocked) {
        throw new PolicyGuardError("BLACKLIST_DENIED", hit.reason ?? "Domain blacklisted", {
          stage: 4,
          details: {
            source: hit.source,
            category: hit.category,
            rule: hit.rule,
            origin: url.origin,
          },
        });
      }

      if (daemonState.localOnly && !isAboutBlank && !url.isLoopback) {
        throw new PolicyGuardError(
          "LOCAL_ONLY_BLOCKED",
          `Non-loopback URL '${url.origin}' is blocked while Local-Only Mode is active`,
          {
            stage: 4,
            details: { origin: url.origin },
          },
        );
      }
    }

    for (const win of stage3.canonicalWindows) {
      const hit = checkWindowBlacklist(win, policy);
      if (hit.blocked) {
        if (hit.category === "uipi") {
          throw new PolicyGuardError(
            "UIPI_ELEVATED_WINDOW",
            hit.reason ?? "Elevated UIPI window blocked",
            {
              stage: 4,
              details: { hwnd: win.hwnd, exe_name: win.exeNameLower, pid: win.pid },
            },
          );
        }
        throw new PolicyGuardError("BLACKLIST_DENIED", hit.reason ?? "Window blacklisted", {
          stage: 4,
          details: {
            source: hit.source,
            category: hit.category,
            rule: hit.rule,
            hwnd: win.hwnd,
            exe_name: win.exeNameLower,
          },
        });
      }
    }

    return { isOutsideWorkspace };
  }

  private resolveWorkspaceAndPreset(parsedContext: CallContext): {
    workspace: WorkspaceRecord | null;
    effectivePreset: TrustPreset;
  } {
    const workspace =
      parsedContext.workspace_id !== null && this.deps.getWorkspace
        ? this.deps.getWorkspace(parsedContext.workspace_id)
        : null;
    const effectivePreset: TrustPreset = workspace?.trustPreset ?? parsedContext.trust_preset;
    return { workspace, effectivePreset };
  }

  private runStage5Classification<TInput, TOutput>(
    descriptor: PolicyToolDescriptor<TInput, TOutput>,
    validatedInput: TInput,
    effectivePreset: TrustPreset,
    stage3: CanonicalizedStage3Result,
    isOutsideWorkspace: boolean,
    parsedContext: CallContext,
  ) {
    const rawDecision = descriptor.classifyRisk({
      input: validatedInput,
      trustPreset: effectivePreset,
      ...(stage3.workspaceRoot !== undefined ? { workspaceRoot: stage3.workspaceRoot } : {}),
      canonicalPaths: stage3.canonicalPaths,
      canonicalUrls: stage3.canonicalUrls,
      canonicalWindows: stage3.canonicalWindows,
      shell: stage3.shell,
      isOutsideWorkspace,
      ...(this.deps.isLiveBrowserSession !== undefined
        ? { isLiveBrowserSession: this.deps.isLiveBrowserSession(parsedContext.trace_id) }
        : {}),
    });

    let baseTier: RiskTier = rawDecision.baseTier;
    let riskTrigger = rawDecision.riskTrigger;
    const reversibility = rawDecision.reversibility ?? descriptor.reversibility;

    if (stage3.shell && stage3.shell.riskTier === 3) {
      baseTier = 3;
      riskTrigger = riskTrigger ?? stage3.shell.triggers[0] ?? "SHELL_TIER3";
    }
    if (isOutsideWorkspace && descriptor.category === "fs" && baseTier < 3) {
      baseTier = 3;
      riskTrigger = riskTrigger ?? "OUTSIDE_ROOT_FS";
    }

    const taintEval = evaluateTaintAndTraceGrantPolicy({
      baseTier,
      isMutation: descriptor.isMutation,
      reversibility,
      ...(riskTrigger !== undefined ? { riskTrigger } : {}),
      context: parsedContext,
    });

    if (taintEval.escalatedByTaint && !riskTrigger) {
      riskTrigger = "TAINTED_MUTATION";
    }

    return {
      rawDecision,
      baseTier,
      riskTrigger,
      reversibility,
      taintEval,
      finalTier: taintEval.effectiveTier,
    };
  }

  private hasMatchingTraceGrant(
    ctx: CallContext,
    toolName: string,
    canonicalPaths: readonly CanonicalPathResult[],
    canonicalUrls: readonly CanonicalUrlResult[],
  ): boolean {
    if (isContextTainted(ctx) || ctx.trace_grants.length === 0) {
      return false;
    }
    return ctx.trace_grants.some((grant) => {
      if (grant.tool_name !== toolName || grant.reversibility === "irreversible") {
        return false;
      }
      if (grant.path_pattern === undefined && grant.domain_pattern === undefined) {
        return false;
      }
      if (grant.path_pattern !== undefined) {
        if (canonicalPaths.length === 0) return false;
        const patternLower = grant.path_pattern.replace(/\\/g, "/").toLowerCase();
        const allMatch = canonicalPaths.every(
          (p) => p.posixLower === patternLower || p.posixLower.startsWith(`${patternLower}/`),
        );
        if (!allMatch) return false;
      } else if (canonicalPaths.length > 0) {
        // Grant has no path scope — cannot cover a call targeting specific paths.
        return false;
      }
      if (grant.domain_pattern !== undefined) {
        if (canonicalUrls.length === 0) return false;
        const domainLower = grant.domain_pattern.toLowerCase();
        const allMatch = canonicalUrls.every(
          (u) => u.hostname === domainLower || u.hostname.endsWith(`.${domainLower}`),
        );
        if (!allMatch) return false;
      } else if (canonicalUrls.length > 0) {
        // Grant has no URL scope — cannot cover a call targeting specific URLs.
        return false;
      }
      return true;
    });
  }

  private reportAuditWriteError(
    err: unknown,
    ctx: {
      stage: "primary" | "fallback";
      traceId: string | null;
      spanId: string | null;
      toolName: string;
    },
  ): void {
    const safeMsg = this.deps.redactor.redactText(
      err instanceof Error ? err.message : String(err),
    ).text;
    if (this.deps.onAuditError) {
      try {
        this.deps.onAuditError(new Error(safeMsg), ctx);
      } catch {
        // Never mask primary tool result or error
      }
      return;
    }
    if (!/database connection is not open/i.test(safeMsg)) {
      process.stderr.write(
        `[blackveil:policy] audit_log ${ctx.stage} write failed (${ctx.toolName}): ${safeMsg}\n`,
      );
    }
  }
}

function isSqliteForeignKeyError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = (err as { code?: unknown }).code;
  const msg = err instanceof Error ? err.message : String(err);
  return code === "SQLITE_CONSTRAINT_FOREIGNKEY" || /FOREIGN KEY constraint failed/i.test(msg);
}
