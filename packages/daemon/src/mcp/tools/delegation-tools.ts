import {
  type AgentAdapter,
  type AgentStreamEvent,
  type CreateWorktreeResult,
  canonicalizeTargetPath,
  type FinalizeWorktreeResult,
  isPathWithinRoot,
  PolicyGuardError,
  propagateChildCallContext,
  toAgentHealthResultDto,
  toSpanSummaryDto,
  toTraceSummaryDto,
} from "@blackveil/core";
import {
  AgentIdSchema,
  type CallContext,
  DelegateTaskRequestBodySchema,
  generateId,
  type MergedAgentEntry,
  type SpanStatus,
  TraceIdSchema,
  z,
} from "@blackveil/shared";
import { buildMcpInputJsonSchema, type McpToolDefinition } from "./types.js";

const DelegateTaskInputSchema = DelegateTaskRequestBodySchema;
type DelegateTaskInput = z.infer<typeof DelegateTaskInputSchema>;

const AgentsListInputSchema = z
  .object({
    include_disabled: z.boolean().default(false).describe("Include disabled agents"),
    include_health: z.boolean().default(false).describe("Include live adapter health checks"),
    capability: z.string().min(1).optional().describe("Filter agents by capability tag"),
  })
  .strict();
type AgentsListInput = z.infer<typeof AgentsListInputSchema>;

const TraceStatusInputSchema = z
  .object({
    trace_id: TraceIdSchema.optional().describe("Trace ID (defaults to active session trace)"),
  })
  .strict();
type TraceStatusInput = z.infer<typeof TraceStatusInputSchema>;

function normalizeScopeList(rawScope: string | readonly string[]): string[] {
  return (Array.isArray(rawScope) ? rawScope : [rawScope])
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function resolveTargetAgent(params: {
  agentId: string | undefined;
  capability: string | undefined;
  localOnly: boolean;
  runtimeAgents: ReturnType<import("@blackveil/core").AgentRegistry["listAgents"]>;
  requireAgent: (id: string) => MergedAgentEntry;
  respectLocalOnlyFallback: boolean;
}): MergedAgentEntry {
  if (params.agentId !== undefined) {
    return params.requireAgent(params.agentId);
  }

  const cap = params.capability?.trim() ?? "";
  const matching = params.runtimeAgents.filter(
    (entry) =>
      entry.config.enabled &&
      entry.config.role !== "client" &&
      entry.config.capabilities.includes(cap),
  );

  if (matching.length === 0) {
    throw new PolicyGuardError(
      "NOT_FOUND",
      `No enabled worker agent found matching capability '${cap}'`,
      { stage: 1 },
    );
  }

  if (params.localOnly && params.respectLocalOnlyFallback) {
    const localMatch = matching.find((entry) => entry.local_only_compatible);
    if (localMatch) {
      return localMatch;
    }
    throw new PolicyGuardError(
      "LOCAL_ONLY_BLOCKED",
      `All agents with capability '${cap}' require cloud access while Local-Only Mode is active`,
      { stage: 1 },
    );
  }

  return matching[0] as MergedAgentEntry;
}

function stricterTrustPreset(
  a: "strict" | "balanced" | "dev_fast",
  b: "strict" | "balanced" | "dev_fast",
): "strict" | "balanced" | "dev_fast" {
  const rank = { strict: 0, balanced: 1, dev_fast: 2 } as const;
  return rank[a] <= rank[b] ? a : b;
}

export function createDelegationTools(): McpToolDefinition[] {
  const delegateTask: McpToolDefinition<DelegateTaskInput, Record<string, unknown>> = {
    name: "blackveil_delegate_task",
    aliases: ["delegate_task"],
    description:
      "Delegate a scoped subtask to a configured CLI, OpenAI-HTTP, or external MCP worker agent with Call-Tree tracing, loop/depth/budget/idle guards, and optional git worktree isolation.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    profiles: ["bridge", "coding", "operator", "full"],
    inputZodSchema: DelegateTaskInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, DelegateTaskInputSchema),
    policyDescriptor: {
      toolName: "blackveil_delegate_task",
      category: "delegation",
      operation: "exec",
      isMutation: false,
      reversibility: "reversible_snapshot",
      inputSchema: DelegateTaskInputSchema,
      extractTargets: (input) => ({
        paths: normalizeScopeList(input.scope).map((raw) => ({
          raw,
          lockMode: "read" as const,
          acquireLock: false,
        })),
      }),
      classifyRisk: ({ input, trustPreset, isOutsideWorkspace }) => {
        if (isOutsideWorkspace) {
          return {
            baseTier: 3,
            riskTrigger: "OUTSIDE_ROOT_DELEGATION",
            reversibility: "reversible_snapshot",
            reason: "Delegation scope targets paths outside the registered workspace root",
          };
        }
        if (trustPreset === "strict") {
          return {
            baseTier: 3,
            riskTrigger: "STRICT_DELEGATION",
            reversibility: "reversible_snapshot",
            reason: "strict preset requires Tier 3 approval for cross-agent delegation",
          };
        }
        return {
          baseTier: input.isolation === "worktree" ? 2 : 1,
          reversibility: "reversible_snapshot",
          reason:
            input.isolation === "worktree"
              ? "Isolated git worktree agent delegation"
              : "Scoped cross-agent delegation",
        };
      },
      taintOutputOnSuccess: ({ output }) => {
        const source = typeof output.untrusted_source === "string" ? output.untrusted_source : null;
        if (!source) return null;
        const text = typeof output.output_text === "string" ? output.output_text : "";
        const wtObj =
          output.worktree !== null && typeof output.worktree === "object"
            ? (output.worktree as Record<string, unknown>)
            : null;
        const diffObj =
          wtObj?.diff !== null && typeof wtObj?.diff === "object"
            ? (wtObj.diff as Record<string, unknown>)
            : null;
        const statusPorcelain =
          typeof diffObj?.status_porcelain === "string" ? diffObj.status_porcelain : "";
        const diffText = typeof diffObj?.diff_text === "string" ? diffObj.diff_text : "";
        const combinedSections = [
          text,
          ...(statusPorcelain.length > 0 ? [`[WORKTREE_STATUS]\n${statusPorcelain}`] : []),
          ...(diffText.length > 0 ? [`[WORKTREE_DIFF]\n${diffText}`] : []),
        ].filter((s) => s.length > 0);
        return {
          untrustedSource: source,
          contentToWrap: combinedSections.join("\n\n"),
        };
      },
    },
    execute: async (execCtx, runtime) => {
      const defaults = runtime.agentRegistry.getDefaults();
      const localOnly = runtime.getLocalOnly();
      const daemonMode = runtime.getDaemonMode();

      const targetEntry = resolveTargetAgent({
        agentId: execCtx.input.agent_id,
        capability: execCtx.input.capability,
        localOnly,
        runtimeAgents: runtime.agentRegistry.listAgents(),
        requireAgent: (id) => runtime.agentRegistry.requireAgent(id),
        respectLocalOnlyFallback: defaults.fallback_policy.on_local_only_block,
      });

      const targetRequiresCloud = !targetEntry.local_only_compatible;
      const workspaceId = execCtx.input.workspace_id ?? execCtx.context.workspace_id;
      const workspace = workspaceId ? runtime.workspaceRepo.getById(workspaceId) : null;
      if (workspaceId && !workspace) {
        throw new PolicyGuardError("NOT_FOUND", `Workspace not found: ${workspaceId}`, {
          stage: 3,
        });
      }

      const childSpanId = generateId("spn");
      const scopePaths = execCtx.canonicalPaths.map((p) => p.canonicalPath);

      // Atomically check loop, depth, fan-out, and budget inside BEGIN IMMEDIATE and reserve budget upfront.
      const reservation = runtime.traceRepo.reserveAndStartChildSpan({
        parentContext: execCtx.context,
        workspaceId,
        rootAgent: execCtx.context.call_chain[0] ?? execCtx.context.agent_id,
        traceTokenCap: Math.max(1, defaults.max_trace_tokens),
        traceUsdCap: Math.max(0, defaults.max_trace_usd),
        childSpanId,
        targetAgentId: targetEntry.id,
        targetRequiresCloud,
        targetMaxRevisits: targetEntry.max_revisits,
        ...(targetEntry.budgets.max_tokens !== undefined
          ? { targetBudgetMaxTokens: targetEntry.budgets.max_tokens }
          : {}),
        ...(targetEntry.budgets.max_usd !== undefined
          ? { targetBudgetMaxUsd: targetEntry.budgets.max_usd }
          : {}),
        ...(execCtx.input.max_tokens !== undefined
          ? { requestedMaxTokens: execCtx.input.max_tokens }
          : {}),
        ...(execCtx.input.max_usd !== undefined ? { requestedMaxUsd: execCtx.input.max_usd } : {}),
        configuredMaxDepth: defaults.max_depth,
        configuredMaxConcurrentChildren: defaults.max_concurrent_children,
        configuredMaxTraceSpans: defaults.max_trace_spans,
        riskTier: execCtx.riskTier,
        untrustedSource: execCtx.context.untrusted_source,
        inputSummary: {
          target_agent: targetEntry.id,
          capability: execCtx.input.capability ?? null,
          isolation: execCtx.input.isolation,
          scope: normalizeScopeList(execCtx.input.scope),
          prompt_preview: execCtx.input.prompt.slice(0, 512),
        },
      });
      const guards = reservation.guards;
      const persistedTrace = reservation.persisted;

      const startPerf = performance.now();
      let adapter: AgentAdapter | null = null;
      let adapterInvoked = false;
      let finalSpanStatus: Exclude<SpanStatus, "running"> = "failed";
      let finalGuardCode: string | null = null;
      let finalErrorSummary: unknown = null;
      let finalOutputSummary: unknown = null;
      let finalUntrustedSource: string | null = execCtx.context.untrusted_source;
      let tokensIn = 0;
      let tokensOut = 0;
      let usdCost = 0;
      let worktreeCreation: CreateWorktreeResult | null = null;
      let finalizedWorktree: FinalizeWorktreeResult | null = null;
      let hardTimer: ReturnType<typeof setTimeout> | null = null;
      let idleTimer: ReturnType<typeof setTimeout> | null = null;
      const spanController = new AbortController();
      let parentAbortListenerAttached = false;
      const abortState: { trigger: "idle" | "hard" | "parent" } = { trigger: "parent" };

      const onParentAbort = (): void => {
        abortState.trigger = "parent";
        spanController.abort(execCtx.signal.reason);
      };

      try {
        if (!targetEntry.config.enabled) {
          throw new PolicyGuardError(
            "POLICY_DENIED",
            `Target agent '${targetEntry.id}' is disabled in agents.yaml`,
            { stage: 1 },
          );
        }
        if (targetEntry.config.role === "client") {
          throw new PolicyGuardError(
            "POLICY_DENIED",
            `Cannot delegate outbound task to client-only agent '${targetEntry.id}'`,
            { stage: 1 },
          );
        }

        if (localOnly && targetRequiresCloud) {
          throw new PolicyGuardError(
            "LOCAL_ONLY_BLOCKED",
            `Agent '${targetEntry.id}' (${targetEntry.config.network_scope}) is blocked in Local-Only Mode`,
            { stage: 1 },
          );
        }

        const requiresDriver =
          targetEntry.config.transport === "cli" ||
          (targetEntry.config.transport === "mcp" && targetEntry.config.mcp_mode === "stdio");
        if (requiresDriver && daemonMode === "safe_mode") {
          throw new PolicyGuardError(
            "SAFE_MODE_ACTIVE",
            `Agent '${targetEntry.id}' requires blackveil-driver Job Object containment (Safe Mode active)`,
            { stage: 1, retryable: true },
          );
        }

        if (execCtx.input.isolation === "worktree") {
          if (!runtime.getConfig().features.git_worktree_isolation) {
            throw new PolicyGuardError(
              "FEATURE_DISABLED",
              "Feature 'git_worktree_isolation' is disabled in config.yaml",
              { stage: 1 },
            );
          }
          if (!workspaceId) {
            throw new PolicyGuardError(
              "VALIDATION_ERROR",
              "isolation='worktree' requires a bound workspace_id",
              { stage: 1 },
            );
          }
        }

        // Enforce stricter monotonic trust preset between workspace and child agent.
        const effectiveTrust = stricterTrustPreset(
          execCtx.trustPreset,
          targetEntry.config.trust_level,
        );
        if (effectiveTrust === "strict" && execCtx.riskTier < 3) {
          throw new PolicyGuardError(
            "POLICY_DENIED",
            `Agent '${targetEntry.id}' enforces trust_level='strict'`,
            { stage: 5 },
          );
        }

        if (execCtx.input.isolation === "worktree" && workspaceId) {
          worktreeCreation = await runtime.worktreeManager.createWorktree({
            workspaceId,
            spanId: childSpanId,
          });
        }

        // When worktree isolation is active, replace workspace scope_paths with ONLY the worktree path
        // so child MCP mutations can never target the main checkout.
        const childScopePaths =
          worktreeCreation !== null ? [worktreeCreation.record.worktreePath] : scopePaths;

        const childCallCtx: CallContext = {
          ...propagateChildCallContext(execCtx.context, {
            span_id: childSpanId,
            agent_id: targetEntry.id,
            remaining_tokens: guards.childBudgetTokens,
            remaining_usd: guards.childBudgetUsd,
            untrusted_source: execCtx.context.untrusted_source,
            scope_paths: childScopePaths,
          }),
          depth: guards.nextDepth,
          call_chain: [...guards.nextCallChain],
          workspace_id: workspaceId,
          ...(worktreeCreation !== null
            ? {
                worktree_span_id: childSpanId,
                effective_workspace_root: worktreeCreation.record.worktreePath,
              }
            : {}),
        };

        runtime.delegationControllers.register({
          spanId: childSpanId,
          traceId: execCtx.context.trace_id,
          controller: spanController,
        });

        const hardTimeoutMs = Math.min(
          900_000,
          execCtx.input.timeout_ms ?? targetEntry.timeout_ms ?? defaults.timeout_ms,
        );
        const idleTimeoutMs = Math.min(
          900_000,
          execCtx.input.idle_timeout_ms ?? targetEntry.idle_timeout_ms ?? defaults.idle_timeout_ms,
        );

        const resetIdleTimer = (): void => {
          if (idleTimer !== null) clearTimeout(idleTimer);
          idleTimer = setTimeout(() => {
            abortState.trigger = "idle";
            spanController.abort(
              new PolicyGuardError(
                "IDLE_TIMEOUT",
                `Delegated span '${childSpanId}' (${targetEntry.id}) exceeded ${idleTimeoutMs} ms idle watchdog`,
                { stage: 8 },
              ),
            );
          }, idleTimeoutMs);
          idleTimer.unref();
        };

        if (execCtx.signal.aborted) {
          spanController.abort(execCtx.signal.reason);
        } else {
          execCtx.signal.addEventListener("abort", onParentAbort, { once: true });
          parentAbortListenerAttached = true;
        }

        hardTimer = setTimeout(() => {
          abortState.trigger = "hard";
          spanController.abort(
            new PolicyGuardError(
              "IDLE_TIMEOUT",
              `Delegated span '${childSpanId}' (${targetEntry.id}) exceeded ${hardTimeoutMs} ms hard timeout`,
              { stage: 8 },
            ),
          );
        }, hardTimeoutMs);
        hardTimer.unref();
        resetIdleTimer();

        adapter = runtime.agentRegistry.createAdapter(targetEntry.id);
        const childCwd =
          worktreeCreation?.record.worktreePath ?? workspace?.rootPath ?? process.cwd();

        const onStreamEvent = (evt: AgentStreamEvent): void => {
          resetIdleTimer();
          if (!runtime.onProgress) return;
          if (evt.type === "assistant_delta") {
            runtime.onProgress({
              message: evt.text,
              stream: "stdout",
              chunk: evt.text,
            });
          } else if (evt.type === "stderr_diagnostic") {
            runtime.onProgress({
              message: evt.text,
              stream: "stderr",
              chunk: evt.text,
            });
          }
        };

        adapterInvoked = true;
        const result = await adapter.invoke(
          {
            prompt: execCtx.input.prompt,
            ...(execCtx.input.system_prompt !== undefined
              ? { systemPrompt: execCtx.input.system_prompt }
              : {}),
            ...(workspace?.rootPath !== undefined ? { workspaceRoot: workspace.rootPath } : {}),
            cwd: childCwd,
            maxTokens: guards.childBudgetTokens,
            ...(execCtx.input.mcp_tool_name !== undefined
              ? { mcpToolName: execCtx.input.mcp_tool_name }
              : {}),
            ...(execCtx.input.mcp_tool_args !== undefined
              ? { mcpToolArgs: execCtx.input.mcp_tool_args }
              : {}),
          },
          childCallCtx,
          spanController.signal,
          onStreamEvent,
        );

        tokensIn = result.usage.tokensIn;
        tokensOut = result.usage.tokensOut;
        usdCost = result.usage.usdCost;
        finalUntrustedSource =
          childCallCtx.untrusted_source ?? result.untrustedSource ?? `agent:${targetEntry.id}`;

        if (
          result.usage.totalTokens > guards.childBudgetTokens ||
          result.usage.usdCost > guards.childBudgetUsd
        ) {
          finalSpanStatus = "blocked";
          finalGuardCode = "BUDGET_CAP";
          finalErrorSummary = {
            code: "BUDGET_CAP",
            message: `Delegated usage (${result.usage.totalTokens} tokens, $${result.usage.usdCost}) exceeded budget`,
          };
          throw new PolicyGuardError("BUDGET_CAP", "Delegated child exceeded allocated budget", {
            stage: 8,
            details: {
              tokens_used: result.usage.totalTokens,
              token_budget: guards.childBudgetTokens,
              usd_used: result.usage.usdCost,
              usd_budget: guards.childBudgetUsd,
              untrusted_source: finalUntrustedSource,
            },
          });
        }

        finalSpanStatus = "completed";
        finalOutputSummary = {
          output_preview: result.outputText.slice(0, 4096),
          tokens_in: tokensIn,
          tokens_out: tokensOut,
          usd_cost: usdCost,
        };

        if (worktreeCreation !== null) {
          finalizedWorktree = await runtime.worktreeManager.finalizeWorktree(
            worktreeCreation.record.worktreeId,
            {
              retain: execCtx.input.retain_worktree,
              interrupted: false,
            },
          );
        }

        return {
          agent_id: targetEntry.id,
          adapter_kind: result.adapterKind,
          trace_id: execCtx.context.trace_id,
          span_id: childSpanId,
          parent_span_id: execCtx.context.span_id,
          depth: guards.nextDepth,
          output_text: result.outputText,
          untrusted_source: finalUntrustedSource,
          usage: {
            tokens_in: result.usage.tokensIn,
            tokens_out: result.usage.tokensOut,
            cached_tokens_in: result.usage.cachedTokensIn,
            total_tokens: result.usage.totalTokens,
            usd_cost: result.usage.usdCost,
            usage_estimated: result.usage.usageEstimated,
          },
          duration_ms: result.durationMs,
          ...(finalizedWorktree !== null
            ? {
                worktree: {
                  worktree_id: finalizedWorktree.record.worktreeId,
                  branch_name: finalizedWorktree.record.branchName,
                  worktree_path: finalizedWorktree.record.worktreePath,
                  status: finalizedWorktree.record.status,
                  main_repo_dirty: worktreeCreation?.mainRepoDirty ?? false,
                  diff: {
                    is_dirty: finalizedWorktree.diff.isDirty,
                    commits_ahead: finalizedWorktree.diff.commitsAhead,
                    changed_files: finalizedWorktree.diff.changedFiles,
                    status_porcelain: finalizedWorktree.diff.statusPorcelain,
                    diff_text: finalizedWorktree.diff.diffText,
                    truncated: finalizedWorktree.diff.truncated,
                  },
                },
              }
            : {}),
        };
      } catch (err) {
        if (adapterInvoked && finalUntrustedSource === null) {
          const sourcePrefix =
            targetEntry.config.transport === "cli"
              ? "cli"
              : targetEntry.config.transport === "openai_http"
                ? "http"
                : "mcp";
          finalUntrustedSource = `${sourcePrefix}:${targetEntry.id}`;
        }

        if (err instanceof PolicyGuardError) {
          finalGuardCode = err.code;
          if (err.code === "IDLE_TIMEOUT") {
            finalSpanStatus = "timeout";
          } else if (err.code === "PANIC_HALT_ACTIVE") {
            finalSpanStatus = "halted_kill";
          } else if (
            err.code === "BUDGET_CAP" ||
            err.code === "LOOP_BLOCKED" ||
            err.code === "DEPTH_CAP" ||
            err.code === "BLACKLIST_DENIED" ||
            err.code === "LOCAL_ONLY_BLOCKED"
          ) {
            finalSpanStatus = "blocked";
          } else {
            finalSpanStatus = "failed";
          }
          finalErrorSummary = { code: err.code, message: err.message };
          if (finalUntrustedSource !== null && err.details?.untrusted_source === undefined) {
            throw new PolicyGuardError(err.code, err.message, {
              stage: err.stage,
              retryable: err.retryable,
              details: { ...(err.details ?? {}), untrusted_source: finalUntrustedSource },
            });
          }
          throw err;
        }

        if (spanController.signal.aborted) {
          const reason = spanController.signal.reason;
          if (reason instanceof PolicyGuardError) {
            finalGuardCode = reason.code;
            finalSpanStatus = reason.code === "PANIC_HALT_ACTIVE" ? "halted_kill" : "timeout";
            finalErrorSummary = { code: reason.code, message: reason.message };
            if (finalUntrustedSource !== null && reason.details?.untrusted_source === undefined) {
              throw new PolicyGuardError(reason.code, reason.message, {
                stage: reason.stage,
                retryable: reason.retryable,
                details: { ...(reason.details ?? {}), untrusted_source: finalUntrustedSource },
              });
            }
            throw reason;
          }
          finalGuardCode = "IDLE_TIMEOUT";
          finalSpanStatus = "timeout";
          const msg =
            abortState.trigger === "idle"
              ? `Delegated span '${childSpanId}' exceeded idle watchdog`
              : `Delegated span '${childSpanId}' aborted`;
          finalErrorSummary = { code: "IDLE_TIMEOUT", message: msg };
          throw new PolicyGuardError("IDLE_TIMEOUT", msg, {
            stage: 8,
            ...(finalUntrustedSource !== null
              ? { details: { untrusted_source: finalUntrustedSource } }
              : {}),
          });
        }

        finalGuardCode = "INTERNAL_ERROR";
        finalSpanStatus = "failed";
        const errMsg = err instanceof Error ? err.message : String(err);
        finalErrorSummary = {
          code: "INTERNAL_ERROR",
          message: errMsg,
        };
        if (finalUntrustedSource !== null) {
          throw new PolicyGuardError("INTERNAL_ERROR", errMsg, {
            stage: 8,
            details: { untrusted_source: finalUntrustedSource },
          });
        }
        throw err;
      } finally {
        if (hardTimer !== null) clearTimeout(hardTimer);
        if (idleTimer !== null) clearTimeout(idleTimer);
        if (parentAbortListenerAttached) {
          execCtx.signal.removeEventListener("abort", onParentAbort);
        }
        runtime.delegationControllers.unregister(childSpanId);

        if (adapter !== null) {
          await adapter.cancel(childSpanId).catch(() => {});
          await adapter.dispose().catch(() => {});
        }

        if (worktreeCreation !== null && finalizedWorktree === null) {
          await runtime.worktreeManager
            .finalizeWorktree(worktreeCreation.record.worktreeId, {
              retain: execCtx.input.retain_worktree,
              interrupted: true,
            })
            .catch(() => {});
        }

        if (persistedTrace) {
          const durationMs = Math.max(0, Math.round(performance.now() - startPerf));
          runtime.traceRepo.settleSpan({
            spanId: childSpanId,
            status: finalSpanStatus,
            riskTier: execCtx.riskTier,
            guardCode: finalGuardCode,
            untrustedSource: finalUntrustedSource,
            outputSummary: finalOutputSummary,
            errorSummary: finalErrorSummary,
            durationMs,
            tokensIn,
            tokensOut,
            usdCost,
          });
        } else {
          runtime.traceRepo.releaseUnboundReservation(childSpanId, {
            tokensIn,
            tokensOut,
            usdCost,
          });
        }
      }
    },
  };

  const agentsList: McpToolDefinition<AgentsListInput, Record<string, unknown>> = {
    name: "blackveil_agents_list",
    aliases: ["agents_list"],
    description:
      "List configured AI agents (built-in presets and custom/*), capabilities, network scope, cost tier, and optional health status.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["bridge", "coding", "operator", "full"],
    inputZodSchema: AgentsListInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, AgentsListInputSchema),
    policyDescriptor: {
      toolName: "blackveil_agents_list",
      category: "delegation",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      inputSchema: AgentsListInputSchema,
      classifyRisk: () => ({
        baseTier: 1,
        reason: "Read-only agent registry listing",
      }),
    },
    execute: async (execCtx, runtime) => {
      if (execCtx.input.include_health) {
        await runtime.agentRegistry.checkAllHealth();
      }
      let summaries = await runtime.agentRegistry.getAgentSummaries();
      if (!execCtx.input.include_disabled) {
        summaries = summaries.filter((a) => a.enabled);
      }
      if (execCtx.input.capability !== undefined) {
        const cap = execCtx.input.capability.trim();
        summaries = summaries.filter((a) => a.capabilities.includes(cap));
      }
      return {
        agents: summaries,
        count: summaries.length,
        local_only: runtime.getLocalOnly(),
      };
    },
  };

  const traceStatus: McpToolDefinition<TraceStatusInput, Record<string, unknown>> = {
    name: "blackveil_trace_status",
    aliases: ["trace_status"],
    description:
      "Inspect the active Call-Tree trace, remaining token/USD budget, depth, child span statuses, and active file locks.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["bridge", "coding", "operator", "full"],
    inputZodSchema: TraceStatusInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, TraceStatusInputSchema),
    policyDescriptor: {
      toolName: "blackveil_trace_status",
      category: "delegation",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      inputSchema: TraceStatusInputSchema,
      classifyRisk: () => ({
        baseTier: 1,
        reason: "Read-only trace status lookup",
      }),
    },
    execute: async (execCtx, runtime) => {
      const targetTraceId = execCtx.input.trace_id ?? execCtx.context.trace_id;
      const tree = runtime.traceRepo.getTraceWithSpans(targetTraceId);
      const activeLocks = runtime.fileLockManager
        .listActiveLocks(
          execCtx.context.workspace_id ? { workspaceId: execCtx.context.workspace_id } : {},
        )
        .map((l) => ({
          canonical_path: l.canonicalPath,
          mode: l.mode,
          span_id: l.spanId,
          agent_id: l.agentId,
          expires_at: new Date(l.expiresAt).toISOString(),
        }));

      if (!tree) {
        return {
          trace_id: targetTraceId,
          persisted: false,
          current_depth: execCtx.context.depth,
          remaining_tokens: execCtx.context.remaining_tokens,
          remaining_usd: execCtx.context.remaining_usd,
          untrusted_source: execCtx.context.untrusted_source,
          spans: [],
          active_locks: activeLocks,
        };
      }

      return {
        trace_id: tree.trace.traceId,
        persisted: true,
        trace: toTraceSummaryDto(tree.trace),
        current_depth: execCtx.context.depth,
        remaining_tokens: Math.max(0, tree.trace.tokenCap - tree.trace.tokensUsed),
        remaining_usd: Math.max(0, tree.trace.usdCap - tree.trace.usdUsed),
        untrusted_source: tree.trace.untrustedSource ?? execCtx.context.untrusted_source,
        spans: tree.spans.map(toSpanSummaryDto),
        active_locks: activeLocks,
      };
    },
  };

  // Validate unused imports cleanly: ensure AgentIdSchema / path helpers stay tight.
  void AgentIdSchema;
  void canonicalizeTargetPath;
  void isPathWithinRoot;
  void toAgentHealthResultDto;

  return [delegateTask, agentsList, traceStatus] as McpToolDefinition[];
}
