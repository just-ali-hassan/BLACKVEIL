import {
  BrowserBackend,
  type BrowserSecurityAuditEvent,
  type RustDriverRpcClient,
} from "@blackveil/adapters";
import {
  type EffectivePolicy,
  PolicyGuardError,
  type SecretRedactionFilter,
} from "@blackveil/core";
import { deriveShortId } from "@blackveil/shared";

export interface DaemonBrowserManagerOptions {
  readonly blackveilHome: string;
  readonly getLocalOnly: () => boolean;
  readonly getDaemonPort: () => number;
  readonly getEffectivePolicy: () => EffectivePolicy;
  readonly redactor: SecretRedactionFilter;
  readonly getDriverClient: () => RustDriverRpcClient | null;
  readonly isPanicHalted?: () => boolean;
  readonly executablePath?: string;
  readonly idleTimeoutMs?: number;
  readonly onSecurityAudit?: (event: BrowserSecurityAuditEvent) => void;
}

interface ManagedBrowserSession {
  readonly traceId: string;
  readonly profileId: string;
  readonly isLive: boolean;
  readonly backend: BrowserBackend;
}

/**
 * Manages lazy-launched, Job-Object-contained `BrowserBackend` sessions per `trace_id`
 * strictly under `BLACKVEIL_HOME/browser_profiles/` (`docs/ARCHITECTURE.md` §9.1).
 *
 * Production daemon invariant: `requireDriverContainment: true` and
 * `allowDirectSpawnFallback: false` (never falls back to uncontained child spawn).
 */
export class DaemonBrowserManager {
  private readonly options: DaemonBrowserManagerOptions;
  private readonly sessions = new Map<string, ManagedBrowserSession>();
  private disposed = false;

  constructor(options: DaemonBrowserManagerOptions) {
    this.options = options;
  }

  get activeCount(): number {
    let count = 0;
    for (const entry of this.sessions.values()) {
      if (entry.backend.isRunning()) {
        count += 1;
      }
    }
    return count;
  }

  isLiveTrace(traceId: string): boolean {
    return this.sessions.get(traceId)?.isLive ?? false;
  }

  getActivePageUrl(traceId: string, pageId?: string): string | null {
    const session = this.sessions.get(traceId);
    if (!session?.backend.isRunning()) {
      return null;
    }
    const pages = session.backend.listPages();
    if (pages.length === 0) return null;
    if (pageId !== undefined) {
      return pages.find((p) => p.pageId === pageId)?.url ?? null;
    }
    return (pages.find((p) => p.active) ?? pages[0])?.url ?? null;
  }

  private assertNotHaltedOrDisposed(signal?: AbortSignal): void {
    if (this.disposed || this.options.isPanicHalted?.()) {
      throw new PolicyGuardError(
        "PANIC_HALT_ACTIVE",
        "Browser launch blocked: daemon is in panic_halt or disposed",
        { stage: 8 },
      );
    }
    if (signal?.aborted) {
      throw new PolicyGuardError("IDLE_TIMEOUT", "Browser operation aborted prior to launch", {
        stage: 8,
      });
    }
  }

  async getOrCreateBackend(params: {
    readonly traceId: string;
    readonly spanId: string;
    readonly isLive?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<BrowserBackend> {
    this.assertNotHaltedOrDisposed(params.signal);

    const driver = this.options.getDriverClient();
    if (driver?.currentStatus !== "ready") {
      throw new PolicyGuardError(
        "SAFE_MODE_ACTIVE",
        "blackveil-driver is unavailable; browser sessions require Job Object containment",
        { stage: 8, retryable: true },
      );
    }

    const requestedLive = params.isLive === true;
    const existing = this.sessions.get(params.traceId);
    if (existing) {
      if (existing.isLive === requestedLive && existing.backend.isRunning()) {
        this.assertNotHaltedOrDisposed(params.signal);
        return existing.backend;
      }
      if (!existing.backend.isRunning() || existing.isLive !== requestedLive) {
        this.sessions.delete(params.traceId);
        await existing.backend
          .close(existing.isLive !== requestedLive ? "mode_switch" : "stale_session")
          .catch(() => {});
      }
    }

    // Re-check immediately after async teardown before allocating a new BrowserBackend
    this.assertNotHaltedOrDisposed(params.signal);

    const profileId = `bv_${deriveShortId(params.traceId)}${requestedLive ? "_live" : ""}`;
    const backend = new BrowserBackend({
      blackveilHome: this.options.blackveilHome,
      profileId,
      ...(this.options.executablePath !== undefined
        ? { executablePath: this.options.executablePath }
        : {}),
      headless: !requestedLive,
      ...(this.options.idleTimeoutMs !== undefined
        ? { idleTimeoutMs: this.options.idleTimeoutMs }
        : {}),
      getLocalOnly: this.options.getLocalOnly,
      getDaemonPort: this.options.getDaemonPort,
      policy: this.options.getEffectivePolicy(),
      redactor: this.options.redactor,
      getDriverClient: this.options.getDriverClient,
      requireDriverContainment: true,
      allowDirectSpawnFallback: false,
      spanId: params.spanId,
      ...(this.options.onSecurityAudit !== undefined
        ? { onSecurityAudit: this.options.onSecurityAudit }
        : {}),
    });

    if (this.disposed || this.options.isPanicHalted?.() || params.signal?.aborted) {
      await backend.close("panic_halt_before_launch").catch(() => {});
      this.assertNotHaltedOrDisposed(params.signal);
    }

    this.sessions.set(params.traceId, {
      traceId: params.traceId,
      profileId,
      isLive: requestedLive,
      backend,
    });

    return backend;
  }

  getExistingBackend(traceId: string): BrowserBackend | null {
    return this.sessions.get(traceId)?.backend ?? null;
  }

  async closePageOrSession(params: {
    readonly traceId: string;
    readonly pageId?: string;
    readonly closeSession?: boolean;
  }): Promise<{ closed_session: boolean; closed_page_id: string | null; remaining_pages: number }> {
    const entry = this.sessions.get(params.traceId);
    if (!entry) {
      return { closed_session: false, closed_page_id: null, remaining_pages: 0 };
    }

    if (params.closeSession === true || params.pageId === undefined) {
      await this.closeTrace(params.traceId, "mcp_browser_close");
      return { closed_session: true, closed_page_id: null, remaining_pages: 0 };
    }

    await entry.backend.closePage(params.pageId);
    const remaining = entry.backend.listPages().length;
    if (remaining === 0) {
      await this.closeTrace(params.traceId, "last_tab_closed");
      return { closed_session: true, closed_page_id: params.pageId, remaining_pages: 0 };
    }

    return {
      closed_session: false,
      closed_page_id: params.pageId,
      remaining_pages: remaining,
    };
  }

  async closeTrace(traceId: string, reason = "trace_closed"): Promise<number> {
    const entry = this.sessions.get(traceId);
    if (!entry) return 0;
    this.sessions.delete(traceId);
    await entry.backend.close(reason).catch(() => {});
    return 1;
  }

  async closeAll(reason = "shutdown"): Promise<number> {
    const entries = [...this.sessions.values()];
    this.sessions.clear();
    if (entries.length === 0) return 0;
    await Promise.allSettled(entries.map((entry) => entry.backend.close(reason)));
    return entries.length;
  }

  async dispose(): Promise<void> {
    this.disposed = true;
    await this.closeAll("disposed");
  }
}
