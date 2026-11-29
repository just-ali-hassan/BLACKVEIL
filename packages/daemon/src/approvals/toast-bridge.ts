import { spawn } from "node:child_process";
import type {
  RustDriverRpcClient,
  ToastActionNotification,
  ToastShowApprovalParams,
} from "@blackveil/adapters";
import type { ApprovalManager, ApprovalRecord, SecretRedactionFilter } from "@blackveil/core";
import type { LoopbackAuthService } from "../auth/session.js";
import type { DaemonLogger } from "../logging/logger.js";

export type BrowserUrlOpener = (url: string) => void | Promise<void>;

export interface ToastBridgeOptions {
  readonly approvalManager: ApprovalManager;
  readonly authService: LoopbackAuthService;
  readonly redactor: SecretRedactionFilter;
  readonly logger: DaemonLogger;
  readonly getDriverClient: () => RustDriverRpcClient | null;
  readonly getBoundPort: () => number;
  readonly openBrowserUrl?: BrowserUrlOpener;
}

/**
 * Default OS launcher using direct argv (no shell interpolation) when Toast `Inspect & Approve`
 * is clicked on Windows.
 */
export function defaultOpenBrowserUrl(url: string): void {
  if (process.platform === "win32") {
    const child = spawn("rundll32.exe", ["url.dll,FileProtocolHandler", url], {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
    });
    child.unref();
    return;
  }
  const cmd = process.platform === "darwin" ? "open" : "xdg-open";
  const child = spawn(cmd, [url], {
    detached: true,
    stdio: "ignore",
  });
  child.unref();
}

/**
 * Builds a strictly sanitized `toast.show_approval` payload containing ONLY:
 * - opaque `approval_id`
 * - generic safe prompt text (zero secrets, zero raw paths, zero raw commands).
 */
export function buildSafeToastApprovalParams(
  approval: ApprovalRecord,
  redactor: SecretRedactionFilter,
): ToastShowApprovalParams {
  const safeAgent = redactor.redactText(approval.agentId).text;
  const safeTrigger = redactor.redactText(approval.riskTrigger).text;
  const reversibilityLabel =
    approval.reversibility === "irreversible" ? "Irreversible" : "Reversible";

  return {
    approval_id: approval.approvalId,
    agent_name: safeAgent,
    risk_trigger: safeTrigger,
    reversibility: reversibilityLabel,
    summary: "Tier-3 action requires approval. Inspect in Control Center.",
    expires_at_ms: approval.expiresAt,
  };
}

/**
 * Bridges `ApprovalManager` lifecycle events with `blackveil-driver` WinRT Toasts:
 * - Shows opaque Toast notifications on pending Tier-3 approvals.
 * - Dismisses active Toasts cleanly on decision, TTL expiry, or panic revocation.
 * - Handles `driver.toast_action` (`deny` -> immediate deny; `inspect` -> single-use ticket deep-link).
 */
export class ApprovalToastBridge {
  private readonly approvalManager: ApprovalManager;
  private readonly authService: LoopbackAuthService;
  private readonly redactor: SecretRedactionFilter;
  private readonly logger: DaemonLogger;
  private readonly getDriverClient: () => RustDriverRpcClient | null;
  private readonly getBoundPort: () => number;
  private readonly openBrowserUrl: BrowserUrlOpener;

  constructor(options: ToastBridgeOptions) {
    this.approvalManager = options.approvalManager;
    this.authService = options.authService;
    this.redactor = options.redactor;
    this.logger = options.logger;
    this.getDriverClient = options.getDriverClient;
    this.getBoundPort = options.getBoundPort;
    this.openBrowserUrl = options.openBrowserUrl ?? defaultOpenBrowserUrl;
  }

  async showApprovalToast(approval: ApprovalRecord): Promise<void> {
    const driver = this.getDriverClient();
    if (driver?.currentStatus !== "ready") {
      return;
    }

    const params = buildSafeToastApprovalParams(approval, this.redactor);
    try {
      await driver.toast.showApproval(params);
    } catch (err) {
      this.logger.warn("approvals.toast", "Failed to display approval Toast notification", {
        approval_id: approval.approvalId,
        error_message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  async dismissApprovalToast(approvalId: string): Promise<void> {
    const driver = this.getDriverClient();
    if (driver?.currentStatus !== "ready") {
      return;
    }
    try {
      await driver.toast.dismiss({ approval_id: approvalId });
    } catch {
      // Best-effort dismissal (e.g. already dismissed by user or headless session)
    }
  }

  async handleToastAction(notif: ToastActionNotification): Promise<void> {
    if (notif.action === "deny") {
      try {
        this.approvalManager.decide(notif.approval_id, {
          decision: "deny",
          note: "Denied via Windows Toast",
          actor: "toast:deny",
        });
      } catch {
        // Ignore ALREADY_DECIDED / NOT_FOUND if approval already expired or resolved
      }
      await this.dismissApprovalToast(notif.approval_id);
      return;
    }

    if (notif.action === "inspect") {
      const port = this.getBoundPort();
      if (port <= 0) return;

      const minted = this.authService.mintTicket();
      const nextTarget = `/?approval=${encodeURIComponent(notif.approval_id)}`;
      const deepLinkUrl = `http://127.0.0.1:${port}/auth/callback?ticket=${encodeURIComponent(
        minted.ticket,
      )}&next=${encodeURIComponent(nextTarget)}`;

      this.logger.info("approvals.toast", "Opening Control Center deep-link for Tier-3 approval", {
        approval_id: notif.approval_id,
      });

      await Promise.resolve(this.openBrowserUrl(deepLinkUrl)).catch((err) => {
        this.logger.warn("approvals.toast", "Failed to launch browser for Toast inspect action", {
          approval_id: notif.approval_id,
          error_message: err instanceof Error ? err.message : String(err),
        });
      });
    }
  }
}
