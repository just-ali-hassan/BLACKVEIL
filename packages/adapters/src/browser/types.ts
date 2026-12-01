import type { DnsLookupFn, EffectivePolicy, SecretRedactionFilter } from "@blackveil/core";
import type { RustDriverRpcClient } from "../rust-driver-rpc/client.js";

export const DEFAULT_BROWSER_IDLE_TIMEOUT_MS = 5 * 60 * 1000;
export const DEFAULT_BROWSER_LAUNCH_TIMEOUT_MS = 15_000;
export const DEFAULT_BROWSER_ACTION_TIMEOUT_MS = 15_000;
export const DEFAULT_BROWSER_EVALUATE_TIMEOUT_MS = 5_000;
export const MAX_BROWSER_EVALUATE_TIMEOUT_MS = 15_000;
export const MAX_BROWSER_EVALUATE_EXPRESSION_CHARS = 16_384;
export const DEFAULT_BROWSER_MAX_PAGES = 4;

export const DEFAULT_SCREENSHOT_WIDTH = 1280;
export const DEFAULT_SCREENSHOT_HEIGHT = 720;
export const MAX_SCREENSHOT_WIDTH = 1920;
export const MAX_SCREENSHOT_HEIGHT = 1080;
export const HARD_MAX_SCREENSHOT_DIMENSION = 4096;
export const DEFAULT_SCREENSHOT_MAX_BYTES = 2 * 1024 * 1024;
export const HARD_MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024;

export const DEFAULT_EXTRACTED_CONTENT_MAX_BYTES = 32 * 1024;
export const HARD_MAX_EXTRACTED_CONTENT_BYTES = 256 * 1024;
export const MAX_NETWORK_LOG_ENTRIES = 200;
export const MAX_CONSOLE_LOG_ENTRIES = 200;
export const MAX_ACTION_HISTORY_ENTRIES = 500;
export const MAX_NETWORK_BODY_CAPTURE_BYTES = 64 * 1024;

/**
 * Standard restricted ports blocked by Chromium and BLACKVEIL anti-SSRF policy.
 */
export const RESTRICTED_BROWSER_PORTS: ReadonlySet<number> = new Set([
  1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102,
  103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 138, 139, 143, 161, 179, 389, 427,
  445, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989,
  990, 993, 995, 1719, 1720, 1723, 2049, 3389, 3659, 4045, 5060, 5061, 5900, 6000, 6566, 6665, 6666,
  6667, 6668, 6669, 6697, 10080,
]);

export interface BrowserSecurityAuditEvent {
  readonly eventType: string;
  readonly errorCode?: string;
  readonly status: "blocked" | "ok";
  readonly level: "info" | "warn" | "error";
  readonly summary: string;
  readonly meta?: Record<string, unknown>;
}

export interface BrowserGuardOptions {
  readonly localOnly?: boolean;
  readonly daemonPort?: number;
  readonly policy?: EffectivePolicy;
  readonly extraBlacklistedDomains?: readonly string[];
  readonly extraRestrictedPorts?: readonly number[];
  readonly lookupFn?: DnsLookupFn;
  readonly onSecurityAudit?: (event: BrowserSecurityAuditEvent) => void;
}

export interface ValidateBrowserUrlContext {
  readonly context?: "navigation" | "subresource";
  readonly resourceType?: string;
  readonly localOnly?: boolean;
  readonly daemonPort?: number;
}

export interface ValidatedBrowserUrl {
  readonly rawUrl: string;
  readonly href: string;
  readonly origin: string;
  readonly protocol: "http:" | "https:" | "about:" | "data:" | "ws:" | "wss:";
  readonly hostname: string;
  readonly port: number | null;
  readonly isAboutBlank: boolean;
  readonly isInlineSafeImage: boolean;
  readonly isLoopback: boolean;
  readonly resolvedIps: readonly string[];
}

export interface BrowserBackendOptions {
  readonly blackveilHome: string;
  readonly profileId?: string;
  readonly executablePath?: string;
  readonly headless?: boolean;
  readonly idleTimeoutMs?: number;
  readonly launchTimeoutMs?: number;
  readonly actionTimeoutMs?: number;
  readonly maxPages?: number;
  readonly viewportWidth?: number;
  readonly viewportHeight?: number;
  readonly localOnly?: boolean;
  readonly getLocalOnly?: () => boolean;
  readonly daemonPort?: number;
  readonly getDaemonPort?: () => number;
  readonly policy?: EffectivePolicy;
  readonly extraBlacklistedDomains?: readonly string[];
  readonly lookupFn?: DnsLookupFn;
  readonly redactor?: SecretRedactionFilter;
  readonly getDriverClient?: () => RustDriverRpcClient | null;
  /**
   * Fail closed unless Rust `blackveil-driver` Job Object containment is ready.
   * Defaults to `true` whenever `getDriverClient` is provided (and always `true` unless
   * `allowDirectSpawnFallback: true` is explicitly set for isolated tests).
   */
  readonly requireDriverContainment?: boolean;
  /**
   * Test-only opt-in permitting direct `child_process.spawn` fallback with synchronous
   * `taskkill /T /F` containment when no `blackveil-driver` instance is attached.
   */
  readonly allowDirectSpawnFallback?: boolean;
  readonly spanId?: string;
  readonly allowEvaluate?: boolean;
  readonly onSecurityAudit?: (event: BrowserSecurityAuditEvent) => void;
}

export interface BrowserPageInfo {
  readonly pageId: string;
  readonly targetId: string;
  readonly url: string;
  readonly title: string;
  readonly active: boolean;
}

export interface NavigateOptions {
  readonly pageId?: string;
  readonly timeoutMs?: number;
  readonly waitUntil?: "load" | "domcontentloaded";
}

export interface NavigateResult {
  readonly pageId: string;
  readonly url: string;
  readonly title: string;
  readonly status: number | null;
  readonly untrustedSource: string;
}

export interface ClickOptions {
  readonly pageId?: string;
  readonly timeoutMs?: number;
}

export interface TypeOptions {
  readonly pageId?: string;
  readonly clear?: boolean;
  readonly sensitive?: boolean;
  readonly timeoutMs?: number;
}

export interface TypeResult {
  readonly pageId: string;
  readonly selector: string;
  readonly isSensitiveField: boolean;
  readonly length: number;
}

export interface PressKeyOptions {
  readonly pageId?: string;
  readonly modifiers?: readonly ("Alt" | "Control" | "Meta" | "Shift")[];
}

export interface EvaluateOptions {
  readonly pageId?: string;
  readonly timeoutMs?: number;
  readonly maxOutputBytes?: number;
  readonly nonce?: string;
}

export interface EvaluateResult {
  readonly pageId: string;
  readonly url: string;
  /** Redacted evaluation payload wrapped in `<blackveil_untrusted_data>`. */
  readonly result: string;
  readonly nonce: string;
  readonly source: string;
  readonly truncated: boolean;
  readonly redactionCount: number;
}

export interface ScreenshotOptions {
  readonly pageId?: string;
  readonly format?: "png" | "jpeg";
  readonly quality?: number;
  readonly fullPage?: boolean;
  readonly maxWidth?: number;
  readonly maxHeight?: number;
  readonly maxBytes?: number;
}

export interface ScreenshotResult {
  readonly pageId: string;
  readonly url: string;
  readonly format: "png" | "jpeg";
  readonly mimeType: "image/png" | "image/jpeg";
  readonly width: number;
  readonly height: number;
  readonly byteLength: number;
  readonly sha256: string;
  readonly dataBase64: string;
}

export interface ExtractContentOptions {
  readonly pageId?: string;
  readonly includeHtml?: boolean;
  readonly includeLinks?: boolean;
  readonly maxBytes?: number;
  readonly nonce?: string;
}

export interface ExtractedHeading {
  readonly level: number;
  readonly text: string;
}

export interface ExtractedLink {
  readonly text: string;
  readonly href: string;
}

export interface ExtractContentResult {
  readonly pageId: string;
  readonly url: string;
  /** Redacted readable page text wrapped in `<blackveil_untrusted_data>`. */
  readonly content: string;
  /** Optional redacted HTML wrapped in `<blackveil_untrusted_data>`. */
  readonly html?: string;
  /** Single redacted JSON envelope `{ title, headings, links }` wrapped in `<blackveil_untrusted_data>`. */
  readonly structured: string;
  readonly nonce: string;
  readonly source: string;
  readonly truncated: boolean;
  readonly redactionCount: number;
}

export interface BrowserConsoleLogEntry {
  readonly pageId: string;
  readonly level: string;
  /** Redacted console message wrapped in `<blackveil_untrusted_data>`. */
  readonly text: string;
  readonly nonce: string;
  readonly timestamp: number;
  readonly sourceUrl?: string;
}

export interface BrowserNetworkLogEntry {
  readonly pageId: string;
  readonly requestId: string;
  /** Redacted URL wrapped in `<blackveil_untrusted_data>`. */
  readonly url: string;
  readonly method: string;
  readonly resourceType: string;
  readonly status: number | null;
  readonly mimeType?: string;
  readonly blockedReason?: string;
  /** Redacted response body wrapped in `<blackveil_untrusted_data>`. */
  readonly responseBody?: string;
  readonly nonce: string;
  readonly truncated?: boolean;
  readonly timestamp: number;
}

export interface BrowserActionHistoryEntry {
  readonly action:
    | "navigate"
    | "click"
    | "type"
    | "pressKey"
    | "evaluate"
    | "screenshot"
    | "extractContent";
  readonly pageId: string;
  readonly target: string;
  readonly isSensitive?: boolean;
  readonly timestamp: number;
}
