import { type ChildProcess, execFile, execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import { promisify } from "node:util";
import {
  DEFAULT_BLACKLISTED_DOMAINS,
  PolicyGuardError,
  SecretRedactionFilter,
  wrapUntrustedData,
} from "@blackveil/core";
import type {
  JobExitedNotification,
  ProcOutputNotification,
  RustDriverRpcClient,
} from "../rust-driver-rpc/index.js";
import { BrowserGuard, CONFUSABLE_CHAR_MAP } from "./browser-guard.js";
import { CdpClient } from "./cdp-client.js";
import {
  clearIsolatedProfileTransientState,
  discoverBrowserExecutable,
  type IsolatedProfilePaths,
  prepareIsolatedBrowserProfile,
} from "./profile-manager.js";
import {
  type BrowserActionHistoryEntry,
  type BrowserBackendOptions,
  type BrowserConsoleLogEntry,
  type BrowserNetworkLogEntry,
  type BrowserPageInfo,
  type ClickOptions,
  DEFAULT_BROWSER_ACTION_TIMEOUT_MS,
  DEFAULT_BROWSER_EVALUATE_TIMEOUT_MS,
  DEFAULT_BROWSER_IDLE_TIMEOUT_MS,
  DEFAULT_BROWSER_LAUNCH_TIMEOUT_MS,
  DEFAULT_BROWSER_MAX_PAGES,
  DEFAULT_EXTRACTED_CONTENT_MAX_BYTES,
  DEFAULT_SCREENSHOT_HEIGHT,
  DEFAULT_SCREENSHOT_MAX_BYTES,
  DEFAULT_SCREENSHOT_WIDTH,
  type EvaluateOptions,
  type EvaluateResult,
  type ExtractContentOptions,
  type ExtractContentResult,
  type ExtractedHeading,
  type ExtractedLink,
  HARD_MAX_EXTRACTED_CONTENT_BYTES,
  HARD_MAX_SCREENSHOT_BYTES,
  HARD_MAX_SCREENSHOT_DIMENSION,
  MAX_ACTION_HISTORY_ENTRIES,
  MAX_BROWSER_EVALUATE_EXPRESSION_CHARS,
  MAX_BROWSER_EVALUATE_TIMEOUT_MS,
  MAX_CONSOLE_LOG_ENTRIES,
  MAX_NETWORK_BODY_CAPTURE_BYTES,
  MAX_NETWORK_LOG_ENTRIES,
  MAX_SCREENSHOT_HEIGHT,
  MAX_SCREENSHOT_WIDTH,
  type NavigateOptions,
  type NavigateResult,
  type PressKeyOptions,
  RESTRICTED_BROWSER_PORTS,
  type ScreenshotOptions,
  type ScreenshotResult,
  type TypeOptions,
  type TypeResult,
} from "./types.js";

const execFileAsync = promisify(execFile);

const BROWSER_ENV_ALLOWLIST = [
  "PATH",
  "PATHEXT",
  "SYSTEMROOT",
  "WINDIR",
  "COMSPEC",
  "TEMP",
  "TMP",
  "USERPROFILE",
  "HOME",
  "HOMEDRIVE",
  "HOMEPATH",
  "APPDATA",
  "LOCALAPPDATA",
  "SYSTEMDRIVE",
  "PROGRAMFILES",
  "PROGRAMFILES(X86)",
  "PROGRAMDATA",
] as const;

const SENSITIVE_AUTOCOMPLETE_VALUES = new Set([
  "current-password",
  "new-password",
  "one-time-code",
  "cc-number",
  "cc-csc",
  "cc-exp",
  "cc-exp-month",
  "cc-exp-year",
]);

const SENSITIVE_URL_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "id_token",
  "refresh_token",
  "api_key",
  "apikey",
  "secret",
  "password",
  "passwd",
  "passphrase",
  "auth",
  "key",
  "credential",
  "session",
]);

const TEXT_RESPONSE_MIME_REGEX =
  /^(?:text\/|application\/(?:json|javascript|ecmascript|xml|xhtml\+xml|x-www-form-urlencoded))/i;

const FORBIDDEN_EVALUATE_PATTERNS = [
  /\bimport\s*\(/,
  /\bnavigator\s*\.\s*sendBeacon\b/,
  /\bwindow\s*\.\s*open\b/,
  /\bWebSocket\b/,
  /\bEventSource\b/,
];

interface KeyDescriptor {
  readonly key: string;
  readonly code: string;
  readonly keyCode: number;
  readonly text?: string;
}

const SPECIAL_KEY_MAP: Record<string, KeyDescriptor> = {
  Enter: { key: "Enter", code: "Enter", keyCode: 13, text: "\r" },
  Tab: { key: "Tab", code: "Tab", keyCode: 9 },
  Escape: { key: "Escape", code: "Escape", keyCode: 27 },
  Backspace: { key: "Backspace", code: "Backspace", keyCode: 8 },
  Delete: { key: "Delete", code: "Delete", keyCode: 46 },
  ArrowUp: { key: "ArrowUp", code: "ArrowUp", keyCode: 38 },
  ArrowDown: { key: "ArrowDown", code: "ArrowDown", keyCode: 40 },
  ArrowLeft: { key: "ArrowLeft", code: "ArrowLeft", keyCode: 37 },
  ArrowRight: { key: "ArrowRight", code: "ArrowRight", keyCode: 39 },
  Home: { key: "Home", code: "Home", keyCode: 36 },
  End: { key: "End", code: "End", keyCode: 35 },
  PageUp: { key: "PageUp", code: "PageUp", keyCode: 33 },
  PageDown: { key: "PageDown", code: "PageDown", keyCode: 34 },
  Space: { key: " ", code: "Space", keyCode: 32, text: " " },
  " ": { key: " ", code: "Space", keyCode: 32, text: " " },
};

interface ManagedPage {
  readonly pageId: string;
  readonly targetId: string;
  readonly sessionId: string;
  mainFrameId: string | null;
  url: string;
  title: string;
  mainDocStatus: number | null;
  lastBlockedError: PolicyGuardError | null;
  readonly visitedOrigins: Set<string>;
  readonly requestMeta: Map<
    string,
    { url: string; method: string; resourceType: string; mimeType?: string }
  >;
  readonly loadWaiters: Set<() => void>;
  readonly domReadyWaiters: Set<() => void>;
}

interface StoredConsoleLog {
  readonly pageId: string;
  readonly level: string;
  readonly redactedText: string;
  readonly redactedSourceUrl: string;
  readonly timestamp: number;
}

interface StoredNetworkLog {
  readonly pageId: string;
  readonly requestId: string;
  readonly redactedUrl: string;
  readonly method: string;
  readonly resourceType: string;
  readonly status: number | null;
  readonly mimeType?: string;
  readonly blockedReason?: string;
  readonly redactedBody?: string;
  readonly truncated?: boolean;
  readonly timestamp: number;
}

function clampUtf8(input: string, maxBytes: number): { text: string; truncated: boolean } {
  if (Buffer.byteLength(input, "utf8") <= maxBytes) {
    return { text: input, truncated: false };
  }
  const sliced = Buffer.from(input, "utf8").subarray(0, maxBytes).toString("utf8");
  return { text: sliced, truncated: true };
}

function buildScrubbedBrowserEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of BROWSER_ENV_ALLOWLIST) {
    const val = process.env[key];
    if (val !== undefined) {
      out[key] = val;
    }
  }
  return out;
}

function parseDevToolsWsUrl(text: string): string | null {
  const match =
    /DevTools listening on (ws:\/\/127\.0\.0\.1:\d+\/devtools\/browser\/[^\s\r\n]+)/i.exec(text);
  return match?.[1] ?? null;
}

async function terminateProcessTreeFallback(pid: number): Promise<void> {
  if (pid <= 0) return;
  if (process.platform === "win32") {
    try {
      await execFileAsync("taskkill.exe", ["/T", "/F", "/PID", String(pid)], {
        windowsHide: true,
        timeout: 5_000,
      });
    } catch {
      // Process may already have exited
    }
    return;
  }
  try {
    process.kill(pid, "SIGKILL");
  } catch {
    // Process may already have exited
  }
}

function terminateProcessTreeSync(pid: number): void {
  if (pid <= 0) return;
  if (process.platform === "win32") {
    try {
      execFileSync("taskkill.exe", ["/T", "/F", "/PID", String(pid)], {
        windowsHide: true,
        timeout: 3_000,
      });
      return;
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // ignore
      }
      return;
    }
  }
  try {
    process.kill(pid, "SIGKILL");
  } catch {
    // ignore
  }
}

/**
 * Generates an immutable page/worker bootstrap script injected before document scripts run.
 * Intercepts `WebSocket` and `EventSource` to enforce `local_only`, `daemonPort`,
 * restricted port, and domain blacklist rules before any socket is opened.
 */
function buildNetworkBootstrapGuardScript(options: {
  readonly localOnly: boolean;
  readonly daemonPort: number | undefined;
  readonly blacklistedRules: readonly string[];
}): string {
  const restrictedPorts = [...RESTRICTED_BROWSER_PORTS];
  const domainRules = options.blacklistedRules.map((r) => r.trim().toLowerCase());
  const confusables = CONFUSABLE_CHAR_MAP;

  return `(() => {
    const LOCAL_ONLY = ${JSON.stringify(options.localOnly)};
    const DAEMON_PORT = ${JSON.stringify(options.daemonPort ?? null)};
    const RESTRICTED_PORTS = new Set(${JSON.stringify(restrictedPorts)});
    const DOMAIN_RULES = ${JSON.stringify(domainRules)};
    const CONFUSABLE_MAP = ${JSON.stringify(confusables)};
    const BANK_REGEX = /(?:^|[.-])(onlinebanking|netbanking|ebanking|mybank|bank)(?:[.-]|$)/;

    const isLoopbackHost = (raw) => {
      const h = String(raw || "").replace(/^\\[|\\]$/g, "").replace(/\\.+$/, "").toLowerCase();
      if (h === "localhost" || h === "::1" || h === "0:0:0:0:0:0:0:1" || h === "127.0.0.1") return true;
      if (/^127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}$/.test(h)) return true;
      return false;
    };

    const toSkeleton = (host) => {
      let out = "";
      for (const ch of String(host || "").normalize("NFKC")) {
        out += CONFUSABLE_MAP[ch] || ch;
      }
      return out.normalize("NFKD").replace(/[\\u0300-\\u036f]/g, "").toLowerCase();
    };

    const assertSocketAllowed = (rawUrl, kind) => {
      const base = (typeof globalThis.location !== "undefined" && globalThis.location.href) ? globalThis.location.href : "http://127.0.0.1/";
      const parsed = new URL(String(rawUrl), base);
      const proto = parsed.protocol.toLowerCase();
      if (kind === "ws" && proto !== "ws:" && proto !== "wss:") {
        throw new DOMException("BLACKVEIL blocked non-WebSocket scheme: " + proto, "SecurityError");
      }
      if (kind === "es" && proto !== "http:" && proto !== "https:") {
        throw new DOMException("BLACKVEIL blocked EventSource scheme: " + proto, "SecurityError");
      }
      const host = parsed.hostname.replace(/^\\[|\\]$/g, "").replace(/\\.+$/, "").toLowerCase();
      const port = parsed.port ? Number.parseInt(parsed.port, 10) : (proto === "https:" || proto === "wss:" ? 443 : 80);
      if (RESTRICTED_PORTS.has(port)) {
        throw new DOMException("BLACKVEIL blocked restricted port: " + port, "SecurityError");
      }
      const loopback = isLoopbackHost(host);
      if (DAEMON_PORT !== null && DAEMON_PORT > 0 && loopback && port === DAEMON_PORT) {
        throw new DOMException("BLACKVEIL blocked daemon self-port: " + port, "SecurityError");
      }
      if (LOCAL_ONLY && !loopback) {
        throw new DOMException("LOCAL_ONLY_BLOCKED: non-loopback " + kind + " target " + host, "SecurityError");
      }
      const skel = toSkeleton(host);
      const pathname = parsed.pathname.toLowerCase();
      for (const candidate of (skel !== host ? [host, skel] : [host])) {
        if (!loopback && BANK_REGEX.test(candidate)) {
          throw new DOMException("BLACKLIST_DENIED: banking domain " + host, "SecurityError");
        }
        for (const rule of DOMAIN_RULES) {
          const slash = rule.indexOf("/");
          const hr = slash === -1 ? rule : rule.slice(0, slash);
          const pr = slash === -1 ? null : rule.slice(slash);
          const suffix = hr.startsWith("*.") ? hr.slice(2) : hr;
          if ((candidate === suffix || candidate.endsWith("." + suffix)) && (!pr || pr === "/" || pathname.startsWith(pr))) {
            throw new DOMException("BLACKLIST_DENIED: blacklisted domain " + rule, "SecurityError");
          }
        }
      }
    };

    if (typeof globalThis.WebSocket === "function" && !globalThis.__bvWsGuarded) {
      const OrigWebSocket = globalThis.WebSocket;
      const GuardedWebSocket = new Proxy(OrigWebSocket, {
        construct(target, argArray, newTarget) {
          assertSocketAllowed(argArray[0], "ws");
          return Reflect.construct(target, argArray, newTarget);
        },
        apply(target, thisArg, argArray) {
          assertSocketAllowed(argArray[0], "ws");
          return Reflect.apply(target, thisArg, argArray);
        },
      });
      Object.defineProperty(globalThis, "WebSocket", {
        value: GuardedWebSocket,
        writable: false,
        configurable: false,
      });
      Object.defineProperty(globalThis, "__bvWsGuarded", { value: true, configurable: false });
    }

    if (typeof globalThis.EventSource === "function" && !globalThis.__bvEsGuarded) {
      const OrigEventSource = globalThis.EventSource;
      const GuardedEventSource = new Proxy(OrigEventSource, {
        construct(target, argArray, newTarget) {
          assertSocketAllowed(argArray[0], "es");
          return Reflect.construct(target, argArray, newTarget);
        },
        apply(target, thisArg, argArray) {
          assertSocketAllowed(argArray[0], "es");
          return Reflect.apply(target, thisArg, argArray);
        },
      });
      Object.defineProperty(globalThis, "EventSource", {
        value: GuardedEventSource,
        writable: false,
        configurable: false,
      });
      Object.defineProperty(globalThis, "__bvEsGuarded", { value: true, configurable: false });
    }
  })();`;
}

/**
 * Isolated CDP-driven Chromium/Edge browser backend (`docs/INTEGRATIONS.md` §5).
 * Manages `BLACKVEIL_HOME/browser_profiles/<profile_id>/`, Job Object containment,
 * idle auto-close, pre-socket navigation/redirect/popup/OOPIF/worker interception,
 * secret redaction, and `<blackveil_untrusted_data>` provenance wrapping.
 */
export class BrowserBackend {
  private readonly options: BrowserBackendOptions;
  private readonly guard: BrowserGuard;
  private readonly redactor: SecretRedactionFilter;
  private readonly headless: boolean;
  private readonly idleTimeoutMs: number;
  private readonly launchTimeoutMs: number;
  private readonly actionTimeoutMs: number;
  private readonly maxPages: number;
  private readonly viewportWidth: number;
  private readonly viewportHeight: number;
  private readonly allowEvaluate: boolean;
  private readonly spanId: string;

  private profilePaths: IsolatedProfilePaths | null = null;
  private cdp: CdpClient | null = null;
  private browserPid: number | null = null;
  private driverJobId: string | null = null;
  private driverClientUsed: RustDriverRpcClient | null = null;
  private directChild: ChildProcess | null = null;
  private processExitHook: (() => void) | null = null;
  private offCdpListeners: Array<() => void> = [];
  private offDriverListeners: Array<() => void> = [];

  private readonly pages = new Map<string, ManagedPage>();
  private readonly sessionToPage = new Map<string, ManagedPage>();
  private readonly childSessionToPage = new Map<string, ManagedPage>();
  private readonly targetToPage = new Map<string, ManagedPage>();
  private readonly ownedTargetIds = new Set<string>();
  private readonly handledAutoAttachIds = new Set<string>();
  private readonly blockedChildSessions = new Set<string>();
  private activePageId: string | null = null;
  private nextPageSeq = 1;

  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  private activeOperations = 0;
  private launchPromise: Promise<void> | null = null;
  private closingPromise: Promise<void> | null = null;
  private closing = false;
  private disposed = false;

  private readonly consoleLogs: StoredConsoleLog[] = [];
  private readonly networkLogs: StoredNetworkLog[] = [];
  private readonly actionHistory: BrowserActionHistoryEntry[] = [];

  constructor(options: BrowserBackendOptions) {
    this.options = options;
    this.redactor = options.redactor ?? new SecretRedactionFilter();
    this.headless = options.headless ?? true;
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_BROWSER_IDLE_TIMEOUT_MS;
    this.launchTimeoutMs = options.launchTimeoutMs ?? DEFAULT_BROWSER_LAUNCH_TIMEOUT_MS;
    this.actionTimeoutMs = options.actionTimeoutMs ?? DEFAULT_BROWSER_ACTION_TIMEOUT_MS;
    this.maxPages = Math.max(1, options.maxPages ?? DEFAULT_BROWSER_MAX_PAGES);
    this.viewportWidth = Math.min(
      HARD_MAX_SCREENSHOT_DIMENSION,
      Math.max(320, options.viewportWidth ?? DEFAULT_SCREENSHOT_WIDTH),
    );
    this.viewportHeight = Math.min(
      HARD_MAX_SCREENSHOT_DIMENSION,
      Math.max(240, options.viewportHeight ?? DEFAULT_SCREENSHOT_HEIGHT),
    );
    this.allowEvaluate = options.allowEvaluate ?? true;
    this.spanId = options.spanId ?? `spn_browser_${Date.now()}`;

    this.guard = new BrowserGuard({
      ...(options.localOnly !== undefined ? { localOnly: options.localOnly } : {}),
      ...(options.daemonPort !== undefined ? { daemonPort: options.daemonPort } : {}),
      ...(options.policy !== undefined ? { policy: options.policy } : {}),
      ...(options.extraBlacklistedDomains !== undefined
        ? { extraBlacklistedDomains: options.extraBlacklistedDomains }
        : {}),
      ...(options.lookupFn !== undefined ? { lookupFn: options.lookupFn } : {}),
      ...(options.onSecurityAudit !== undefined
        ? { onSecurityAudit: options.onSecurityAudit }
        : {}),
    });
  }

  private getLocalOnly(): boolean {
    return this.options.getLocalOnly?.() ?? this.options.localOnly ?? false;
  }

  private getDaemonPort(): number | undefined {
    return this.options.getDaemonPort?.() ?? this.options.daemonPort;
  }

  private redactUrlForProvenance(rawUrl: string): string {
    let sanitized = rawUrl;
    try {
      const parsed = new URL(rawUrl);
      if (parsed.search) {
        let changed = false;
        for (const [k] of parsed.searchParams) {
          if (SENSITIVE_URL_QUERY_KEYS.has(k.toLowerCase())) {
            parsed.searchParams.set(k, "[REDACTED:URL_PARAM]");
            changed = true;
          }
        }
        if (changed) {
          sanitized = parsed.href;
        }
      }
      if (parsed.hash && parsed.hash.length > 1) {
        const hashLower = parsed.hash.toLowerCase();
        for (const key of SENSITIVE_URL_QUERY_KEYS) {
          if (hashLower.includes(`${key}=`)) {
            const p2 = new URL(sanitized);
            p2.hash = "#[REDACTED:URL_FRAGMENT]";
            sanitized = p2.href;
            break;
          }
        }
      }
    } catch {
      // Non-URL string fallback to redactor below
    }
    return this.redactor.redactText(sanitized).text;
  }

  private getBootstrapGuardScript(): string {
    return buildNetworkBootstrapGuardScript({
      localOnly: this.getLocalOnly(),
      daemonPort: this.getDaemonPort(),
      blacklistedRules: [
        ...DEFAULT_BLACKLISTED_DOMAINS,
        ...this.guard.getAllBlacklistedDomainRules(),
      ],
    });
  }

  isRunning(): boolean {
    return Boolean(this.cdp?.isOpen()) && !this.disposed && !this.closing;
  }

  getBrowserPid(): number | null {
    return this.browserPid;
  }

  getDriverJobId(): string | null {
    return this.driverJobId;
  }

  getProfilePaths(): IsolatedProfilePaths | null {
    return this.profilePaths;
  }

  /**
   * Returns synchronously redacted console logs wrapped in `<blackveil_untrusted_data>` envelopes.
   */
  getConsoleLogs(): readonly BrowserConsoleLogEntry[] {
    return this.consoleLogs.map((entry) => {
      const source = `browser:${entry.redactedSourceUrl || "about:blank"}`;
      const wrappedMsg = wrapUntrustedData({
        content: entry.redactedText,
        source,
        spanId: this.spanId,
      });
      const wrappedUrl = wrapUntrustedData({
        content: entry.redactedSourceUrl,
        source,
        spanId: this.spanId,
        nonce: wrappedMsg.nonce,
      });
      return {
        pageId: entry.pageId,
        level: entry.level,
        text: wrappedMsg.wrapped,
        nonce: wrappedMsg.nonce,
        timestamp: entry.timestamp,
        ...(entry.redactedSourceUrl ? { sourceUrl: wrappedUrl.wrapped } : {}),
      };
    });
  }

  /**
   * Returns synchronously redacted network logs wrapped in `<blackveil_untrusted_data>` envelopes.
   */
  getNetworkLogs(): readonly BrowserNetworkLogEntry[] {
    return this.networkLogs.map((entry) => {
      const source = `browser:${entry.redactedUrl || "about:blank"}`;
      const wrappedUrl = wrapUntrustedData({
        content: entry.redactedUrl,
        source,
        spanId: this.spanId,
      });
      const wrappedBody =
        entry.redactedBody !== undefined
          ? wrapUntrustedData({
              content: entry.redactedBody,
              source,
              spanId: this.spanId,
              nonce: wrappedUrl.nonce,
            }).wrapped
          : undefined;
      return {
        pageId: entry.pageId,
        requestId: entry.requestId,
        url: wrappedUrl.wrapped,
        method: entry.method,
        resourceType: entry.resourceType,
        status: entry.status,
        ...(entry.mimeType !== undefined ? { mimeType: entry.mimeType } : {}),
        ...(entry.blockedReason !== undefined ? { blockedReason: entry.blockedReason } : {}),
        ...(wrappedBody !== undefined ? { responseBody: wrappedBody } : {}),
        nonce: wrappedUrl.nonce,
        ...(entry.truncated !== undefined ? { truncated: entry.truncated } : {}),
        timestamp: entry.timestamp,
      };
    });
  }

  getActionHistory(): readonly BrowserActionHistoryEntry[] {
    return [...this.actionHistory];
  }

  private pushConsoleLog(entry: StoredConsoleLog): void {
    if (this.consoleLogs.length >= MAX_CONSOLE_LOG_ENTRIES) {
      this.consoleLogs.shift();
    }
    this.consoleLogs.push(entry);
  }

  private pushNetworkLog(entry: StoredNetworkLog): void {
    if (this.networkLogs.length >= MAX_NETWORK_LOG_ENTRIES) {
      this.networkLogs.shift();
    }
    this.networkLogs.push(entry);
  }

  private pushActionHistory(entry: BrowserActionHistoryEntry): void {
    if (this.actionHistory.length >= MAX_ACTION_HISTORY_ENTRIES) {
      this.actionHistory.shift();
    }
    this.actionHistory.push(entry);
  }

  private touchActivity(): void {
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    if (this.idleTimeoutMs > 0 && !this.disposed && !this.closing && this.cdp) {
      this.idleTimer = setTimeout(() => {
        if (this.activeOperations > 0) {
          this.touchActivity();
          return;
        }
        void this.close("idle_timeout").catch(() => {});
      }, this.idleTimeoutMs);
      this.idleTimer.unref();
    }
  }

  private async withActivity<T>(fn: () => Promise<T>): Promise<T> {
    this.activeOperations += 1;
    this.touchActivity();
    try {
      return await fn();
    } finally {
      this.activeOperations = Math.max(0, this.activeOperations - 1);
      this.touchActivity();
    }
  }

  private async cleanupAbortedLaunch(): Promise<void> {
    if (this.driverClientUsed && this.driverJobId) {
      await this.driverClientUsed.proc
        .killJob({ job_id: this.driverJobId, reason: "aborted_launch" })
        .catch(() => {});
    }
    this.driverJobId = null;
    this.driverClientUsed = null;
    if (this.directChild && this.directChild.exitCode === null) {
      try {
        this.directChild.kill("SIGKILL");
      } catch {
        // ignore
      }
    }
    if (this.browserPid !== null) {
      await terminateProcessTreeFallback(this.browserPid);
    }
    this.directChild = null;
    this.browserPid = null;
    if (this.cdp) {
      await this.cdp.close().catch(() => {});
      this.cdp = null;
    }
  }

  private async assertNotClosedDuringLaunch(): Promise<void> {
    if (this.disposed || this.closing) {
      await this.cleanupAbortedLaunch();
      throw new PolicyGuardError("POLICY_DENIED", "BrowserBackend closed during launch", {
        stage: 8,
      });
    }
  }

  /**
   * Launches the isolated Chromium/Edge instance (if not already running) and connects via CDP.
   */
  async launch(): Promise<IsolatedProfilePaths> {
    if (this.disposed || this.closing) {
      throw new PolicyGuardError("POLICY_DENIED", "BrowserBackend has been disposed", { stage: 8 });
    }
    if (this.isRunning() && this.profilePaths) {
      this.touchActivity();
      return this.profilePaths;
    }
    if (this.launchPromise) {
      await this.launchPromise;
      await this.assertNotClosedDuringLaunch();
      if (this.profilePaths) {
        return this.profilePaths;
      }
    }

    this.launchPromise = this.launchInternal();
    try {
      await this.launchPromise;
    } finally {
      this.launchPromise = null;
    }

    if (!this.profilePaths) {
      throw new Error("Browser launch completed without profile paths");
    }
    return this.profilePaths;
  }

  private async launchInternal(): Promise<void> {
    const profilePaths = await prepareIsolatedBrowserProfile({
      blackveilHome: this.options.blackveilHome,
      ...(this.options.profileId !== undefined ? { profileId: this.options.profileId } : {}),
    });
    this.profilePaths = profilePaths;
    await this.assertNotClosedDuringLaunch();

    const executable = discoverBrowserExecutable(this.options.executablePath);
    const localOnly = this.getLocalOnly();
    const args = [
      `--user-data-dir=${profilePaths.profileDir}`,
      "--remote-debugging-address=127.0.0.1",
      "--remote-debugging-port=0",
      ...(this.headless ? ["--headless=new"] : []),
      ...(localOnly
        ? [
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1, EXCLUDE ::1",
          ]
        : []),
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "--disable-extensions",
      "--disable-sync",
      "--disable-component-update",
      "--disable-default-apps",
      "--disable-background-timer-throttling",
      "--disable-renderer-backgrounding",
      "--mute-audio",
      "--no-pings",
      `--window-size=${this.viewportWidth},${this.viewportHeight}`,
      "about:blank",
    ];

    const hasDriverProvider = this.options.getDriverClient !== undefined;
    const requireDriver = this.options.requireDriverContainment ?? hasDriverProvider;
    const driverClient = this.options.getDriverClient?.() ?? null;
    let wsUrl: string;

    if (requireDriver) {
      if (driverClient?.currentStatus !== "ready") {
        throw new PolicyGuardError(
          "DRIVER_UNAVAILABLE",
          "BrowserBackend requires active Rust blackveil-driver Job Object containment",
          { stage: 8 },
        );
      }
      wsUrl = await this.spawnViaDriver(driverClient, executable, args, profilePaths);
    } else {
      if (this.options.allowDirectSpawnFallback !== true) {
        throw new PolicyGuardError(
          "DRIVER_UNAVAILABLE",
          "BrowserBackend requires Rust blackveil-driver Job Object containment (or explicit allowDirectSpawnFallback)",
          { stage: 8 },
        );
      }
      wsUrl = await this.spawnDirect(executable, args, profilePaths);
    }

    await this.assertNotClosedDuringLaunch();

    const cdp = new CdpClient(wsUrl);
    await cdp.connect(5_000);
    this.cdp = cdp;
    await this.assertNotClosedDuringLaunch();

    this.wireCdpEvents(cdp);

    await cdp.send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});

    // Reuse initial about:blank page if present, else create one
    const targetsRes = await cdp.send<{ targetInfos?: Array<Record<string, unknown>> }>(
      "Target.getTargets",
    );
    const initialPage = (targetsRes.targetInfos ?? []).find((t) => t.type === "page");
    if (initialPage && typeof initialPage.targetId === "string") {
      await this.attachPageTarget(initialPage.targetId, "about:blank");
    } else {
      await this.newPage();
    }

    await this.assertNotClosedDuringLaunch();

    await cdp
      .send("Target.setAutoAttach", {
        autoAttach: true,
        waitForDebuggerOnStart: true,
        flatten: true,
        filter: [
          { type: "page", exclude: false },
          { type: "service_worker", exclude: false },
          { type: "shared_worker", exclude: false },
          { exclude: true },
        ],
      })
      .catch(() => {});
    await cdp.send("Target.setDiscoverTargets", { discover: true }).catch(() => {});
    this.touchActivity();
  }

  private async spawnViaDriver(
    driver: RustDriverRpcClient,
    executable: string,
    args: readonly string[],
    profilePaths: IsolatedProfilePaths,
  ): Promise<string> {
    let stderrAccum = "";
    let exitedReason: string | null = null;

    const offOut = driver.on("proc_output", (evt: ProcOutputNotification) => {
      if (evt.span_id !== this.spanId) return;
      if (this.driverJobId !== null && evt.job_id !== this.driverJobId) return;
      if (evt.stream === "stderr") {
        const chunk =
          evt.encoding === "base64" ? Buffer.from(evt.chunk, "base64").toString("utf8") : evt.chunk;
        stderrAccum += chunk;
      }
    });

    const offExit = driver.on("job_exited", (evt: JobExitedNotification) => {
      if (evt.span_id !== this.spanId) return;
      if (this.driverJobId !== null && evt.job_id !== this.driverJobId) return;
      exitedReason = `Browser Job Object exited prematurely (code=${evt.exit_code}, by=${evt.killed_by})`;
      void this.handleUnexpectedExit();
    });

    this.offDriverListeners.push(offOut, offExit);
    this.driverClientUsed = driver;

    const spawned = await driver.proc.spawn({
      span_id: this.spanId,
      cmd: executable,
      args: [...args],
      cwd: profilePaths.profileDir,
      env_allowlist: [...BROWSER_ENV_ALLOWLIST],
      pty: false,
    });

    this.driverJobId = spawned.job_id;
    this.browserPid = spawned.pid;

    if (this.disposed || this.closing) {
      await this.cleanupAbortedLaunch();
      throw new PolicyGuardError("POLICY_DENIED", "BrowserBackend closed during spawn", {
        stage: 8,
      });
    }

    try {
      return await this.waitForDevToolsWsUrl(
        profilePaths.devToolsActivePortPath,
        () => stderrAccum,
        () => exitedReason,
      );
    } catch (err) {
      await driver.proc
        .killJob({ job_id: spawned.job_id, reason: "launch_failed" })
        .catch(() => {});
      this.driverJobId = null;
      this.browserPid = null;
      throw err;
    }
  }

  private async spawnDirect(
    executable: string,
    args: readonly string[],
    profilePaths: IsolatedProfilePaths,
  ): Promise<string> {
    let stderrAccum = "";
    let exitedReason: string | null = null;

    const child = spawn(executable, args, {
      cwd: profilePaths.profileDir,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      env: buildScrubbedBrowserEnv(),
    });

    this.directChild = child;
    this.browserPid = child.pid ?? null;

    const onExitHook = (): void => {
      if (this.browserPid !== null) {
        terminateProcessTreeSync(this.browserPid);
      }
    };
    this.processExitHook = onExitHook;
    process.once("exit", onExitHook);

    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderrAccum.length < 32_768) {
        stderrAccum += chunk.toString("utf8");
      }
    });

    child.once("exit", (code, signal) => {
      exitedReason = `Browser process exited prematurely (code=${code}, signal=${signal})`;
      if (!this.closingPromise && !this.closing) {
        void this.handleUnexpectedExit();
      }
    });

    child.once("error", (err) => {
      exitedReason = `Browser process spawn error: ${err.message}`;
    });

    if (this.disposed || this.closing) {
      await this.cleanupAbortedLaunch();
      throw new PolicyGuardError("POLICY_DENIED", "BrowserBackend closed during spawn", {
        stage: 8,
      });
    }

    try {
      return await this.waitForDevToolsWsUrl(
        profilePaths.devToolsActivePortPath,
        () => stderrAccum,
        () => exitedReason,
      );
    } catch (err) {
      if (this.browserPid !== null) {
        await terminateProcessTreeFallback(this.browserPid);
      }
      this.directChild = null;
      this.browserPid = null;
      throw err;
    }
  }

  private async waitForDevToolsWsUrl(
    devToolsActivePortPath: string,
    getStderr: () => string,
    getExitError: () => string | null,
  ): Promise<string> {
    const deadline = Date.now() + this.launchTimeoutMs;
    while (Date.now() < deadline) {
      if (this.disposed || this.closing) {
        throw new PolicyGuardError("POLICY_DENIED", "BrowserBackend closed while launching", {
          stage: 8,
        });
      }
      const exitErr = getExitError();
      if (exitErr) {
        throw new Error(exitErr);
      }

      const fromStderr = parseDevToolsWsUrl(getStderr());
      if (fromStderr) {
        return fromStderr;
      }

      if (fsSync.existsSync(devToolsActivePortPath)) {
        try {
          const content = await fs.readFile(devToolsActivePortPath, "utf8");
          const lines = content
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter((l) => l.length > 0);
          if (lines.length >= 2) {
            const port = Number.parseInt(lines[0] ?? "", 10);
            const wsPath = lines[1] ?? "";
            if (Number.isInteger(port) && port > 0 && wsPath.startsWith("/devtools/browser/")) {
              return `ws://127.0.0.1:${port}${wsPath}`;
            }
          }
        } catch {
          // File may still be mid-write
        }
      }

      await new Promise((r) => setTimeout(r, 25));
    }

    throw new Error(`Timed out after ${this.launchTimeoutMs}ms waiting for browser DevTools port`);
  }

  private async handleUnexpectedExit(): Promise<void> {
    if (this.closingPromise || this.closing) return;
    await this.close("process_exited").catch(() => {});
  }

  private resolvePageForSession(sessionId: string): ManagedPage | undefined {
    return this.sessionToPage.get(sessionId) ?? this.childSessionToPage.get(sessionId);
  }

  private wireCdpEvents(cdp: CdpClient): void {
    this.offCdpListeners.push(
      cdp.on("Fetch.requestPaused", (params, sessionId) => {
        if (!sessionId) return;
        void this.handleFetchPaused(cdp, sessionId, params);
      }),
    );

    this.offCdpListeners.push(
      cdp.on("Target.attachedToTarget", (params, parentSessionId) => {
        void this.handleAutoAttachedTarget(cdp, params, parentSessionId);
      }),
    );

    this.offCdpListeners.push(
      cdp.on("Page.loadEventFired", (_params, sessionId) => {
        if (!sessionId) return;
        const page = this.sessionToPage.get(sessionId);
        if (!page) return;
        for (const resolve of page.loadWaiters) {
          resolve();
        }
        page.loadWaiters.clear();
      }),
    );

    this.offCdpListeners.push(
      cdp.on("Page.domContentEventFired", (_params, sessionId) => {
        if (!sessionId) return;
        const page = this.sessionToPage.get(sessionId);
        if (!page) return;
        for (const resolve of page.domReadyWaiters) {
          resolve();
        }
        page.domReadyWaiters.clear();
      }),
    );

    this.offCdpListeners.push(
      cdp.on("Page.frameNavigated", (params, sessionId) => {
        if (!sessionId) return;
        const page = this.sessionToPage.get(sessionId);
        if (!page) return;
        const frame = params.frame as Record<string, unknown> | undefined;
        if (frame && !frame.parentId && typeof frame.url === "string") {
          if (typeof frame.id === "string") {
            page.mainFrameId = frame.id;
          }
          page.url = frame.url;
          try {
            const parsed = new URL(frame.url);
            if (parsed.origin && parsed.origin !== "null") {
              page.visitedOrigins.add(parsed.origin);
            }
          } catch {
            // ignore non-origin URLs
          }
        }
      }),
    );

    this.offCdpListeners.push(
      cdp.on("Runtime.consoleAPICalled", (params, sessionId) => {
        if (!sessionId) return;
        const page = this.resolvePageForSession(sessionId);
        if (!page) return;
        const level = typeof params.type === "string" ? params.type : "log";
        const args = Array.isArray(params.args) ? params.args : [];
        const rawText = args
          .map((arg) => {
            if (arg && typeof arg === "object") {
              const a = arg as Record<string, unknown>;
              if (typeof a.value === "string") return a.value;
              if (a.value !== undefined) return JSON.stringify(a.value);
              if (typeof a.description === "string") return a.description;
            }
            return "";
          })
          .filter((s) => s.length > 0)
          .join(" ");
        if (!rawText) return;
        this.pushConsoleLog({
          pageId: page.pageId,
          level,
          redactedText: this.redactor.redactText(rawText).text,
          redactedSourceUrl: this.redactUrlForProvenance(page.url),
          timestamp: Date.now(),
        });
      }),
    );

    this.offCdpListeners.push(
      cdp.on("Log.entryAdded", (params, sessionId) => {
        if (!sessionId) return;
        const page = this.resolvePageForSession(sessionId);
        if (!page) return;
        const entry = params.entry as Record<string, unknown> | undefined;
        if (!entry || typeof entry.text !== "string") return;
        const rawEntryUrl = typeof entry.url === "string" ? entry.url : page.url;
        this.pushConsoleLog({
          pageId: page.pageId,
          level: typeof entry.level === "string" ? entry.level : "log",
          redactedText: this.redactor.redactText(entry.text).text,
          redactedSourceUrl: this.redactUrlForProvenance(rawEntryUrl),
          timestamp: Date.now(),
        });
      }),
    );

    this.offCdpListeners.push(
      cdp.on("Network.requestWillBeSent", (params, sessionId) => {
        if (!sessionId) return;
        const page = this.resolvePageForSession(sessionId);
        if (!page) return;
        const requestId = typeof params.requestId === "string" ? params.requestId : "";
        const req = params.request as Record<string, unknown> | undefined;
        const url = typeof req?.url === "string" ? req.url : "";
        const method = typeof req?.method === "string" ? req.method : "GET";
        const resourceType = typeof params.type === "string" ? params.type : "Other";
        if (requestId && url) {
          page.requestMeta.set(requestId, { url, method, resourceType });
        }
      }),
    );

    this.offCdpListeners.push(
      cdp.on("Network.responseReceived", (params, sessionId) => {
        if (!sessionId) return;
        const page = this.resolvePageForSession(sessionId);
        if (!page) return;
        const requestId = typeof params.requestId === "string" ? params.requestId : "";
        const response = params.response as Record<string, unknown> | undefined;
        if (!response) return;
        const status = typeof response.status === "number" ? response.status : null;
        const mimeType = typeof response.mimeType === "string" ? response.mimeType : undefined;
        const resourceType = typeof params.type === "string" ? params.type : "Other";
        if (resourceType === "Document" && status !== null) {
          page.mainDocStatus = status;
        }
        const meta = page.requestMeta.get(requestId);
        if (meta && mimeType) {
          meta.mimeType = mimeType;
        }
      }),
    );

    this.offCdpListeners.push(
      cdp.on("Network.loadingFinished", (params, sessionId) => {
        if (!sessionId) return;
        const page = this.resolvePageForSession(sessionId);
        if (!page) return;
        const requestId = typeof params.requestId === "string" ? params.requestId : "";
        if (!requestId) return;
        const meta = page.requestMeta.get(requestId);
        if (!meta) return;
        page.requestMeta.delete(requestId);
        void this.captureRedactedNetworkBody(cdp, sessionId, page, requestId, meta);
      }),
    );

    // Popups with openerId are intercepted & closed deterministically by handleAutoAttachedTarget
    // via Target.setAutoAttach (avoiding Target.closeTarget racing ahead of Fetch.enable/runIfWaitingForDebugger).
  }

  /**
   * Handles debugger-paused auto-attached targets (popups, OOPIFs, and Workers).
   * Never calls `Runtime.runIfWaitingForDebugger` on unrequested popups, `service_worker`
   * targets, or targets failing `BrowserGuard` / `Fetch.enable`.
   */
  private async handleAutoAttachedTarget(
    cdp: CdpClient,
    params: Record<string, unknown>,
    parentSessionId?: string,
  ): Promise<void> {
    const childSessionId = typeof params.sessionId === "string" ? params.sessionId : "";
    const targetInfo = params.targetInfo as Record<string, unknown> | undefined;
    if (!childSessionId || !targetInfo) return;

    const targetId = typeof targetInfo.targetId === "string" ? targetInfo.targetId : "";
    const type = typeof targetInfo.type === "string" ? targetInfo.type : "";
    const url = typeof targetInfo.url === "string" ? targetInfo.url : "";
    const openerId = typeof targetInfo.openerId === "string" ? targetInfo.openerId : "";
    const waitingForDebugger = Boolean(params.waitingForDebugger);

    if (!targetId || this.ownedTargetIds.has(targetId)) {
      return;
    }
    const dedupKey = `${targetId}:${childSessionId}`;
    if (this.handledAutoAttachIds.has(dedupKey)) {
      return;
    }
    this.handledAutoAttachIds.add(dedupKey);

    const closeWithoutResuming = async (reason: string): Promise<void> => {
      this.options.onSecurityAudit?.({
        eventType: "BLACKLIST_DENIED",
        errorCode: "BLACKLIST_DENIED",
        status: "blocked",
        level: "warn",
        summary: reason,
        meta: { targetId, type, url: this.redactUrlForProvenance(url) },
      });
      await cdp.send("Target.closeTarget", { targetId }).catch(() => {});
      await cdp.send("Target.detachFromTarget", { sessionId: childSessionId }).catch(() => {});
    };

    // Unrequested popups (`page` targets with openerId or unowned pages):
    // Arm Fetch interception to fail 100% of requests before any socket opens, then close target
    // (releasing debugger pause only after Fetch.enable is armed so synchronous window.open() does not deadlock Input.dispatchMouseEvent).
    if (type === "page" || openerId.length > 0) {
      this.blockedChildSessions.add(childSessionId);
      await cdp
        .send(
          "Fetch.enable",
          {
            patterns: [
              { urlPattern: "*", requestStage: "Request" },
              { urlPattern: "*", requestStage: "Response" },
            ],
          },
          { sessionId: childSessionId, timeoutMs: 1_500 },
        )
        .catch(() => {});
      if (waitingForDebugger) {
        await cdp
          .send(
            "Runtime.runIfWaitingForDebugger",
            {},
            { sessionId: childSessionId, timeoutMs: 1_500 },
          )
          .catch(() => {});
      }
      await closeWithoutResuming(
        `Blocked unrequested browser popup target (${url || "about:blank"})`,
      );
      return;
    }

    // Built-in Edge/Chrome component extensions (`--disable-extensions` keeps user extensions off)
    // must not be killed mid-init or Chromium's UI/input loop stalls; detach/resume if needed.
    if (url.startsWith("chrome-extension://") && openerId.length === 0) {
      if (waitingForDebugger) {
        await cdp
          .send(
            "Runtime.runIfWaitingForDebugger",
            {},
            { sessionId: childSessionId, timeoutMs: 1_500 },
          )
          .catch(() => {});
      }
      await cdp.send("Target.detachFromTarget", { sessionId: childSessionId }).catch(() => {});
      return;
    }

    // Disallow persistent web ServiceWorkers by default (close immediately without resuming)
    if (type === "service_worker") {
      await closeWithoutResuming(`Blocked browser service_worker target (${url || "unknown"})`);
      return;
    }

    // Handle OOPIF (`iframe`), `worker`, and `shared_worker`
    if (type === "iframe" || type === "worker" || type === "shared_worker") {
      try {
        if (url && url !== "about:blank") {
          const daemonPort = this.getDaemonPort();
          await this.guard.validateUrl(url, {
            context: type === "iframe" ? "navigation" : "subresource",
            resourceType: type === "iframe" ? "Document" : "Script",
            localOnly: this.getLocalOnly(),
            ...(daemonPort !== undefined ? { daemonPort } : {}),
          });
        }

        const parentPage =
          (parentSessionId ? this.resolvePageForSession(parentSessionId) : undefined) ??
          (this.activePageId ? this.pages.get(this.activePageId) : undefined);
        if (parentPage) {
          this.childSessionToPage.set(childSessionId, parentPage);
        }

        await cdp.send(
          "Fetch.enable",
          {
            patterns: [
              { urlPattern: "*", requestStage: "Request" },
              { urlPattern: "*", requestStage: "Response" },
            ],
          },
          { sessionId: childSessionId, timeoutMs: 2_000 },
        );

        const bootstrapScript = this.getBootstrapGuardScript();
        const childSetup: Array<Promise<unknown>> = [
          cdp
            .send("Runtime.enable", {}, { sessionId: childSessionId, timeoutMs: 2_000 })
            .catch(() => {}),
          cdp
            .send(
              "Runtime.evaluate",
              { expression: bootstrapScript },
              { sessionId: childSessionId, timeoutMs: 2_000 },
            )
            .catch(() => {}),
        ];
        if (type === "iframe") {
          childSetup.push(
            cdp
              .send("Page.enable", {}, { sessionId: childSessionId, timeoutMs: 2_000 })
              .catch(() => {}),
            cdp
              .send(
                "Page.addScriptToEvaluateOnNewDocument",
                { source: bootstrapScript },
                { sessionId: childSessionId, timeoutMs: 2_000 },
              )
              .catch(() => {}),
            cdp
              .send(
                "Target.setAutoAttach",
                {
                  autoAttach: true,
                  waitForDebuggerOnStart: true,
                  flatten: true,
                  filter: [
                    { type: "iframe", exclude: false },
                    { type: "worker", exclude: false },
                    { exclude: true },
                  ],
                },
                { sessionId: childSessionId, timeoutMs: 2_000 },
              )
              .catch(() => {}),
          );
        }
        await Promise.all(childSetup);

        if (waitingForDebugger) {
          await cdp
            .send(
              "Runtime.runIfWaitingForDebugger",
              {},
              { sessionId: childSessionId, timeoutMs: 2_000 },
            )
            .catch(() => {});
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Blocked child target";
        await closeWithoutResuming(msg);
      }
      return;
    }

    // Any other non-standard target type: close/detach fail-closed
    await closeWithoutResuming(`Blocked unexpected CDP target type '${type}'`);
  }

  private async captureRedactedNetworkBody(
    cdp: CdpClient,
    sessionId: string,
    page: ManagedPage,
    requestId: string,
    meta: { url: string; method: string; resourceType: string; mimeType?: string },
  ): Promise<void> {
    const safeUrl = this.redactUrlForProvenance(meta.url);
    if (!meta.mimeType || !TEXT_RESPONSE_MIME_REGEX.test(meta.mimeType)) {
      this.pushNetworkLog({
        pageId: page.pageId,
        requestId,
        redactedUrl: safeUrl,
        method: meta.method,
        resourceType: meta.resourceType,
        status: page.mainDocStatus,
        ...(meta.mimeType !== undefined ? { mimeType: meta.mimeType } : {}),
        timestamp: Date.now(),
      });
      return;
    }

    try {
      const bodyRes = await cdp.send<{ body?: string; base64Encoded?: boolean }>(
        "Network.getResponseBody",
        { requestId },
        { sessionId, timeoutMs: 2_000 },
      );
      const raw = bodyRes.base64Encoded
        ? Buffer.from(bodyRes.body ?? "", "base64").toString("utf8")
        : (bodyRes.body ?? "");
      const clamped = clampUtf8(raw, MAX_NETWORK_BODY_CAPTURE_BYTES);
      const redactedBody = this.redactor.redactText(clamped.text).text;
      this.pushNetworkLog({
        pageId: page.pageId,
        requestId,
        redactedUrl: safeUrl,
        method: meta.method,
        resourceType: meta.resourceType,
        status: page.mainDocStatus,
        mimeType: meta.mimeType,
        redactedBody,
        truncated: clamped.truncated,
        timestamp: Date.now(),
      });
    } catch {
      this.pushNetworkLog({
        pageId: page.pageId,
        requestId,
        redactedUrl: safeUrl,
        method: meta.method,
        resourceType: meta.resourceType,
        status: page.mainDocStatus,
        mimeType: meta.mimeType,
        timestamp: Date.now(),
      });
    }
  }

  private async handleFetchPaused(
    cdp: CdpClient,
    sessionId: string,
    params: Record<string, unknown>,
  ): Promise<void> {
    const requestId = typeof params.requestId === "string" ? params.requestId : "";
    if (!requestId) return;

    if (this.blockedChildSessions.has(sessionId)) {
      await cdp
        .send(
          "Fetch.failRequest",
          { requestId, errorReason: "AccessDenied" },
          { sessionId, timeoutMs: 2_000 },
        )
        .catch(() => {});
      return;
    }

    const page = this.resolvePageForSession(sessionId);
    const request = params.request as Record<string, unknown> | undefined;
    const rawUrl = typeof request?.url === "string" ? request.url : "";
    const method = typeof request?.method === "string" ? request.method : "GET";
    const resourceType = typeof params.resourceType === "string" ? params.resourceType : "Other";
    const responseStatus =
      typeof params.responseStatusCode === "number" ? params.responseStatusCode : undefined;

    const localOnly = this.getLocalOnly();
    const daemonPort = this.getDaemonPort();
    const ctx = {
      context: (resourceType === "Document" ? "navigation" : "subresource") as
        | "navigation"
        | "subresource",
      resourceType,
      localOnly,
      ...(daemonPort !== undefined ? { daemonPort } : {}),
    };

    try {
      if (responseStatus !== undefined) {
        if (responseStatus >= 300 && responseStatus < 400) {
          const headers = Array.isArray(params.responseHeaders)
            ? (params.responseHeaders as Array<{ name?: string; value?: string }>)
            : [];
          const locHeader = headers.find((h) => h.name?.toLowerCase() === "location");
          if (locHeader?.value) {
            await this.guard.validateRedirect(rawUrl, locHeader.value, ctx);
          }
        }
        await cdp
          .send("Fetch.continueResponse", { requestId }, { sessionId, timeoutMs: 2_000 })
          .catch(() => {});
        return;
      }

      await this.guard.validateUrl(rawUrl, ctx);
      await cdp
        .send("Fetch.continueRequest", { requestId }, { sessionId, timeoutMs: 2_000 })
        .catch(() => {});
    } catch (err) {
      const guardErr =
        err instanceof PolicyGuardError
          ? err
          : new PolicyGuardError(
              "BLACKLIST_DENIED",
              err instanceof Error ? err.message : "Blocked by browser perimeter",
              { stage: 4 },
            );

      const frameId = typeof params.frameId === "string" ? params.frameId : null;
      const isMainFrame =
        page !== undefined &&
        (!page.mainFrameId || frameId === null || frameId === page.mainFrameId);
      if (page && resourceType === "Document" && isMainFrame) {
        page.lastBlockedError = guardErr;
      }
      if (page) {
        this.pushNetworkLog({
          pageId: page.pageId,
          requestId,
          redactedUrl: this.redactUrlForProvenance(rawUrl),
          method,
          resourceType,
          status: responseStatus ?? null,
          blockedReason: `${guardErr.code}: ${guardErr.message}`,
          timestamp: Date.now(),
        });
      }

      await cdp
        .send(
          "Fetch.failRequest",
          { requestId, errorReason: "AccessDenied" },
          { sessionId, timeoutMs: 2_000 },
        )
        .catch(() => {});
    }
  }

  private async attachPageTarget(targetId: string, initialUrl: string): Promise<ManagedPage> {
    const cdp = this.cdp;
    if (!cdp) {
      throw new Error("CDP client not connected");
    }

    this.ownedTargetIds.add(targetId);
    const attached = await cdp.send<{ sessionId?: string }>("Target.attachToTarget", {
      targetId,
      flatten: true,
    });
    const sessionId = attached.sessionId;
    if (!sessionId) {
      throw new Error(`Failed to obtain CDP sessionId for target ${targetId}`);
    }

    const pageId = `page_${this.nextPageSeq++}`;
    const page: ManagedPage = {
      pageId,
      targetId,
      sessionId,
      mainFrameId: targetId,
      url: initialUrl,
      title: "",
      mainDocStatus: null,
      lastBlockedError: null,
      visitedOrigins: new Set(),
      requestMeta: new Map(),
      loadWaiters: new Set(),
      domReadyWaiters: new Set(),
    };

    this.pages.set(pageId, page);
    this.sessionToPage.set(sessionId, page);
    this.targetToPage.set(targetId, page);
    this.activePageId = pageId;

    const bootstrapScript = this.getBootstrapGuardScript();

    await Promise.all([
      cdp.send("Page.enable", {}, { sessionId }),
      cdp.send("DOM.enable", {}, { sessionId }),
      cdp.send("Runtime.enable", {}, { sessionId }),
      cdp.send("Network.enable", {}, { sessionId }),
      cdp.send("Log.enable", {}, { sessionId }),
      cdp.send(
        "Fetch.enable",
        {
          patterns: [
            { urlPattern: "*", requestStage: "Request" },
            { urlPattern: "*", requestStage: "Response" },
          ],
        },
        { sessionId },
      ),
      cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: bootstrapScript }, { sessionId }),
      cdp
        .send(
          "Target.setAutoAttach",
          {
            autoAttach: true,
            waitForDebuggerOnStart: true,
            flatten: true,
            filter: [
              { type: "iframe", exclude: false },
              { type: "worker", exclude: false },
              { exclude: true },
            ],
          },
          { sessionId },
        )
        .catch(() => {}),
      cdp.send("Page.setDownloadBehavior", { behavior: "deny" }, { sessionId }).catch(() => {}),
      cdp
        .send(
          "Emulation.setDeviceMetricsOverride",
          {
            width: this.viewportWidth,
            height: this.viewportHeight,
            deviceScaleFactor: 1,
            mobile: false,
          },
          { sessionId },
        )
        .catch(() => {}),
    ]);

    // Apply WebSocket/EventSource guard to the initial about:blank document immediately too
    await cdp
      .send("Runtime.evaluate", { expression: bootstrapScript }, { sessionId })
      .catch(() => {});

    return page;
  }

  /**
   * Opens a new pooled tab/page inside the isolated browser instance.
   */
  async newPage(): Promise<BrowserPageInfo> {
    await this.launch();
    const cdp = this.cdp;
    if (!cdp) throw new Error("CDP client unavailable");

    if (this.pages.size >= this.maxPages) {
      // Evict oldest non-active page from pool
      const oldest = [...this.pages.values()].find((p) => p.pageId !== this.activePageId);
      if (oldest) {
        await this.closePage(oldest.pageId);
      }
    }

    const created = await cdp.send<{ targetId?: string }>("Target.createTarget", {
      url: "about:blank",
    });
    if (!created.targetId) {
      throw new Error("Target.createTarget failed to return targetId");
    }

    const page = await this.attachPageTarget(created.targetId, "about:blank");
    this.touchActivity();
    return {
      pageId: page.pageId,
      targetId: page.targetId,
      url: this.redactUrlForProvenance(page.url),
      title: this.redactor.redactText(page.title).text,
      active: page.pageId === this.activePageId,
    };
  }

  async closePage(pageId: string): Promise<void> {
    const page = this.pages.get(pageId);
    if (!page) return;
    const cdp = this.cdp;
    if (cdp?.isOpen()) {
      await this.clearPageOriginsStorage(cdp, page);
      await cdp.send("Target.closeTarget", { targetId: page.targetId }).catch(() => {});
    }
    this.pages.delete(page.pageId);
    this.sessionToPage.delete(page.sessionId);
    for (const [childSid, parent] of this.childSessionToPage) {
      if (parent.pageId === page.pageId) {
        this.childSessionToPage.delete(childSid);
      }
    }
    this.targetToPage.delete(page.targetId);
    this.ownedTargetIds.delete(page.targetId);
    if (this.activePageId === page.pageId) {
      const next = this.pages.keys().next();
      this.activePageId = next.done ? null : next.value;
    }
  }

  listPages(): readonly BrowserPageInfo[] {
    return [...this.pages.values()].map((p) => ({
      pageId: p.pageId,
      targetId: p.targetId,
      url: this.redactUrlForProvenance(p.url),
      title: this.redactor.redactText(p.title).text,
      active: p.pageId === this.activePageId,
    }));
  }

  private async resolveTargetPage(pageId?: string): Promise<ManagedPage> {
    await this.launch();
    const chosenId = pageId ?? this.activePageId;
    if (chosenId) {
      const existing = this.pages.get(chosenId);
      if (existing) {
        this.activePageId = existing.pageId;
        return existing;
      }
    }
    const created = await this.newPage();
    const page = this.pages.get(created.pageId);
    if (!page) {
      throw new Error("Failed to acquire browser page");
    }
    return page;
  }

  private async evalRaw<T>(
    page: ManagedPage,
    expression: string,
    timeoutMs = DEFAULT_BROWSER_EVALUATE_TIMEOUT_MS,
  ): Promise<T> {
    const cdp = this.cdp;
    if (!cdp) throw new Error("CDP client unavailable");
    const res = await cdp.send<{
      result?: { value?: T; type?: string; description?: string };
      exceptionDetails?: { text?: string; exception?: { description?: string } };
    }>(
      "Runtime.evaluate",
      {
        expression,
        returnByValue: true,
        awaitPromise: true,
        timeout: timeoutMs,
      },
      { sessionId: page.sessionId, timeoutMs: timeoutMs + 2_000 },
    );

    if (res.exceptionDetails) {
      const msg =
        res.exceptionDetails.exception?.description ??
        res.exceptionDetails.text ??
        "Page script evaluation failed";
      throw new Error(this.redactor.redactText(msg).text);
    }

    return res.result?.value as T;
  }

  private async validateActiveLocation(page: ManagedPage): Promise<string> {
    const href = await this.evalRaw<string>(page, "window.location.href");
    if (typeof href === "string" && href.length > 0) {
      const daemonPort = this.getDaemonPort();
      await this.guard.validateUrl(href, {
        context: "navigation",
        localOnly: this.getLocalOnly(),
        ...(daemonPort !== undefined ? { daemonPort } : {}),
      });
      page.url = href;
      return href;
    }
    return page.url;
  }

  /**
   * Navigates to `url` after enforcing scheme, domain blacklist, port, and Local-Only checks.
   */
  async navigate(url: string, options: NavigateOptions = {}): Promise<NavigateResult> {
    return this.withActivity(async () => {
      const localOnly = this.getLocalOnly();
      const daemonPort = this.getDaemonPort();

      // Enforce BEFORE launching or opening any socket
      const validated = await this.guard.validateUrl(url, {
        context: "navigation",
        localOnly,
        ...(daemonPort !== undefined ? { daemonPort } : {}),
      });

      const page = await this.resolveTargetPage(options.pageId);
      const cdp = this.cdp;
      if (!cdp) throw new Error("CDP client unavailable");

      this.touchActivity();
      page.lastBlockedError = null;
      page.mainDocStatus = null;

      const waitUntil = options.waitUntil ?? "load";
      const timeoutMs = options.timeoutMs ?? this.actionTimeoutMs;

      const loadPromise = new Promise<void>((resolve) => {
        const waiter = (): void => {
          clearTimeout(timer);
          resolve();
        };
        const timer = setTimeout(() => {
          page.loadWaiters.delete(waiter);
          page.domReadyWaiters.delete(waiter);
          resolve();
        }, timeoutMs);
        timer.unref();
        if (waitUntil === "domcontentloaded") {
          page.domReadyWaiters.add(waiter);
        } else {
          page.loadWaiters.add(waiter);
        }
      });

      const navRes = await cdp.send<{ frameId?: string; errorText?: string }>(
        "Page.navigate",
        { url: validated.href },
        { sessionId: page.sessionId, timeoutMs: timeoutMs + 2_000 },
      );

      if (page.lastBlockedError) {
        throw page.lastBlockedError;
      }

      if (navRes.errorText) {
        // Wait briefly in case Fetch.requestPaused recorded the PolicyGuardError
        await new Promise((r) => setTimeout(r, 25));
        if (page.lastBlockedError) {
          throw page.lastBlockedError;
        }
        if (!validated.isAboutBlank) {
          throw new Error(
            `Browser navigation failed (${navRes.errorText}) for '${validated.origin}'`,
          );
        }
      }

      if (!validated.isAboutBlank) {
        await loadPromise;
      }

      if (page.lastBlockedError) {
        throw page.lastBlockedError;
      }

      const finalUrl = await this.validateActiveLocation(page);
      const rawTitle = (await this.evalRaw<string>(page, "document.title")) ?? "";
      page.title = rawTitle;

      const redactedUrl = this.redactUrlForProvenance(finalUrl);
      const redactedTitle = this.redactor.redactText(rawTitle).text;

      this.pushActionHistory({
        action: "navigate",
        pageId: page.pageId,
        target: redactedUrl,
        timestamp: Date.now(),
      });

      return {
        pageId: page.pageId,
        url: redactedUrl,
        title: redactedTitle,
        status: page.mainDocStatus,
        untrustedSource: `browser:${redactedUrl}`,
      };
    });
  }

  /**
   * Clicks an element matching `selector` using CDP mouse events.
   */
  async click(
    selector: string,
    options: ClickOptions = {},
  ): Promise<{ pageId: string; selector: string }> {
    return this.withActivity(async () => {
      if (typeof selector !== "string" || selector.trim().length === 0 || selector.length > 2048) {
        throw new PolicyGuardError("VALIDATION_ERROR", "Invalid CSS selector for click()", {
          stage: 2,
        });
      }
      const page = await this.resolveTargetPage(options.pageId);
      const cdp = this.cdp;
      if (!cdp) throw new Error("CDP client unavailable");

      const coords = await this.evalRaw<{
        found: boolean;
        disabled?: boolean;
        x?: number;
        y?: number;
      }>(
        page,
        `((sel) => {
          const el = document.querySelector(sel);
          if (!el) return { found: false };
          if (el.disabled) return { found: true, disabled: true };
          el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
          const rect = el.getBoundingClientRect();
          if (rect.width <= 0 || rect.height <= 0) return { found: false };
          return { found: true, disabled: false, x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
        })(${JSON.stringify(selector)})`,
        options.timeoutMs ?? DEFAULT_BROWSER_EVALUATE_TIMEOUT_MS,
      );

      if (!coords?.found) {
        throw new Error(`Element not found or not visible for selector: ${selector}`);
      }
      if (coords.disabled) {
        throw new Error(`Element is disabled for selector: ${selector}`);
      }

      const x = Math.round(coords.x ?? 0);
      const y = Math.round(coords.y ?? 0);

      const mouseTimeoutMs = options.timeoutMs ?? 20_000;
      await cdp.send(
        "Input.dispatchMouseEvent",
        { type: "mouseMoved", x, y },
        { sessionId: page.sessionId, timeoutMs: mouseTimeoutMs },
      );
      await cdp.send(
        "Input.dispatchMouseEvent",
        { type: "mousePressed", x, y, button: "left", clickCount: 1 },
        { sessionId: page.sessionId, timeoutMs: mouseTimeoutMs },
      );
      await cdp.send(
        "Input.dispatchMouseEvent",
        { type: "mouseReleased", x, y, button: "left", clickCount: 1 },
        { sessionId: page.sessionId, timeoutMs: mouseTimeoutMs },
      );

      await new Promise((r) => setTimeout(r, 50));
      await this.validateActiveLocation(page).catch((err) => {
        if (err instanceof PolicyGuardError) throw err;
      });
      if (page.lastBlockedError) {
        throw page.lastBlockedError;
      }

      this.pushActionHistory({
        action: "click",
        pageId: page.pageId,
        target: selector,
        timestamp: Date.now(),
      });

      return { pageId: page.pageId, selector };
    });
  }

  /**
   * Types text into an input/textarea/contenteditable matching `selector`.
   * Detects `<input type="password">` and sensitive `autocomplete` fields, registers
   * typed secrets into `SecretRedactionFilter`, and never records typed secrets in history.
   */
  async type(selector: string, text: string, options: TypeOptions = {}): Promise<TypeResult> {
    return this.withActivity(async () => {
      if (typeof selector !== "string" || selector.trim().length === 0 || selector.length > 2048) {
        throw new PolicyGuardError("VALIDATION_ERROR", "Invalid CSS selector for type()", {
          stage: 2,
        });
      }
      if (typeof text !== "string") {
        throw new PolicyGuardError("VALIDATION_ERROR", "Text for type() must be a string", {
          stage: 2,
        });
      }

      const page = await this.resolveTargetPage(options.pageId);
      const cdp = this.cdp;
      if (!cdp) throw new Error("CDP client unavailable");

      const fieldInfo = await this.evalRaw<{
        found: boolean;
        inputType: string;
        autocomplete: string;
      }>(
        page,
        `((sel, shouldClear) => {
          const el = document.querySelector(sel);
          if (!el) return { found: false, inputType: "", autocomplete: "" };
          el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
          el.focus();
          if (shouldClear && "value" in el) {
            el.value = "";
            el.dispatchEvent(new Event("input", { bubbles: true }));
          }
          return {
            found: true,
            inputType: (el.getAttribute("type") || "").toLowerCase(),
            autocomplete: (el.getAttribute("autocomplete") || "").toLowerCase().trim(),
          };
        })(${JSON.stringify(selector)}, ${Boolean(options.clear)})`,
        options.timeoutMs ?? DEFAULT_BROWSER_EVALUATE_TIMEOUT_MS,
      );

      if (!fieldInfo?.found) {
        throw new Error(`Element not found for selector: ${selector}`);
      }

      const isSensitiveField =
        options.sensitive === true ||
        fieldInfo.inputType === "password" ||
        fieldInfo.autocomplete
          .split(/\s+/)
          .some((token) => SENSITIVE_AUTOCOMPLETE_VALUES.has(token));

      if (isSensitiveField) {
        if (text.length >= 8) {
          this.redactor.registerSecret(text);
        }
        this.options.onSecurityAudit?.({
          eventType: "SECRET_REDACTED",
          status: "ok",
          level: "info",
          summary: `Sensitive field input masked for selector '${selector}'`,
          meta: { selector, fieldType: fieldInfo.inputType || "sensitive" },
        });
      }

      // Never pass raw secrets in history or diagnostic logs
      this.pushActionHistory({
        action: "type",
        pageId: page.pageId,
        target: isSensitiveField ? `${selector} ([REDACTED:PASSWORD_INPUT])` : selector,
        isSensitive: isSensitiveField,
        timestamp: Date.now(),
      });

      await cdp.send("Input.insertText", { text }, { sessionId: page.sessionId });

      return {
        pageId: page.pageId,
        selector,
        isSensitiveField,
        length: text.length,
      };
    });
  }

  /**
   * Dispatches a keyboard press (`keyDown` + `keyUp`) on the active page.
   */
  async pressKey(
    key: string,
    options: PressKeyOptions = {},
  ): Promise<{ pageId: string; key: string }> {
    return this.withActivity(async () => {
      if (typeof key !== "string" || key.length === 0 || key.length > 32) {
        throw new PolicyGuardError("VALIDATION_ERROR", "Invalid key for pressKey()", { stage: 2 });
      }
      const page = await this.resolveTargetPage(options.pageId);
      const cdp = this.cdp;
      if (!cdp) throw new Error("CDP client unavailable");

      let modifiersMask = 0;
      for (const mod of options.modifiers ?? []) {
        if (mod === "Alt") modifiersMask |= 1;
        else if (mod === "Control") modifiersMask |= 2;
        else if (mod === "Meta") modifiersMask |= 4;
        else if (mod === "Shift") modifiersMask |= 8;
      }

      const mapped = SPECIAL_KEY_MAP[key];
      const descriptor: KeyDescriptor = mapped ?? {
        key,
        code: key.length === 1 ? `Key${key.toUpperCase()}` : key,
        keyCode: key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0,
        ...(key.length === 1 ? { text: key } : {}),
      };

      await cdp.send(
        "Input.dispatchKeyEvent",
        {
          type: descriptor.text ? "keyDown" : "rawKeyDown",
          key: descriptor.key,
          code: descriptor.code,
          windowsVirtualKeyCode: descriptor.keyCode,
          modifiers: modifiersMask,
          ...(descriptor.text !== undefined ? { text: descriptor.text } : {}),
        },
        { sessionId: page.sessionId },
      );
      await cdp.send(
        "Input.dispatchKeyEvent",
        {
          type: "keyUp",
          key: descriptor.key,
          code: descriptor.code,
          windowsVirtualKeyCode: descriptor.keyCode,
          modifiers: modifiersMask,
        },
        { sessionId: page.sessionId },
      );

      await new Promise((r) => setTimeout(r, 30));
      await this.validateActiveLocation(page).catch((err) => {
        if (err instanceof PolicyGuardError) throw err;
      });
      if (page.lastBlockedError) {
        throw page.lastBlockedError;
      }

      this.pushActionHistory({
        action: "pressKey",
        pageId: page.pageId,
        target: key,
        timestamp: Date.now(),
      });

      return { pageId: page.pageId, key };
    });
  }

  /**
   * Executes a bounded, restricted JS expression in the active page, redacts secrets,
   * verifies post-eval URL perimeter, and wraps output strictly in `<blackveil_untrusted_data>`.
   */
  async evaluate(expression: string, options: EvaluateOptions = {}): Promise<EvaluateResult> {
    return this.withActivity(async () => {
      if (!this.allowEvaluate) {
        throw new PolicyGuardError("POLICY_DENIED", "Browser evaluate() is disabled by policy", {
          stage: 4,
        });
      }
      if (
        typeof expression !== "string" ||
        expression.trim().length === 0 ||
        expression.length > MAX_BROWSER_EVALUATE_EXPRESSION_CHARS
      ) {
        throw new PolicyGuardError(
          "VALIDATION_ERROR",
          `Invalid evaluate() expression (must be 1..${MAX_BROWSER_EVALUATE_EXPRESSION_CHARS} chars)`,
          { stage: 2 },
        );
      }
      for (const pattern of FORBIDDEN_EVALUATE_PATTERNS) {
        if (pattern.test(expression)) {
          throw new PolicyGuardError(
            "POLICY_DENIED",
            `Restricted evaluate() rejected forbidden API pattern (${pattern.source})`,
            { stage: 4 },
          );
        }
      }

      const page = await this.resolveTargetPage(options.pageId);

      const timeoutMs = Math.min(
        MAX_BROWSER_EVALUATE_TIMEOUT_MS,
        Math.max(100, options.timeoutMs ?? DEFAULT_BROWSER_EVALUATE_TIMEOUT_MS),
      );
      const maxOutputBytes = Math.min(
        HARD_MAX_EXTRACTED_CONTENT_BYTES,
        Math.max(256, options.maxOutputBytes ?? DEFAULT_EXTRACTED_CONTENT_MAX_BYTES),
      );

      const rawValue = await this.evalRaw<unknown>(page, expression, timeoutMs);
      const currentUrl = await this.validateActiveLocation(page);
      if (page.lastBlockedError) {
        throw page.lastBlockedError;
      }

      const redactedValResult = this.redactor.redactValue(rawValue);
      const serialized =
        typeof redactedValResult.value === "string"
          ? redactedValResult.value
          : (JSON.stringify(redactedValResult.value) ?? "undefined");
      const clamped = clampUtf8(serialized, maxOutputBytes);
      const redactedStrResult = this.redactor.redactText(clamped.text);

      const redactedUrl = this.redactUrlForProvenance(currentUrl);
      const source = `browser:${redactedUrl}`;
      const wrapped = wrapUntrustedData({
        content: redactedStrResult.text,
        source,
        spanId: this.spanId,
        ...(options.nonce !== undefined ? { nonce: options.nonce } : {}),
      });

      this.pushActionHistory({
        action: "evaluate",
        pageId: page.pageId,
        target: `expr(${expression.length} chars)`,
        timestamp: Date.now(),
      });

      return {
        pageId: page.pageId,
        url: redactedUrl,
        result: wrapped.wrapped,
        nonce: wrapped.nonce,
        source,
        truncated: clamped.truncated,
        redactionCount: redactedValResult.count + redactedStrResult.count,
      };
    });
  }

  /**
   * Captures a bounded screenshot with strict dimension and byte caps.
   */
  async screenshot(options: ScreenshotOptions = {}): Promise<ScreenshotResult> {
    return this.withActivity(async () => {
      const page = await this.resolveTargetPage(options.pageId);
      const cdp = this.cdp;
      if (!cdp) throw new Error("CDP client unavailable");

      const maxWidth = Math.min(
        HARD_MAX_SCREENSHOT_DIMENSION,
        Math.max(1, options.maxWidth ?? MAX_SCREENSHOT_WIDTH),
      );
      const maxHeight = Math.min(
        HARD_MAX_SCREENSHOT_DIMENSION,
        Math.max(1, options.maxHeight ?? MAX_SCREENSHOT_HEIGHT),
      );
      const maxBytes = Math.min(
        HARD_MAX_SCREENSHOT_BYTES,
        Math.max(1024, options.maxBytes ?? DEFAULT_SCREENSHOT_MAX_BYTES),
      );

      const width = Math.min(this.viewportWidth, maxWidth);
      let height = Math.min(this.viewportHeight, maxHeight);

      if (options.fullPage) {
        const docHeight = await this.evalRaw<number>(
          page,
          "Math.max(document.documentElement?.scrollHeight || 0, document.body?.scrollHeight || 0, window.innerHeight || 720)",
        );
        if (typeof docHeight === "number" && Number.isFinite(docHeight) && docHeight > 0) {
          height = Math.min(maxHeight, Math.max(height, Math.round(docHeight)));
        }
      }

      let format: "png" | "jpeg" = options.format ?? "png";
      let quality = options.quality ?? 80;

      const captureOnce = async (fmt: "png" | "jpeg", q: number): Promise<Buffer> => {
        const res = await cdp.send<{ data?: string }>(
          "Page.captureScreenshot",
          {
            format: fmt,
            ...(fmt === "jpeg" ? { quality: q } : {}),
            fromSurface: true,
            clip: {
              x: 0,
              y: 0,
              width,
              height,
              scale: 1,
            },
          },
          { sessionId: page.sessionId, timeoutMs: 10_000 },
        );
        if (!res.data) {
          throw new Error("Page.captureScreenshot returned empty image payload");
        }
        return Buffer.from(res.data, "base64");
      };

      let bytes = await captureOnce(format, quality);
      if (bytes.byteLength > maxBytes) {
        // Attempt bounded JPEG compression fallback before failing closed
        for (const fallbackQuality of [60, 35]) {
          format = "jpeg";
          quality = fallbackQuality;
          bytes = await captureOnce("jpeg", fallbackQuality);
          if (bytes.byteLength <= maxBytes) break;
        }
      }

      if (bytes.byteLength > maxBytes) {
        throw new PolicyGuardError(
          "PAYLOAD_TOO_LARGE",
          `Browser screenshot (${bytes.byteLength} bytes) exceeds maxBytes cap (${maxBytes})`,
          { stage: 8 },
        );
      }

      const currentUrl = this.redactUrlForProvenance(page.url);
      const sha256 = createHash("sha256").update(bytes).digest("hex");

      this.pushActionHistory({
        action: "screenshot",
        pageId: page.pageId,
        target: `${width}x${height} ${format}`,
        timestamp: Date.now(),
      });

      return {
        pageId: page.pageId,
        url: currentUrl,
        format,
        mimeType: format === "png" ? "image/png" : "image/jpeg",
        width,
        height,
        byteLength: bytes.byteLength,
        sha256,
        dataBase64: bytes.toString("base64"),
      };
    });
  }

  /**
   * Extracts structured DOM / readability content, synchronously redacts vault secrets,
   * and wraps all untrusted web-origin outputs strictly in `<blackveil_untrusted_data>`.
   */
  async extractContent(options: ExtractContentOptions = {}): Promise<ExtractContentResult> {
    return this.withActivity(async () => {
      const page = await this.resolveTargetPage(options.pageId);

      const maxBytes = Math.min(
        HARD_MAX_EXTRACTED_CONTENT_BYTES,
        Math.max(256, options.maxBytes ?? DEFAULT_EXTRACTED_CONTENT_MAX_BYTES),
      );
      const includeHtml = options.includeHtml === true;
      const includeLinks = options.includeLinks !== false;

      const extracted = await this.evalRaw<{
        url: string;
        title: string;
        text: string;
        html?: string;
        headings: Array<{ level: number; text: string }>;
        links: Array<{ text: string; href: string }>;
      }>(
        page,
        `((includeHtml, includeLinks) => {
          const clone = document.body ? document.body.cloneNode(true) : null;
          if (clone) {
            for (const el of clone.querySelectorAll("script, style, noscript, template, [hidden], [aria-hidden='true']")) {
              el.remove();
            }
          }
          const rawText = clone ? (clone.innerText || clone.textContent || "") : "";
          const text = rawText.replace(/\\r\\n/g, "\\n").replace(/\\n{3,}/g, "\\n\\n").trim();
          const headings = Array.from(document.querySelectorAll("h1,h2,h3,h4,h5,h6"))
            .slice(0, 64)
            .map((h) => ({
              level: Number.parseInt(h.tagName.slice(1), 10) || 1,
              text: (h.textContent || "").trim().slice(0, 256),
            }))
            .filter((h) => h.text.length > 0);
          const links = includeLinks
            ? Array.from(document.querySelectorAll("a[href]"))
                .slice(0, 100)
                .map((a) => ({
                  text: (a.textContent || "").trim().slice(0, 256),
                  href: a.href || "",
                }))
                .filter((l) => l.href.length > 0)
            : [];
          return {
            url: window.location.href,
            title: document.title || "",
            text,
            ...(includeHtml ? { html: document.documentElement ? document.documentElement.outerHTML : "" } : {}),
            headings,
            links,
          };
        })(${includeHtml}, ${includeLinks})`,
      );

      const currentUrl = await this.validateActiveLocation(page);
      const redactedUrl = this.redactUrlForProvenance(currentUrl);
      const titleRedacted = this.redactor.redactText(extracted?.title ?? "");
      const rawCombinedText = titleRedacted.text
        ? `Title: ${titleRedacted.text}\n\n${extracted?.text ?? ""}`
        : (extracted?.text ?? "");

      const clampedText = clampUtf8(rawCombinedText, maxBytes);
      const textRedacted = this.redactor.redactText(clampedText.text);

      const source = `browser:${redactedUrl}`;
      const wrappedContent = wrapUntrustedData({
        content: textRedacted.text,
        source,
        spanId: this.spanId,
        ...(options.nonce !== undefined ? { nonce: options.nonce } : {}),
      });

      let redactionCount = titleRedacted.count + textRedacted.count;
      let truncated = clampedText.truncated;

      let wrappedHtml: string | undefined;
      if (includeHtml && typeof extracted?.html === "string") {
        const clampedHtml = clampUtf8(extracted.html, maxBytes);
        const htmlRedacted = this.redactor.redactText(clampedHtml.text);
        redactionCount += htmlRedacted.count;
        truncated = truncated || clampedHtml.truncated;
        wrappedHtml = wrapUntrustedData({
          content: htmlRedacted.text,
          source,
          spanId: this.spanId,
          nonce: wrappedContent.nonce,
        }).wrapped;
      }

      const headings: ExtractedHeading[] = (extracted?.headings ?? []).map((h) => {
        const r = this.redactor.redactText(h.text);
        redactionCount += r.count;
        return { level: h.level, text: r.text };
      });

      const links: ExtractedLink[] = (extracted?.links ?? []).map((l) => {
        const rt = this.redactor.redactText(l.text);
        const rh = this.redactor.redactText(l.href);
        redactionCount += rt.count + rh.count;
        return { text: rt.text, href: rh.text };
      });

      const structuredJson = JSON.stringify({
        title: titleRedacted.text,
        headings,
        links,
      });
      const clampedStructured = clampUtf8(structuredJson, maxBytes);
      const structuredRedacted = this.redactor.redactText(clampedStructured.text);
      redactionCount += structuredRedacted.count;
      truncated = truncated || clampedStructured.truncated;

      const wrappedStructured = wrapUntrustedData({
        content: structuredRedacted.text,
        source,
        spanId: this.spanId,
        nonce: wrappedContent.nonce,
      }).wrapped;

      page.title = titleRedacted.text;

      this.pushActionHistory({
        action: "extractContent",
        pageId: page.pageId,
        target: redactedUrl,
        timestamp: Date.now(),
      });

      return {
        pageId: page.pageId,
        url: redactedUrl,
        content: wrappedContent.wrapped,
        ...(wrappedHtml !== undefined ? { html: wrappedHtml } : {}),
        structured: wrappedStructured,
        nonce: wrappedContent.nonce,
        source,
        truncated,
        redactionCount,
      };
    });
  }

  private async clearPageOriginsStorage(cdp: CdpClient, page: ManagedPage): Promise<void> {
    for (const origin of page.visitedOrigins) {
      await cdp
        .send(
          "Storage.clearDataForOrigin",
          { origin, storageTypes: "all" },
          { sessionId: page.sessionId, timeoutMs: 1_500 },
        )
        .catch(() => {});
    }
    await cdp
      .send("Network.clearBrowserCookies", {}, { sessionId: page.sessionId, timeoutMs: 1_500 })
      .catch(() => {});
    await cdp
      .send("Network.clearBrowserCache", {}, { sessionId: page.sessionId, timeoutMs: 1_500 })
      .catch(() => {});
  }

  /**
   * Atomically clears browser cookies/storage, shuts down CDP, terminates the browser
   * process tree (via Rust Job Object or tree kill), and flushes transient profile state.
   */
  async close(reason = "closed"): Promise<void> {
    this.closing = true;
    this.disposed = true;
    if (this.closingPromise) {
      return this.closingPromise;
    }

    this.closingPromise = this.closeInternal(reason);
    try {
      await this.closingPromise;
    } finally {
      this.closingPromise = null;
    }
  }

  private async closeInternal(reason: string): Promise<void> {
    this.closing = true;
    this.disposed = true;
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }

    const cdp = this.cdp;
    this.cdp = null;

    if (cdp) {
      if (cdp.isOpen()) {
        for (const page of this.pages.values()) {
          await this.clearPageOriginsStorage(cdp, page);
        }
        await cdp.send("Browser.close", {}, { timeoutMs: 1_000 }).catch(() => {});
      }
      for (const off of this.offCdpListeners) {
        off();
      }
      this.offCdpListeners = [];
      await cdp.close().catch(() => {});
    }

    if (this.driverClientUsed && this.driverJobId) {
      await this.driverClientUsed.proc
        .killJob({ job_id: this.driverJobId, reason })
        .catch(() => {});
    }
    for (const off of this.offDriverListeners) {
      off();
    }
    this.offDriverListeners = [];
    this.driverJobId = null;
    this.driverClientUsed = null;

    if (this.directChild && this.directChild.exitCode === null) {
      try {
        this.directChild.kill("SIGKILL");
      } catch {
        // ignore
      }
    }
    if (this.browserPid !== null) {
      await terminateProcessTreeFallback(this.browserPid);
    }
    this.directChild = null;
    this.browserPid = null;

    if (this.processExitHook) {
      process.off("exit", this.processExitHook);
      this.processExitHook = null;
    }

    this.pages.clear();
    this.sessionToPage.clear();
    this.childSessionToPage.clear();
    this.targetToPage.clear();
    this.ownedTargetIds.clear();
    this.handledAutoAttachIds.clear();
    this.blockedChildSessions.clear();
    this.activePageId = null;

    if (this.profilePaths) {
      await clearIsolatedProfileTransientState(this.profilePaths.profileDir);
    }
  }

  async dispose(): Promise<void> {
    await this.close("disposed");
  }
}
