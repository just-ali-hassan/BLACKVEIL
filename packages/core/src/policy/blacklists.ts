import os from "node:os";
import path from "node:path";
import {
  deriveShortId,
  type PolicyYaml,
  PolicyYamlSchema,
  type TrustPreset,
} from "@blackveil/shared";
import {
  type CanonicalPathResult,
  type CanonicalUrlResult,
  type CanonicalWindowMeta,
  canonicalizeTargetPath,
  isPathWithinRoot,
} from "./canonicalizer.js";
import { PolicyGuardError } from "./errors.js";

export type PathOperation = "read" | "list" | "write" | "patch" | "delete" | "exec";

export interface PathBlacklistContext {
  operation: PathOperation;
  blackveilHome?: string;
  homeDir?: string;
  spanId?: string;
  workspaceHash10?: string;
}

export interface BlacklistMatchResult {
  readonly blocked: boolean;
  readonly source: "kernel_default" | "user_custom" | null;
  readonly category: "path" | "window" | "domain" | "uipi" | null;
  readonly rule: string | null;
  readonly reason: string | null;
}

export interface EffectivePolicy {
  readonly version: 1;
  readonly defaultTrustPreset: TrustPreset;
  readonly approvalTtlMs: number;
  readonly customPaths: readonly string[];
  readonly customWindows: readonly string[];
  readonly customDomains: readonly string[];
  readonly kernelImmutableSummary: {
    readonly sensitivePathsCount: number;
    readonly sensitiveWindowsCount: number;
    readonly sensitiveDomainsCount: number;
  };
}

/**
 * Immutable default sensitive window/process patterns (`docs/PRD.md` §3.4.4).
 */
export const DEFAULT_BLACKLISTED_WINDOWS = [
  // Password managers
  "1password",
  "bitwarden",
  "keepass",
  "keepassxc",
  "dashlane",
  "proton pass",
  "protonpass",
  "lastpass",
  // OS elevation, lock screen, security & credential dialogs
  "consent.exe",
  "logonui.exe",
  "credentialuibroker.exe",
  "credwiz.exe",
  "sechealthui.exe",
  "msascuil.exe",
  "user account control",
  "windows security",
  "windows defender",
  "windows hello",
  "credential ui",
  "enter network credentials",
] as const;

const PASSWORD_MANAGER_STEMS = new Set([
  "1password",
  "bitwarden",
  "keepass",
  "keepassxc",
  "dashlane",
  "protonpass",
  "proton-pass",
  "lastpass",
]);

const OS_SECURITY_EXE_NAMES = new Set([
  "consent.exe",
  "logonui.exe",
  "credentialuibroker.exe",
  "credwiz.exe",
  "sechealthui.exe",
  "msascuil.exe",
]);

const SENSITIVE_WINDOW_TITLE_TOKENS = [
  "1password",
  "bitwarden",
  "keepassxc",
  "keepass",
  "dashlane",
  "proton pass",
  "lastpass",
  "user account control",
  "windows security",
  "windows defender",
  "windows hello",
  "credential ui",
  "enter network credentials",
] as const;

/**
 * Immutable default sensitive domain hosts & host+path prefixes (`docs/PRD.md` §3.4.4).
 */
export const DEFAULT_BLACKLISTED_DOMAINS = [
  // Banking & payment portals
  "paypal.com",
  "stripe.com",
  "chase.com",
  "bankofamerica.com",
  "wellsfargo.com",
  "citibank.com",
  "citi.com",
  "capitalone.com",
  "americanexpress.com",
  "hsbc.com",
  "barclays.co.uk",
  "wise.com",
  "revolut.com",
  "venmo.com",
  "zellepay.com",
  "squareup.com",
  "adyen.com",
  "plaid.com",
  "schwab.com",
  "fidelity.com",
  "vanguard.com",
  // Cryptocurrency exchanges & wallets
  "coinbase.com",
  "binance.com",
  "binance.us",
  "kraken.com",
  "crypto.com",
  "gemini.com",
  "kucoin.com",
  "okx.com",
  "bybit.com",
  "metamask.io",
  "ledger.com",
  "trezor.io",
  "phantom.app",
  "uniswap.org",
  "blockchain.com",
  // Password manager web vaults
  "bitwarden.com",
  "1password.com",
  "lastpass.com",
  "dashlane.com",
  "pass.proton.me",
  "keepersecurity.com",
  "nordpass.com",
  // Sensitive 2FA / identity / security settings
  "accounts.google.com",
  "myaccount.google.com/security",
  "login.microsoftonline.com",
  "account.live.com",
  "mysignins.microsoft.com",
  "appleid.apple.com",
  "id.apple.com",
  "signin.aws.amazon.com",
  "github.com/settings/security",
  "github.com/settings/tokens",
  "github.com/settings/keys",
  "github.com/settings/two_factor_authentication",
] as const;

const BANKING_HOST_TOKEN_REGEX =
  /(?:^|[.-])(onlinebanking|netbanking|ebanking|mybank|bank)(?:[.-]|$)/;

const CREDENTIAL_STORE_SEGMENTS = [
  "/google/chrome/user data",
  "/microsoft/edge/user data",
  "/bravesoftware",
  "/mozilla/firefox/profiles",
  "/microsoft/protect",
] as const;

const USER_HOME_SECRET_SUBPATHS = [
  ".ssh",
  ".aws",
  ".gnupg",
  ".kube",
  ".npmrc",
  ".pypirc",
  ".git-credentials",
] as const;

const SYSTEM_PROTECTED_PREFIXES = [
  "c:/windows",
  "c:/program files",
  "c:/program files (x86)",
  "c:/programdata",
] as const;

const MUTATION_OR_EXEC_OPS = new Set<PathOperation>(["write", "patch", "delete", "exec"]);

const NOT_BLOCKED: BlacklistMatchResult = {
  blocked: false,
  source: null,
  category: null,
  rule: null,
  reason: null,
};

function globToPosixRegex(pattern: string): RegExp {
  // Collapse redundant consecutive globstars (`**/**/` -> `**/`) to prevent regex backtracking.
  const normalized = pattern
    .trim()
    .replace(/\\/g, "/")
    .toLowerCase()
    .replace(/(?:\*\*\/)+/g, "**/")
    .replace(/\*{3,}/g, "**");
  let regexStr = "^";
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i] ?? "";
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        if (normalized[i + 2] === "/") {
          regexStr += "(?:[^/]+/)*";
          i += 3;
          continue;
        }
        regexStr += ".*";
        i += 2;
        continue;
      }
      regexStr += "[^/]*";
      i += 1;
      continue;
    }
    if (ch === "?") {
      regexStr += "[^/]";
      i += 1;
      continue;
    }
    regexStr += ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    i += 1;
  }
  regexStr += "$";
  return new RegExp(regexStr, "i");
}

function resolveUserHomeRoots(overrideHome?: string): CanonicalPathResult[] {
  const candidates = new Set<string>();
  if (overrideHome) {
    candidates.add(overrideHome);
  }
  const osHome = os.homedir();
  if (osHome) candidates.add(osHome);
  if (process.env.USERPROFILE) candidates.add(process.env.USERPROFILE);
  if (process.env.HOME) candidates.add(process.env.HOME);

  const resolved: CanonicalPathResult[] = [];
  for (const candidate of candidates) {
    try {
      resolved.push(canonicalizeTargetPath(candidate));
    } catch {
      // ignore invalid env override
    }
  }
  return resolved;
}

function isAllowedWorktreePath(
  targetPosixLower: string,
  blackveilHomePosixLower: string,
  context: PathBlacklistContext,
): boolean {
  if (!context.spanId || !context.workspaceHash10) {
    return false;
  }
  let spanShortId: string;
  try {
    spanShortId = deriveShortId(context.spanId);
  } catch {
    return false;
  }
  const wsHash = context.workspaceHash10.toLowerCase();
  if (!/^[0-9a-f]{10}$/.test(wsHash)) {
    return false;
  }

  const homePrefix = blackveilHomePosixLower.endsWith("/")
    ? blackveilHomePosixLower
    : `${blackveilHomePosixLower}/`;
  const allowedRoot = `${homePrefix}worktrees/${wsHash}/${spanShortId}`;

  return targetPosixLower === allowedRoot || targetPosixLower.startsWith(`${allowedRoot}/`);
}

function matchPathRule(
  pattern: string,
  posixLower: string,
  homeRoots: readonly CanonicalPathResult[],
): boolean {
  let expanded = pattern.trim().replace(/\\/g, "/").toLowerCase();
  if (expanded.startsWith("~/")) {
    for (const home of homeRoots) {
      const homeBase = home.posixLower.endsWith("/")
        ? home.posixLower.slice(0, -1)
        : home.posixLower;
      const candidatePattern = `${homeBase}/${expanded.slice(2)}`;
      if (matchPathRule(candidatePattern, posixLower, homeRoots)) {
        return true;
      }
    }
    return false;
  }

  // Strip trailing slash for directory matching
  if (expanded.length > 1 && expanded.endsWith("/")) {
    expanded = expanded.slice(0, -1);
  }

  if (!expanded.includes("*") && !expanded.includes("?")) {
    return posixLower === expanded || posixLower.startsWith(`${expanded}/`);
  }

  const re = globToPosixRegex(expanded);
  return re.test(posixLower);
}

/**
 * Validates `policy.yaml` and enforces monotonic restriction (`docs/AUTHENTICATION_AND_SECURITY.md` §3.3):
 * - Rejects malformed schema or `!`-negation/allow-override entries.
 * - Rejects any attempt to permit `BLACKVEIL_HOME` config or `brain.db` access.
 * - Merges user-custom blacklists strictly additively on top of immutable kernel defaults.
 */
export function validateAndCompilePolicy(rawPolicy: unknown): EffectivePolicy {
  const parsedResult = PolicyYamlSchema.safeParse(rawPolicy);
  if (!parsedResult.success) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `Invalid policy.yaml: ${parsedResult.error.message}`,
      {
        stage: 4,
        details: { issues: parsedResult.error.issues },
      },
    );
  }

  const policy: PolicyYaml = parsedResult.data;

  // Double-check monotonic invariants in case callers construct PolicyYaml programmatically.
  for (const list of [
    policy.blacklists.paths,
    policy.blacklists.windows,
    policy.blacklists.domains,
  ]) {
    for (const entry of list) {
      const trimmed = entry.trim();
      if (trimmed.length === 0 || trimmed.includes("\0") || trimmed.startsWith("!")) {
        throw new PolicyGuardError(
          "POLICY_DENIED",
          `Policy monotonicity violation in blacklist entry '${entry}'`,
          { stage: 4 },
        );
      }
    }
  }

  return {
    version: policy.version,
    defaultTrustPreset: policy.default_trust_preset,
    approvalTtlMs: policy.approval_ttl_ms,
    customPaths: policy.blacklists.paths.map((p) => p.trim()),
    customWindows: policy.blacklists.windows.map((w) => w.trim()),
    customDomains: policy.blacklists.domains.map((d) => d.trim()),
    kernelImmutableSummary: {
      sensitivePathsCount: 18,
      sensitiveWindowsCount: DEFAULT_BLACKLISTED_WINDOWS.length,
      sensitiveDomainsCount: DEFAULT_BLACKLISTED_DOMAINS.length,
    },
  };
}

/**
 * Checks canonicalized path against immutable kernel hard blacklists and additive user custom blacklists.
 */
export function checkPathBlacklist(
  target: CanonicalPathResult,
  policy: EffectivePolicy,
  context: PathBlacklistContext,
): BlacklistMatchResult {
  const posixLower = target.posixLower;
  const segments = posixLower.split("/").filter((s) => s.length > 0);
  const basename = segments[segments.length - 1] ?? "";
  const homeRoots = resolveUserHomeRoots(context.homeDir);

  // 1. BLACKVEIL_HOME self-protection (read, write, exec, list all blocked except scoped span worktree)
  const blackveilHomeRaw =
    context.blackveilHome ?? process.env.BLACKVEIL_HOME ?? path.join(os.homedir(), ".blackveil");
  try {
    const canonicalHome = canonicalizeTargetPath(blackveilHomeRaw);
    if (isPathWithinRoot(target, canonicalHome)) {
      if (!isAllowedWorktreePath(posixLower, canonicalHome.posixLower, context)) {
        return {
          blocked: true,
          source: "kernel_default",
          category: "path",
          rule: "BLACKVEIL_HOME/**",
          reason: `Direct access to BLACKVEIL_HOME ('${target.canonicalPath}') is hard-blacklisted`,
        };
      }
    }
  } catch {
    if (segments.includes(".blackveil")) {
      return {
        blocked: true,
        source: "kernel_default",
        category: "path",
        rule: "BLACKVEIL_HOME/**",
        reason: `Fail-closed protection triggered for '${target.canonicalPath}'`,
      };
    }
  }

  // Also protect default ~/.blackveil even when BLACKVEIL_HOME points elsewhere in tests/dev
  for (const homeRoot of homeRoots) {
    const defaultDotBlackveil = path.join(homeRoot.canonicalPath, ".blackveil");
    try {
      const canonicalDotBv = canonicalizeTargetPath(defaultDotBlackveil);
      if (
        isPathWithinRoot(target, canonicalDotBv) &&
        !isAllowedWorktreePath(posixLower, canonicalDotBv.posixLower, context)
      ) {
        return {
          blocked: true,
          source: "kernel_default",
          category: "path",
          rule: "~/.blackveil/**",
          reason: `Access to '${target.canonicalPath}' inside ~/.blackveil is hard-blacklisted`,
        };
      }
    } catch {
      // ignore
    }
  }

  // 2. Secrets & key files: **/.env, **/.env.*, **/*.pem, **/*.key, **/*.pfx
  for (const seg of segments) {
    if (seg === ".env" || seg.startsWith(".env.")) {
      return {
        blocked: true,
        source: "kernel_default",
        category: "path",
        rule: "**/.env*",
        reason: `Sensitive environment file '${target.canonicalPath}' is hard-blacklisted`,
      };
    }
  }
  if (basename.endsWith(".pem") || basename.endsWith(".key") || basename.endsWith(".pfx")) {
    return {
      blocked: true,
      source: "kernel_default",
      category: "path",
      rule: "**/*.{pem,key,pfx}",
      reason: `Private key/certificate file '${target.canonicalPath}' is hard-blacklisted`,
    };
  }

  // 3. Home credential directories/files (~/.ssh/**, ~/.aws/**, ~/.gnupg/**, ~/.kube/**, ~/.npmrc, ~/.pypirc, ~/.git-credentials)
  for (const homeRoot of homeRoots) {
    const homePrefix = homeRoot.posixLower.endsWith("/")
      ? homeRoot.posixLower
      : `${homeRoot.posixLower}/`;
    for (const sub of USER_HOME_SECRET_SUBPATHS) {
      const fullSub = `${homePrefix}${sub}`;
      if (posixLower === fullSub || posixLower.startsWith(`${fullSub}/`)) {
        return {
          blocked: true,
          source: "kernel_default",
          category: "path",
          rule: `~/${sub}`,
          reason: `User credential path '${target.canonicalPath}' is hard-blacklisted`,
        };
      }
    }
  }

  // Also check explicit LocalAppData / AppData / standard profile segment patterns for browser & OS credential stores
  for (const credSeg of CREDENTIAL_STORE_SEGMENTS) {
    if (posixLower.includes(`${credSeg}/`) || posixLower.endsWith(credSeg)) {
      return {
        blocked: true,
        source: "kernel_default",
        category: "path",
        rule: `*${credSeg}/**`,
        reason: `Browser/OS credential store '${target.canonicalPath}' is hard-blacklisted`,
      };
    }
  }

  // 4. System directories (write/exec/patch/delete blocked; registry SAM hives blocked even on read)
  if (
    posixLower === "c:/windows/system32/config" ||
    posixLower.startsWith("c:/windows/system32/config/")
  ) {
    return {
      blocked: true,
      source: "kernel_default",
      category: "path",
      rule: "C:\\Windows\\System32\\config\\**",
      reason: `Windows registry hive path '${target.canonicalPath}' is hard-blacklisted`,
    };
  }

  if (MUTATION_OR_EXEC_OPS.has(context.operation)) {
    const sysRoots = new Set<string>(SYSTEM_PROTECTED_PREFIXES);
    for (const envVar of [
      process.env.SystemRoot,
      process.env.WINDIR,
      process.env.ProgramFiles,
      process.env["ProgramFiles(x86)"],
      process.env.ProgramData,
    ]) {
      if (envVar) {
        try {
          sysRoots.add(canonicalizeTargetPath(envVar).posixLower);
        } catch {
          // ignore
        }
      }
    }

    for (const sysRoot of sysRoots) {
      if (posixLower === sysRoot || posixLower.startsWith(`${sysRoot}/`)) {
        return {
          blocked: true,
          source: "kernel_default",
          category: "path",
          rule: `${sysRoot}/**`,
          reason: `System directory '${target.canonicalPath}' is hard-blacklisted for ${context.operation}`,
        };
      }
    }
  }

  // 5. Additive user-custom path blacklists
  for (const customPattern of policy.customPaths) {
    if (matchPathRule(customPattern, posixLower, homeRoots)) {
      return {
        blocked: true,
        source: "user_custom",
        category: "path",
        rule: customPattern,
        reason: `Path '${target.canonicalPath}' matched custom policy blacklist '${customPattern}'`,
      };
    }
  }

  return NOT_BLOCKED;
}

/**
 * Checks canonicalized window metadata against UIPI elevation and immutable/custom window blacklists.
 */
export function checkWindowBlacklist(
  win: CanonicalWindowMeta,
  policy: EffectivePolicy,
): BlacklistMatchResult {
  if (win.isElevated) {
    return {
      blocked: true,
      source: "kernel_default",
      category: "uipi",
      rule: "UIPI_ELEVATED_WINDOW",
      reason: `Target window '${win.exeNameLower}' (pid=${win.pid}) is elevated; UIPI blocks non-admin automation`,
    };
  }

  if (PASSWORD_MANAGER_STEMS.has(win.exeStemLower) || OS_SECURITY_EXE_NAMES.has(win.exeNameLower)) {
    return {
      blocked: true,
      source: "kernel_default",
      category: "window",
      rule: win.exeNameLower,
      reason: `Sensitive window process '${win.exeNameLower}' is hard-blacklisted`,
    };
  }

  for (const token of SENSITIVE_WINDOW_TITLE_TOKENS) {
    if (win.titleLower.includes(token) || win.exeNameLower.includes(token)) {
      return {
        blocked: true,
        source: "kernel_default",
        category: "window",
        rule: token,
        reason: `Window '${win.title}' matched hard-blacklisted token '${token}'`,
      };
    }
  }

  for (const custom of policy.customWindows) {
    const customLower = custom.toLowerCase();
    if (
      win.exeNameLower === customLower ||
      win.exeStemLower === customLower ||
      win.exeNameLower.includes(customLower) ||
      win.titleLower.includes(customLower)
    ) {
      return {
        blocked: true,
        source: "user_custom",
        category: "window",
        rule: custom,
        reason: `Window '${win.title}' (${win.exeNameLower}) matched custom policy blacklist '${custom}'`,
      };
    }
  }

  return NOT_BLOCKED;
}

function matchDomainRule(rule: string, url: CanonicalUrlResult): boolean {
  const normalized = rule.trim().toLowerCase();
  const slashIdx = normalized.indexOf("/");
  const hostRule = slashIdx === -1 ? normalized : normalized.slice(0, slashIdx);
  const pathPrefix = slashIdx === -1 ? null : normalized.slice(slashIdx);

  let hostMatched = false;
  if (hostRule.startsWith("*.")) {
    const suffix = hostRule.slice(2);
    hostMatched = url.hostname === suffix || url.hostname.endsWith(`.${suffix}`);
  } else {
    hostMatched = url.hostname === hostRule || url.hostname.endsWith(`.${hostRule}`);
  }

  if (!hostMatched) {
    return false;
  }

  if (pathPrefix === null || pathPrefix === "/") {
    return true;
  }
  return url.pathname === pathPrefix || url.pathname.startsWith(pathPrefix);
}

/**
 * Checks canonicalized URL against dangerous schemes, daemon self-port loopback,
 * immutable banking/crypto/vault/2FA domains, and additive user-custom domains.
 */
export function checkDomainBlacklist(
  url: CanonicalUrlResult,
  policy: EffectivePolicy,
  options: { daemonPort?: number } = {},
): BlacklistMatchResult {
  if (url.isDangerousScheme) {
    return {
      blocked: true,
      source: "kernel_default",
      category: "domain",
      rule: `${url.protocol}://`,
      reason: `Scheme '${url.protocol}:' is hard-blacklisted in browser/URL targets`,
    };
  }

  if (options.daemonPort !== undefined && url.isLoopback) {
    const effectivePort =
      url.port || (url.protocol === "https" || url.protocol === "wss" ? "443" : "80");
    if (Number.parseInt(effectivePort, 10) === options.daemonPort) {
      return {
        blocked: true,
        source: "kernel_default",
        category: "domain",
        rule: `127.0.0.1:${options.daemonPort}`,
        reason: `Daemon loopback self-port (${url.origin}) is hard-blacklisted to prevent self-recursion`,
      };
    }
  }

  for (const rule of DEFAULT_BLACKLISTED_DOMAINS) {
    if (matchDomainRule(rule, url)) {
      return {
        blocked: true,
        source: "kernel_default",
        category: "domain",
        rule,
        reason: `Target '${url.hostname}${url.pathname}' matched hard-blacklisted sensitive domain '${rule}'`,
      };
    }
  }

  if (!url.isLoopback && BANKING_HOST_TOKEN_REGEX.test(url.hostname)) {
    return {
      blocked: true,
      source: "kernel_default",
      category: "domain",
      rule: "banking-portal-heuristic",
      reason: `Target host '${url.hostname}' matched banking/financial portal hard blacklist`,
    };
  }

  for (const custom of policy.customDomains) {
    if (matchDomainRule(custom, url)) {
      return {
        blocked: true,
        source: "user_custom",
        category: "domain",
        rule: custom,
        reason: `Target '${url.hostname}${url.pathname}' matched custom domain blacklist '${custom}'`,
      };
    }
  }

  return NOT_BLOCKED;
}
