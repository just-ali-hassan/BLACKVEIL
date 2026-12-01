import dns from "node:dns/promises";
import net from "node:net";
import { domainToASCII, domainToUnicode } from "node:url";
import {
  type CanonicalUrlResult,
  checkDomainBlacklist,
  DEFAULT_BLACKLISTED_DOMAINS,
  type DnsLookupFn,
  type EffectivePolicy,
  isLoopbackHostname,
  isLoopbackIpAddress,
  PolicyGuardError,
  validateAndCompilePolicy,
  validateOutboundUrl,
} from "@blackveil/core";
import {
  type BrowserGuardOptions,
  RESTRICTED_BROWSER_PORTS,
  type ValidateBrowserUrlContext,
  type ValidatedBrowserUrl,
} from "./types.js";

const PERMITTED_NAVIGATION_PROTOCOLS = new Set(["http:", "https:"]);
const PERMITTED_WEBSOCKET_PROTOCOLS = new Set(["ws:", "wss:"]);
const SAFE_INLINE_IMAGE_DATA_URL_REGEX =
  /^data:image\/(?:png|jpeg|jpg|gif|webp|avif|bmp|x-icon|vnd\.microsoft\.icon);base64,[A-Za-z0-9+/=]+$/i;
const MAX_INLINE_IMAGE_DATA_URL_LENGTH = 4 * 1024 * 1024;

/**
 * Deterministic cross-script confusable character skeleton map (Cyrillic + Greek lookalikes -> ASCII).
 */
export const CONFUSABLE_CHAR_MAP: Readonly<Record<string, string>> = {
  // Cyrillic lowercase & uppercase
  а: "a",
  А: "a",
  в: "b",
  В: "b",
  с: "c",
  С: "c",
  ԁ: "d",
  Ԁ: "d",
  е: "e",
  Е: "e",
  ё: "e",
  Ё: "e",
  є: "e",
  Є: "e",
  ғ: "f",
  Ғ: "f",
  ɡ: "g",
  һ: "h",
  н: "h",
  Н: "h",
  і: "i",
  І: "i",
  ї: "i",
  Ї: "i",
  ј: "j",
  Ј: "j",
  к: "k",
  К: "k",
  м: "m",
  М: "m",
  о: "o",
  О: "o",
  р: "p",
  Р: "p",
  г: "r",
  Г: "r",
  ѕ: "s",
  Ѕ: "s",
  т: "t",
  Т: "t",
  у: "y",
  У: "y",
  х: "x",
  Х: "x",
  ԝ: "w",
  Ԝ: "w",
  // Greek lowercase & uppercase
  α: "a",
  Α: "a",
  β: "b",
  Β: "b",
  ε: "e",
  Ε: "e",
  ζ: "z",
  Ζ: "z",
  η: "n",
  Η: "h",
  ι: "i",
  Ι: "i",
  κ: "k",
  Κ: "k",
  μ: "m",
  Μ: "m",
  ν: "v",
  Ν: "n",
  ο: "o",
  Ο: "o",
  ρ: "p",
  Ρ: "p",
  ς: "c",
  σ: "o",
  τ: "t",
  Τ: "t",
  υ: "u",
  Υ: "y",
  χ: "x",
  Χ: "x",
  // Common Latin compatibility / fullwidth / diacritic foldings
  ı: "i",
  ſ: "s",
};

const DEFAULT_EMPTY_POLICY: EffectivePolicy = validateAndCompilePolicy({
  version: 1,
  default_trust_preset: "balanced",
  approval_ttl_ms: 300_000,
  blacklists: { paths: [], windows: [], domains: [] },
});

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function normalizeHostForAscii(rawHost: string): string {
  const trimmed = rawHost
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "")
    .trim()
    .toLowerCase();
  if (trimmed.length === 0) return "";
  if (net.isIP(trimmed) !== 0) return trimmed;
  const ascii = domainToASCII(trimmed);
  return ascii.toLowerCase();
}

/**
 * Produces a deterministic ASCII confusable-skeleton hostname by decoding any punycode
 * labels to Unicode, mapping Cyrillic/Greek lookalikes to ASCII, and re-normalizing.
 */
export function normalizeConfusableSkeleton(rawHost: string): string {
  const ascii = normalizeHostForAscii(rawHost);
  if (!ascii || net.isIP(ascii) !== 0) return ascii;
  const unicode = domainToUnicode(ascii).normalize("NFKC");
  let mapped = "";
  for (const ch of unicode) {
    mapped += CONFUSABLE_CHAR_MAP[ch] ?? ch;
  }
  const stripped = mapped.normalize("NFKD").replace(/[\u0300-\u036f]/g, "");
  const skeletonAscii = domainToASCII(stripped.toLowerCase()).toLowerCase();
  return skeletonAscii || stripped.toLowerCase();
}

function normalizeDomainRule(rule: string): { hostRule: string; pathPrefix: string | null } {
  const trimmed = rule.trim().toLowerCase();
  const slashIdx = trimmed.indexOf("/");
  const rawHostRule = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const pathPrefix = slashIdx === -1 ? null : trimmed.slice(slashIdx);

  if (rawHostRule.startsWith("*.")) {
    const asciiSuffix = normalizeHostForAscii(rawHostRule.slice(2));
    return {
      hostRule: asciiSuffix ? `*.${asciiSuffix}` : rawHostRule,
      pathPrefix,
    };
  }
  const asciiHost = normalizeHostForAscii(rawHostRule);
  return {
    hostRule: asciiHost || rawHostRule,
    pathPrefix,
  };
}

function matchNormalizedDomainRule(
  rule: string,
  asciiHostname: string,
  pathnameLower: string,
): boolean {
  const { hostRule, pathPrefix } = normalizeDomainRule(rule);
  if (!hostRule) return false;

  let hostMatched = false;
  if (hostRule.startsWith("*.")) {
    const suffix = hostRule.slice(2);
    hostMatched = asciiHostname === suffix || asciiHostname.endsWith(`.${suffix}`);
  } else {
    hostMatched = asciiHostname === hostRule || asciiHostname.endsWith(`.${hostRule}`);
  }

  if (!hostMatched) {
    return false;
  }

  if (pathPrefix === null || pathPrefix === "/") {
    return true;
  }
  return pathnameLower === pathPrefix || pathnameLower.startsWith(pathPrefix);
}

function getEffectivePort(parsed: URL): number {
  if (parsed.port) {
    return Number.parseInt(parsed.port, 10);
  }
  const proto = parsed.protocol.toLowerCase();
  return proto === "https:" || proto === "wss:" ? 443 : 80;
}

function isNonPublicOrSpecialUseIp(rawIp: string): boolean {
  const ip = rawIp.replace(/^\[|\]$/g, "").toLowerCase();
  const v4 = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  if (net.isIPv4(v4)) {
    const parts = v4.split(".").map((n) => Number.parseInt(n, 10));
    const a = parts[0] ?? 0;
    const b = parts[1] ?? 0;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }
  if (net.isIPv6(ip)) {
    return (
      ip === "::1" ||
      ip === "::" ||
      ip.startsWith("fe80:") ||
      ip.startsWith("fe9") ||
      ip.startsWith("fea") ||
      ip.startsWith("feb") ||
      ip.startsWith("fc") ||
      ip.startsWith("fd")
    );
  }
  return false;
}

/**
 * Fail-closed browser URL, scheme, domain blacklist, port, DNS-rebinding, and `local_only` perimeter.
 * Enforces policy BEFORE any network socket or page load occurs (`docs/AUTHENTICATION_AND_SECURITY.md` §3, `docs/INTEGRATIONS.md` §5).
 */
export class BrowserGuard {
  private readonly defaultLocalOnly: boolean;
  private readonly defaultDaemonPort: number | undefined;
  private readonly policy: EffectivePolicy;
  private readonly extraDomains: readonly string[];
  private readonly restrictedPorts: ReadonlySet<number>;
  private readonly lookupFn: DnsLookupFn;
  private readonly onSecurityAudit: BrowserGuardOptions["onSecurityAudit"];

  constructor(options: BrowserGuardOptions = {}) {
    this.defaultLocalOnly = options.localOnly ?? false;
    this.defaultDaemonPort = options.daemonPort;
    this.policy = options.policy ?? DEFAULT_EMPTY_POLICY;
    this.extraDomains = options.extraBlacklistedDomains ?? [];
    this.restrictedPorts = new Set([
      ...RESTRICTED_BROWSER_PORTS,
      ...(options.extraRestrictedPorts ?? []),
    ]);
    this.lookupFn = options.lookupFn ?? ((host, opts) => dns.lookup(host, opts));
    this.onSecurityAudit = options.onSecurityAudit;
  }

  getAllBlacklistedDomainRules(): readonly string[] {
    return [...DEFAULT_BLACKLISTED_DOMAINS, ...this.policy.customDomains, ...this.extraDomains];
  }

  private emitBlocked(
    code: "BLACKLIST_DENIED" | "LOCAL_ONLY_BLOCKED" | "POLICY_DENIED" | "VALIDATION_ERROR",
    reason: string,
    target: string,
  ): void {
    this.onSecurityAudit?.({
      eventType: code,
      errorCode: code,
      status: "blocked",
      level: "warn",
      summary: reason,
      meta: { target },
    });
  }

  private assertDomainNotBlacklisted(
    parsed: URL,
    scheme: string,
    asciiHost: string,
    hostIsLoopback: boolean,
    daemonPort: number | undefined,
  ): void {
    const pathnameLower = parsed.pathname.toLowerCase();
    const skeletonHost = normalizeConfusableSkeleton(asciiHost);
    const candidateHosts =
      skeletonHost && skeletonHost !== asciiHost ? [asciiHost, skeletonHost] : [asciiHost];

    for (const candidateHost of candidateHosts) {
      const canonicalForBlacklist: CanonicalUrlResult = {
        rawUrl: parsed.href,
        href: parsed.href,
        origin: parsed.origin.toLowerCase(),
        protocol: scheme.replace(/:$/, ""),
        hostname: candidateHost,
        port: parsed.port,
        pathname: pathnameLower,
        isLoopback: hostIsLoopback,
        isDangerousScheme: false,
      };

      const blacklistHit = checkDomainBlacklist(canonicalForBlacklist, this.policy, {
        ...(daemonPort !== undefined ? { daemonPort } : {}),
      });
      if (blacklistHit.blocked) {
        const reason =
          blacklistHit.reason ??
          `Domain '${asciiHost}' (normalized '${candidateHost}') is blacklisted`;
        this.emitBlocked("BLACKLIST_DENIED", reason, parsed.origin);
        throw new PolicyGuardError("BLACKLIST_DENIED", reason, {
          stage: 4,
          details: { rule: blacklistHit.rule, source: blacklistHit.source },
        });
      }

      for (const rule of this.getAllBlacklistedDomainRules()) {
        if (matchNormalizedDomainRule(rule, candidateHost, pathnameLower)) {
          const reason = `Target '${asciiHost}${pathnameLower}' matched blacklisted domain rule '${rule}'`;
          this.emitBlocked("BLACKLIST_DENIED", reason, parsed.origin);
          throw new PolicyGuardError("BLACKLIST_DENIED", reason, {
            stage: 4,
            details: { rule },
          });
        }
      }
    }
  }

  /**
   * Validates a navigation or subresource URL before any socket is opened.
   */
  async validateUrl(
    rawUrl: string,
    ctx: ValidateBrowserUrlContext = {},
  ): Promise<ValidatedBrowserUrl> {
    const context = ctx.context ?? "navigation";
    const localOnly = ctx.localOnly ?? this.defaultLocalOnly;
    const daemonPort = ctx.daemonPort ?? this.defaultDaemonPort;

    if (typeof rawUrl !== "string" || rawUrl.trim().length === 0 || hasControlChar(rawUrl)) {
      const reason = "Invalid or control-character browser URL";
      this.emitBlocked("VALIDATION_ERROR", reason, String(rawUrl).slice(0, 128));
      throw new PolicyGuardError("VALIDATION_ERROR", reason, { stage: 3 });
    }

    const trimmed = rawUrl.trim();
    const lowerTrimmed = trimmed.toLowerCase();

    // Permit exact about:blank only (reject about:config, about:srcdoc, etc.)
    if (lowerTrimmed === "about:blank") {
      return {
        rawUrl,
        href: "about:blank",
        origin: "null",
        protocol: "about:",
        hostname: "",
        port: null,
        isAboutBlank: true,
        isInlineSafeImage: false,
        isLoopback: false,
        resolvedIps: [],
      };
    }

    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      const reason = `Malformed browser URL '${trimmed.slice(0, 128)}'`;
      this.emitBlocked("VALIDATION_ERROR", reason, trimmed.slice(0, 128));
      throw new PolicyGuardError("VALIDATION_ERROR", reason, { stage: 3 });
    }

    const scheme = parsed.protocol.toLowerCase();

    // Handle data: URLs: strictly blocked for navigation, allowed ONLY for safe inline raster image subresources
    if (scheme === "data:") {
      if (
        context === "subresource" &&
        ctx.resourceType === "Image" &&
        trimmed.length <= MAX_INLINE_IMAGE_DATA_URL_LENGTH &&
        SAFE_INLINE_IMAGE_DATA_URL_REGEX.test(trimmed)
      ) {
        return {
          rawUrl,
          href: trimmed,
          origin: "null",
          protocol: "data:",
          hostname: "",
          port: null,
          isAboutBlank: false,
          isInlineSafeImage: true,
          isLoopback: false,
          resolvedIps: [],
        };
      }
      const reason = `Scheme 'data:' is hard-blacklisted for browser ${context}`;
      this.emitBlocked("BLACKLIST_DENIED", reason, "data:");
      throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
    }

    if (!PERMITTED_NAVIGATION_PROTOCOLS.has(scheme)) {
      const reason = `Scheme '${parsed.protocol}' is hard-blacklisted in browser perimeter (only http:, https:, about:blank permitted)`;
      this.emitBlocked("BLACKLIST_DENIED", reason, parsed.protocol);
      throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
    }

    return this.validateNetworkTarget(parsed, scheme as "http:" | "https:", localOnly, daemonPort);
  }

  /**
   * Validates a `ws:` or `wss:` WebSocket target against port, self-port, domain blacklist,
   * confusable homoglyph, DNS-rebinding, and `local_only` rules.
   */
  async validateWebSocketUrl(
    rawUrl: string,
    ctx: Pick<ValidateBrowserUrlContext, "localOnly" | "daemonPort"> = {},
  ): Promise<ValidatedBrowserUrl> {
    const localOnly = ctx.localOnly ?? this.defaultLocalOnly;
    const daemonPort = ctx.daemonPort ?? this.defaultDaemonPort;

    if (typeof rawUrl !== "string" || rawUrl.trim().length === 0 || hasControlChar(rawUrl)) {
      const reason = "Invalid or control-character WebSocket URL";
      this.emitBlocked("VALIDATION_ERROR", reason, String(rawUrl).slice(0, 128));
      throw new PolicyGuardError("VALIDATION_ERROR", reason, { stage: 3 });
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl.trim());
    } catch {
      const reason = `Malformed WebSocket URL '${rawUrl.slice(0, 128)}'`;
      this.emitBlocked("VALIDATION_ERROR", reason, rawUrl.slice(0, 128));
      throw new PolicyGuardError("VALIDATION_ERROR", reason, { stage: 3 });
    }

    const scheme = parsed.protocol.toLowerCase();
    if (!PERMITTED_WEBSOCKET_PROTOCOLS.has(scheme)) {
      const reason = `WebSocket scheme '${parsed.protocol}' is hard-blacklisted`;
      this.emitBlocked("BLACKLIST_DENIED", reason, parsed.protocol);
      throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
    }

    return this.validateNetworkTarget(parsed, scheme as "ws:" | "wss:", localOnly, daemonPort);
  }

  private async validateNetworkTarget(
    parsed: URL,
    scheme: "http:" | "https:" | "ws:" | "wss:",
    localOnly: boolean,
    daemonPort: number | undefined,
  ): Promise<ValidatedBrowserUrl> {
    if (parsed.username || parsed.password) {
      const reason = "Embedded credentials in browser URL are forbidden";
      this.emitBlocked("POLICY_DENIED", reason, parsed.origin);
      throw new PolicyGuardError("POLICY_DENIED", reason, { stage: 4 });
    }

    const asciiHost = normalizeHostForAscii(parsed.hostname);
    if (!asciiHost) {
      const reason = `Invalid or empty hostname in browser URL '${parsed.origin}'`;
      this.emitBlocked("BLACKLIST_DENIED", reason, parsed.href);
      throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
    }

    const effectivePort = getEffectivePort(parsed);

    // Block standard restricted browser ports (22, 25, 137, 445, etc.)
    if (this.restrictedPorts.has(effectivePort)) {
      const reason = `Target port ${effectivePort} is on the restricted browser port blacklist`;
      this.emitBlocked("BLACKLIST_DENIED", reason, parsed.origin);
      throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
    }

    const hostIsLoopback = isLoopbackHostname(asciiHost) || isLoopbackIpAddress(asciiHost);

    // Block daemon self-port (anti-self-SSRF)
    if (
      daemonPort !== undefined &&
      daemonPort > 0 &&
      hostIsLoopback &&
      effectivePort === daemonPort
    ) {
      const reason = `Browser access to blackveild self-port (${parsed.origin}) is hard-blacklisted`;
      this.emitBlocked("BLACKLIST_DENIED", reason, parsed.origin);
      throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
    }

    // Domain blacklist enforcement (canonical kernel defaults + policy.yaml custom + IDN/punycode + confusable skeleton)
    this.assertDomainNotBlacklisted(parsed, scheme, asciiHost, hostIsLoopback, daemonPort);

    // Map ws:/wss: to http:/https: temporarily when delegating loopback/localOnly checks to validateOutboundUrl
    const httpEquivHref =
      scheme === "ws:"
        ? `http://${parsed.host}${parsed.pathname}${parsed.search}`
        : scheme === "wss:"
          ? `https://${parsed.host}${parsed.pathname}${parsed.search}`
          : parsed.href;

    // Local-Only Mode + DNS pinning & loopback validation via @blackveil/core/policy network-guard
    if (localOnly) {
      const validated = await validateOutboundUrl(httpEquivHref, {
        agentId: "browser",
        networkScope: "local",
        localOnly: true,
        ...(daemonPort !== undefined ? { daemonPort } : {}),
        lookupFn: this.lookupFn,
        onBlocked: (code, reason, target) => this.emitBlocked(code, reason, target),
      });

      return {
        rawUrl: parsed.href,
        href: parsed.href,
        origin: parsed.origin.toLowerCase(),
        protocol: scheme,
        hostname: asciiHost,
        port: effectivePort,
        isAboutBlank: false,
        isInlineSafeImage: false,
        isLoopback: validated.isLoopback,
        resolvedIps: validated.resolvedIps,
      };
    }

    // When localOnly is false:
    // - Loopback targets are validated via validateOutboundUrl (pins localhost -> 127.0.0.1 / ::1 and blocks non-loopback DNS rebind).
    // - Non-loopback targets fail closed on DNS lookup errors and reject loopback/private/link-local SSRF targets.
    if (hostIsLoopback) {
      const validated = await validateOutboundUrl(httpEquivHref, {
        agentId: "browser",
        networkScope: "local",
        localOnly: false,
        ...(daemonPort !== undefined ? { daemonPort } : {}),
        lookupFn: this.lookupFn,
        onBlocked: (code, reason, target) => this.emitBlocked(code, reason, target),
      });

      return {
        rawUrl: parsed.href,
        href: parsed.href,
        origin: parsed.origin.toLowerCase(),
        protocol: scheme,
        hostname: asciiHost,
        port: effectivePort,
        isAboutBlank: false,
        isInlineSafeImage: false,
        isLoopback: validated.isLoopback,
        resolvedIps: validated.resolvedIps,
      };
    }

    let resolvedIps: string[] = [];
    if (net.isIP(asciiHost) !== 0) {
      if (isNonPublicOrSpecialUseIp(asciiHost)) {
        const reason = `Direct navigation to non-public IP '${asciiHost}' is blocked by browser SSRF guard`;
        this.emitBlocked("BLACKLIST_DENIED", reason, parsed.origin);
        throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
      }
      resolvedIps = [asciiHost];
    } else {
      let addrs: Array<{ address: string; family: number }>;
      try {
        addrs = await this.lookupFn(asciiHost, { all: true });
      } catch {
        const reason = `DNS lookup failed for external hostname '${asciiHost}' (fail-closed anti-SSRF guard)`;
        this.emitBlocked("BLACKLIST_DENIED", reason, parsed.origin);
        throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
      }
      if (addrs.length === 0) {
        const reason = `DNS lookup returned no addresses for external hostname '${asciiHost}'`;
        this.emitBlocked("BLACKLIST_DENIED", reason, parsed.origin);
        throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
      }
      resolvedIps = addrs.map((a) => a.address);
      for (const ip of resolvedIps) {
        if (isLoopbackIpAddress(ip) || isNonPublicOrSpecialUseIp(ip)) {
          const reason = `External hostname '${asciiHost}' resolved to non-public/loopback IP '${ip}' (DNS rebinding blocked)`;
          this.emitBlocked("BLACKLIST_DENIED", reason, parsed.origin);
          throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
        }
      }
    }

    return {
      rawUrl: parsed.href,
      href: parsed.href,
      origin: parsed.origin.toLowerCase(),
      protocol: scheme,
      hostname: asciiHost,
      port: effectivePort,
      isAboutBlank: false,
      isInlineSafeImage: false,
      isLoopback: false,
      resolvedIps,
    };
  }

  /**
   * Validates an HTTP redirect target (`Location` header) relative to `fromUrl`.
   */
  async validateRedirect(
    fromUrl: string,
    locationHeader: string,
    ctx: ValidateBrowserUrlContext = {},
  ): Promise<ValidatedBrowserUrl> {
    let resolved: URL;
    try {
      resolved = new URL(locationHeader, fromUrl);
    } catch {
      const reason = `Malformed redirect location '${locationHeader}' from '${fromUrl}'`;
      this.emitBlocked("POLICY_DENIED", reason, fromUrl);
      throw new PolicyGuardError("POLICY_DENIED", reason, { stage: 8 });
    }
    return this.validateUrl(resolved.href, ctx);
  }
}
