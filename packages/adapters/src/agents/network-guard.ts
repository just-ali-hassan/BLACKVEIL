import dns from "node:dns/promises";
import net from "node:net";
import { PolicyGuardError } from "@blackveil/core";

export type DnsLookupFn = (
  hostname: string,
  options: { all: true },
) => Promise<Array<{ address: string; family: number }>>;

export interface OutboundUrlGuardOptions {
  readonly agentId: string;
  readonly networkScope: "local" | "cloud";
  readonly localOnlyCompatible?: boolean;
  readonly localOnly: boolean;
  readonly daemonPort?: number;
  readonly lookupFn?: DnsLookupFn;
  readonly onBlocked?: (
    code: "LOCAL_ONLY_BLOCKED" | "BLACKLIST_DENIED" | "POLICY_DENIED",
    reason: string,
    url: string,
  ) => void;
}

export interface ValidatedOutboundUrl {
  readonly url: URL;
  /**
   * Pin-resolved fetch URL (`http://127.0.0.1:...` / `http://[::1]:...`) when `url` is a
   * non-IP loopback hostname, preventing a second DNS lookup inside `undici`/`fetch`.
   */
  readonly fetchUrl: URL;
  readonly hostHeader: string | null;
  readonly resolvedIps: readonly string[];
  readonly isLoopback: boolean;
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function isLoopbackHostname(rawHostname: string): boolean {
  const hostname = rawHostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "")
    .toLowerCase();
  if (hostname === "localhost" || hostname === "::1" || hostname === "127.0.0.1") {
    return true;
  }
  if (/^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(hostname)) {
    const octets = hostname.split(".").map((n) => Number.parseInt(n, 10));
    return octets.every((o) => Number.isInteger(o) && o >= 0 && o <= 255);
  }
  return false;
}

export function isLoopbackIpAddress(rawIp: string): boolean {
  const ip = rawIp.replace(/^\[|\]$/g, "").toLowerCase();
  if (ip === "::1" || ip === "0:0:0:0:0:0:0:1") {
    return true;
  }
  const v4Mapped = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  if (/^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(v4Mapped)) {
    const octets = v4Mapped.split(".").map((n) => Number.parseInt(n, 10));
    return octets.every((o) => Number.isInteger(o) && o >= 0 && o <= 255);
  }
  return false;
}

function getEffectivePort(url: URL): number {
  if (url.port) {
    return Number.parseInt(url.port, 10);
  }
  return url.protocol === "https:" ? 443 : 80;
}

/**
 * Pre-socket URL, scheme, loopback, DNS-rebinding, and `local_only` guard.
 * Fails closed BEFORE opening any network socket.
 */
export async function validateOutboundUrl(
  rawUrl: string,
  options: OutboundUrlGuardOptions,
): Promise<ValidatedOutboundUrl> {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0 || hasControlChar(rawUrl)) {
    throw new PolicyGuardError("VALIDATION_ERROR", `Invalid target URL for '${options.agentId}'`, {
      stage: 3,
    });
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new PolicyGuardError(
      "VALIDATION_ERROR",
      `Malformed target URL for '${options.agentId}'`,
      {
        stage: 3,
      },
    );
  }

  if (parsed.username || parsed.password) {
    throw new PolicyGuardError(
      "POLICY_DENIED",
      `Embedded credentials in URL are forbidden for '${options.agentId}'`,
      { stage: 4 },
    );
  }

  const scheme = parsed.protocol.toLowerCase();
  if (scheme !== "http:" && scheme !== "https:") {
    const reason = `Unsupported URL scheme '${parsed.protocol}' for '${options.agentId}' (only http:/https: permitted)`;
    options.onBlocked?.("BLACKLIST_DENIED", reason, parsed.origin);
    throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
  }

  const host = parsed.hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "")
    .toLowerCase();

  const hostIsLoopback = isLoopbackHostname(host);

  if (
    options.daemonPort !== undefined &&
    options.daemonPort > 0 &&
    hostIsLoopback &&
    getEffectivePort(parsed) === options.daemonPort
  ) {
    const reason = `Outbound agent URL '${parsed.origin}' cannot target blackveild's own loopback port ${options.daemonPort}`;
    options.onBlocked?.("BLACKLIST_DENIED", reason, parsed.origin);
    throw new PolicyGuardError("BLACKLIST_DENIED", reason, { stage: 4 });
  }

  // If local_only is enabled or agent is configured as local, enforce strict loopback + DNS resolution check.
  const mustBeLoopback = options.localOnly || options.networkScope === "local";
  if (
    options.localOnly &&
    (options.networkScope === "cloud" || options.localOnlyCompatible === false)
  ) {
    const reason = `Agent '${options.agentId}' (${options.networkScope}) blocked in Local-Only Mode`;
    options.onBlocked?.("LOCAL_ONLY_BLOCKED", reason, parsed.origin);
    throw new PolicyGuardError("LOCAL_ONLY_BLOCKED", reason, { stage: 1 });
  }

  let resolvedIps: string[] = [];
  let fetchUrl = parsed;
  let hostHeader: string | null = null;

  if (mustBeLoopback) {
    if (!hostIsLoopback) {
      const reason = `Non-loopback destination '${parsed.hostname}' blocked (${options.localOnly ? "Local-Only Mode" : "network_scope=local"})`;
      options.onBlocked?.("LOCAL_ONLY_BLOCKED", reason, parsed.origin);
      throw new PolicyGuardError("LOCAL_ONLY_BLOCKED", reason, { stage: 4 });
    }

    if (net.isIP(host) === 0) {
      const lookup = options.lookupFn ?? ((h, opts) => dns.lookup(h, opts));
      let addrs: Array<{ address: string; family: number }>;
      try {
        addrs = await lookup(host, { all: true });
      } catch {
        const reason = `Failed to resolve loopback hostname '${host}' in Local-Only check`;
        options.onBlocked?.("LOCAL_ONLY_BLOCKED", reason, parsed.origin);
        throw new PolicyGuardError("LOCAL_ONLY_BLOCKED", reason, { stage: 4 });
      }
      if (addrs.length === 0 || !addrs.every((a) => isLoopbackIpAddress(a.address))) {
        const reason = `Hostname '${host}' resolved to non-loopback address in Local-Only check`;
        options.onBlocked?.("LOCAL_ONLY_BLOCKED", reason, parsed.origin);
        throw new PolicyGuardError("LOCAL_ONLY_BLOCKED", reason, { stage: 4 });
      }
      resolvedIps = addrs.map((a) => a.address);
      const preferredIp =
        addrs.find((a) => a.family === 4)?.address ?? addrs[0]?.address ?? "127.0.0.1";
      fetchUrl = new URL(parsed.href);
      fetchUrl.hostname = preferredIp.includes(":") ? `[${preferredIp}]` : preferredIp;
      hostHeader = parsed.host;
    } else {
      if (!isLoopbackIpAddress(host)) {
        const reason = `Non-loopback IP '${host}' blocked in Local-Only check`;
        options.onBlocked?.("LOCAL_ONLY_BLOCKED", reason, parsed.origin);
        throw new PolicyGuardError("LOCAL_ONLY_BLOCKED", reason, { stage: 4 });
      }
      resolvedIps = [host];
    }
  } else if (hostIsLoopback) {
    if (net.isIP(host) === 0) {
      const lookup = options.lookupFn ?? ((h, opts) => dns.lookup(h, opts));
      try {
        const addrs = await lookup(host, { all: true });
        if (addrs.length > 0 && addrs.every((a) => isLoopbackIpAddress(a.address))) {
          resolvedIps = addrs.map((a) => a.address);
          const preferredIp =
            addrs.find((a) => a.family === 4)?.address ?? addrs[0]?.address ?? "127.0.0.1";
          fetchUrl = new URL(parsed.href);
          fetchUrl.hostname = preferredIp.includes(":") ? `[${preferredIp}]` : preferredIp;
          hostHeader = parsed.host;
        }
      } catch {
        // Non-local-only fallback when lookup unavailable
      }
    } else {
      resolvedIps = [host];
    }
  }

  if (!hostIsLoopback && scheme !== "https:") {
    const reason = `Plaintext http:// is forbidden for non-loopback destination '${parsed.hostname}'; use https://`;
    options.onBlocked?.("POLICY_DENIED", reason, parsed.origin);
    throw new PolicyGuardError("POLICY_DENIED", reason, { stage: 4 });
  }

  return {
    url: parsed,
    fetchUrl,
    hostHeader,
    resolvedIps,
    isLoopback: hostIsLoopback,
  };
}

/**
 * Rejects HTTP 3xx redirects when `fetch(..., { redirect: "manual" })` is used,
 * returning `LOCAL_ONLY_BLOCKED` if redirecting to non-loopback in Local-Only Mode.
 */
export async function assertNoUnsafeRedirect(
  res: Response,
  requestUrl: URL,
  options: OutboundUrlGuardOptions,
): Promise<void> {
  if (res.status < 300 || res.status >= 400) {
    return;
  }

  const location = res.headers.get("location");
  if (!location) {
    throw new PolicyGuardError(
      options.localOnly ? "LOCAL_ONLY_BLOCKED" : "POLICY_DENIED",
      `HTTP redirect (${res.status}) rejected for '${options.agentId}'`,
      { stage: 8 },
    );
  }

  let resolvedTarget: URL;
  try {
    resolvedTarget = new URL(location, requestUrl);
  } catch {
    throw new PolicyGuardError(
      options.localOnly ? "LOCAL_ONLY_BLOCKED" : "POLICY_DENIED",
      `Malformed HTTP redirect location rejected for '${options.agentId}'`,
      { stage: 8 },
    );
  }

  // Re-run outbound URL guard against redirect target so non-loopback redirects fail with LOCAL_ONLY_BLOCKED.
  await validateOutboundUrl(resolvedTarget.href, options);

  const reason = `HTTP redirect (${res.status}) to '${resolvedTarget.origin}' is forbidden for '${options.agentId}'`;
  options.onBlocked?.("POLICY_DENIED", reason, resolvedTarget.origin);
  throw new PolicyGuardError("POLICY_DENIED", reason, { stage: 8 });
}
