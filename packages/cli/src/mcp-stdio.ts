/**
 * `blackveil mcp-stdio` — stdin/stdout JSON-RPC <-> HTTP bridge to `blackveild /mcp`.
 *
 * Discovers `auth.token` and `daemon.json` from `BLACKVEIL_HOME`.
 * Fails closed immediately if the daemon is offline, uninitialized, or `auth.token` DACL is invalid.
 * Translates newline-delimited JSON-RPC from client `stdin` into HTTP requests to
 * `POST http://127.0.0.1:<port>/mcp`, and streams JSON / SSE responses to `stdout`
 * without buffering frames. Zero non-protocol output ever touches `stdout`.
 */

import fs from "node:fs/promises";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { canonicalizeTargetPath, isPathWithinRoot } from "@blackveil/core";
import {
  getBlackveilHomePaths,
  MCP_PROFILES,
  type McpProfile,
  probeLiveDaemon,
  resolveBlackveilHome,
  verifyOwnerOnlyAcl,
} from "@blackveil/daemon";

export interface McpStdioOptions {
  readonly port?: number;
  readonly profile?: McpProfile;
  readonly client?: string;
  readonly workspace?: string;
  readonly blackveilHome?: string;
  readonly stdin?: Readable;
  readonly stdout?: Writable;
  readonly stderr?: Writable;
  readonly env?: NodeJS.ProcessEnv;
  readonly signal?: AbortSignal;
}

export const MCP_STDIO_PROTOCOL_VERSION = "2024-11-05" as const;

/**
 * Resolves `BLACKVEIL_HOME`, probes `daemon.json`, verifies `auth.token` ACL, and returns
 * connection details. Fails closed if offline, uninitialized, or ACL-tampered.
 */
async function resolveBridgeTarget(
  options: McpStdioOptions,
  env: NodeJS.ProcessEnv,
): Promise<{
  port: number;
  authToken: string;
}> {
  const homeDir = resolveBlackveilHome(options.blackveilHome ?? env.BLACKVEIL_HOME);
  const paths = getBlackveilHomePaths(homeDir);

  try {
    await verifyOwnerOnlyAcl(paths.daemonJsonPath);
  } catch (err) {
    throw new Error(
      `daemon.json DACL is invalid or unreadable: ${paths.daemonJsonPath}. Run 'blackveil init --repair-acl'. (${err instanceof Error ? err.message : String(err)})`,
    );
  }

  // Pre-validate daemon.json's `token_path` containment & DACL BEFORE `probeLiveDaemon` reads or transmits it.
  try {
    const rawDiscovery = await fs.readFile(paths.daemonJsonPath, "utf8");
    const parsedDiscovery = JSON.parse(rawDiscovery) as { token_path?: unknown };
    if (typeof parsedDiscovery.token_path === "string" && parsedDiscovery.token_path.trim()) {
      const candidateTokenPath = parsedDiscovery.token_path.trim();
      const canonicalHome = canonicalizeTargetPath(homeDir);
      const canonicalToken = canonicalizeTargetPath(candidateTokenPath);
      if (canonicalToken.hadSymlinkOrJunction || !isPathWithinRoot(canonicalToken, canonicalHome)) {
        throw new Error(
          `daemon.json token_path '${candidateTokenPath}' resolves outside BLACKVEIL_HOME (${homeDir})`,
        );
      }
      await verifyOwnerOnlyAcl(candidateTokenPath);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") {
      if (err instanceof SyntaxError) {
        throw new Error(`daemon.json contains invalid JSON: ${paths.daemonJsonPath}`);
      }
      throw new Error(
        `auth.token path containment check failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  const probe = await probeLiveDaemon(paths.daemonJsonPath);
  if (!probe.live) {
    throw new Error("blackveild is not running or uninitialized. Run 'blackveil up' first.");
  }

  const tokenPath = probe.info.token_path || paths.authTokenPath;
  try {
    const canonicalHome = canonicalizeTargetPath(homeDir);
    const canonicalToken = canonicalizeTargetPath(tokenPath);
    if (canonicalToken.hadSymlinkOrJunction || !isPathWithinRoot(canonicalToken, canonicalHome)) {
      throw new Error(
        `daemon.json token_path '${tokenPath}' resolves outside BLACKVEIL_HOME (${homeDir})`,
      );
    }
  } catch (err) {
    throw new Error(
      `auth.token path containment check failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  try {
    await verifyOwnerOnlyAcl(tokenPath);
  } catch (err) {
    throw new Error(
      `auth.token DACL is invalid or unreadable: ${tokenPath}. Run 'blackveil init --repair-acl'. (${err instanceof Error ? err.message : String(err)})`,
    );
  }

  const authToken = (await fs.readFile(tokenPath, "utf8")).trim();
  if (authToken.length === 0) {
    throw new Error("auth.token is empty — daemon may be uninitialized.");
  }

  const port = options.port ?? probe.info.port;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid MCP daemon port: ${String(port)}`);
  }

  return { port, authToken };
}

function buildContextHeaders(
  options: McpStdioOptions,
  env: NodeJS.ProcessEnv,
): Record<string, string> {
  const headers: Record<string, string> = {};

  if (options.client && options.client.trim().length > 0) {
    headers["X-Blackveil-Client-Id"] = options.client.trim();
  } else if (env.BLACKVEIL_CLIENT_ID && env.BLACKVEIL_CLIENT_ID.trim().length > 0) {
    headers["X-Blackveil-Client-Id"] = env.BLACKVEIL_CLIENT_ID.trim();
  }

  const workspaceCwd = options.workspace ?? env.BLACKVEIL_WORKSPACE ?? process.cwd();
  if (workspaceCwd.trim().length > 0) {
    headers["X-Blackveil-Cwd"] = workspaceCwd.trim();
  }
  if (env.BLACKVEIL_WORKSPACE_ID && env.BLACKVEIL_WORKSPACE_ID.trim().length > 0) {
    headers["X-Blackveil-Workspace-Id"] = env.BLACKVEIL_WORKSPACE_ID.trim();
  }

  if (env.BLACKVEIL_TRACE_ID && env.BLACKVEIL_TRACE_ID.trim().length > 0) {
    headers["X-Blackveil-Trace-Id"] = env.BLACKVEIL_TRACE_ID.trim();
  }
  if (env.BLACKVEIL_SPAN_ID && env.BLACKVEIL_SPAN_ID.trim().length > 0) {
    headers["X-Blackveil-Span-Id"] = env.BLACKVEIL_SPAN_ID.trim();
  }
  if (env.BLACKVEIL_DEPTH && env.BLACKVEIL_DEPTH.trim().length > 0) {
    headers["X-Blackveil-Depth"] = env.BLACKVEIL_DEPTH.trim();
  }
  if (env.BLACKVEIL_PARENT_AGENT && env.BLACKVEIL_PARENT_AGENT.trim().length > 0) {
    headers["X-Blackveil-Parent-Agent"] = env.BLACKVEIL_PARENT_AGENT.trim();
  }
  if (env.BLACKVEIL_CALL_SIG && env.BLACKVEIL_CALL_SIG.trim().length > 0) {
    headers["X-Blackveil-Call-Sig"] = env.BLACKVEIL_CALL_SIG.trim();
  }

  return headers;
}

/**
 * Runs the stdio-to-HTTP MCP bridge. Resolves cleanly when `stdin` hits EOF or `signal` aborts.
 */
export async function runMcpStdioBridge(options: McpStdioOptions = {}): Promise<void> {
  const stdin = options.stdin ?? process.stdin;
  const stdout = options.stdout ?? process.stdout;
  const stderr = options.stderr ?? process.stderr;
  const env = options.env ?? process.env;

  if (
    options.profile !== undefined &&
    !(MCP_PROFILES as readonly string[]).includes(options.profile)
  ) {
    throw new Error(
      `Invalid MCP profile '${options.profile}'. Expected one of: ${MCP_PROFILES.join(", ")}`,
    );
  }

  const { port, authToken } = await resolveBridgeTarget(options, env);
  const querySuffix = options.profile ? `?profile=${encodeURIComponent(options.profile)}` : "";
  const baseUrl = `http://127.0.0.1:${port}/mcp${querySuffix}`;
  const deleteUrl = `http://127.0.0.1:${port}/mcp`;
  const contextHeaders = buildContextHeaders(options, env);

  stderr.write(`blackveil mcp-stdio: bridging to ${baseUrl}\n`);

  const abortController = new AbortController();
  const rl = createInterface({ input: stdin, crlfDelay: Infinity });

  const onAbort = (): void => {
    abortController.abort();
    rl.close();
  };

  if (options.signal) {
    if (options.signal.aborted) {
      rl.close();
      return;
    }
    options.signal.addEventListener("abort", onAbort, { once: true });
  }

  let mcpSessionId: string | null = null;
  const activeNotifications = new Set<Promise<void>>();

  try {
    for await (const line of rl) {
      if (abortController.signal.aborted) break;

      const trimmed = line.trim();
      if (trimmed.length === 0) continue;

      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        stderr.write("blackveil mcp-stdio: invalid JSON frame on stdin\n");
        stdout.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error: invalid JSON" },
          })}\n`,
        );
        continue;
      }

      const isNotification =
        parsed !== null &&
        typeof parsed === "object" &&
        !Array.isArray(parsed) &&
        !("id" in (parsed as Record<string, unknown>));

      const reqPromise = forwardToMcp({
        baseUrl,
        authToken,
        jsonBody: trimmed,
        sessionId: mcpSessionId,
        contextHeaders,
        stdout,
        stderr,
        signal: abortController.signal,
        onSessionId: (sid) => {
          mcpSessionId = sid;
        },
      });

      if (isNotification) {
        activeNotifications.add(reqPromise);
        void reqPromise.finally(() => activeNotifications.delete(reqPromise));
      } else {
        await reqPromise;
      }
    }

    if (activeNotifications.size > 0) {
      await Promise.allSettled(activeNotifications);
    }
  } finally {
    rl.close();
    if (options.signal) {
      options.signal.removeEventListener("abort", onAbort);
    }

    // Best-effort session teardown (500 ms timeout) so no server session leaks on stdin EOF.
    if (mcpSessionId !== null) {
      const teardownController = new AbortController();
      const timer = setTimeout(() => teardownController.abort(), 500);
      timer.unref();
      try {
        await fetch(deleteUrl, {
          method: "DELETE",
          headers: {
            Authorization: `Bearer ${authToken}`,
            "Mcp-Session-Id": mcpSessionId,
          },
          signal: teardownController.signal,
        });
      } catch {
        // Ignore teardown errors when daemon already stopped or timed out.
      } finally {
        clearTimeout(timer);
      }
    }
  }
}

async function forwardToMcp(params: {
  baseUrl: string;
  authToken: string;
  jsonBody: string;
  sessionId: string | null;
  contextHeaders: Record<string, string>;
  stdout: Writable;
  stderr: Writable;
  signal: AbortSignal;
  onSessionId: (sid: string) => void;
}): Promise<void> {
  const headers: Record<string, string> = {
    ...params.contextHeaders,
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    Authorization: `Bearer ${params.authToken}`,
    "MCP-Protocol-Version": MCP_STDIO_PROTOCOL_VERSION,
  };
  if (params.sessionId !== null) {
    headers["Mcp-Session-Id"] = params.sessionId;
  }

  let response: Response;
  try {
    response = await fetch(params.baseUrl, {
      method: "POST",
      headers,
      body: params.jsonBody,
      signal: params.signal,
    });
  } catch (err) {
    if (params.signal.aborted) return;
    params.stderr.write(
      `blackveil mcp-stdio: HTTP transport error: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    return;
  }

  const respSessionId = response.headers.get("Mcp-Session-Id");
  if (respSessionId) {
    params.onSessionId(respSessionId);
  }

  if (response.status === 202) {
    return;
  }

  const contentType = (response.headers.get("Content-Type") ?? "").toLowerCase();

  if (contentType.includes("text/event-stream")) {
    if (!response.body) return;
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop() ?? "";

        for (const sseLine of lines) {
          if (sseLine.startsWith("data:")) {
            const payload = sseLine.slice(5).trim();
            if (payload.length > 0) {
              params.stdout.write(`${payload}\n`);
            }
          }
        }
      }

      if (buffer.startsWith("data:")) {
        const payload = buffer.slice(5).trim();
        if (payload.length > 0) {
          params.stdout.write(`${payload}\n`);
        }
      }
    } catch (err) {
      if (!params.signal.aborted) {
        params.stderr.write(
          `blackveil mcp-stdio: SSE stream error: ${err instanceof Error ? err.message : String(err)}\n`,
        );
      }
    }
    return;
  }

  try {
    const text = (await response.text()).trim();
    if (text.length > 0) {
      params.stdout.write(`${text}\n`);
    }
  } catch (err) {
    if (!params.signal.aborted) {
      params.stderr.write(
        `blackveil mcp-stdio: HTTP response read error: ${err instanceof Error ? err.message : String(err)}\n`,
      );
    }
  }
}
