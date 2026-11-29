import type { MemoryRecord } from "../memory/repositories/memory-repository.js";
import type { WorkspaceRecord } from "../memory/repositories/workspace-repository.js";
import type { SecretRedactionFilter } from "../redaction/filter.js";

export const BLACKVEIL_MD_BYTE_BUDGET = 8192;
export const AGENTS_START_MARKER = "<!-- BLACKVEIL:START -->";
export const AGENTS_END_MARKER = "<!-- BLACKVEIL:END -->";

export interface ActiveLockView {
  canonicalPath: string;
  spanId: string;
  agentId: string;
  mode: "read" | "write";
  expiresAt: number;
}

export interface WorkspaceSyncSnapshot {
  workspace: WorkspaceRecord;
  activeTasks: readonly MemoryRecord[];
  activeLocks: readonly ActiveLockView[];
  pinnedAdrs: readonly MemoryRecord[];
  recentSummaries: readonly MemoryRecord[];
}

export type AgentsMarkerStatus = "ok" | "missing" | "malformed" | "missing_file";

/**
 * Truncates `text` so its UTF-8 encoding does not exceed `maxBytes`,
 * ensuring multi-byte characters and surrogate pairs are never split.
 */
export function truncateUtf8ToByteBudget(text: string, maxBytes: number): string {
  if (maxBytes <= 0) return "";
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;

  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    let candidate = text.slice(0, mid);
    // Avoid dangling high surrogate at slice boundary
    const lastCode = candidate.charCodeAt(candidate.length - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      candidate = candidate.slice(0, -1);
    }
    if (Buffer.byteLength(candidate, "utf8") <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }

  let result = text.slice(0, lo);
  if (result.length > 0) {
    const lastCode = result.charCodeAt(result.length - 1);
    if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
      result = result.slice(0, -1);
    }
  }
  return result;
}

function formatMemoryBullet(mem: MemoryRecord, maxContentChars: number): string {
  const cleanTitle = mem.title.replace(/\r?\n/g, " ").trim();
  const cleanContent = mem.content.replace(/\r?\n/g, " ").trim();
  const clipped =
    cleanContent.length > maxContentChars
      ? `${cleanContent.slice(0, maxContentChars - 3)}...`
      : cleanContent;
  const pinBadge = mem.pinned ? " [pinned]" : "";
  return `- **${cleanTitle}**${pinBadge} (\`${mem.id}\`, by \`${mem.sourceAgent}\`): ${clipped}\n`;
}

/**
 * Renders `BLACKVEIL.md` capped strictly at `byteBudget` UTF-8 bytes (default `8192`),
 * prioritizing: active tasks -> active locks -> pinned ADRs -> recent summaries,
 * and passing every piece of output through `SecretRedactionFilter`.
 */
export function renderBlackveilMarkdown(
  snapshot: WorkspaceSyncSnapshot,
  redactor: SecretRedactionFilter,
  byteBudget = BLACKVEIL_MD_BYTE_BUDGET,
): string {
  const truncationNotice = "\n<!-- truncated to 8192-byte budget -->\n";
  const noticeBytes = Buffer.byteLength(truncationNotice, "utf8");

  const header = redactor.redactText(
    [
      `# BLACKVEIL Context — ${snapshot.workspace.name}`,
      "",
      `- **Workspace ID:** \`${snapshot.workspace.id}\``,
      `- **Trust Preset:** \`${snapshot.workspace.trustPreset}\``,
      `- **Root Hash:** \`${snapshot.workspace.wsHash10}\``,
      "",
    ].join("\n"),
  ).text;

  if (Buffer.byteLength(header, "utf8") >= byteBudget) {
    return truncateUtf8ToByteBudget(header, byteBudget);
  }

  let current = header;
  let truncated = false;

  const appendChunk = (chunk: string): boolean => {
    const redacted = redactor.redactText(chunk).text;
    const candidate = current + redacted;
    const maxAllowed = truncated ? byteBudget - noticeBytes : byteBudget;
    if (Buffer.byteLength(candidate, "utf8") <= maxAllowed) {
      current = candidate;
      return true;
    }
    truncated = true;
    return false;
  };

  const appendSection = (heading: string, lines: readonly string[]): void => {
    if (lines.length === 0) return;
    const sectionHeader = `${heading}\n`;
    const budgetWithNotice = Math.max(0, byteBudget - noticeBytes);
    if (Buffer.byteLength(current + sectionHeader, "utf8") > budgetWithNotice) {
      truncated = true;
      return;
    }

    let addedAny = false;
    let pending = sectionHeader;
    for (const line of lines) {
      const redactedLine = redactor.redactText(line).text;
      if (Buffer.byteLength(current + pending + redactedLine, "utf8") <= budgetWithNotice) {
        pending += redactedLine;
        addedAny = true;
      } else {
        if (!addedAny) {
          // Fit at least a clipped version of the highest-priority item in this section
          const remaining = budgetWithNotice - Buffer.byteLength(current + pending, "utf8");
          if (remaining > 32) {
            const clipped = truncateUtf8ToByteBudget(redactedLine, remaining - 4).trimEnd();
            if (clipped.length > 0) {
              pending += `${clipped}...\n`;
              addedAny = true;
            }
          }
        }
        truncated = true;
        break;
      }
    }

    if (addedAny) {
      current += `${pending}\n`;
      if (Buffer.byteLength(current, "utf8") > budgetWithNotice) {
        current = truncateUtf8ToByteBudget(current, budgetWithNotice);
        truncated = true;
      }
    }
  };

  // Priority 1: Active Tasks
  appendSection(
    "## Active Tasks",
    snapshot.activeTasks.map((m) => formatMemoryBullet(m, 400)),
  );

  // Priority 2: Active File Locks
  appendSection(
    "## Active File Locks",
    snapshot.activeLocks.map(
      (l) =>
        `- \`${l.mode.toUpperCase()}\` \`${l.canonicalPath}\` (agent: \`${l.agentId}\`, span: \`${l.spanId}\`)\n`,
    ),
  );

  // Priority 3: Pinned ADRs
  appendSection(
    "## Pinned ADRs",
    snapshot.pinnedAdrs.map((m) => formatMemoryBullet(m, 400)),
  );

  // Priority 4: Recent Summaries
  appendSection(
    "## Recent Summaries",
    snapshot.recentSummaries.map((m) => formatMemoryBullet(m, 320)),
  );

  if (truncated) {
    const candidate = `${current.trimEnd()}\n${truncationNotice}`;
    if (Buffer.byteLength(candidate, "utf8") <= byteBudget) {
      return candidate;
    }
    const maxBody = Math.max(0, byteBudget - noticeBytes);
    return `${truncateUtf8ToByteBudget(current, maxBody)}${truncationNotice}`;
  }

  // Fallback check if nothing triggered appendChunk
  void appendChunk;
  return truncateUtf8ToByteBudget(current, byteBudget);
}

/**
 * Renders the managed block inserted between `<!-- BLACKVEIL:START -->` and `<!-- BLACKVEIL:END -->`
 * inside a workspace's `AGENTS.md`.
 */
export function renderAgentsManagedBlock(
  snapshot: WorkspaceSyncSnapshot,
  redactor: SecretRedactionFilter,
): string {
  const lines: string[] = [
    `BLACKVEIL Workspace: \`${snapshot.workspace.name}\` (\`${snapshot.workspace.id}\`, preset: \`${snapshot.workspace.trustPreset}\`)`,
    "Read `BLACKVEIL.md` for live tasks, file locks, pinned ADRs, and recent summaries; coordinate cross-agent work via `blackveil_*` MCP tools.",
  ];

  if (snapshot.activeTasks.length > 0) {
    const task = snapshot.activeTasks[0];
    if (task) {
      lines.push(`Active Task: ${task.title.replace(/\r?\n/g, " ").trim()} (\`${task.id}\`)`);
    }
  }
  if (snapshot.activeLocks.length > 0) {
    lines.push(`Active File Locks: ${snapshot.activeLocks.length}`);
  }
  if (snapshot.pinnedAdrs.length > 0) {
    lines.push(`Pinned ADRs: ${snapshot.pinnedAdrs.length}`);
  }

  return redactor.redactText(lines.join("\n")).text;
}

export interface PatchAgentsResult {
  status: "written" | "unchanged" | "skipped_marker_error";
  markerStatus: Exclude<AgentsMarkerStatus, "missing_file">;
  content: string;
}

/**
 * Patches `liveContent` strictly between `<!-- BLACKVEIL:START -->` and `<!-- BLACKVEIL:END -->`,
 * preserving original `CRLF` vs. `LF` line endings and leaving every byte outside the markers untouched.
 * Returns `skipped_marker_error` with unmodified `liveContent` if markers are missing or malformed.
 */
export function patchAgentsMarkdown(
  liveContent: string,
  managedBlockBody: string,
): PatchAgentsResult {
  const startMatches = findAllIndices(liveContent, AGENTS_START_MARKER);
  const endMatches = findAllIndices(liveContent, AGENTS_END_MARKER);

  if (startMatches.length === 0 && endMatches.length === 0) {
    return { status: "skipped_marker_error", markerStatus: "missing", content: liveContent };
  }

  if (startMatches.length !== 1 || endMatches.length !== 1) {
    return { status: "skipped_marker_error", markerStatus: "malformed", content: liveContent };
  }

  const startIdx = startMatches[0] ?? -1;
  const endIdx = endMatches[0] ?? -1;
  if (startIdx < 0 || endIdx < 0 || endIdx < startIdx + AGENTS_START_MARKER.length) {
    return { status: "skipped_marker_error", markerStatus: "malformed", content: liveContent };
  }

  const eol = liveContent.includes("\r\n") ? "\r\n" : "\n";
  const normalizedBody = managedBlockBody.replace(/\r?\n/g, eol);

  const before = liveContent.slice(0, startIdx + AGENTS_START_MARKER.length);
  const after = liveContent.slice(endIdx);
  const patched = `${before}${eol}${normalizedBody}${eol}${after}`;

  if (patched === liveContent) {
    return { status: "unchanged", markerStatus: "ok", content: liveContent };
  }

  return { status: "written", markerStatus: "ok", content: patched };
}

function findAllIndices(haystack: string, needle: string): number[] {
  const indices: number[] = [];
  let pos = 0;
  while (pos < haystack.length) {
    const idx = haystack.indexOf(needle, pos);
    if (idx === -1) break;
    indices.push(idx);
    pos = idx + needle.length;
  }
  return indices;
}
