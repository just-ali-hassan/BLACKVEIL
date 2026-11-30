import type { SecretRedactionFilter } from "./filter.js";

const DEFAULT_LOOKBEHIND_CHARS = 512;
const PEM_BEGIN_MARKER = "-----BEGIN ";
const PEM_END_MARKER = "-----END ";
const MAX_PEM_HOLD_CHARS = 16_384;

/**
 * Buffers streaming text chunks with a bounded lookbehind window so secrets split across
 * adjacent pipe reads or SSE deltas cannot be emitted unredacted mid-stream.
 */
export class StreamingRedactorBuffer {
  private readonly redactor: SecretRedactionFilter;
  private readonly lookbehindChars: number;
  private buffer = "";

  constructor(redactor: SecretRedactionFilter, lookbehindChars = DEFAULT_LOOKBEHIND_CHARS) {
    this.redactor = redactor;
    this.lookbehindChars = Math.max(64, lookbehindChars);
  }

  /**
   * Appends `chunk` and returns any prefix guaranteed safe to emit immediately
   * (complete newline-delimited segments when no PEM block is open, or prefix
   * beyond the lookbehind tail).
   */
  push(chunk: string): string {
    if (chunk.length === 0) return "";
    this.buffer += chunk;

    const splitIdx = this.findSafeSplitIndex();
    if (splitIdx <= 0) {
      return "";
    }

    const emitRaw = this.buffer.slice(0, splitIdx);
    this.buffer = this.buffer.slice(splitIdx);
    return this.redactor.redactText(emitRaw).text;
  }

  /**
   * Flushes and synchronously redacts any remaining buffered tail at stream completion.
   */
  flush(): string {
    if (this.buffer.length === 0) return "";
    const remaining = this.buffer;
    this.buffer = "";
    return this.redactor.redactText(remaining).text;
  }

  private findSafeSplitIndex(): number {
    // If an unclosed PEM private key block is currently open, hold back from its start marker
    // (up to MAX_PEM_HOLD_CHARS) so the entire PEM block is redacted atomically.
    const lastBegin = this.buffer.lastIndexOf(PEM_BEGIN_MARKER);
    if (lastBegin !== -1) {
      const endAfterBegin = this.buffer.indexOf(PEM_END_MARKER, lastBegin);
      if (endAfterBegin === -1 && this.buffer.length - lastBegin < MAX_PEM_HOLD_CHARS) {
        return lastBegin;
      }
    }

    const lastNl = this.buffer.lastIndexOf("\n");
    if (lastNl !== -1 && this.buffer.length - (lastNl + 1) <= this.lookbehindChars) {
      return lastNl + 1;
    }

    if (this.buffer.length <= this.lookbehindChars) {
      return 0;
    }

    const maxSafe = this.buffer.length - this.lookbehindChars;
    if (lastNl !== -1 && lastNl + 1 >= maxSafe) {
      return lastNl + 1;
    }

    // Prefer splitting right after whitespace at or before `maxSafe` so single tokens never split.
    for (let i = maxSafe - 1; i >= Math.max(0, maxSafe - 128); i--) {
      const ch = this.buffer[i];
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
        return i + 1;
      }
    }

    return maxSafe;
  }
}
