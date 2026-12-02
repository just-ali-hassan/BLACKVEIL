import type { SecretRedactionFilter } from "@blackveil/core";
import type { WsSequencedEvent } from "@blackveil/shared";

export const DEFAULT_REPLAY_RING_CAPACITY = 512;
export const DEFAULT_WS_MAX_FRAME_BYTES = 16 * 1024;

export interface EventReplayRingOptions {
  readonly capacity?: number;
  readonly maxFrameBytes?: number;
  readonly redactor: SecretRedactionFilter;
}

export interface PublishEventInput {
  readonly type: string;
  readonly workspaceId?: string | null;
  readonly payload: Record<string, unknown>;
  readonly ts?: string;
}

export interface ReplayQueryResult {
  readonly gap: boolean;
  readonly reason: "ok" | "seq_evicted" | "seq_ahead";
  readonly oldestSeq: number;
  readonly currentSeq: number;
  readonly events: WsSequencedEvent[];
}

/**
 * Bounded in-memory event replay ring for `/ws` (`docs/API.md` §3.2, §3.4).
 *
 * - Assigns strictly monotonic `seq` IDs (`1, 2, ...`) and ISO-8601 UTC timestamps.
 * - Synchronously runs `SecretRedactionFilter` BEFORE storing or returning any event.
 * - Clamps serialized frames to `maxFrameBytes` (`16 KB` default) while preserving valid JSON.
 */
export class EventReplayRing {
  readonly capacity: number;
  readonly maxFrameBytes: number;
  private readonly redactor: SecretRedactionFilter;
  private readonly ring: Array<WsSequencedEvent | undefined>;
  private head = 0;
  private count = 0;
  private nextSeq = 1;

  constructor(options: EventReplayRingOptions) {
    const capacity = options.capacity ?? DEFAULT_REPLAY_RING_CAPACITY;
    if (!Number.isInteger(capacity) || capacity <= 0) {
      throw new Error(`Invalid replay ring capacity: ${capacity}`);
    }
    this.capacity = capacity;
    this.maxFrameBytes = options.maxFrameBytes ?? DEFAULT_WS_MAX_FRAME_BYTES;
    this.redactor = options.redactor;
    this.ring = new Array<WsSequencedEvent | undefined>(capacity);
  }

  get currentSeq(): number {
    return this.nextSeq - 1;
  }

  get size(): number {
    return this.count;
  }

  get oldestSeq(): number {
    if (this.count === 0) return 0;
    return this.currentSeq - this.count + 1;
  }

  push(input: PublishEventInput): WsSequencedEvent {
    const seq = this.nextSeq++;
    const ts = input.ts ?? new Date().toISOString();
    const safeType = this.redactor.redactText(input.type).text || "event";
    const safeWorkspaceId =
      input.workspaceId !== undefined && input.workspaceId !== null
        ? this.redactor.redactText(input.workspaceId).text
        : null;
    const redactedPayload = this.redactor.redactValue(input.payload).value as Record<
      string,
      unknown
    >;

    let event: WsSequencedEvent = {
      v: 1,
      seq,
      ts,
      type: safeType,
      workspace_id: safeWorkspaceId,
      payload: redactedPayload,
    };

    const encodedSize = Buffer.byteLength(JSON.stringify(event), "utf8");
    if (encodedSize > this.maxFrameBytes) {
      const budget = Math.max(256, this.maxFrameBytes - 512);
      const rawJson = JSON.stringify(redactedPayload);
      const preview = Buffer.from(rawJson, "utf8").subarray(0, budget).toString("utf8");
      event = {
        v: 1,
        seq,
        ts,
        type: safeType,
        workspace_id: safeWorkspaceId,
        payload: {
          truncated: true,
          original_bytes: encodedSize,
          preview: this.redactor.redactText(preview).text,
        },
      };
    }

    const writeIdx = (this.head + this.count) % this.capacity;
    if (this.count < this.capacity) {
      this.ring[writeIdx] = event;
      this.count += 1;
    } else {
      this.ring[this.head] = event;
      this.head = (this.head + 1) % this.capacity;
    }

    return event;
  }

  replayFrom(lastSeq: number): ReplayQueryResult {
    const currentSeq = this.currentSeq;
    const oldestSeq = this.oldestSeq;

    if (!Number.isInteger(lastSeq) || lastSeq < 0) {
      return {
        gap: true,
        reason: "seq_evicted",
        oldestSeq,
        currentSeq,
        events: [],
      };
    }

    if (lastSeq > currentSeq) {
      return {
        gap: true,
        reason: "seq_ahead",
        oldestSeq,
        currentSeq,
        events: [],
      };
    }

    if (this.count === 0 || lastSeq === currentSeq) {
      return {
        gap: false,
        reason: "ok",
        oldestSeq,
        currentSeq,
        events: [],
      };
    }

    if (lastSeq < oldestSeq - 1) {
      return {
        gap: true,
        reason: "seq_evicted",
        oldestSeq,
        currentSeq,
        events: [],
      };
    }

    const events: WsSequencedEvent[] = [];
    for (let i = 0; i < this.count; i++) {
      const idx = (this.head + i) % this.capacity;
      const evt = this.ring[idx];
      if (evt && evt.seq > lastSeq) {
        events.push(evt);
      }
    }

    return {
      gap: false,
      reason: "ok",
      oldestSeq,
      currentSeq,
      events,
    };
  }

  clear(): void {
    this.ring.fill(undefined);
    this.head = 0;
    this.count = 0;
  }
}
