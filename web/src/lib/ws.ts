import type { WsReplayGapFrame, WsSequencedEvent, WsWelcomeFrame } from "@blackveil/shared";
import { useEffect, useRef, useState } from "react";

export type WsConnectionStatus = "offline" | "connecting" | "connected" | "reconnecting";

export interface TraceUpdatedWsPayload {
  readonly trace_id: string;
  readonly workspace_id: string | null;
  readonly status: string;
  readonly tokens_used?: number;
  readonly usd_used?: number;
  readonly span_count?: number;
  readonly ended_at?: string | null;
}

export interface MemoryUpdatedWsPayload {
  readonly action: string;
  readonly memory_id?: string;
  readonly workspace_id?: string | null;
  readonly scope?: string;
  readonly type?: string;
}

export interface LiveViewSignals {
  readonly traceVersion: number;
  readonly memoryVersion: number;
  readonly safetyVersion: number;
  readonly replayGapVersion: number;
  readonly lastTraceUpdate: TraceUpdatedWsPayload | null;
  readonly lastMemoryUpdate: MemoryUpdatedWsPayload | null;
}

export const INITIAL_LIVE_VIEW_SIGNALS: LiveViewSignals = {
  traceVersion: 0,
  memoryVersion: 0,
  safetyVersion: 0,
  replayGapVersion: 0,
  lastTraceUpdate: null,
  lastMemoryUpdate: null,
};

export function reduceWsEventToSignals(
  prev: LiveViewSignals,
  evt: WsSequencedEvent,
): LiveViewSignals {
  const p = evt.payload;
  switch (evt.type) {
    case "trace.updated": {
      const traceId = typeof p.trace_id === "string" ? p.trace_id : null;
      const status = typeof p.status === "string" ? p.status : null;
      return {
        ...prev,
        traceVersion: prev.traceVersion + 1,
        lastTraceUpdate:
          traceId && status
            ? {
                trace_id: traceId,
                workspace_id:
                  typeof p.workspace_id === "string" ? p.workspace_id : evt.workspace_id,
                status,
                ...(typeof p.tokens_used === "number" ? { tokens_used: p.tokens_used } : {}),
                ...(typeof p.usd_used === "number" ? { usd_used: p.usd_used } : {}),
                ...(typeof p.span_count === "number" ? { span_count: p.span_count } : {}),
                ...(p.ended_at === null || typeof p.ended_at === "string"
                  ? { ended_at: p.ended_at }
                  : {}),
              }
            : prev.lastTraceUpdate,
      };
    }
    case "memory.updated": {
      return {
        ...prev,
        memoryVersion: prev.memoryVersion + 1,
        lastMemoryUpdate: {
          action: typeof p.action === "string" ? p.action : "updated",
          ...(typeof p.memory_id === "string" ? { memory_id: p.memory_id } : {}),
          workspace_id: typeof p.workspace_id === "string" ? p.workspace_id : evt.workspace_id,
          ...(typeof p.scope === "string" ? { scope: p.scope } : {}),
          ...(typeof p.type === "string" ? { type: p.type } : {}),
        },
      };
    }
    case "panic.triggered":
    case "panic.resumed":
    case "daemon.status": {
      return {
        ...prev,
        traceVersion: prev.traceVersion + 1,
        safetyVersion: prev.safetyVersion + 1,
      };
    }
    default:
      return prev;
  }
}

export function reduceReplayGapToSignals(prev: LiveViewSignals): LiveViewSignals {
  return {
    ...prev,
    traceVersion: prev.traceVersion + 1,
    memoryVersion: prev.memoryVersion + 1,
    safetyVersion: prev.safetyVersion + 1,
    replayGapVersion: prev.replayGapVersion + 1,
  };
}

const BACKOFF_SCHEDULE_MS = [500, 1_000, 2_000, 5_000, 10_000] as const;

export interface UseLiveEventsOptions {
  readonly enabled: boolean;
  readonly onEvent: (event: WsSequencedEvent) => void;
  readonly onReplayGap: (frame: WsReplayGapFrame) => void;
  readonly onSessionInvalidated?: () => void;
}

export interface LiveEventsState {
  readonly status: WsConnectionStatus;
  readonly lastSeq: number | null;
}

function buildWsUrl(lastSeq: number | null): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const base = `${proto}//${window.location.host}/ws`;
  return lastSeq !== null ? `${base}?last_seq=${lastSeq}` : base;
}

export function useLiveEvents(options: UseLiveEventsOptions): LiveEventsState {
  const [status, setStatus] = useState<WsConnectionStatus>(
    options.enabled ? "connecting" : "offline",
  );
  const [lastSeq, setLastSeq] = useState<number | null>(null);

  const lastSeqRef = useRef<number | null>(null);
  const attemptRef = useRef(0);
  const onEventRef = useRef(options.onEvent);
  const onReplayGapRef = useRef(options.onReplayGap);
  const onSessionInvalidatedRef = useRef(options.onSessionInvalidated);

  onEventRef.current = options.onEvent;
  onReplayGapRef.current = options.onReplayGap;
  onSessionInvalidatedRef.current = options.onSessionInvalidated;

  useEffect(() => {
    if (!options.enabled || typeof WebSocket === "undefined") {
      setStatus("offline");
      return;
    }

    let disposed = false;
    let activeSocket: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      if (disposed) return;
      setStatus(attemptRef.current > 0 ? "reconnecting" : "connecting");

      const ws = new WebSocket(buildWsUrl(lastSeqRef.current));
      activeSocket = ws;

      ws.addEventListener("open", () => {
        if (disposed) {
          ws.close(1000, "Unmounted");
          return;
        }
        attemptRef.current = 0;
        setStatus("connected");
      });

      ws.addEventListener("message", (msgEvent) => {
        if (disposed || typeof msgEvent.data !== "string") return;
        let parsed: unknown;
        try {
          parsed = JSON.parse(msgEvent.data);
        } catch {
          return;
        }
        if (parsed === null || typeof parsed !== "object") return;
        const record = parsed as Record<string, unknown>;

        if (record.type === "welcome") {
          const welcome = record as unknown as WsWelcomeFrame;
          if (typeof welcome.current_seq === "number") {
            if (lastSeqRef.current === null) {
              lastSeqRef.current = welcome.current_seq;
              setLastSeq(welcome.current_seq);
            }
          }
          return;
        }

        if (record.type === "replay_gap") {
          const gapFrame = record as unknown as WsReplayGapFrame;
          if (typeof gapFrame.current_seq === "number") {
            lastSeqRef.current = gapFrame.current_seq;
            setLastSeq(gapFrame.current_seq);
          }
          onReplayGapRef.current(gapFrame);
          return;
        }

        if (typeof record.seq === "number" && typeof record.type === "string") {
          const seqEvent = record as unknown as WsSequencedEvent;
          if (lastSeqRef.current !== null && seqEvent.seq <= lastSeqRef.current) {
            return;
          }
          lastSeqRef.current = seqEvent.seq;
          setLastSeq(seqEvent.seq);
          onEventRef.current(seqEvent);
        }
      });

      ws.addEventListener("close", (closeEvt) => {
        if (disposed) return;
        activeSocket = null;

        if (closeEvt.code === 1000) {
          setStatus("offline");
          return;
        }

        if (closeEvt.code === 4001) {
          setStatus("offline");
          onSessionInvalidatedRef.current?.();
          return;
        }

        const backoffIdx = Math.min(attemptRef.current, BACKOFF_SCHEDULE_MS.length - 1);
        const delayMs = BACKOFF_SCHEDULE_MS[backoffIdx] ?? 10_000;
        attemptRef.current += 1;
        setStatus("reconnecting");

        reconnectTimer = setTimeout(() => {
          reconnectTimer = null;
          connect();
        }, delayMs);
      });

      ws.addEventListener("error", () => {
        // Close handler manages backoff reconnection.
      });
    };

    connect();

    return () => {
      disposed = true;
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (activeSocket !== null) {
        try {
          activeSocket.close(1000, "Client closing");
        } catch {
          // ignore
        }
        activeSocket = null;
      }
    };
  }, [options.enabled]);

  return { status, lastSeq };
}
