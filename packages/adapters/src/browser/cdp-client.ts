import { PolicyGuardError } from "@blackveil/core";

interface PendingCdpCommand {
  readonly method: string;
  readonly resolve: (value: Record<string, unknown>) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

export type CdpEventHandler = (params: Record<string, unknown>, sessionId?: string) => void;

/**
 * Minimal pure-ESM Chrome DevTools Protocol client over Node's built-in `WebSocket`.
 * Supports browser-level commands and flattened target `sessionId` multiplexing.
 */
export class CdpClient {
  private readonly wsUrl: string;
  private ws: WebSocket | null = null;
  private nextId = 1;
  private readonly pending = new Map<number, PendingCdpCommand>();
  private readonly eventHandlers = new Map<string, Set<CdpEventHandler>>();
  private closed = false;

  constructor(wsUrl: string) {
    const parsed = new URL(wsUrl);
    if (
      (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") ||
      (parsed.hostname !== "127.0.0.1" &&
        parsed.hostname !== "::1" &&
        parsed.hostname !== "localhost")
    ) {
      throw new PolicyGuardError(
        "INVALID_ORIGIN",
        `CDP WebSocket URL must bind strictly to loopback, got '${wsUrl}'`,
        { stage: 4 },
      );
    }
    this.wsUrl = wsUrl;
  }

  async connect(timeoutMs = 5_000): Promise<void> {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      return;
    }
    this.closed = false;

    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      const timer = setTimeout(() => {
        ws.close();
        reject(new Error(`Timed out connecting to CDP WebSocket '${this.wsUrl}'`));
      }, timeoutMs);
      timer.unref();

      const onOpen = (): void => {
        clearTimeout(timer);
        ws.removeEventListener("error", onError);
        this.ws = ws;
        this.attachListeners(ws);
        resolve();
      };

      const onError = (evt: Event): void => {
        clearTimeout(timer);
        ws.removeEventListener("open", onOpen);
        const message =
          "message" in evt && typeof (evt as { message?: unknown }).message === "string"
            ? (evt as { message: string }).message
            : "CDP WebSocket connection failed";
        reject(new Error(message));
      };

      ws.addEventListener("open", onOpen, { once: true });
      ws.addEventListener("error", onError, { once: true });
    });
  }

  private attachListeners(ws: WebSocket): void {
    ws.addEventListener("message", (evt) => {
      const raw = typeof evt.data === "string" ? evt.data : String(evt.data);
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(raw) as Record<string, unknown>;
      } catch {
        return;
      }

      if (typeof msg.id === "number") {
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        clearTimeout(entry.timer);

        if (msg.error && typeof msg.error === "object") {
          const errObj = msg.error as Record<string, unknown>;
          const errMsg =
            typeof errObj.message === "string" ? errObj.message : `CDP error in ${entry.method}`;
          entry.reject(new Error(`${entry.method}: ${errMsg}`));
        } else {
          entry.resolve((msg.result as Record<string, unknown> | undefined) ?? {});
        }
        return;
      }

      if (typeof msg.method === "string") {
        const params = (msg.params as Record<string, unknown> | undefined) ?? {};
        const sessionId = typeof msg.sessionId === "string" ? msg.sessionId : undefined;
        const handlers = this.eventHandlers.get(msg.method);
        if (handlers) {
          for (const handler of handlers) {
            try {
              handler(params, sessionId);
            } catch {
              // Isolate listener errors from CDP dispatch loop
            }
          }
        }
      }
    });

    ws.addEventListener("close", () => {
      this.closed = true;
      this.rejectAllPending(new Error("CDP WebSocket closed"));
    });

    ws.addEventListener("error", () => {
      // Close handler will reject pending commands
    });
  }

  private rejectAllPending(err: Error): void {
    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(err);
      this.pending.delete(id);
    }
  }

  on(method: string, handler: CdpEventHandler): () => void {
    let set = this.eventHandlers.get(method);
    if (!set) {
      set = new Set();
      this.eventHandlers.set(method, set);
    }
    set.add(handler);
    return () => {
      set?.delete(handler);
      if (set && set.size === 0) {
        this.eventHandlers.delete(method);
      }
    };
  }

  isOpen(): boolean {
    return !this.closed && this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  async send<T extends Record<string, unknown> = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    options: { sessionId?: string; timeoutMs?: number } = {},
  ): Promise<T> {
    const ws = this.ws;
    if (!ws || ws.readyState !== WebSocket.OPEN || this.closed) {
      throw new Error(`CDP client is not connected (method=${method})`);
    }

    const id = this.nextId++;
    const timeoutMs = options.timeoutMs ?? 10_000;
    const frame: Record<string, unknown> = { id, method, params };
    if (options.sessionId !== undefined) {
      frame.sessionId = options.sessionId;
    }

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP command '${method}' timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref();

      this.pending.set(id, {
        method,
        resolve: resolve as (value: Record<string, unknown>) => void,
        reject,
        timer,
      });

      try {
        ws.send(JSON.stringify(frame));
      } catch (err) {
        this.pending.delete(id);
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async close(): Promise<void> {
    this.closed = true;
    this.rejectAllPending(new Error("CDP client closed"));
    const ws = this.ws;
    this.ws = null;
    if (!ws) return;
    if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 500);
        timer.unref();
        ws.addEventListener(
          "close",
          () => {
            clearTimeout(timer);
            resolve();
          },
          { once: true },
        );
        try {
          ws.close();
        } catch {
          clearTimeout(timer);
          resolve();
        }
      });
    }
  }
}
