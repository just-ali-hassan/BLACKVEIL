import { createHash } from "node:crypto";
import type { Server as HttpServer, IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import type { SecretRedactionFilter } from "@blackveil/core";
import {
  BLACKVEIL_API_VERSION,
  ERROR_CODE_HTTP_STATUS,
  type ErrorCode,
  generateId,
  WsClientControlFrameSchema,
  type WsReplayGapFrame,
  type WsSequencedEvent,
  type WsWelcomeFrame,
} from "@blackveil/shared";
import { buildErrorEnvelope } from "../auth/perimeter.js";
import type { LoopbackAuthService } from "../auth/session.js";
import type { DaemonLogger } from "../logging/logger.js";
import type { EventReplayRing, PublishEventInput } from "./replay-ring.js";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_CLIENT_FRAME_BYTES = 4 * 1024;
const MAX_CLIENT_BUFFER_BYTES = 64 * 1024;
const MAX_CLIENT_FRAGMENTS = 16;
const DEFAULT_MAX_CLIENTS = 16;
const DEFAULT_MAX_BUFFERED_BYTES = 2 * 1024 * 1024;
const DEFAULT_HEARTBEAT_INTERVAL_MS = 15_000;
const DEFAULT_HEARTBEAT_TIMEOUT_MS = 30_000;

const OPCODE_CONTINUATION = 0x0;
const OPCODE_TEXT = 0x1;
const OPCODE_BINARY = 0x2;
const OPCODE_CLOSE = 0x8;
const OPCODE_PING = 0x9;
const OPCODE_PONG = 0xa;

export interface BlackveilWsServerOptions {
  readonly server: HttpServer;
  readonly instanceId: string;
  readonly getBoundPort: () => number;
  readonly authService: LoopbackAuthService;
  readonly devOrigin: string | null;
  readonly redactor: SecretRedactionFilter;
  readonly logger: DaemonLogger;
  readonly replayRing: EventReplayRing;
  readonly maxClients?: number;
  readonly maxBufferedBytes?: number;
  readonly heartbeatIntervalMs?: number;
  readonly heartbeatTimeoutMs?: number;
}

interface ConnectedWsClient {
  readonly id: string;
  readonly socket: Duplex;
  readonly authMode: "session" | "bearer";
  workspaceFilter: string | null;
  lastActivityAt: number;
  replayedOnConnect: boolean;
  replayedViaHello: boolean;
  sentSeqs: Set<number>;
  rxBuffer: Buffer;
  fragmentChunks: Buffer[] | null;
  closed: boolean;
}

function encodeWsFrame(opcode: number, payload: Buffer): Buffer {
  const len = payload.length;
  let header: Buffer;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len <= 0xffff) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function encodeCloseFrame(code: number, reason = ""): Buffer {
  const reasonBuf = Buffer.from(reason, "utf8").subarray(0, 123);
  const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  return encodeWsFrame(OPCODE_CLOSE, payload);
}

function writeHttpRejection(
  socket: Duplex,
  statusCode: number,
  statusText: string,
  requestId: string,
  code: ErrorCode,
  message: string,
  redactor: SecretRedactionFilter,
): void {
  const body = JSON.stringify(buildErrorEnvelope(requestId, code, message, redactor));
  const headers = [
    `HTTP/1.1 ${statusCode} ${statusText}`,
    "Content-Type: application/json; charset=utf-8",
    "Cache-Control: no-store",
    `X-Request-Id: ${requestId}`,
    `X-Blackveil-Api-Version: ${BLACKVEIL_API_VERSION}`,
    `Content-Length: ${Buffer.byteLength(body, "utf8")}`,
    "Connection: close",
    "",
    "",
  ].join("\r\n");

  try {
    socket.end(`${headers}${body}`);
  } catch {
    socket.destroy();
  }
}

function extractBearerToken(headerValue: string | undefined): string | null {
  if (!headerValue) return null;
  const prefix = "Bearer ";
  if (!headerValue.startsWith(prefix)) return null;
  const supplied = headerValue.slice(prefix.length).trim();
  return supplied.length > 0 ? supplied : null;
}

/**
 * Hardened loopback-only RFC 6455 WebSocket server for `/ws` (`docs/API.md` §3).
 *
 * - Verifies Host, Origin, Sec-Fetch-Site, and `bv_session` cookie or Bearer token before `101`.
 * - Zero CORS headers.
 * - Supports `?last_seq=<n>` and `hello` resume handshake with `replay_gap` recovery.
 * - Enforces per-client backpressure (`4008 SLOW_CONSUMER`) and Ping/Pong heartbeat.
 */
export class BlackveilWsServer {
  private readonly server: HttpServer;
  private readonly instanceId: string;
  private readonly getBoundPort: () => number;
  private readonly authService: LoopbackAuthService;
  private readonly devOrigin: string | null;
  private readonly redactor: SecretRedactionFilter;
  private readonly logger: DaemonLogger;
  private readonly replayRing: EventReplayRing;
  private readonly maxClients: number;
  private readonly maxBufferedBytes: number;
  private readonly heartbeatIntervalMs: number;
  private readonly heartbeatTimeoutMs: number;

  private readonly clients = new Set<ConnectedWsClient>();
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private closed = false;
  private readonly upgradeHandler: (req: IncomingMessage, socket: Duplex, head: Buffer) => void;

  constructor(options: BlackveilWsServerOptions) {
    this.server = options.server;
    this.instanceId = options.instanceId;
    this.getBoundPort = options.getBoundPort;
    this.authService = options.authService;
    this.devOrigin = options.devOrigin;
    this.redactor = options.redactor;
    this.logger = options.logger;
    this.replayRing = options.replayRing;
    this.maxClients = options.maxClients ?? DEFAULT_MAX_CLIENTS;
    this.maxBufferedBytes = options.maxBufferedBytes ?? DEFAULT_MAX_BUFFERED_BYTES;
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? DEFAULT_HEARTBEAT_INTERVAL_MS;
    this.heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? DEFAULT_HEARTBEAT_TIMEOUT_MS;

    this.upgradeHandler = (req, socket, head) => {
      this.handleUpgrade(req, socket, head);
    };
    this.server.on("upgrade", this.upgradeHandler);

    if (this.heartbeatIntervalMs > 0) {
      this.heartbeatTimer = setInterval(() => {
        this.runHeartbeat();
      }, this.heartbeatIntervalMs);
      this.heartbeatTimer.unref();
    }
  }

  get clientCount(): number {
    return this.clients.size;
  }

  publish(input: PublishEventInput): WsSequencedEvent {
    const event = this.replayRing.push(input);
    if (this.clients.size === 0 || this.closed) {
      return event;
    }

    const frame = encodeWsFrame(OPCODE_TEXT, Buffer.from(JSON.stringify(event), "utf8"));
    for (const client of [...this.clients]) {
      if (client.closed) continue;
      if (
        client.workspaceFilter !== null &&
        event.workspace_id !== null &&
        event.workspace_id !== client.workspaceFilter
      ) {
        continue;
      }
      if (this.writeFrame(client, frame)) {
        client.sentSeqs.add(event.seq);
        if (client.sentSeqs.size > this.replayRing.capacity * 2) {
          const oldest = client.sentSeqs.values().next().value;
          if (oldest !== undefined) client.sentSeqs.delete(oldest);
        }
      }
    }

    return event;
  }

  closeAll(code = 1001, reason = "Daemon shutting down"): void {
    if (this.closed) return;
    this.closed = true;

    this.server.off("upgrade", this.upgradeHandler);
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }

    const closeFrame = encodeCloseFrame(code, reason);
    for (const client of [...this.clients]) {
      this.disconnectClient(client, closeFrame, true);
    }
    this.clients.clear();
  }

  private handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): void {
    if (this.closed) {
      socket.destroy();
      return;
    }

    const requestId = generateId("req");
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    } catch {
      writeHttpRejection(
        socket,
        400,
        "Bad Request",
        requestId,
        "VALIDATION_ERROR",
        "Malformed WebSocket request URL",
        this.redactor,
      );
      return;
    }

    if (parsedUrl.pathname !== "/ws") {
      writeHttpRejection(
        socket,
        404,
        "Not Found",
        requestId,
        "NOT_FOUND",
        `WebSocket endpoint not found: ${parsedUrl.pathname}`,
        this.redactor,
      );
      return;
    }

    const boundPort = this.getBoundPort();
    const expectedHost = `127.0.0.1:${boundPort}`;
    if (req.headers.host !== expectedHost) {
      this.logger.auditSecurity({
        eventType: "INVALID_ORIGIN",
        actor: "ws_client",
        status: "denied",
        level: "warn",
        component: "ws.perimeter",
        requestId,
        errorCode: "INVALID_ORIGIN",
        summary: "Rejected /ws upgrade with mismatched Host header",
      });
      writeHttpRejection(
        socket,
        ERROR_CODE_HTTP_STATUS.INVALID_ORIGIN,
        "Forbidden",
        requestId,
        "INVALID_ORIGIN",
        "Invalid Host header",
        this.redactor,
      );
      return;
    }

    const expectedOrigin = `http://127.0.0.1:${boundPort}`;
    const originHeader = req.headers.origin;
    if (originHeader !== undefined) {
      const originAllowed =
        typeof originHeader === "string" &&
        originHeader.length > 0 &&
        (originHeader === expectedOrigin ||
          (this.devOrigin !== null && originHeader === this.devOrigin));

      if (!originAllowed) {
        this.logger.auditSecurity({
          eventType: "INVALID_ORIGIN",
          actor: "ws_client",
          status: "denied",
          level: "warn",
          component: "ws.perimeter",
          requestId,
          errorCode: "INVALID_ORIGIN",
          summary: "Rejected /ws upgrade with disallowed Origin header",
        });
        writeHttpRejection(
          socket,
          ERROR_CODE_HTTP_STATUS.INVALID_ORIGIN,
          "Forbidden",
          requestId,
          "INVALID_ORIGIN",
          "Invalid Origin header",
          this.redactor,
        );
        return;
      }
    }

    let authMode: "session" | "bearer";
    const bearerCandidate = extractBearerToken(req.headers.authorization);
    if (bearerCandidate !== null) {
      if (!this.authService.verifyRawAuthToken(bearerCandidate)) {
        this.logger.auditSecurity({
          eventType: "AUTH_FAILED",
          actor: "ws_client",
          status: "denied",
          level: "warn",
          component: "ws.perimeter",
          requestId,
          errorCode: "UNAUTHORIZED",
          summary: "Rejected /ws upgrade with invalid Bearer token",
        });
        writeHttpRejection(
          socket,
          ERROR_CODE_HTTP_STATUS.UNAUTHORIZED,
          "Unauthorized",
          requestId,
          "UNAUTHORIZED",
          "Invalid Bearer token",
          this.redactor,
        );
        return;
      }
      authMode = "bearer";
    } else {
      if (originHeader === undefined) {
        this.logger.auditSecurity({
          eventType: "INVALID_ORIGIN",
          actor: "ws_client",
          status: "denied",
          level: "warn",
          component: "ws.perimeter",
          requestId,
          errorCode: "INVALID_ORIGIN",
          summary: "Rejected /ws upgrade missing Origin header",
        });
        writeHttpRejection(
          socket,
          ERROR_CODE_HTTP_STATUS.INVALID_ORIGIN,
          "Forbidden",
          requestId,
          "INVALID_ORIGIN",
          "Origin header is required for WebSocket session upgrades",
          this.redactor,
        );
        return;
      }

      const secFetchSite = req.headers["sec-fetch-site"];
      if (
        typeof secFetchSite === "string" &&
        secFetchSite !== "same-origin" &&
        secFetchSite !== "none"
      ) {
        this.logger.auditSecurity({
          eventType: "INVALID_ORIGIN",
          actor: "ws_client",
          status: "denied",
          level: "warn",
          component: "ws.perimeter",
          requestId,
          errorCode: "INVALID_ORIGIN",
          summary: "Rejected /ws upgrade with cross-site Sec-Fetch-Site header",
        });
        writeHttpRejection(
          socket,
          ERROR_CODE_HTTP_STATUS.INVALID_ORIGIN,
          "Forbidden",
          requestId,
          "INVALID_ORIGIN",
          "Cross-site WebSocket upgrade rejected",
          this.redactor,
        );
        return;
      }

      const rawCookie = this.authService.extractSessionCookie(req.headers.cookie);
      const verified = rawCookie !== null ? this.authService.verifySessionCookie(rawCookie) : null;
      if (!verified) {
        this.logger.auditSecurity({
          eventType: "AUTH_FAILED",
          actor: "ws_client",
          status: "denied",
          level: "warn",
          component: "ws.perimeter",
          requestId,
          errorCode: "UNAUTHORIZED",
          summary: "Rejected unauthenticated /ws upgrade",
        });
        writeHttpRejection(
          socket,
          ERROR_CODE_HTTP_STATUS.UNAUTHORIZED,
          "Unauthorized",
          requestId,
          "UNAUTHORIZED",
          "Missing or invalid authentication credentials",
          this.redactor,
        );
        return;
      }
      authMode = "session";
    }

    if (this.clients.size >= this.maxClients) {
      writeHttpRejection(
        socket,
        503,
        "Service Unavailable",
        requestId,
        "DRIVER_UNAVAILABLE",
        "Maximum concurrent WebSocket clients reached",
        this.redactor,
      );
      return;
    }

    const upgradeHeader = String(req.headers.upgrade ?? "").toLowerCase();
    const connectionHeader = String(req.headers.connection ?? "").toLowerCase();
    const wsKey = req.headers["sec-websocket-key"];
    const wsVersion = req.headers["sec-websocket-version"];
    const trimmedWsKey = typeof wsKey === "string" ? wsKey.trim() : "";
    const validWsKey =
      /^[A-Za-z0-9+/]{22}==$/.test(trimmedWsKey) &&
      Buffer.from(trimmedWsKey, "base64").length === 16;
    if (
      req.method !== "GET" ||
      upgradeHeader !== "websocket" ||
      !connectionHeader.includes("upgrade") ||
      !validWsKey ||
      wsVersion !== "13"
    ) {
      writeHttpRejection(
        socket,
        400,
        "Bad Request",
        requestId,
        "VALIDATION_ERROR",
        "Invalid WebSocket upgrade headers",
        this.redactor,
      );
      return;
    }

    const rawLastSeq = parsedUrl.searchParams.get("last_seq");
    let parsedLastSeq: number | null = null;
    if (rawLastSeq !== null) {
      if (!/^\d+$/.test(rawLastSeq)) {
        writeHttpRejection(
          socket,
          400,
          "Bad Request",
          requestId,
          "VALIDATION_ERROR",
          "Invalid last_seq query parameter",
          this.redactor,
        );
        return;
      }
      parsedLastSeq = Number.parseInt(rawLastSeq, 10);
    }

    const acceptKey = createHash("sha1")
      .update(`${trimmedWsKey}${WS_GUID}`, "utf8")
      .digest("base64");
    const handshakeResponse = [
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${acceptKey}`,
      "Cache-Control: no-store",
      "",
      "",
    ].join("\r\n");

    socket.write(handshakeResponse);
    if ("setNoDelay" in socket && typeof socket.setNoDelay === "function") {
      socket.setNoDelay(true);
    }

    const client: ConnectedWsClient = {
      id: generateId("req"),
      socket,
      authMode,
      workspaceFilter: null,
      lastActivityAt: Date.now(),
      replayedOnConnect: parsedLastSeq !== null,
      replayedViaHello: false,
      sentSeqs: new Set<number>(),
      rxBuffer: Buffer.alloc(0),
      fragmentChunks: null,
      closed: false,
    };

    this.clients.add(client);

    socket.on("data", (chunk: Buffer) => {
      this.handleSocketData(client, chunk);
    });
    socket.on("close", () => {
      this.cleanupClient(client);
    });
    socket.on("error", () => {
      this.cleanupClient(client);
    });

    if (parsedLastSeq !== null) {
      this.sendReplayOrGap(client, parsedLastSeq);
    } else {
      const welcome: WsWelcomeFrame = {
        v: 1,
        ts: new Date().toISOString(),
        type: "welcome",
        instance_id: this.instanceId,
        current_seq: this.replayRing.currentSeq,
        oldest_seq: this.replayRing.oldestSeq,
        replayed_count: 0,
      };
      this.sendJsonFrame(client, welcome);
    }

    if (head.length > 0 && !client.closed) {
      this.handleSocketData(client, head);
    }
  }

  private sendReplayOrGap(client: ConnectedWsClient, lastSeq: number): void {
    const replay = this.replayRing.replayFrom(lastSeq);
    if (replay.gap) {
      const payload = {
        instance_id: this.instanceId,
        requested_last_seq: lastSeq,
        oldest_seq: replay.oldestSeq,
        current_seq: replay.currentSeq,
        reason: replay.reason === "seq_ahead" ? ("seq_ahead" as const) : ("seq_evicted" as const),
      };
      const gapFrame: WsReplayGapFrame = {
        v: 1,
        ts: new Date().toISOString(),
        type: "replay_gap",
        ...payload,
        payload,
      };
      this.sendJsonFrame(client, gapFrame);
      return;
    }

    const filteredEvents = replay.events.filter(
      (evt) =>
        !client.sentSeqs.has(evt.seq) &&
        (client.workspaceFilter === null ||
          evt.workspace_id === null ||
          evt.workspace_id === client.workspaceFilter),
    );

    const welcome: WsWelcomeFrame = {
      v: 1,
      ts: new Date().toISOString(),
      type: "welcome",
      instance_id: this.instanceId,
      current_seq: replay.currentSeq,
      oldest_seq: replay.oldestSeq,
      replayed_count: filteredEvents.length,
    };
    this.sendJsonFrame(client, welcome);

    for (const evt of filteredEvents) {
      if (client.closed) break;
      if (this.sendJsonFrame(client, evt)) {
        client.sentSeqs.add(evt.seq);
      }
    }
  }

  private sendJsonFrame(client: ConnectedWsClient, data: unknown): boolean {
    const payload = Buffer.from(JSON.stringify(data), "utf8");
    const frame = encodeWsFrame(OPCODE_TEXT, payload);
    return this.writeFrame(client, frame);
  }

  private writeFrame(client: ConnectedWsClient, frame: Buffer): boolean {
    if (client.closed || client.socket.destroyed || !client.socket.writable) {
      this.cleanupClient(client);
      return false;
    }

    if (client.socket.writableLength > this.maxBufferedBytes) {
      this.logger.warn("ws.backpressure", "Disconnecting slow WebSocket consumer (4008)", {
        client_id: client.id,
        buffered_bytes: client.socket.writableLength,
        max_buffered_bytes: this.maxBufferedBytes,
      });
      this.disconnectClient(client, encodeCloseFrame(4008, "SLOW_CONSUMER"), true);
      return false;
    }

    try {
      const drained = client.socket.write(frame);
      if (!drained && client.socket.writableLength > this.maxBufferedBytes) {
        this.logger.warn("ws.backpressure", "Disconnecting slow WebSocket consumer (4008)", {
          client_id: client.id,
          buffered_bytes: client.socket.writableLength,
          max_buffered_bytes: this.maxBufferedBytes,
        });
        this.disconnectClient(client, encodeCloseFrame(4008, "SLOW_CONSUMER"), true);
        return false;
      }
      return true;
    } catch {
      this.cleanupClient(client);
      return false;
    }
  }

  private handleSocketData(client: ConnectedWsClient, chunk: Buffer): void {
    if (client.closed) return;
    client.lastActivityAt = Date.now();
    client.rxBuffer =
      client.rxBuffer.length === 0 ? chunk : Buffer.concat([client.rxBuffer, chunk]);

    if (client.rxBuffer.length > MAX_CLIENT_BUFFER_BYTES) {
      this.disconnectClient(client, encodeCloseFrame(4003, "INVALID_CONTROL_FRAME"), true);
      return;
    }

    while (client.rxBuffer.length >= 2 && !client.closed) {
      const b0 = client.rxBuffer[0] ?? 0;
      const b1 = client.rxBuffer[1] ?? 0;
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (rsv !== 0 || !masked) {
        this.disconnectClient(client, encodeCloseFrame(1002, "Protocol error"), true);
        return;
      }

      if (payloadLen === 126) {
        if (client.rxBuffer.length < offset + 2) return;
        payloadLen = client.rxBuffer.readUInt16BE(offset);
        offset += 2;
      } else if (payloadLen === 127) {
        if (client.rxBuffer.length < offset + 8) return;
        const bigLen = client.rxBuffer.readBigUInt64BE(offset);
        if ((opcode & 0x08) !== 0 && bigLen > 125n) {
          this.disconnectClient(client, encodeCloseFrame(1002, "Protocol error"), true);
          return;
        }
        if (bigLen > BigInt(MAX_CLIENT_FRAME_BYTES)) {
          this.disconnectClient(client, encodeCloseFrame(4003, "INVALID_CONTROL_FRAME"), true);
          return;
        }
        payloadLen = Number(bigLen);
        offset += 8;
      }

      if ((opcode & 0x08) !== 0 && (!fin || payloadLen > 125)) {
        this.disconnectClient(client, encodeCloseFrame(1002, "Protocol error"), true);
        return;
      }

      if (payloadLen > MAX_CLIENT_FRAME_BYTES) {
        this.disconnectClient(client, encodeCloseFrame(4003, "INVALID_CONTROL_FRAME"), true);
        return;
      }

      const frameTotalLen = offset + 4 + payloadLen;
      if (client.rxBuffer.length < frameTotalLen) {
        return;
      }

      const maskKey = client.rxBuffer.subarray(offset, offset + 4);
      const maskedPayload = client.rxBuffer.subarray(offset + 4, frameTotalLen);
      const payload = Buffer.allocUnsafe(payloadLen);
      for (let i = 0; i < payloadLen; i++) {
        payload[i] = (maskedPayload[i] ?? 0) ^ (maskKey[i & 3] ?? 0);
      }

      client.rxBuffer = client.rxBuffer.subarray(frameTotalLen);

      if ((opcode & 0x08) !== 0) {
        if (opcode === OPCODE_CLOSE) {
          this.disconnectClient(client, encodeCloseFrame(1000, "Normal closure"), false);
          return;
        }
        if (opcode === OPCODE_PING) {
          this.writeFrame(client, encodeWsFrame(OPCODE_PONG, payload));
          continue;
        }
        if (opcode === OPCODE_PONG) {
          continue;
        }
        this.disconnectClient(client, encodeCloseFrame(1002, "Unsupported control opcode"), true);
        return;
      }
      if (opcode === OPCODE_BINARY) {
        this.disconnectClient(client, encodeCloseFrame(1003, "Binary frames unsupported"), true);
        return;
      }

      if (opcode === OPCODE_TEXT) {
        if (client.fragmentChunks !== null) {
          this.disconnectClient(client, encodeCloseFrame(1002, "Unexpected text frame"), true);
          return;
        }
        if (fin) {
          this.handleClientControlMessage(client, payload.toString("utf8"));
        } else {
          client.fragmentChunks = [payload];
        }
        continue;
      }

      if (opcode === OPCODE_CONTINUATION) {
        if (client.fragmentChunks === null) {
          this.disconnectClient(client, encodeCloseFrame(1002, "Unexpected continuation"), true);
          return;
        }
        if (client.fragmentChunks.length >= MAX_CLIENT_FRAGMENTS) {
          client.fragmentChunks = null;
          client.rxBuffer = Buffer.alloc(0);
          this.disconnectClient(client, encodeCloseFrame(1009, "Message too big"), true);
          return;
        }
        client.fragmentChunks.push(payload);
        const total = client.fragmentChunks.reduce((acc, buf) => acc + buf.length, 0);
        if (total > MAX_CLIENT_FRAME_BYTES) {
          client.fragmentChunks = null;
          client.rxBuffer = Buffer.alloc(0);
          this.disconnectClient(client, encodeCloseFrame(4003, "INVALID_CONTROL_FRAME"), true);
          return;
        }
        if (fin) {
          const full = Buffer.concat(client.fragmentChunks).toString("utf8");
          client.fragmentChunks = null;
          this.handleClientControlMessage(client, full);
        }
        continue;
      }

      this.disconnectClient(client, encodeCloseFrame(1002, "Unsupported opcode"), true);
      return;
    }
  }

  private handleClientControlMessage(client: ConnectedWsClient, rawText: string): void {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawText);
    } catch {
      this.disconnectClient(client, encodeCloseFrame(4003, "INVALID_CONTROL_FRAME"), true);
      return;
    }

    const parsed = WsClientControlFrameSchema.safeParse(parsedJson);
    if (!parsed.success) {
      this.disconnectClient(client, encodeCloseFrame(4003, "INVALID_CONTROL_FRAME"), true);
      return;
    }

    const msg = parsed.data;
    if (msg.type === "subscribe") {
      client.workspaceFilter = msg.workspace_id;
      return;
    }

    if (msg.workspace_id !== undefined) {
      client.workspaceFilter = msg.workspace_id;
    }

    if (msg.instance_id !== undefined && msg.instance_id !== this.instanceId) {
      const payload = {
        instance_id: this.instanceId,
        requested_last_seq: msg.last_seq ?? 0,
        oldest_seq: this.replayRing.oldestSeq,
        current_seq: this.replayRing.currentSeq,
        reason: "instance_changed" as const,
      };
      const gapFrame: WsReplayGapFrame = {
        v: 1,
        ts: new Date().toISOString(),
        type: "replay_gap",
        ...payload,
        payload,
      };
      this.sendJsonFrame(client, gapFrame);
      return;
    }

    if (msg.last_seq !== undefined && !client.replayedOnConnect && !client.replayedViaHello) {
      client.replayedViaHello = true;
      this.sendReplayOrGap(client, msg.last_seq);
    }
  }

  private runHeartbeat(): void {
    if (this.closed) return;
    const now = Date.now();
    const pingFrame = encodeWsFrame(OPCODE_PING, Buffer.from("bv", "utf8"));

    for (const client of [...this.clients]) {
      if (client.closed) continue;
      if (now - client.lastActivityAt > this.heartbeatTimeoutMs) {
        this.disconnectClient(client, encodeCloseFrame(4000, "Heartbeat timeout"), true);
        continue;
      }
      this.writeFrame(client, pingFrame);
    }
  }

  private disconnectClient(
    client: ConnectedWsClient,
    closeFrame: Buffer,
    immediateDestroy: boolean,
  ): void {
    if (client.closed) return;
    client.closed = true;
    this.clients.delete(client);
    try {
      if (!client.socket.destroyed && client.socket.writable) {
        client.socket.end(closeFrame);
      }
    } catch {
      // ignore socket errors during close
    }
    if (immediateDestroy && !client.socket.destroyed) {
      client.socket.destroy();
    }
  }

  private cleanupClient(client: ConnectedWsClient): void {
    client.closed = true;
    this.clients.delete(client);
  }
}
