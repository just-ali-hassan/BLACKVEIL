import { z } from "zod";
import { TrustPresetSchema } from "./config.js";
import { WorkspaceIdSchema } from "./ids.js";

/**
 * Canonical Phase 5A real-time WebSocket event types (`docs/API.md` §3.3).
 */
export const CANONICAL_WS_EVENT_TYPES = [
  "approval.created",
  "approval.resolved",
  "panic.triggered",
  "panic.resumed",
  "driver.status",
  "driver.input_arming",
  "handoff.state",
  "trace.updated",
  "lock.updated",
  "memory.updated",
] as const;

export const WsDomainEventTypeSchema = z.enum(CANONICAL_WS_EVENT_TYPES);
export type WsDomainEventType = z.infer<typeof WsDomainEventTypeSchema>;

export const WsSequencedEventSchema = z
  .object({
    v: z.literal(1),
    seq: z.number().int().positive(),
    ts: z.string().datetime(),
    type: z.string().min(1),
    workspace_id: WorkspaceIdSchema.nullable(),
    payload: z.record(z.string(), z.unknown()),
  })
  .strict();

export type WsSequencedEvent = z.infer<typeof WsSequencedEventSchema>;

export const WsWelcomeFrameSchema = z
  .object({
    v: z.literal(1),
    ts: z.string().datetime(),
    type: z.literal("welcome"),
    instance_id: z.string().min(1),
    current_seq: z.number().int().nonnegative(),
    oldest_seq: z.number().int().nonnegative(),
    replayed_count: z.number().int().nonnegative(),
  })
  .strict();

export type WsWelcomeFrame = z.infer<typeof WsWelcomeFrameSchema>;

export const WsReplayGapFrameSchema = z
  .object({
    v: z.literal(1),
    ts: z.string().datetime(),
    type: z.literal("replay_gap"),
    instance_id: z.string().min(1),
    requested_last_seq: z.number().int().nonnegative(),
    oldest_seq: z.number().int().nonnegative(),
    current_seq: z.number().int().nonnegative(),
    reason: z.enum(["seq_evicted", "seq_ahead", "instance_changed"]),
    payload: z.record(z.string(), z.unknown()),
  })
  .strict();

export type WsReplayGapFrame = z.infer<typeof WsReplayGapFrameSchema>;

export const WsClientHelloFrameSchema = z
  .object({
    v: z.literal(1),
    type: z.literal("hello"),
    instance_id: z.string().min(1).optional(),
    last_seq: z.number().int().nonnegative().optional(),
    workspace_id: WorkspaceIdSchema.nullable().optional(),
  })
  .strict();

export const WsClientSubscribeFrameSchema = z
  .object({
    v: z.literal(1),
    type: z.literal("subscribe"),
    workspace_id: WorkspaceIdSchema.nullable(),
  })
  .strict();

export const WsClientControlFrameSchema = z.discriminatedUnion("type", [
  WsClientHelloFrameSchema,
  WsClientSubscribeFrameSchema,
]);

export type WsClientControlFrame = z.infer<typeof WsClientControlFrameSchema>;

export const WorkspaceDtoSchema = z
  .object({
    id: WorkspaceIdSchema,
    root_path: z.string().min(1),
    ws_hash_10: z.string().length(10),
    name: z.string().min(1),
    trust_preset: TrustPresetSchema,
    last_sync_hash: z.string().nullable(),
    last_sync_at: z.string().datetime().nullable(),
    created_at: z.string().datetime(),
    updated_at: z.string().datetime(),
  })
  .strict();

export type WorkspaceDto = z.infer<typeof WorkspaceDtoSchema>;
