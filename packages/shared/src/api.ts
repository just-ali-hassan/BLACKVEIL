import { z } from "zod";

/**
 * Current wire API version header value (`X-Blackveil-Api-Version`).
 */
export const BLACKVEIL_API_VERSION = "1" as const;

/**
 * Request correlation ID (`req_<ulid>`), matched 1:1 with `X-Request-Id`.
 */
export const RequestIdSchema = z
  .string()
  .regex(/^req_[0-9A-HJKMNP-TV-Z]{26}$/, "Expected req_<ulid> identifier");

export type RequestId = z.infer<typeof RequestIdSchema>;

/**
 * Canonical HTTP `error.code` values from `docs/API.md` §1.4.
 */
export const CANONICAL_ERROR_CODES = [
  "VALIDATION_ERROR",
  "INVALID_CURSOR",
  "UNAUTHORIZED",
  "TICKET_INVALID",
  "INVALID_ORIGIN",
  "BLACKLIST_DENIED",
  "LOCAL_ONLY_BLOCKED",
  "UIPI_ELEVATED_WINDOW",
  "FEATURE_DISABLED",
  "ACL_TAMPERED",
  "NOT_FOUND",
  "APPROVAL_TIMEOUT",
  "IDLE_TIMEOUT",
  "LOCK_CONFLICT",
  "ALREADY_DECIDED",
  "SNAPSHOT_DRIFT",
  "CONFLICT",
  "PAYLOAD_TOO_LARGE",
  "LOOP_BLOCKED",
  "DEPTH_CAP",
  "POLICY_DENIED",
  "SCHEMA_DRIFT",
  "PANIC_HALT_ACTIVE",
  "BUDGET_CAP",
  "RATE_LIMITED",
  "INTERNAL_ERROR",
  "DRIVER_UNAVAILABLE",
  "SAFE_MODE_ACTIVE",
  "PROTOCOL_MISMATCH",
] as const;

export const ErrorCodeSchema = z.enum(CANONICAL_ERROR_CODES);

export type ErrorCode = z.infer<typeof ErrorCodeSchema>;

/**
 * Canonical HTTP status code mapping for each `ErrorCode` (`docs/API.md` §1.4).
 */
export const ERROR_CODE_HTTP_STATUS: Record<ErrorCode, number> = {
  VALIDATION_ERROR: 400,
  INVALID_CURSOR: 400,
  UNAUTHORIZED: 401,
  TICKET_INVALID: 401,
  INVALID_ORIGIN: 403,
  BLACKLIST_DENIED: 403,
  LOCAL_ONLY_BLOCKED: 403,
  UIPI_ELEVATED_WINDOW: 403,
  FEATURE_DISABLED: 403,
  ACL_TAMPERED: 403,
  NOT_FOUND: 404,
  APPROVAL_TIMEOUT: 408,
  IDLE_TIMEOUT: 408,
  LOCK_CONFLICT: 409,
  ALREADY_DECIDED: 409,
  SNAPSHOT_DRIFT: 409,
  CONFLICT: 409,
  PAYLOAD_TOO_LARGE: 413,
  LOOP_BLOCKED: 422,
  DEPTH_CAP: 422,
  POLICY_DENIED: 422,
  SCHEMA_DRIFT: 422,
  PANIC_HALT_ACTIVE: 423,
  BUDGET_CAP: 429,
  RATE_LIMITED: 429,
  INTERNAL_ERROR: 500,
  DRIVER_UNAVAILABLE: 503,
  SAFE_MODE_ACTIVE: 503,
  PROTOCOL_MISMATCH: 503,
};

/**
 * Response metadata included in every API success envelope (`docs/API.md` §1.1).
 */
export const ApiMetaSchema = z
  .object({
    request_id: RequestIdSchema,
    latency_ms: z.number().int().nonnegative(),
    has_more: z.boolean().optional(),
    next_cursor: z.string().min(1).optional(),
  })
  .strict()
  .refine((meta) => meta.has_more !== true || typeof meta.next_cursor === "string", {
    message: "next_cursor is required when has_more is true",
    path: ["next_cursor"],
  });

export type ApiMeta = z.infer<typeof ApiMetaSchema>;

/**
 * Structured, redacted API error payload (`docs/API.md` §1.1).
 */
export const ApiErrorSchema = z
  .object({
    code: ErrorCodeSchema,
    message: z.string().min(1),
    retryable: z.boolean(),
    details: z.record(z.string(), z.unknown()).optional(),
    request_id: RequestIdSchema,
  })
  .strict();

export type ApiError = z.infer<typeof ApiErrorSchema>;

/**
 * Canonical API error response envelope (`docs/API.md` §1.1).
 */
export const ApiErrorEnvelopeSchema = z
  .object({
    ok: z.literal(false),
    error: ApiErrorSchema,
  })
  .strict();

export type ApiErrorEnvelope = z.infer<typeof ApiErrorEnvelopeSchema>;

/**
 * Builds a Zod schema for an API success envelope wrapping `dataSchema`.
 */
export function createApiSuccessSchema<TData extends z.ZodType>(dataSchema: TData) {
  return z
    .object({
      ok: z.literal(true),
      data: dataSchema,
      meta: ApiMetaSchema,
    })
    .strict();
}

export type ApiSuccessEnvelope<TData> = {
  ok: true;
  data: TData;
  meta: ApiMeta;
};

/**
 * Builds a discriminated union schema for an API success or error response envelope.
 */
export function createApiResponseSchema<TData extends z.ZodType>(dataSchema: TData) {
  return z.discriminatedUnion("ok", [createApiSuccessSchema(dataSchema), ApiErrorEnvelopeSchema]);
}

export type ApiResponseEnvelope<TData> = ApiSuccessEnvelope<TData> | ApiErrorEnvelope;

/**
 * Keyset pagination query schema (`docs/API.md` §1.3).
 */
export const PaginationQuerySchema = z
  .object({
    cursor: z.string().min(1).optional(),
    limit: z.coerce.number().int().min(1).max(200).default(50),
  })
  .strict();

export type PaginationQuery = z.infer<typeof PaginationQuerySchema>;

/**
 * Decoded keyset cursor payload schema (`docs/API.md` §1.3).
 */
export const CursorPayloadSchema = z
  .object({
    v: z.literal(1),
    k: z.array(z.union([z.string(), z.number()])).min(1),
  })
  .strict();

export type CursorPayload = z.infer<typeof CursorPayloadSchema>;
