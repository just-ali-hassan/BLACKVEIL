import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  ApiErrorEnvelopeSchema,
  BLACKVEIL_API_VERSION,
  CANONICAL_ERROR_CODES,
  createApiResponseSchema,
  createApiSuccessSchema,
  ERROR_CODE_HTTP_STATUS,
  ErrorCodeSchema,
} from "../src/index.js";

const VALID_REQUEST_ID = "req_01JZX8Q4M2K9P7W3N5B6V8C1D0";

describe("@blackveil/shared API schemas", () => {
  it("validates every canonical error code and maps each to an HTTP status", () => {
    expect(BLACKVEIL_API_VERSION).toBe("1");
    expect(CANONICAL_ERROR_CODES).toHaveLength(29);

    for (const code of CANONICAL_ERROR_CODES) {
      expect(ErrorCodeSchema.parse(code)).toBe(code);
      expect(ERROR_CODE_HTTP_STATUS[code]).toBeGreaterThanOrEqual(400);
      expect(ERROR_CODE_HTTP_STATUS[code]).toBeLessThanOrEqual(599);
    }

    expect(ErrorCodeSchema.safeParse("UNKNOWN_ERROR_CODE").success).toBe(false);
  });

  it("validates non-paginated and paginated success envelopes", () => {
    const HealthSchema = createApiSuccessSchema(z.object({ status: z.literal("ok") }).strict());

    const nonPaginated = HealthSchema.parse({
      ok: true,
      data: { status: "ok" },
      meta: {
        request_id: VALID_REQUEST_ID,
        latency_ms: 4,
      },
    });
    expect(nonPaginated.data.status).toBe("ok");

    const paginated = HealthSchema.parse({
      ok: true,
      data: { status: "ok" },
      meta: {
        request_id: VALID_REQUEST_ID,
        latency_ms: 9,
        has_more: true,
        next_cursor: "eyJ2IjoxLCJrIjpbMTc2NDMzMjk2MDAwMCw0MTJdfQ",
      },
    });
    expect(paginated.meta.has_more).toBe(true);

    const missingCursor = HealthSchema.safeParse({
      ok: true,
      data: { status: "ok" },
      meta: {
        request_id: VALID_REQUEST_ID,
        latency_ms: 9,
        has_more: true,
      },
    });
    expect(missingCursor.success).toBe(false);

    const badRequestId = HealthSchema.safeParse({
      ok: true,
      data: { status: "ok" },
      meta: {
        request_id: "invalid_id",
        latency_ms: 2,
      },
    });
    expect(badRequestId.success).toBe(false);
  });

  it("validates canonical error envelopes and discriminated API responses", () => {
    const errorPayload = {
      ok: false as const,
      error: {
        code: "LOCK_CONFLICT" as const,
        message: "Write lease on src/policy.ts is currently held by spn_01J...",
        retryable: true,
        details: { holder_span_id: "spn_01J...", expires_in_ms: 14200 },
        request_id: VALID_REQUEST_ID,
      },
    };

    expect(ApiErrorEnvelopeSchema.parse(errorPayload)).toEqual(errorPayload);

    const ResponseSchema = createApiResponseSchema(z.object({ count: z.number().int() }));
    const parsedError = ResponseSchema.parse(errorPayload);
    expect(parsedError.ok).toBe(false);

    const parsedSuccess = ResponseSchema.parse({
      ok: true,
      data: { count: 2 },
      meta: { request_id: VALID_REQUEST_ID, latency_ms: 1 },
    });
    expect(parsedSuccess.ok).toBe(true);

    const invalidError = ApiErrorEnvelopeSchema.safeParse({
      ok: false,
      error: {
        code: "NOT_A_REAL_CODE",
        message: "bad",
        retryable: false,
        request_id: VALID_REQUEST_ID,
      },
    });
    expect(invalidError.success).toBe(false);
  });
});
