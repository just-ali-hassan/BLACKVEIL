import { ERROR_CODE_HTTP_STATUS, type ErrorCode } from "@blackveil/shared";

/**
 * Structured fail-closed error thrown by the 10-stage Policy Kernel and Lock Manager.
 */
export class PolicyGuardError extends Error {
  readonly code: ErrorCode;
  readonly httpStatus: number;
  readonly retryable: boolean;
  readonly stage: number;
  readonly details?: Record<string, unknown>;

  constructor(
    code: ErrorCode,
    message: string,
    options: {
      stage?: number;
      retryable?: boolean;
      details?: Record<string, unknown>;
    } = {},
  ) {
    super(message);
    this.name = "PolicyGuardError";
    this.code = code;
    this.httpStatus = ERROR_CODE_HTTP_STATUS[code];
    this.retryable = options.retryable ?? code === "LOCK_CONFLICT";
    this.stage = options.stage ?? 0;
    if (options.details !== undefined) {
      this.details = options.details;
    }
  }
}

/**
 * Thrown by the deterministic shell AST/token parser on malformed/control-injected input.
 */
export class ShellSyntaxError extends PolicyGuardError {
  constructor(message: string, details?: Record<string, unknown>) {
    super("VALIDATION_ERROR", message, {
      stage: 2,
      retryable: false,
      ...(details !== undefined ? { details } : {}),
    });
    this.name = "ShellSyntaxError";
  }
}
