import { randomBytes } from "node:crypto";

export interface UntrustedWrapperOptions {
  content: string;
  source: string;
  spanId?: string;
  /**
   * Optional deterministic 8-hex nonce for testing. Defaults to CSPRNG `randomBytes(4)`.
   */
  nonce?: string;
}

const HEX_8_REGEX = /^[0-9a-f]{8}$/i;
const TAG_ESCAPE_REGEX = /<(\/?\s*blackveil_untrusted_data\b)/gi;

function sanitizeAttribute(value: string): string {
  return value.replace(/["\r\n<>]/g, "_");
}

/**
 * Wraps untrusted external payloads in a nonce-hardened
 * `<blackveil_untrusted_data nonce="<8-hex>" ...>` envelope (`docs/AUTHENTICATION_AND_SECURITY.md` §4.2),
 * escaping any embedded opening/closing `<blackveil_untrusted_data` tags inside `content`.
 */
export function wrapUntrustedData(options: UntrustedWrapperOptions): {
  wrapped: string;
  nonce: string;
} {
  const nonce =
    options.nonce !== undefined
      ? (() => {
          if (!HEX_8_REGEX.test(options.nonce)) {
            throw new Error(`Expected 8-char hex nonce, got: ${options.nonce}`);
          }
          return options.nonce.toLowerCase();
        })()
      : randomBytes(4).toString("hex");

  const safeSource = sanitizeAttribute(options.source);
  const spanAttr =
    options.spanId !== undefined ? ` span="${sanitizeAttribute(options.spanId)}"` : "";
  const escapedContent = options.content.replace(TAG_ESCAPE_REGEX, "&lt;$1");

  const wrapped = [
    `<blackveil_untrusted_data nonce="${nonce}" source="${safeSource}"${spanAttr}>`,
    escapedContent,
    `</blackveil_untrusted_data nonce="${nonce}">`,
  ].join("\n");

  return { wrapped, nonce };
}
