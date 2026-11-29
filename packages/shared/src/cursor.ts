import { type CursorPayload, CursorPayloadSchema } from "./api.js";

/**
 * Error thrown when an opaque keyset pagination cursor fails decoding or schema validation.
 */
export class InvalidCursorError extends Error {
  readonly code = "INVALID_CURSOR" as const;

  constructor(message = "Malformed or invalid pagination cursor") {
    super(message);
    this.name = "InvalidCursorError";
  }
}

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

const BASE64URL_REVERSE = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < BASE64URL_ALPHABET.length; i++) {
    table[BASE64URL_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

function utf8Encode(input: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    let code = input.charCodeAt(i);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < input.length) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
        bytes.push(
          0xf0 | (code >> 18),
          0x80 | ((code >> 12) & 0x3f),
          0x80 | ((code >> 6) & 0x3f),
          0x80 | (code & 0x3f),
        );
        continue;
      }
      throw new InvalidCursorError("Cursor input contains unpaired UTF-16 surrogate");
    } else if (code >= 0xd800 && code <= 0xdfff) {
      throw new InvalidCursorError("Cursor input contains unpaired UTF-16 surrogate");
    } else {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  return new Uint8Array(bytes);
}

function utf8Decode(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++] ?? 0;
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0) {
      if (i >= bytes.length) throw new InvalidCursorError("Cursor contains truncated UTF-8");
      const b1 = bytes[i++] ?? 0;
      if ((b1 & 0xc0) !== 0x80) throw new InvalidCursorError("Cursor contains invalid UTF-8");
      const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      if (cp < 0x80) throw new InvalidCursorError("Cursor contains overlong UTF-8");
      out += String.fromCharCode(cp);
    } else if ((b0 & 0xf0) === 0xe0) {
      if (i + 1 >= bytes.length) throw new InvalidCursorError("Cursor contains truncated UTF-8");
      const b1 = bytes[i++] ?? 0;
      const b2 = bytes[i++] ?? 0;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        throw new InvalidCursorError("Cursor contains invalid UTF-8");
      }
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) {
        throw new InvalidCursorError("Cursor contains invalid UTF-8 codepoint");
      }
      out += String.fromCharCode(cp);
    } else if ((b0 & 0xf8) === 0xf0) {
      if (i + 2 >= bytes.length) throw new InvalidCursorError("Cursor contains truncated UTF-8");
      const b1 = bytes[i++] ?? 0;
      const b2 = bytes[i++] ?? 0;
      const b3 = bytes[i++] ?? 0;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {
        throw new InvalidCursorError("Cursor contains invalid UTF-8");
      }
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) {
        throw new InvalidCursorError("Cursor contains invalid UTF-8 codepoint");
      }
      out += String.fromCodePoint(cp);
    } else {
      throw new InvalidCursorError("Cursor contains invalid UTF-8 byte");
    }
  }
  return out;
}

function encodeBase64UrlUtf8(input: string): string {
  const bytes = utf8Encode(input);
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] ?? 0;
    const hasB1 = i + 1 < bytes.length;
    const hasB2 = i + 2 < bytes.length;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    const triplet = (b0 << 16) | (b1 << 8) | b2;

    out += BASE64URL_ALPHABET[(triplet >> 18) & 0x3f] ?? "";
    out += BASE64URL_ALPHABET[(triplet >> 12) & 0x3f] ?? "";
    if (hasB1) {
      out += BASE64URL_ALPHABET[(triplet >> 6) & 0x3f] ?? "";
    }
    if (hasB2) {
      out += BASE64URL_ALPHABET[triplet & 0x3f] ?? "";
    }
  }
  return out;
}

function decodeBase64UrlUtf8(b64url: string): string {
  if (!BASE64URL_PATTERN.test(b64url) || b64url.length % 4 === 1) {
    throw new InvalidCursorError("Cursor contains invalid base64url encoding");
  }

  const out: number[] = [];
  for (let i = 0; i < b64url.length; i += 4) {
    const c0 = BASE64URL_REVERSE[b64url.charCodeAt(i)] ?? -1;
    const c1 = BASE64URL_REVERSE[b64url.charCodeAt(i + 1)] ?? -1;
    const hasC2 = i + 2 < b64url.length;
    const hasC3 = i + 3 < b64url.length;
    const c2 = hasC2 ? (BASE64URL_REVERSE[b64url.charCodeAt(i + 2)] ?? -1) : 0;
    const c3 = hasC3 ? (BASE64URL_REVERSE[b64url.charCodeAt(i + 3)] ?? -1) : 0;

    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
      throw new InvalidCursorError("Cursor contains invalid base64url characters");
    }

    const quartet = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out.push((quartet >> 16) & 0xff);
    if (hasC2) out.push((quartet >> 8) & 0xff);
    if (hasC3) out.push(quartet & 0xff);
  }

  return utf8Decode(new Uint8Array(out));
}

/**
 * Encodes an ordered tuple of keyset cursor values into an opaque base64url token
 * (`{ v: 1, k: [...] }`) validated with Zod v4.
 */
export function encodeCursor(keys: readonly (string | number)[]): string {
  for (const key of keys) {
    if (typeof key === "number" && !Number.isFinite(key)) {
      throw new InvalidCursorError("Cursor numeric key must be finite");
    }
  }
  const payload = CursorPayloadSchema.parse({ v: 1, k: [...keys] });
  return encodeBase64UrlUtf8(JSON.stringify(payload));
}

/**
 * Decodes and validates an opaque base64url keyset pagination cursor.
 * Throws `InvalidCursorError` on malformed input or schema mismatch.
 */
export function decodeCursor(cursor: string): CursorPayload {
  if (typeof cursor !== "string" || cursor.length === 0) {
    throw new InvalidCursorError("Cursor must be a non-empty string");
  }

  const json = decodeBase64UrlUtf8(cursor);

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(json);
  } catch {
    throw new InvalidCursorError("Cursor payload is not valid JSON");
  }

  const result = CursorPayloadSchema.safeParse(parsedJson);
  if (!result.success) {
    throw new InvalidCursorError("Cursor payload failed schema validation");
  }

  for (const key of result.data.k) {
    if (typeof key === "number" && !Number.isFinite(key)) {
      throw new InvalidCursorError("Cursor numeric key must be finite");
    }
  }

  return result.data;
}
