import { describe, expect, it } from "vitest";
import {
  CANONICAL_ID_PREFIXES,
  createMonotonicUlidFactory,
  decodeCursor,
  deriveShortId,
  encodeCursor,
  generateId,
  generateUlid,
  InvalidCursorError,
} from "../src/index.js";

describe("@blackveil/shared monotonic ULIDs & short_id", () => {
  it("supports all canonical prefixes and produces valid 26-char Crockford Base32 ULIDs", () => {
    expect(CANONICAL_ID_PREFIXES).toEqual([
      "ws",
      "mem",
      "trc",
      "spn",
      "apr",
      "snp",
      "wt",
      "req",
      "inst",
    ]);

    for (const prefix of CANONICAL_ID_PREFIXES) {
      const id = generateId(prefix);
      expect(id).toMatch(new RegExp(`^${prefix}_[0-9A-HJKMNP-TV-Z]{26}$`));
    }

    const bare = generateUlid();
    expect(bare).toMatch(/^[0-9A-HJKMNP-TV-Z]{26}$/);
  });

  it("maintains strict monotonic lexicographical order within the same millisecond", () => {
    const fixedClock = () => 1_764_332_960_000;
    const factory = createMonotonicUlidFactory(fixedClock);

    const ids: string[] = [];
    for (let i = 0; i < 200; i++) {
      ids.push(factory.nextId("mem"));
    }

    for (let i = 1; i < ids.length; i++) {
      const prev = ids[i - 1] ?? "";
      const curr = ids[i] ?? "";
      expect(curr > prev).toBe(true);
    }
  });

  it("remains monotonic even if the system clock moves backwards", () => {
    let time = 1_764_332_960_500;
    const factory = createMonotonicUlidFactory(() => time);

    const first = factory.nextUlid();
    time = 1_764_332_960_000;
    const second = factory.nextUlid();

    expect(second > first).toBe(true);
    expect(second.slice(0, 10)).toBe(first.slice(0, 10));
  });

  it("derives 12-char collision-safe short_id strictly from ulid.slice(4, 16).toLowerCase()", () => {
    const sampleUlid = "01JZX8Q4M2K9P7W3N5B6V8C1D0";
    const prefixed = `trc_${sampleUlid}`;

    expect(deriveShortId(sampleUlid)).toBe("x8q4m2k9p7w3");
    expect(deriveShortId(prefixed)).toBe("x8q4m2k9p7w3");
    expect(deriveShortId(prefixed)).not.toBe(sampleUlid.slice(0, 12).toLowerCase());
    expect(deriveShortId(prefixed)).toHaveLength(12);

    expect(() => deriveShortId("bad_01JZX8Q4M2K9P7W3N5B6V8C1D0")).toThrow();
    expect(() => deriveShortId("trc_short")).toThrow();
  });
});

describe("@blackveil/shared opaque base64url keyset cursors", () => {
  it("encodes and decodes valid cursor tuples via Zod v4", () => {
    const encoded = encodeCursor([1764332960000, 412]);
    expect(encoded).toBe("eyJ2IjoxLCJrIjpbMTc2NDMzMjk2MDAwMCw0MTJdfQ");
    expect(decodeCursor(encoded)).toEqual({ v: 1, k: [1764332960000, 412] });

    const strCursor = encodeCursor([1764332960000, "trc_01JZX8Q4M2K9P7W3N5B6V8C1D0"]);
    expect(decodeCursor(strCursor)).toEqual({
      v: 1,
      k: [1764332960000, "trc_01JZX8Q4M2K9P7W3N5B6V8C1D0"],
    });
  });

  it("rejects malformed, empty, or schema-invalid cursors with InvalidCursorError", () => {
    expect(() => decodeCursor("")).toThrow(InvalidCursorError);
    expect(() => decodeCursor("not!valid!base64url")).toThrow(InvalidCursorError);
    expect(() => decodeCursor("bm90LWpzb24")).toThrow(InvalidCursorError); // "not-json"

    // Wrong version v: 2
    const wrongVersion = btoa(JSON.stringify({ v: 2, k: [1] }))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    expect(() => decodeCursor(wrongVersion)).toThrow(InvalidCursorError);

    // Empty keys array
    const emptyKeys = btoa(JSON.stringify({ v: 1, k: [] }))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    expect(() => decodeCursor(emptyKeys)).toThrow(InvalidCursorError);

    // Non-finite numeric key
    expect(() => encodeCursor([Number.NaN])).toThrow(InvalidCursorError);
  });
});
