import { z } from "zod";

/**
 * Crockford Base32 alphabet (32 symbols; excludes I, L, O, U).
 */
const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ULID_TIME_LEN = 10;
const ULID_RANDOM_LEN = 16;
const ULID_LEN = ULID_TIME_LEN + ULID_RANDOM_LEN;
const ULID_REGEX = /^[0-9A-HJKMNP-TV-Z]{26}$/;

/**
 * Canonical BLACKVEIL ID prefixes (`docs/DATABASE.md` §2.1 & `docs/API.md` §1.1).
 */
export const CANONICAL_ID_PREFIXES = [
  "ws",
  "mem",
  "trc",
  "spn",
  "apr",
  "snp",
  "wt",
  "req",
  "inst",
] as const;

export type IdPrefix = (typeof CANONICAL_ID_PREFIXES)[number];
export type PrefixedId<P extends IdPrefix = IdPrefix> = `${P}_${string}`;

export const IdPrefixSchema = z.enum(CANONICAL_ID_PREFIXES);

export function createPrefixedIdSchema<P extends IdPrefix>(prefix: P) {
  return z
    .string()
    .regex(
      new RegExp(`^${prefix}_[0-9A-HJKMNP-TV-Z]{26}$`),
      `Expected ${prefix}_<ulid> identifier`,
    );
}

export const WorkspaceIdSchema = createPrefixedIdSchema("ws");
export const MemoryIdSchema = createPrefixedIdSchema("mem");
export const TraceIdSchema = createPrefixedIdSchema("trc");
export const SpanIdSchema = createPrefixedIdSchema("spn");
export const ApprovalIdSchema = createPrefixedIdSchema("apr");
export const SnapshotIdSchema = createPrefixedIdSchema("snp");
export const WorktreeIdSchema = createPrefixedIdSchema("wt");
export const InstanceIdSchema = createPrefixedIdSchema("inst");

function encodeTime(timeMs: number): string {
  if (!Number.isInteger(timeMs) || timeMs < 0 || timeMs > 0xffffffffffff) {
    throw new RangeError(`ULID timestamp out of 48-bit range: ${timeMs}`);
  }
  let remaining = timeMs;
  const chars = new Array<string>(ULID_TIME_LEN);
  for (let i = ULID_TIME_LEN - 1; i >= 0; i--) {
    const mod = remaining % 32;
    chars[i] = CROCKFORD_ALPHABET[mod] ?? "0";
    remaining = Math.floor((remaining - mod) / 32);
  }
  return chars.join("");
}

interface WebCryptoLike {
  getRandomValues(target: Uint8Array): Uint8Array;
}

function fillRandomDigits(target: Uint8Array): void {
  const cryptoObj = (globalThis as { crypto?: WebCryptoLike }).crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
    throw new Error("Web Crypto getRandomValues() is required for ULID generation");
  }
  cryptoObj.getRandomValues(target);
  for (let i = 0; i < target.length; i++) {
    target[i] = (target[i] ?? 0) & 31;
  }
}

function encodeRandomDigits(digits: Uint8Array): string {
  const chars = new Array<string>(ULID_RANDOM_LEN);
  for (let i = 0; i < ULID_RANDOM_LEN; i++) {
    chars[i] = CROCKFORD_ALPHABET[digits[i] ?? 0] ?? "0";
  }
  return chars.join("");
}

export interface MonotonicUlidFactory {
  /**
   * Generates a bare 26-character monotonic Crockford Base32 ULID.
   */
  nextUlid(): string;
  /**
   * Generates a prefixed monotonic ULID (`<prefix>_<26-char ULID>`).
   */
  nextId<P extends IdPrefix>(prefix: P): PrefixedId<P>;
}

/**
 * Creates a monotonic ULID factory ensuring strict lexicographical ordering
 * even across burst generations within the same millisecond.
 */
export function createMonotonicUlidFactory(
  clock: () => number = () => Date.now(),
): MonotonicUlidFactory {
  let lastTime = -1;
  const lastRandom = new Uint8Array(ULID_RANDOM_LEN);

  function nextUlid(): string {
    const now = clock();
    if (now > lastTime) {
      lastTime = now;
      fillRandomDigits(lastRandom);
    } else {
      // Increment within the first 6 random digits (`lastRandom[0..5]`) and re-randomize
      // `lastRandom[6..15]` so both full ULIDs remain strictly monotonic AND 12-char
      // `short_id` (`ulid.slice(4, 16)`) stays collision-free within the same millisecond.
      let carried = false;
      for (let i = 5; i >= 0; i--) {
        const current = lastRandom[i] ?? 0;
        if (current < 31) {
          lastRandom[i] = current + 1;
          carried = true;
          break;
        }
        lastRandom[i] = 0;
      }
      if (!carried) {
        lastTime += 1;
        fillRandomDigits(lastRandom);
      } else {
        const tail = new Uint8Array(ULID_RANDOM_LEN - 6);
        fillRandomDigits(tail);
        lastRandom.set(tail, 6);
      }
    }

    return `${encodeTime(lastTime)}${encodeRandomDigits(lastRandom)}`;
  }

  function nextId<P extends IdPrefix>(prefix: P): PrefixedId<P> {
    return `${prefix}_${nextUlid()}`;
  }

  return { nextUlid, nextId };
}

const defaultUlidFactory = createMonotonicUlidFactory();

/**
 * Generates a bare 26-character monotonic ULID using the default process factory.
 */
export function generateUlid(): string {
  return defaultUlidFactory.nextUlid();
}

/**
 * Generates a prefixed monotonic ULID (`ws_...`, `mem_...`, `trc_...`, etc.).
 */
export function generateId<P extends IdPrefix>(prefix: P): PrefixedId<P> {
  return defaultUlidFactory.nextId(prefix);
}

/**
 * Extracts the 12-character collision-safe `short_id` strictly from
 * `ulid.slice(4, 16).toLowerCase()` (6 trailing timestamp chars + 6 leading random chars).
 * Never uses `0..11`.
 */
export function deriveShortId(idOrUlid: string): string {
  const underscoreIdx = idOrUlid.indexOf("_");
  let ulid = idOrUlid;

  if (underscoreIdx !== -1) {
    const prefix = idOrUlid.slice(0, underscoreIdx);
    if (!IdPrefixSchema.safeParse(prefix).success) {
      throw new Error(`Invalid ID prefix: ${prefix}`);
    }
    ulid = idOrUlid.slice(underscoreIdx + 1);
  }

  const normalized = ulid.toUpperCase();
  if (normalized.length !== ULID_LEN || !ULID_REGEX.test(normalized)) {
    throw new Error(`Invalid ULID format: ${idOrUlid}`);
  }

  return normalized.slice(4, 16).toLowerCase();
}
