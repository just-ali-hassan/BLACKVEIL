import { AhoCorasickMatcher } from "./aho-corasick.js";

export const VAULT_MIN_SECRET_LENGTH = 8;
export const HIGH_ENTROPY_MIN_LENGTH = 32;
export const HIGH_ENTROPY_THRESHOLD = 4.5;

export type RedactionCategory =
  | "VAULT_SECRET"
  | "PEM_PRIVATE_KEY"
  | "ANTHROPIC_KEY"
  | "OPENAI_KEY"
  | "GOOGLE_API_KEY"
  | "GITHUB_TOKEN"
  | "AWS_ACCESS_KEY"
  | "NVIDIA_KEY"
  | "XAI_KEY"
  | "JWT"
  | "BEARER_TOKEN"
  | "SECRET_KV"
  | "HIGH_ENTROPY";

export interface RedactionSummary {
  count: number;
  categories: Partial<Record<RedactionCategory, number>>;
}

export interface TextRedactionResult extends RedactionSummary {
  text: string;
}

export interface ValueRedactionResult<T> extends RedactionSummary {
  value: T;
}

interface PatternRule {
  category: Exclude<RedactionCategory, "VAULT_SECRET" | "PEM_PRIVATE_KEY" | "HIGH_ENTROPY">;
  regex: RegExp;
  replace: (match: string, ...groups: string[]) => string | null;
}

const REDACTED_MARKER_PREFIX = "[REDACTED:";

const SECRET_CONTEXT_KEYWORDS = new Set([
  "key",
  "keys",
  "token",
  "tokens",
  "secret",
  "secrets",
  "auth",
  "bearer",
  "cred",
  "creds",
  "credential",
  "credentials",
  "pass",
  "password",
  "passwd",
  "passphrase",
  "dsn",
]);

const HEX_HASH_ALLOWLIST = /^[0-9a-fA-F]{32,128}$/;
const UUID_ALLOWLIST =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const ULID_ALLOWLIST = /^(?:[a-z]{2,5}_)?[0-9A-HJKMNP-TV-Z]{26}$/i;

const NON_SECRET_KV_LITERALS = new Set(["null", "true", "false", "undefined", "none"]);

/**
 * Layer 2 non-backtracking regexes with strictly bounded quantifiers.
 * Ordered from most specific provider format to generic headers and KV pairs.
 */
const LAYER2_RULES: readonly PatternRule[] = [
  {
    category: "ANTHROPIC_KEY",
    regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,200}\b/g,
    replace: () => "[REDACTED:ANTHROPIC_KEY]",
  },
  {
    category: "OPENAI_KEY",
    regex:
      /\b(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,200}|sk-(?!ant-)[A-Za-z0-9_-]{20,200})\b/g,
    replace: () => "[REDACTED:OPENAI_KEY]",
  },
  {
    category: "GOOGLE_API_KEY",
    regex: /\bAIza[0-9A-Za-z_-]{20,64}\b/g,
    replace: () => "[REDACTED:GOOGLE_API_KEY]",
  },
  {
    category: "GITHUB_TOKEN",
    regex: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,100}|github_pat_[A-Za-z0-9_]{22,120})\b/g,
    replace: () => "[REDACTED:GITHUB_TOKEN]",
  },
  {
    category: "AWS_ACCESS_KEY",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replace: () => "[REDACTED:AWS_ACCESS_KEY]",
  },
  {
    category: "NVIDIA_KEY",
    regex: /\bnvapi-[A-Za-z0-9_-]{20,120}\b/g,
    replace: () => "[REDACTED:NVIDIA_KEY]",
  },
  {
    category: "XAI_KEY",
    regex: /\bxai-[A-Za-z0-9_-]{20,120}\b/g,
    replace: () => "[REDACTED:XAI_KEY]",
  },
  {
    category: "JWT",
    regex: /\beyJ[A-Za-z0-9_-]{4,1024}\.eyJ[A-Za-z0-9_-]{4,2048}\.[A-Za-z0-9_-]{8,1024}\b/g,
    replace: () => "[REDACTED:JWT]",
  },
  {
    category: "BEARER_TOKEN",
    regex: /(\bAuthorization["']?\s*:\s*["']?Bearer\s+)([A-Za-z0-9._~+/=-]{8,2048})/gi,
    replace: (_match, prefix) => `${prefix}[REDACTED:BEARER_TOKEN]`,
  },
  {
    category: "SECRET_KV",
    regex:
      /(\b[a-zA-Z0-9_.-]{0,24}(?:password|passwd|api_?key|secret|token|passphrase)\s*[:=]\s*)(?:"([^"\r\n]{4,1024})"|'([^'\r\n]{4,1024})'|([^\s&;,'"`\]}>)]{4,1024}))/gi,
    replace: (_match, prefix, dqVal, sqVal, bareVal) => {
      const val = dqVal ?? sqVal ?? bareVal ?? "";
      if (val.includes(REDACTED_MARKER_PREFIX) || NON_SECRET_KV_LITERALS.has(val.toLowerCase())) {
        return null;
      }
      if (dqVal !== undefined) {
        return `${prefix}"[REDACTED:SECRET_KV]"`;
      }
      if (sqVal !== undefined) {
        return `${prefix}'[REDACTED:SECRET_KV]'`;
      }
      return `${prefix}[REDACTED:SECRET_KV]`;
    },
  },
];

const PEM_BEGIN_MARKER = "-----BEGIN ";
const PEM_END_MARKER = "-----END ";
const PEM_HEADER_REGEX = /^[A-Z0-9 ]{0,32}PRIVATE KEY-----/;
const PEM_MAX_BLOCK_LEN = 16_384;

const HIGH_ENTROPY_TOKEN_REGEX = /[A-Za-z0-9_~+/=-]{32,512}/g;
const CONTEXT_SCAN_WINDOW = 96;

function recordCategory(
  categories: Partial<Record<RedactionCategory, number>>,
  category: RedactionCategory,
  delta = 1,
): void {
  categories[category] = (categories[category] ?? 0) + delta;
}

/**
 * Computes Shannon entropy in bits per character for a non-empty string.
 */
export function computeShannonEntropy(token: string): number {
  if (token.length === 0) return 0;
  const counts = new Map<number, number>();
  for (let i = 0; i < token.length; i++) {
    const code = token.charCodeAt(i);
    counts.set(code, (counts.get(code) ?? 0) + 1);
  }
  let entropy = 0;
  const len = token.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Returns true if the identifier or phrase contains a secret-adjacent context keyword
 * when split along delimiters and camelCase boundaries.
 */
export function hasSecretAdjacentContext(text: string): boolean {
  if (text.length === 0) return false;
  const normalized = text.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase();
  const words = normalized.split(/[^a-z0-9]+/);
  for (const word of words) {
    if (word.length > 0 && SECRET_CONTEXT_KEYWORDS.has(word)) {
      return true;
    }
  }
  return false;
}

function isAllowlistedHighEntropyToken(token: string): boolean {
  if (token.includes(REDACTED_MARKER_PREFIX)) return true;
  if (HEX_HASH_ALLOWLIST.test(token)) return true;
  if (UUID_ALLOWLIST.test(token)) return true;
  if (ULID_ALLOWLIST.test(token)) return true;
  return false;
}

function redactPemBlocks(
  text: string,
  categories: Partial<Record<RedactionCategory, number>>,
): { text: string; count: number } {
  if (
    !text.includes(PEM_BEGIN_MARKER) ||
    !text.includes(PEM_END_MARKER) ||
    !text.includes("PRIVATE KEY-----")
  ) {
    return { text, count: 0 };
  }

  let out = "";
  let cursor = 0;
  let count = 0;
  let cachedEndIdx = -1;

  while (cursor < text.length) {
    const beginIdx = text.indexOf(PEM_BEGIN_MARKER, cursor);
    if (beginIdx === -1) {
      out += text.slice(cursor);
      break;
    }

    const labelStart = beginIdx + PEM_BEGIN_MARKER.length;
    const headerSlice = text.slice(labelStart, labelStart + 64);
    const headerMatch = PEM_HEADER_REGEX.exec(headerSlice);
    if (!headerMatch) {
      out += text.slice(cursor, labelStart);
      cursor = labelStart;
      continue;
    }

    const searchFrom = labelStart + headerMatch[0].length;
    const maxEndIdx = Math.min(text.length, beginIdx + PEM_MAX_BLOCK_LEN);
    if (cachedEndIdx < searchFrom) {
      cachedEndIdx = text.indexOf(PEM_END_MARKER, searchFrom);
    }
    if (cachedEndIdx === -1 || cachedEndIdx >= maxEndIdx) {
      out += text.slice(cursor, searchFrom);
      cursor = searchFrom;
      continue;
    }

    const endLabelStart = cachedEndIdx + PEM_END_MARKER.length;
    const endSlice = text.slice(endLabelStart, endLabelStart + 64);
    const endHeaderMatch = PEM_HEADER_REGEX.exec(endSlice);
    if (!endHeaderMatch) {
      out += text.slice(cursor, searchFrom);
      cursor = searchFrom;
      continue;
    }

    const blockEnd = endLabelStart + endHeaderMatch[0].length;
    out += text.slice(cursor, beginIdx);
    out += "[REDACTED:PEM_PRIVATE_KEY]";
    count += 1;
    recordCategory(categories, "PEM_PRIVATE_KEY");
    cursor = blockEnd;
  }

  return { text: out, count };
}

interface VaultEntry {
  id: string;
  secret: string;
  variants: string[];
}

/**
 * Synchronous 3-layer Secret Redaction Filter (`docs/AUTHENTICATION_AND_SECURITY.md` §4.1).
 *
 * Layer 1: Dynamic exact-match vault (`[REDACTED:VAULT_SECRET]`, >= 8 chars + base64/URL variants).
 * Layer 2: Bounded non-backtracking provider & format regexes.
 * Layer 3: Context-gated high-entropy detector (len >= 32, Shannon entropy >= 4.5).
 */
export class SecretRedactionFilter {
  private readonly vaultEntries = new Map<string, VaultEntry>();
  private matcher: AhoCorasickMatcher | null = null;
  private dirty = false;

  /**
   * Registers a live secret (`length >= 8`) along with its base64, base64url,
   * and `encodeURIComponent` variants into Layer 1. Returns `false` if skipped.
   */
  registerSecret(secret: string, id = secret): boolean {
    if (typeof secret !== "string" || secret.length < VAULT_MIN_SECRET_LENGTH) {
      return false;
    }

    const variants = new Set<string>();
    variants.add(secret);

    const b64 = Buffer.from(secret, "utf8").toString("base64");
    if (b64.length >= VAULT_MIN_SECRET_LENGTH) {
      variants.add(b64);
    }

    const b64url = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    if (b64url.length >= VAULT_MIN_SECRET_LENGTH) {
      variants.add(b64url);
    }

    const urlEncoded = encodeURIComponent(secret);
    if (urlEncoded.length >= VAULT_MIN_SECRET_LENGTH) {
      variants.add(urlEncoded);
    }

    this.vaultEntries.set(id, { id, secret, variants: [...variants] });
    this.dirty = true;
    return true;
  }

  /**
   * Unregisters a secret by its registration `id` or raw secret value.
   */
  unregisterSecret(idOrSecret: string): boolean {
    let removed = this.vaultEntries.delete(idOrSecret);
    if (!removed) {
      for (const [key, entry] of this.vaultEntries.entries()) {
        if (entry.secret === idOrSecret) {
          this.vaultEntries.delete(key);
          removed = true;
        }
      }
    }
    if (removed) {
      this.dirty = true;
    }
    return removed;
  }

  /**
   * Wipes all dynamic vault secrets from memory (e.g. on graceful shutdown).
   */
  wipeVault(): void {
    for (const entry of this.vaultEntries.values()) {
      entry.variants.length = 0;
    }
    this.vaultEntries.clear();
    this.matcher = null;
    this.dirty = false;
  }

  get vaultSize(): number {
    return this.vaultEntries.size;
  }

  private getMatcher(): AhoCorasickMatcher | null {
    if (this.vaultEntries.size === 0) {
      this.matcher = null;
      this.dirty = false;
      return null;
    }
    if (this.dirty || !this.matcher) {
      const allPatterns: string[] = [];
      for (const entry of this.vaultEntries.values()) {
        allPatterns.push(...entry.variants);
      }
      this.matcher = new AhoCorasickMatcher(allPatterns);
      this.dirty = false;
    }
    return this.matcher;
  }

  /**
   * Synchronously redacts a single string across Layers 1, 2, and 3.
   */
  redactText(input: string, contextHint?: string): TextRedactionResult {
    if (input.length === 0) {
      return { text: input, count: 0, categories: {} };
    }

    const categories: Partial<Record<RedactionCategory, number>> = {};
    let totalCount = 0;
    let current = input;

    // Layer 1: Dynamic Exact-Match Vault (single linear-time AC pass)
    const matcher = this.getMatcher();
    if (matcher) {
      const spans = matcher.findMatches(current);
      if (spans.length > 0) {
        let out = "";
        let pos = 0;
        for (const span of spans) {
          out += current.slice(pos, span.start);
          out += "[REDACTED:VAULT_SECRET]";
          pos = span.end;
        }
        out += current.slice(pos);
        current = out;
        totalCount += spans.length;
        recordCategory(categories, "VAULT_SECRET", spans.length);
      }
    }

    // Layer 2a: PEM Private Keys (bounded linear scanner)
    const pemResult = redactPemBlocks(current, categories);
    if (pemResult.count > 0) {
      current = pemResult.text;
      totalCount += pemResult.count;
    }

    // Layer 2b: Bounded Non-Backtracking Provider & Format Regexes
    for (const rule of LAYER2_RULES) {
      rule.regex.lastIndex = 0;
      if (!rule.regex.test(current)) continue;
      rule.regex.lastIndex = 0;
      current = current.replace(rule.regex, (match, ...args) => {
        const groups = args.slice(0, -2) as string[];
        const replacement = rule.replace(match, ...groups);
        if (replacement === null) {
          return match;
        }
        totalCount += 1;
        recordCategory(categories, rule.category);
        return replacement;
      });
    }

    // Layer 3: Bounded Context-Gated High-Entropy Detector
    const keyIsSecretAdjacent = contextHint !== undefined && hasSecretAdjacentContext(contextHint);
    HIGH_ENTROPY_TOKEN_REGEX.lastIndex = 0;
    let out = "";
    let lastEnd = 0;
    let changed = false;

    for (const match of current.matchAll(HIGH_ENTROPY_TOKEN_REGEX)) {
      const token = match[0];
      const idx = match.index ?? 0;
      if (token.length < HIGH_ENTROPY_MIN_LENGTH) continue;
      if (computeShannonEntropy(token) < HIGH_ENTROPY_THRESHOLD) continue;
      if (isAllowlistedHighEntropyToken(token)) continue;

      let inContext = keyIsSecretAdjacent;
      if (!inContext) {
        const lineStart = Math.max(0, current.lastIndexOf("\n", idx - 1) + 1);
        const windowStart = Math.max(lineStart, idx - CONTEXT_SCAN_WINDOW);
        const prefixSlice = current.slice(windowStart, idx);
        inContext = hasSecretAdjacentContext(prefixSlice);
      }

      if (!inContext) continue;

      out += current.slice(lastEnd, idx);
      out += "[REDACTED:HIGH_ENTROPY]";
      lastEnd = idx + token.length;
      changed = true;
      totalCount += 1;
      recordCategory(categories, "HIGH_ENTROPY");
    }

    if (changed) {
      out += current.slice(lastEnd);
      current = out;
    }

    return { text: current, count: totalCount, categories };
  }

  /**
   * Recursively traverses strings, arrays, and plain objects, returning a redacted clone
   * that preserves valid JSON structure plus aggregated `{ count, categories }` metadata.
   */
  redactValue<T>(input: T, options?: { keyHint?: string }): ValueRedactionResult<T> {
    const categories: Partial<Record<RedactionCategory, number>> = {};
    let totalCount = 0;
    const seen = new WeakSet<object>();

    const redactStringField = (str: string, keyHint: string | undefined): string => {
      const res = this.redactText(str, keyHint);
      if (res.count > 0) {
        totalCount += res.count;
        for (const [cat, n] of Object.entries(res.categories)) {
          if (typeof n === "number" && n > 0) {
            recordCategory(categories, cat as RedactionCategory, n);
          }
        }
      }
      return res.text;
    };

    const visit = (val: unknown, keyHint: string | undefined, depth: number): unknown => {
      if (typeof val === "string") {
        return redactStringField(val, keyHint);
      }

      if (val === null || typeof val !== "object" || depth > 64) {
        return val;
      }

      if (seen.has(val)) {
        return "[Circular]";
      }
      seen.add(val);

      if (val instanceof Error) {
        const redactedErr: Record<string, unknown> = {
          name: redactStringField(val.name, keyHint),
          message: redactStringField(val.message, keyHint),
        };
        const code = (val as { code?: unknown }).code;
        if (typeof code === "string") {
          redactedErr.code = redactStringField(code, keyHint);
        } else if (typeof code === "number") {
          redactedErr.code = code;
        }
        if (typeof val.stack === "string") {
          redactedErr.stack = redactStringField(val.stack, keyHint);
        }
        return redactedErr;
      }

      if (Array.isArray(val)) {
        const cloned = new Array<unknown>(val.length);
        for (let i = 0; i < val.length; i++) {
          cloned[i] = visit(val[i], keyHint, depth + 1);
        }
        return cloned;
      }

      const proto = Object.getPrototypeOf(val);
      if (proto !== Object.prototype && proto !== null) {
        return val;
      }

      const record: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val)) {
        record[k] = visit(v, k, depth + 1);
      }
      return record;
    };

    const value = visit(input, options?.keyHint, 0) as T;
    return { value, count: totalCount, categories };
  }
}
