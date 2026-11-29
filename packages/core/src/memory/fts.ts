/**
 * Deterministic FTS5 query sanitizer (`docs/DATABASE.md` §5.1).
 *
 * Converts arbitrary user/agent input into safe quoted FTS5 terms/phrases so
 * raw operators (`-`, `:`, `OR`, `NOT`, `AND`, `NEAR`, `*`, unbalanced quotes)
 * can never trigger `fts5: syntax error`.
 */
export function sanitizeFts5Query(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return "";

  const tokens: string[] = [];
  let i = 0;

  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (ch === undefined) break;

    if (ch === '"') {
      const closeIdx = trimmed.indexOf('"', i + 1);
      if (closeIdx !== -1) {
        const inner = trimmed.slice(i + 1, closeIdx);
        const words = extractSearchWords(inner);
        if (words.length > 0) {
          tokens.push(`"${words.join(" ")}"`);
        }
        i = closeIdx + 1;
        continue;
      }
      // Unbalanced quote: skip the quote char and parse remaining words individually
      i += 1;
      continue;
    }

    // Consume until next quote or whitespace
    let end = i;
    while (end < trimmed.length && trimmed[end] !== '"' && !/\s/.test(trimmed[end] ?? "")) {
      end += 1;
    }
    const chunk = trimmed.slice(i, end);
    const words = extractSearchWords(chunk);
    for (const word of words) {
      tokens.push(`"${word}"`);
    }
    i = end + 1;
  }

  return tokens.join(" ");
}

function extractSearchWords(text: string): string[] {
  // Match Unicode letters and digits only, matching SQLite unicode61 default boundaries
  // (`-`, `.`, `/`, `_`, `:`, `*`, etc. act as token separators).
  const matches = text.match(/[\p{L}\p{N}]+/gu);
  if (!matches) return [];
  return matches.filter((w) => w.length > 0);
}
