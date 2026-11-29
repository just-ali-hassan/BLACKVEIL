interface TrieNode {
  children: Map<number, number>;
  fail: number;
  outputs: number[];
}

export interface TextSpan {
  start: number;
  end: number;
}

/**
 * Linear-time Aho-Corasick multi-pattern string matcher.
 * Guarantees $O(N + M)$ matching with zero regex backtracking.
 */
export class AhoCorasickMatcher {
  private readonly nodes: TrieNode[];
  private readonly patternLengths: number[];

  constructor(patterns: readonly string[]) {
    this.nodes = [{ children: new Map(), fail: 0, outputs: [] }];
    this.patternLengths = [];

    for (const pattern of patterns) {
      if (pattern.length === 0) continue;
      const patternIndex = this.patternLengths.length;
      this.patternLengths.push(pattern.length);

      let state = 0;
      for (let i = 0; i < pattern.length; i++) {
        const code = pattern.charCodeAt(i);
        const node = this.nodes[state];
        if (!node) break;
        let nextState = node.children.get(code);
        if (nextState === undefined) {
          nextState = this.nodes.length;
          this.nodes.push({ children: new Map(), fail: 0, outputs: [] });
          node.children.set(code, nextState);
        }
        state = nextState;
      }
      this.nodes[state]?.outputs.push(patternIndex);
    }

    this.buildFailureLinks();
  }

  private buildFailureLinks(): void {
    const queue: number[] = [];
    const root = this.nodes[0];
    if (!root) return;

    for (const child of root.children.values()) {
      const childNode = this.nodes[child];
      if (childNode) {
        childNode.fail = 0;
      }
      queue.push(child);
    }

    let head = 0;
    while (head < queue.length) {
      const current = queue[head++] ?? 0;
      const currentNode = this.nodes[current];
      if (!currentNode) continue;

      for (const [code, nextState] of currentNode.children.entries()) {
        let fallback: number = currentNode.fail;
        while (fallback !== 0 && !this.nodes[fallback]?.children.has(code)) {
          fallback = this.nodes[fallback]?.fail ?? 0;
        }
        const failTarget = this.nodes[fallback]?.children.get(code) ?? 0;
        const nextNode = this.nodes[nextState];
        if (nextNode) {
          nextNode.fail = failTarget;
          const failOutputs = this.nodes[failTarget]?.outputs;
          if (failOutputs && failOutputs.length > 0) {
            nextNode.outputs.push(...failOutputs);
          }
        }
        queue.push(nextState);
      }
    }
  }

  /**
   * Finds all non-overlapping longest-first match intervals `[start, end)` in `text`.
   */
  findMatches(text: string): TextSpan[] {
    if (this.patternLengths.length === 0 || text.length === 0) {
      return [];
    }

    const rawMatches: TextSpan[] = [];
    let state = 0;

    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      while (state !== 0 && !this.nodes[state]?.children.has(code)) {
        state = this.nodes[state]?.fail ?? 0;
      }
      state = this.nodes[state]?.children.get(code) ?? 0;

      const outputs = this.nodes[state]?.outputs;
      if (outputs && outputs.length > 0) {
        for (const patternIndex of outputs) {
          const len = this.patternLengths[patternIndex] ?? 0;
          if (len > 0) {
            rawMatches.push({ start: i - len + 1, end: i + 1 });
          }
        }
      }
    }

    if (rawMatches.length <= 1) {
      return rawMatches;
    }

    rawMatches.sort((a, b) => a.start - b.start || b.end - a.end);

    const selected: TextSpan[] = [];
    let cursor = 0;
    for (const span of rawMatches) {
      if (span.start >= cursor) {
        selected.push(span);
        cursor = span.end;
      }
    }
    return selected;
  }
}
