import path from "node:path";
import type { RiskTier, TrustPreset } from "@blackveil/shared";
import { ShellSyntaxError } from "./errors.js";

export interface ShellToken {
  readonly value: string;
  readonly quoted: boolean;
}

export interface ShellCommandAst {
  readonly rawCommand: string;
  readonly tokens: readonly ShellToken[];
  readonly executable: string;
  readonly executableName: string;
  readonly args: readonly string[];
  readonly metacharacters: readonly string[];
}

export interface ShellClassificationResult {
  readonly ast: ShellCommandAst;
  readonly riskTier: RiskTier;
  readonly executionMode: "direct_argv" | "shell_tier3";
  readonly pty: false;
  readonly directArgv: { command: string; args: readonly string[] } | null;
  readonly isMutation: boolean;
  readonly triggers: readonly string[];
  readonly reason: string;
  readonly pathCandidates: readonly string[];
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

const INTERPRETER_WRAPPERS = new Set([
  "powershell",
  "pwsh",
  "cmd",
  "bash",
  "sh",
  "zsh",
  "fish",
  "dash",
  "ksh",
  "csh",
  "tcsh",
  "wsl",
  "cscript",
  "wscript",
  "mshta",
  "iex",
  "invoke-expression",
]);

const WRAPPER_FLAG_TRIGGERS = new Set([
  "iex",
  "invoke-expression",
  "-enc",
  "-encodedcommand",
  "-ec",
  "-en",
  "-enco",
  "-encoded",
  "-command",
  "/c",
  "/k",
  "-c",
  "-e",
]);

const GIT_TIER1_SUBCOMMANDS = new Set([
  "status",
  "diff",
  "log",
  "show",
  "rev-parse",
  "ls-files",
  "branch",
]);

const GIT_TIER2_SUBCOMMANDS = new Set(["add", "commit"]);

const GIT_BRANCH_MUTATING_FLAGS = new Set([
  "-d",
  "-D",
  "-m",
  "-M",
  "-c",
  "-C",
  "-f",
  "--delete",
  "--move",
  "--copy",
  "--force",
  "-u",
  "--set-upstream-to",
  "--unset-upstream",
  "--edit-description",
]);

const GIT_DANGEROUS_FLAGS = [
  "-c",
  "--config-env",
  "--upload-pack",
  "--receive-pack",
  "--exec-path",
  "--git-dir",
  "--work-tree",
  "--ext-diff",
  "-C",
] as const;

const RG_DANGEROUS_FLAGS = ["--pre", "--pre-glob"] as const;

const PKG_DANGEROUS_FLAGS = [
  "-g",
  "--global",
  "--location=global",
  "--prefix",
  "--userconfig",
  "--globalconfig",
] as const;

const PKG_DANGEROUS_SUBCOMMANDS = new Set([
  "exec",
  "dlx",
  "deploy",
  "publish",
  "store",
  "env",
  "setup",
  "login",
  "adduser",
  "token",
  "config",
]);

const PNPM_ALLOWED_TIER2_SUBCOMMANDS = new Set([
  "test",
  "vitest",
  "lint",
  "typecheck",
  "check",
  "format",
  "build",
  "build:packages",
]);

const PNPM_DEV_FAST_SUBCOMMANDS = new Set(["install", "i", "add"]);
const NPM_DEV_FAST_SUBCOMMANDS = new Set(["install", "i", "ci"]);
const CARGO_TIER2_SUBCOMMANDS = new Set(["check", "test", "clippy", "fmt"]);

function detectMetacharacters(rawCommand: string, hasUnquotedParens: boolean): string[] {
  const triggers: string[] = [];

  if (rawCommand.includes("&&")) {
    triggers.push("AND_CHAIN(&&)");
  }
  if (rawCommand.includes("||")) {
    triggers.push("OR_CHAIN(||)");
  }
  if (rawCommand.includes("|")) {
    triggers.push("PIPE(|)");
  }
  if (rawCommand.includes(";")) {
    triggers.push("SEMICOLON(;)");
  }
  if (rawCommand.includes("&")) {
    triggers.push("AMPERSAND(&)");
  }
  if (rawCommand.includes("`")) {
    triggers.push("BACKTICK(`)");
  }
  if (rawCommand.includes("$(") || rawCommand.includes("${")) {
    triggers.push("SUBSHELL($(...)");
  }
  if (rawCommand.includes(">>") || rawCommand.includes(">") || rawCommand.includes("<")) {
    triggers.push("REDIRECTION(>/<)");
  }
  if (rawCommand.includes("^")) {
    triggers.push("CARET_ESCAPE(^)");
  }
  if (/%[^%\s]+%/.test(rawCommand)) {
    triggers.push("ENV_EXPANSION(%VAR%)");
  }
  if (/![^!\s]+!/.test(rawCommand)) {
    triggers.push("ENV_EXPANSION(!VAR!)");
  }
  if (hasUnquotedParens) {
    triggers.push("SUBSHELL_PARENS");
  }

  return triggers;
}

/**
 * Parses a command string into an explicit token AST before classification
 * (`docs/AUTHENTICATION_AND_SECURITY.md` §3.2).
 * Rejects null bytes, ASCII control characters, empty commands, and unclosed quotes.
 */
export function parseShellCommandAst(rawCommand: string): ShellCommandAst {
  if (typeof rawCommand !== "string") {
    throw new ShellSyntaxError("Shell command must be a string");
  }
  if (rawCommand.includes("\0")) {
    throw new ShellSyntaxError("Shell command contains forbidden null byte");
  }
  if (hasControlChar(rawCommand)) {
    throw new ShellSyntaxError("Shell command contains forbidden ASCII control character");
  }

  const trimmed = rawCommand.trim();
  if (trimmed.length === 0) {
    throw new ShellSyntaxError("Shell command must not be empty");
  }

  const tokens: ShellToken[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let tokenStarted = false;
  let tokenQuoted = false;
  let hasUnquotedParens = false;

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i] ?? "";
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      continue;
    }

    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      tokenStarted = true;
      tokenQuoted = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      tokenStarted = true;
      tokenQuoted = true;
      continue;
    }

    if (ch === "(" || ch === ")") {
      hasUnquotedParens = true;
    }

    if (ch === " " || ch === "\t") {
      if (tokenStarted) {
        tokens.push({ value: current, quoted: tokenQuoted });
        current = "";
        tokenStarted = false;
        tokenQuoted = false;
      }
      continue;
    }

    current += ch;
    tokenStarted = true;
  }

  if (inSingle || inDouble) {
    throw new ShellSyntaxError("Shell command contains an unclosed quote");
  }

  if (tokenStarted) {
    tokens.push({ value: current, quoted: tokenQuoted });
  }

  if (tokens.length === 0) {
    throw new ShellSyntaxError("Shell command produced zero tokens");
  }

  const executable = tokens[0]?.value ?? "";
  const baseWin = path.win32.basename(executable);
  const basePosix = path.posix.basename(baseWin);
  const executableName = basePosix.toLowerCase().replace(/\.(exe|cmd|bat|ps1|com)$/i, "");
  const args = tokens.slice(1).map((t) => t.value);
  const metacharacters = detectMetacharacters(trimmed, hasUnquotedParens);

  return {
    rawCommand: trimmed,
    tokens,
    executable,
    executableName,
    args,
    metacharacters,
  };
}

function matchesFlagPrefix(arg: string, flag: string): boolean {
  if (arg === flag) return true;
  if (flag.startsWith("--")) {
    return arg.startsWith(`${flag}=`);
  }
  // Short single-dash flag like `-c` can attach value `-cfoo` or `-Cdir`
  if (flag.length === 2 && flag.startsWith("-") && arg.startsWith(flag)) {
    return true;
  }
  return false;
}

function findMatchingDangerousFlag(
  args: readonly string[],
  flags: readonly string[],
  caseSensitiveShortFlags = true,
): string | null {
  for (const arg of args) {
    for (const flag of flags) {
      if (caseSensitiveShortFlags && flag.length === 2 && flag.startsWith("-")) {
        if (matchesFlagPrefix(arg, flag)) return flag;
      } else if (matchesFlagPrefix(arg.toLowerCase(), flag.toLowerCase())) {
        return flag;
      }
    }
  }
  return null;
}

function extractPathCandidates(executable: string, args: readonly string[]): string[] {
  const candidates: string[] = [];
  if (
    executable.includes("/") ||
    executable.includes("\\") ||
    /^[A-Za-z]:/.test(executable) ||
    executable.startsWith("~")
  ) {
    candidates.push(executable);
  }

  const valueFlags = new Set([
    "--manifest-path",
    "--project",
    "-p",
    "--tsconfig",
    "--cwd",
    "--file",
    "-f",
    "--output",
    "-o",
    "--output-file",
    "--config",
    "--config-path",
    "--ignore-file",
  ]);
  const looksLikePathValue = (val: string): boolean => {
    const lower = val.toLowerCase();
    return (
      val.includes("/") ||
      val.includes("\\") ||
      val.startsWith("~") ||
      val.includes("..") ||
      /^[A-Za-z]:/.test(val) ||
      lower === ".env" ||
      lower.startsWith(".env.") ||
      lower.endsWith(".pem") ||
      lower.endsWith(".key") ||
      lower.endsWith(".pfx")
    );
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (arg.length === 0) continue;

    for (const vf of valueFlags) {
      if (arg === vf && i + 1 < args.length) {
        const nextVal = args[i + 1];
        if (nextVal) candidates.push(nextVal);
      } else if (arg.startsWith(`${vf}=`)) {
        candidates.push(arg.slice(vf.length + 1));
      }
    }

    if (arg.startsWith("-")) {
      const eqIdx = arg.indexOf("=");
      if (eqIdx !== -1) {
        const rhs = arg.slice(eqIdx + 1);
        if (rhs.length > 0 && looksLikePathValue(rhs)) {
          candidates.push(rhs);
        }
      }
      continue;
    }

    if (looksLikePathValue(arg)) {
      candidates.push(arg);
    }
  }

  return candidates;
}

function classifyGitCommand(
  args: readonly string[],
  preset: TrustPreset,
): { tier: RiskTier; isMutation: boolean; reason: string; trigger?: string } {
  const dangerous = findMatchingDangerousFlag(args, GIT_DANGEROUS_FLAGS, true);
  if (dangerous !== null) {
    return {
      tier: 3,
      isMutation: true,
      trigger: `DANGEROUS_FLAG(${dangerous})`,
      reason: `git dangerous flag '${dangerous}' escalates to Tier 3`,
    };
  }

  const subIdx = args[0] === "--no-pager" ? 1 : 0;
  const subcommand = (args[subIdx] ?? "").toLowerCase();
  const subArgs = args.slice(subIdx + 1);

  if (GIT_TIER1_SUBCOMMANDS.has(subcommand)) {
    if (subcommand === "branch") {
      for (const flag of subArgs) {
        if (GIT_BRANCH_MUTATING_FLAGS.has(flag) || flag.startsWith("--delete")) {
          return {
            tier: 3,
            isMutation: true,
            trigger: `GIT_BRANCH_MUTATION(${flag})`,
            reason: `Mutating git branch flag '${flag}' escalates to Tier 3`,
          };
        }
      }
    }
    return {
      tier: 1,
      isMutation: false,
      reason: `Allowlisted read-only git '${subcommand}'`,
    };
  }

  if (GIT_TIER2_SUBCOMMANDS.has(subcommand)) {
    return {
      tier: 2,
      isMutation: true,
      reason: `Allowlisted workspace git '${subcommand}'`,
    };
  }

  if (preset === "dev_fast") {
    const hasForce = subArgs.some((a) => a === "-f" || a === "--force");
    if (!hasForce) {
      if (subcommand === "checkout" && subArgs.includes("-b")) {
        return {
          tier: 2,
          isMutation: true,
          reason: "dev_fast allowlisted 'git checkout -b'",
        };
      }
      if (subcommand === "switch" && subArgs.includes("-c")) {
        return {
          tier: 2,
          isMutation: true,
          reason: "dev_fast allowlisted 'git switch -c'",
        };
      }
    }
  }

  return {
    tier: 3,
    isMutation: true,
    trigger: `GIT_SUBCOMMAND_TIER3(${subcommand || "none"})`,
    reason: `git subcommand '${subcommand || "<none>"}' requires Tier 3 approval`,
  };
}

function classifyPackageManagerCommand(
  tool: "pnpm" | "npm",
  args: readonly string[],
  preset: TrustPreset,
): { tier: RiskTier; isMutation: boolean; reason: string; trigger?: string } {
  const dangerousFlag = findMatchingDangerousFlag(args, PKG_DANGEROUS_FLAGS, false);
  if (dangerousFlag !== null) {
    return {
      tier: 3,
      isMutation: true,
      trigger: `DANGEROUS_FLAG(${dangerousFlag})`,
      reason: `${tool} flag '${dangerousFlag}' escalates to Tier 3`,
    };
  }

  for (let i = 0; i < args.length - 1; i++) {
    if (args[i]?.toLowerCase() === "--location" && args[i + 1]?.toLowerCase() === "global") {
      return {
        tier: 3,
        isMutation: true,
        trigger: "DANGEROUS_FLAG(--location global)",
        reason: `${tool} flag '--location global' escalates to Tier 3`,
      };
    }
  }

  for (const arg of args) {
    const lower = arg.toLowerCase();
    if (PKG_DANGEROUS_SUBCOMMANDS.has(lower)) {
      return {
        tier: 3,
        isMutation: true,
        trigger: `DANGEROUS_SUBCOMMAND(${lower})`,
        reason: `${tool} subcommand '${lower}' escalates to Tier 3`,
      };
    }
  }

  // Strip optional leading `--filter <pkg>` or `--filter=<pkg>` for pnpm
  let idx = 0;
  if (tool === "pnpm") {
    if (args[0] === "--filter" && args.length >= 2) {
      idx = 2;
    } else if (args[0]?.startsWith("--filter=")) {
      idx = 1;
    }
  }

  const sub = (args[idx] ?? "").toLowerCase();
  if (tool === "pnpm") {
    if (PNPM_ALLOWED_TIER2_SUBCOMMANDS.has(sub)) {
      return {
        tier: 2,
        isMutation: true,
        reason: `Allowlisted pnpm workspace command '${sub}'`,
      };
    }
    if (sub === "run") {
      const scriptName = (args[idx + 1] ?? "").toLowerCase();
      if (PNPM_ALLOWED_TIER2_SUBCOMMANDS.has(scriptName)) {
        return {
          tier: 2,
          isMutation: true,
          reason: `Allowlisted pnpm run '${scriptName}'`,
        };
      }
    }
    if (preset === "dev_fast" && PNPM_DEV_FAST_SUBCOMMANDS.has(sub)) {
      return {
        tier: 2,
        isMutation: true,
        reason: `dev_fast allowlisted non-global 'pnpm ${sub}'`,
      };
    }
  } else {
    if (sub === "test" || sub === "t") {
      return {
        tier: 2,
        isMutation: true,
        reason: "Allowlisted npm test",
      };
    }
    if (sub === "run") {
      const scriptName = (args[idx + 1] ?? "").toLowerCase();
      if (PNPM_ALLOWED_TIER2_SUBCOMMANDS.has(scriptName)) {
        return {
          tier: 2,
          isMutation: true,
          reason: `Allowlisted npm run '${scriptName}'`,
        };
      }
    }
    if (preset === "dev_fast" && NPM_DEV_FAST_SUBCOMMANDS.has(sub)) {
      return {
        tier: 2,
        isMutation: true,
        reason: `dev_fast allowlisted non-global 'npm ${sub}'`,
      };
    }
  }

  return {
    tier: 3,
    isMutation: true,
    trigger: `PKG_SUBCOMMAND_TIER3(${sub || "none"})`,
    reason: `${tool} command '${sub || "<none>"}' is not on Tier 2 allowlist`,
  };
}

/**
 * Deterministic shell command classifier (`docs/AUTHENTICATION_AND_SECURITY.md` §3.2):
 * 1. Parses raw string into AST tokens (failing closed on null bytes, control chars, unclosed quotes).
 * 2. Escalates to Tier 3 on any metacharacter/chaining/redirection/subshell/env/caret obfuscation.
 * 3. Escalates to Tier 3 on any shell/script interpreter wrapper (`powershell`, `cmd`, `bash`, `iex`, `-enc`, `/c`, `-c`, `-e`, etc.).
 * 4. Enforces `strict` preset escalation and explicit Tier-1/Tier-2 allowlists + dangerous flag denylists.
 * 5. Guarantees `direct_argv` (`pty: false`, zero intermediate shell) for all Tier-1/Tier-2 commands.
 */
export function classifyShellCommand(
  rawCommand: string,
  preset: TrustPreset = "balanced",
): ShellClassificationResult {
  const ast = parseShellCommandAst(rawCommand);
  const pathCandidates = extractPathCandidates(ast.executable, ast.args);

  const escalateTier3 = (triggers: string[], reason: string): ShellClassificationResult => ({
    ast,
    riskTier: 3,
    executionMode: "shell_tier3",
    pty: false,
    directArgv: null,
    isMutation: true,
    triggers,
    reason,
    pathCandidates,
  });

  // 1. Metacharacters, chaining, redirection, subshells, Windows env/caret obfuscation
  if (ast.metacharacters.length > 0) {
    return escalateTier3(
      [...ast.metacharacters],
      `Shell metacharacter/obfuscation detected: ${ast.metacharacters.join(", ")}`,
    );
  }

  // 2. Interpreter wrapper executables or wrapper eval flags
  if (INTERPRETER_WRAPPERS.has(ast.executableName)) {
    return escalateTier3(
      [`INTERPRETER_WRAPPER(${ast.executableName})`],
      `Shell/script interpreter wrapper '${ast.executableName}' requires Tier 3 approval`,
    );
  }

  // 2a. Reject path-qualified, relative, or script-shim executables at Tier 1/2 (anti-spoofing)
  if (
    ast.executable.includes("/") ||
    ast.executable.includes("\\") ||
    ast.executable.includes(":") ||
    ast.executable.startsWith(".")
  ) {
    return escalateTier3(
      ["PATH_QUALIFIED_EXECUTABLE"],
      `Path-qualified or relative executable '${ast.executable}' requires Tier 3 approval (anti-spoofing)`,
    );
  }
  if (/\.(cmd|bat|ps1|vbs|wsf|js)$/i.test(ast.executable)) {
    return escalateTier3(
      ["BATCH_OR_SCRIPT_SHIM"],
      `Batch or script shim '${ast.executable}' requires Tier 3 approval (zero intermediate shell at Tier 1/2)`,
    );
  }

  for (const arg of ast.args) {
    const lower = arg.toLowerCase();
    if (
      WRAPPER_FLAG_TRIGGERS.has(lower) ||
      lower.startsWith("-enc") ||
      lower.startsWith("-encodedcommand")
    ) {
      return escalateTier3(
        [`WRAPPER_FLAG(${arg})`],
        `Shell wrapper token/flag '${arg}' requires Tier 3 approval`,
      );
    }
  }

  // 3. Strict preset escalates every shell invocation to Tier 3
  if (preset === "strict") {
    return escalateTier3(
      ["STRICT_PRESET"],
      "Workspace trust preset 'strict' requires Tier 3 approval for all shell commands",
    );
  }

  // 4. Explicit Tier-1 & Tier-2 allowlist + dangerous-flag denylist
  let decision: { tier: RiskTier; isMutation: boolean; reason: string; trigger?: string };

  switch (ast.executableName) {
    case "git":
      decision = classifyGitCommand(ast.args, preset);
      break;
    case "rg": {
      const badFlag = findMatchingDangerousFlag(ast.args, RG_DANGEROUS_FLAGS, false);
      if (badFlag !== null) {
        decision = {
          tier: 3,
          isMutation: true,
          trigger: `DANGEROUS_FLAG(${badFlag})`,
          reason: `rg dangerous flag '${badFlag}' escalates to Tier 3`,
        };
      } else {
        decision = {
          tier: 1,
          isMutation: false,
          reason: "Allowlisted read-only ripgrep search",
        };
      }
      break;
    }
    case "tsc": {
      const hasNoEmit = ast.args.includes("--noEmit");
      const hasWatch = ast.args.includes("--watch") || ast.args.includes("-w");
      if (hasNoEmit && !hasWatch) {
        decision = {
          tier: 1,
          isMutation: false,
          reason: "Allowlisted read-only TypeScript check (tsc --noEmit)",
        };
      } else {
        decision = {
          tier: 3,
          isMutation: true,
          trigger: "TSC_EMIT_OR_WATCH",
          reason: "tsc without --noEmit (or with --watch) escalates to Tier 3",
        };
      }
      break;
    }
    case "vitest": {
      const hasUi = ast.args.some((a) => a === "--ui" || a.startsWith("--ui="));
      if (hasUi) {
        decision = {
          tier: 3,
          isMutation: true,
          trigger: "VITEST_UI",
          reason: "vitest --ui escalates to Tier 3",
        };
      } else {
        decision = {
          tier: 2,
          isMutation: true,
          reason: "Allowlisted local vitest test run",
        };
      }
      break;
    }
    case "eslint":
    case "biome":
    case "prettier":
      decision = {
        tier: 2,
        isMutation: true,
        reason: `Allowlisted local workspace linter/formatter (${ast.executableName})`,
      };
      break;
    case "pnpm":
    case "npm":
      decision = classifyPackageManagerCommand(ast.executableName, ast.args, preset);
      break;
    case "cargo": {
      const sub = (ast.args[0] ?? "").toLowerCase();
      if (CARGO_TIER2_SUBCOMMANDS.has(sub)) {
        decision = {
          tier: 2,
          isMutation: true,
          reason: `Allowlisted cargo '${sub}'`,
        };
      } else if (preset === "dev_fast" && sub === "build") {
        decision = {
          tier: 2,
          isMutation: true,
          reason: "dev_fast allowlisted 'cargo build'",
        };
      } else {
        decision = {
          tier: 3,
          isMutation: true,
          trigger: `CARGO_SUBCOMMAND_TIER3(${sub || "none"})`,
          reason: `cargo subcommand '${sub || "<none>"}' escalates to Tier 3`,
        };
      }
      break;
    }
    default:
      decision = {
        tier: 3,
        isMutation: true,
        trigger: `UNALLOWLISTED_EXECUTABLE(${ast.executableName})`,
        reason: `Executable '${ast.executableName}' is not on the explicit Tier-1/Tier-2 allowlist`,
      };
  }

  if (decision.tier === 3) {
    return escalateTier3(decision.trigger ? [decision.trigger] : ["TIER3_POLICY"], decision.reason);
  }

  return {
    ast,
    riskTier: decision.tier,
    executionMode: "direct_argv",
    pty: false,
    directArgv: {
      command: ast.executable,
      args: ast.args,
    },
    isMutation: decision.isMutation,
    triggers: [],
    reason: decision.reason,
    pathCandidates,
  };
}
