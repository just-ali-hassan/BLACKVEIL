import { describe, expect, it } from "vitest";
import { classifyShellCommand, parseShellCommandAst, ShellSyntaxError } from "../src/index.js";

describe("Deterministic Shell AST/Token Classifier", () => {
  it("rejects null bytes, control characters, empty strings, and unclosed quotes", () => {
    expect(() => parseShellCommandAst("")).toThrow(ShellSyntaxError);
    expect(() => parseShellCommandAst("   ")).toThrow(ShellSyntaxError);
    expect(() => parseShellCommandAst("git status\0whoami")).toThrow(ShellSyntaxError);
    expect(() => parseShellCommandAst("git status\nwhoami")).toThrow(ShellSyntaxError);
    expect(() => parseShellCommandAst("git status\rdir")).toThrow(ShellSyntaxError);
    expect(() => parseShellCommandAst('git commit -m "unclosed')).toThrow(ShellSyntaxError);
    expect(() => parseShellCommandAst("git commit -m 'unclosed")).toThrow(ShellSyntaxError);
  });

  it("escalates all shell metacharacters, redirection, subshells, and Windows env/caret obfuscation to Tier 3", () => {
    const metacharCommands = [
      "git status | cat",
      "git status && whoami",
      "git status || dir",
      "git status; dir",
      "git status & calc",
      "git log `whoami`",
      "git log $(whoami)",
      "git status > out.txt",
      "git status >> out.txt",
      "rg foo < input.txt",
      "pnpm test 2>&1",
      "echo %COMSPEC%",
      "echo !PATH!",
      "g^it status",
      "p^owershell -NoProfile",
      "git status (sub)",
    ];

    for (const cmd of metacharCommands) {
      const res = classifyShellCommand(cmd, "dev_fast");
      expect(res.riskTier, `expected Tier 3 for: ${cmd}`).toBe(3);
      expect(res.executionMode).toBe("shell_tier3");
      expect(res.directArgv).toBeNull();
      expect(res.pty).toBe(false);
      expect(res.triggers.length).toBeGreaterThan(0);
    }
  });

  it("escalates shell/script interpreter wrappers and eval flags to Tier 3", () => {
    const wrapperCommands = [
      "powershell -NoProfile Get-Process",
      "pwsh -File script.ps1",
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoLogo",
      "cmd /c dir",
      "cmd.exe /k echo hi",
      "bash -c ls",
      "sh -c id",
      "wsl ls -la",
      "iex whoami",
      "Invoke-Expression whoami",
      "powershell -EncodedCommand ZQBjAGgAbwAgADEA",
      "powershell -enc ZQBjAGgAbwAgADEA",
      "node -e process.exit(0)",
      "unknown -c test",
    ];

    for (const cmd of wrapperCommands) {
      const res = classifyShellCommand(cmd, "dev_fast");
      expect(res.riskTier, `expected Tier 3 for wrapper: ${cmd}`).toBe(3);
      expect(res.executionMode).toBe("shell_tier3");
      expect(res.directArgv).toBeNull();
    }
  });

  it("enforces direct_argv (pty=false) for Tier-1 and Tier-2 allowlisted commands in balanced/dev_fast", () => {
    const tier1Commands = [
      "git status",
      "git diff --stat",
      "git log --oneline -n 5",
      "git show HEAD",
      "git branch --list",
      'rg "PolicyPipeline" packages/core/src',
      "tsc --noEmit",
    ];

    for (const cmd of tier1Commands) {
      const res = classifyShellCommand(cmd, "balanced");
      expect(res.riskTier, `expected Tier 1 for: ${cmd}`).toBe(1);
      expect(res.executionMode).toBe("direct_argv");
      expect(res.pty).toBe(false);
      expect(res.directArgv).not.toBeNull();
      expect(res.isMutation).toBe(false);
    }

    const tier2Balanced = [
      "pnpm test",
      "pnpm --filter @blackveil/core lint",
      "pnpm --filter=@blackveil/core test",
      "npm test",
      "vitest run packages/core/tests/redaction.test.ts",
      "eslint packages/core/src",
      "biome check .",
      "cargo check --manifest-path drivers/Cargo.toml",
      "git add packages/core/src/index.ts",
      'git commit -m "feat(policy): add classifier"',
    ];

    for (const cmd of tier2Balanced) {
      const res = classifyShellCommand(cmd, "balanced");
      expect(res.riskTier, `expected Tier 2 for: ${cmd}`).toBe(2);
      expect(res.executionMode).toBe("direct_argv");
      expect(res.pty).toBe(false);
      expect(res.directArgv).not.toBeNull();
    }

    // dev_fast upgrades install/build/branch-create to Tier 2, while balanced keeps them Tier 3
    for (const devFastCmd of [
      "pnpm install",
      "npm ci",
      "cargo build",
      "git checkout -b feat/slice-2a",
    ]) {
      expect(classifyShellCommand(devFastCmd, "balanced").riskTier).toBe(3);
      expect(classifyShellCommand(devFastCmd, "dev_fast").riskTier).toBe(2);
    }
  });

  it("escalates all shell commands to Tier 3 under strict preset", () => {
    expect(classifyShellCommand("git status", "strict").riskTier).toBe(3);
    expect(classifyShellCommand("rg foo src/", "strict").riskTier).toBe(3);
    expect(classifyShellCommand("pnpm test", "strict").riskTier).toBe(3);
  });

  it("rejects dangerous hidden-execution flags on allowlisted tools and escalates to Tier 3", () => {
    const dangerousCommands = [
      "git -c core.sshCommand=calc.exe status",
      "git -cprotocol.ext.allow=always status",
      "git --config-env=core.pager=EVIL log",
      "git --upload-pack=evil status",
      "git --exec-path=/tmp/evil status",
      "git -C ../outside status",
      "git branch -D main",
      "git push origin main",
      "rg --pre=evil needle src/",
      "rg --pre evil needle src/",
      "rg --pre-glob=*.sh needle src/",
      "npm install -g malicious-pkg",
      "npm install --location global malicious-pkg",
      "pnpm add --global malicious-pkg",
      "pnpm add --location global malicious-pkg",
      "pnpm install --location=global evil",
      "pnpm dlx evil-cli",
      "pnpm exec whoami",
      "tsc --watch",
      "tsc",
      "python script.py",
      "curl https://example.com",
    ];

    for (const cmd of dangerousCommands) {
      const res = classifyShellCommand(cmd, "dev_fast");
      expect(res.riskTier, `expected Tier 3 for dangerous command: ${cmd}`).toBe(3);
      expect(res.executionMode).toBe("shell_tier3");
      expect(res.directArgv).toBeNull();
    }

    // Flag-value path arguments are extracted for Stage 3/4 blacklist & workspace checks
    const rgFlagFile = classifyShellCommand("rg --file=.env password", "balanced");
    expect(rgFlagFile.pathCandidates).toContain(".env");
    const gitOutputEnv = classifyShellCommand("git diff --output=.env", "balanced");
    expect(gitOutputEnv.pathCandidates).toContain(".env");
  });

  it("escalates path-qualified/relative spoofed executables and batch shims to Tier 3", () => {
    const spoofedOrShimCommands = [
      "./git.exe status",
      "./git status",
      ".\\rg.exe foo src",
      "scripts/vitest.cmd run",
      "C:\\tools\\git.exe status",
      "git.cmd status",
      "rg.bat foo",
      "pnpm.ps1 test",
    ];

    for (const cmd of spoofedOrShimCommands) {
      const res = classifyShellCommand(cmd, "dev_fast");
      expect(res.riskTier, `expected Tier 3 for spoof/shim: ${cmd}`).toBe(3);
      expect(res.executionMode).toBe("shell_tier3");
      expect(res.directArgv).toBeNull();
    }
  });
});
