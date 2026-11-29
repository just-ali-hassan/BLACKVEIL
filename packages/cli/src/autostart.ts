import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { resolveCurrentUserSid } from "@blackveil/daemon";

const execFileAsync = promisify(execFile);

export const AUTOSTART_TASK_PATH = "\\BlackveilOS\\BlackveilDaemon";

export interface AutostartTaskSpec {
  taskPath: string;
  userSid: string;
  nodeExecutable: string;
  daemonEntrypoint: string;
  blackveilHome?: string;
}

export interface AutostartStatusResult {
  registered: boolean;
  taskPath: string;
  nodeExecutable: string | null;
  daemonEntrypoint: string | null;
  state: string | null;
  lastRunTime: string | null;
  lastTaskResult: string | null;
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function quoteWinArg(arg: string): string {
  return `"${arg.replace(/"/g, '\\"')}"`;
}

/**
 * Generates Windows Task Scheduler XML matching `docs/SETUP.md` §6 invariants:
 * - LogonTrigger scoped to current user SID
 * - Principal: LeastPrivilege + InteractiveToken
 * - DisallowStartIfOnBatteries=false, StopIfGoingOnBatteries=false
 * - ExecutionTimeLimit=PT0S, MultipleInstancesPolicy=IgnoreNew
 * - Absolute `node.exe` and `blackveild` entrypoint paths
 */
export function buildAutostartTaskXml(spec: AutostartTaskSpec): string {
  const args = quoteWinArg(path.resolve(spec.daemonEntrypoint));
  const nodeExe = path.resolve(spec.nodeExecutable);
  const workDir = spec.blackveilHome
    ? path.resolve(spec.blackveilHome)
    : path.dirname(path.resolve(spec.daemonEntrypoint));

  return [
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    "  <RegistrationInfo>",
    "    <Description>BLACKVEIL local AI governance daemon (user-session)</Description>",
    "  </RegistrationInfo>",
    "  <Triggers>",
    "    <LogonTrigger>",
    "      <Enabled>true</Enabled>",
    `      <UserId>${escapeXml(spec.userSid)}</UserId>`,
    "    </LogonTrigger>",
    "  </Triggers>",
    "  <Principals>",
    '    <Principal id="Author">',
    `      <UserId>${escapeXml(spec.userSid)}</UserId>`,
    "      <LogonType>InteractiveToken</LogonType>",
    "      <RunLevel>LeastPrivilege</RunLevel>",
    "    </Principal>",
    "  </Principals>",
    "  <Settings>",
    "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
    "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
    "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
    "    <AllowHardTerminate>true</AllowHardTerminate>",
    "    <StartWhenAvailable>true</StartWhenAvailable>",
    "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>",
    "    <AllowStartOnDemand>true</AllowStartOnDemand>",
    "    <Enabled>true</Enabled>",
    "    <Hidden>true</Hidden>",
    "    <RunOnlyIfIdle>false</RunOnlyIfIdle>",
    "    <WakeToRun>false</WakeToRun>",
    "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
    "    <Priority>7</Priority>",
    "  </Settings>",
    '  <Actions Context="Author">',
    "    <Exec>",
    `      <Command>${escapeXml(nodeExe)}</Command>`,
    `      <Arguments>${escapeXml(args)}</Arguments>`,
    `      <WorkingDirectory>${escapeXml(workDir)}</WorkingDirectory>`,
    "    </Exec>",
    "  </Actions>",
    "</Task>",
    "",
  ].join("\r\n");
}

function assertWindowsPlatform(): void {
  if (process.platform !== "win32") {
    throw new Error("Windows Task Scheduler autostart is only supported on Windows");
  }
}

export async function enableAutostart(
  daemonEntrypoint: string,
  options: {
    taskPath?: string;
    nodeExecutable?: string;
    blackveilHome?: string;
    execFileFn?: typeof execFileAsync;
  } = {},
): Promise<AutostartTaskSpec> {
  assertWindowsPlatform();
  const runExec = options.execFileFn ?? execFileAsync;
  const taskPath = options.taskPath ?? AUTOSTART_TASK_PATH;
  const userSid = await resolveCurrentUserSid();
  const nodeExecutable = path.resolve(options.nodeExecutable ?? process.execPath);
  const resolvedEntrypoint = path.resolve(daemonEntrypoint);

  const spec: AutostartTaskSpec = {
    taskPath,
    userSid,
    nodeExecutable,
    daemonEntrypoint: resolvedEntrypoint,
    ...(options.blackveilHome !== undefined ? { blackveilHome: options.blackveilHome } : {}),
  };

  const xml = buildAutostartTaskXml(spec);
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "bv-task-"));
  const xmlPath = path.join(tmpDir, "blackveil-autostart.xml");
  try {
    const utf16WithBom = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(xml, "utf16le")]);
    await fs.writeFile(xmlPath, utf16WithBom);
    await runExec("schtasks.exe", ["/Create", "/TN", taskPath, "/XML", xmlPath, "/F"], {
      windowsHide: true,
      encoding: "utf8",
    });
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }

  return spec;
}

export async function disableAutostart(
  options: { taskPath?: string; execFileFn?: typeof execFileAsync } = {},
): Promise<boolean> {
  assertWindowsPlatform();
  const runExec = options.execFileFn ?? execFileAsync;
  const taskPath = options.taskPath ?? AUTOSTART_TASK_PATH;

  try {
    await runExec("schtasks.exe", ["/Delete", "/TN", taskPath, "/F"], {
      windowsHide: true,
      encoding: "utf8",
    });
    return true;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.toLowerCase().includes("cannot find") || msg.toLowerCase().includes("does not exist")) {
      return false;
    }
    throw err;
  }
}

export async function queryAutostartStatus(
  options: { taskPath?: string; execFileFn?: typeof execFileAsync } = {},
): Promise<AutostartStatusResult> {
  assertWindowsPlatform();
  const runExec = options.execFileFn ?? execFileAsync;
  const taskPath = options.taskPath ?? AUTOSTART_TASK_PATH;

  const lastSlash = taskPath.lastIndexOf("\\");
  const folder = lastSlash > 0 ? `${taskPath.slice(0, lastSlash)}\\` : "\\";
  const name = lastSlash >= 0 ? taskPath.slice(lastSlash + 1) : taskPath;

  const psScript = [
    "$ErrorActionPreference = 'Stop'",
    `try {`,
    `  $task = Get-ScheduledTask -TaskPath '${folder.replace(/'/g, "''")}' -TaskName '${name.replace(/'/g, "''")}'`,
    `  $info = Get-ScheduledTaskInfo -TaskPath '${folder.replace(/'/g, "''")}' -TaskName '${name.replace(/'/g, "''")}'`,
    `  $action = $task.Actions | Select-Object -First 1`,
    `  @{`,
    `    registered = $true`,
    `    state = $task.State.ToString()`,
    `    execute = [string]$action.Execute`,
    `    arguments = [string]$action.Arguments`,
    `    lastRunTime = if ($info.LastRunTime) { $info.LastRunTime.ToString('o') } else { $null }`,
    `    lastTaskResult = [string]$info.LastTaskResult`,
    `  } | ConvertTo-Json -Compress`,
    `} catch {`,
    `  @{ registered = $false } | ConvertTo-Json -Compress`,
    `}`,
  ].join("\n");

  const { stdout } = await runExec(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", psScript],
    {
      windowsHide: true,
      encoding: "utf8",
    },
  );

  const parsed = JSON.parse(stdout.trim() || '{"registered":false}') as {
    registered?: boolean;
    state?: string;
    execute?: string;
    arguments?: string;
    lastRunTime?: string | null;
    lastTaskResult?: string | null;
  };

  if (!parsed.registered) {
    return {
      registered: false,
      taskPath,
      nodeExecutable: null,
      daemonEntrypoint: null,
      state: null,
      lastRunTime: null,
      lastTaskResult: null,
    };
  }

  const rawArgs = (parsed.arguments ?? "").trim();
  const unquotedArgs =
    rawArgs.startsWith('"') && rawArgs.endsWith('"') ? rawArgs.slice(1, -1) : rawArgs;

  return {
    registered: true,
    taskPath,
    nodeExecutable: parsed.execute ?? null,
    daemonEntrypoint: unquotedArgs || null,
    state: parsed.state ?? null,
    lastRunTime: parsed.lastRunTime ?? null,
    lastTaskResult: parsed.lastTaskResult ?? null,
  };
}
