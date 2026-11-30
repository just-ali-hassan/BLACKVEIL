import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { atomicWriteFile, canonicalizeTargetPath, PolicyGuardError } from "@blackveil/core";
import { z } from "@blackveil/shared";
import { buildMcpInputJsonSchema, type McpToolDefinition } from "./types.js";

function assertSafePreOpPath(
  expected: { canonicalPath: string; posixLower: string } | undefined,
  workspaceRoot?: string,
): string {
  if (!expected) {
    throw new PolicyGuardError("VALIDATION_ERROR", "Missing canonical path", { stage: 8 });
  }
  const fresh = canonicalizeTargetPath(
    expected.canonicalPath,
    workspaceRoot !== undefined ? { workspaceRoot } : {},
  );
  if (fresh.hadSymlinkOrJunction || fresh.posixLower !== expected.posixLower) {
    throw new PolicyGuardError(
      "BLACKLIST_DENIED",
      `Stage 8 pre-operation symlink/junction or canonical drift detected for '${expected.canonicalPath}'`,
      {
        stage: 8,
        details: { expected: expected.canonicalPath, actual: fresh.canonicalPath },
      },
    );
  }
  return expected.canonicalPath;
}

const MAX_READ_BYTES = 256 * 1024;
const DEV_FAST_DELETABLE_BUILD_DIRS = new Set(["dist", "build", ".next", "target", "node_modules"]);

const ReadFileInputSchema = z
  .object({
    path: z.string().min(1).describe("File path (relative to workspace root or absolute)"),
    offset_line: z.number().int().min(1).default(1).describe("1-based starting line number"),
    limit_lines: z.number().int().min(1).max(2000).default(500).describe("Max lines to return"),
    max_bytes: z
      .number()
      .int()
      .min(1)
      .max(MAX_READ_BYTES)
      .default(MAX_READ_BYTES)
      .describe("Max UTF-8 bytes to read (clamped to 256 KB)"),
  })
  .strict();

type ReadFileInput = z.infer<typeof ReadFileInputSchema>;

const WriteFileInputSchema = z
  .object({
    path: z.string().min(1).describe("Target file path"),
    content: z.string().describe("UTF-8 content to write atomically"),
    create_parents: z.boolean().default(true).describe("Create parent directories if missing"),
  })
  .strict();

type WriteFileInput = z.infer<typeof WriteFileInputSchema>;

const ListDirectoryInputSchema = z
  .object({
    path: z.string().min(1).default(".").describe("Directory path to list"),
    include_hidden: z
      .boolean()
      .default(false)
      .describe("Include .git, node_modules, and hidden entries"),
    limit: z.number().int().min(1).max(500).default(200).describe("Max entries returned (1..500)"),
  })
  .strict();

type ListDirectoryInput = z.infer<typeof ListDirectoryInputSchema>;

const CreateDirectoryInputSchema = z
  .object({
    path: z.string().min(1).describe("Directory path to create"),
    recursive: z.boolean().default(true).describe("Create parent directories recursively"),
  })
  .strict();

type CreateDirectoryInput = z.infer<typeof CreateDirectoryInputSchema>;

const DeleteFileInputSchema = z
  .object({
    path: z.string().min(1).describe("File path to delete"),
  })
  .strict();

type DeleteFileInput = z.infer<typeof DeleteFileInputSchema>;

function isInsideDevFastBuildDir(canonicalPosixLower: string, workspaceRoot?: string): boolean {
  if (!workspaceRoot) return false;
  const rootPosix = workspaceRoot.replace(/\\/g, "/").toLowerCase().replace(/\/+$/, "");
  if (!canonicalPosixLower.startsWith(`${rootPosix}/`)) return false;
  const rel = canonicalPosixLower.slice(rootPosix.length + 1);
  const segments = rel.split("/").filter((s) => s.length > 0);
  return segments.some((seg) => DEV_FAST_DELETABLE_BUILD_DIRS.has(seg));
}

export function createFsTools(): McpToolDefinition[] {
  const readFile: McpToolDefinition<ReadFileInput, Record<string, unknown>> = {
    name: "read_file",
    aliases: ["blackveil_fs_read"],
    description:
      "Read a UTF-8 text file with clamped byte size, line pagination, symlink/blacklist checks, and secret redaction.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["coding", "full"],
    inputZodSchema: ReadFileInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, ReadFileInputSchema),
    policyDescriptor: {
      toolName: "read_file",
      category: "fs",
      operation: "read",
      isMutation: false,
      reversibility: "reversible_snapshot",
      defaultLockMode: "read",
      inputSchema: ReadFileInputSchema,
      extractTargets: (input) => ({
        paths: [{ raw: input.path, lockMode: "read", acquireLock: true }],
      }),
      classifyRisk: ({ isOutsideWorkspace }) => ({
        baseTier: isOutsideWorkspace ? 3 : 1,
        ...(isOutsideWorkspace ? { riskTrigger: "OUTSIDE_ROOT_FS" } : {}),
        reason: isOutsideWorkspace
          ? "Reading file outside workspace root requires Tier 3 approval"
          : "Read-only workspace file read",
      }),
      taintOutputOnSuccess: ({ output, isOutsideWorkspace }) => {
        if (!isOutsideWorkspace) return null;
        const text = typeof output.content === "string" ? output.content : "";
        return {
          untrustedSource: "fs:outside_root",
          contentToWrap: text,
        };
      },
    },
    execute: async (execCtx) => {
      const targetPath = assertSafePreOpPath(execCtx.canonicalPaths[0], execCtx.workspaceRoot);

      let stat: fsSync.Stats;
      try {
        const lstat = await fs.lstat(targetPath);
        if (lstat.isSymbolicLink()) {
          throw new PolicyGuardError(
            "BLACKLIST_DENIED",
            `Stage 8 symlink target blocked in read_file: ${targetPath}`,
            { stage: 8 },
          );
        }
        stat = lstat;
      } catch (err) {
        if (err instanceof PolicyGuardError) throw err;
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          throw new PolicyGuardError("NOT_FOUND", `File not found: ${targetPath}`, { stage: 8 });
        }
        throw err;
      }

      if (!stat.isFile()) {
        throw new PolicyGuardError(
          "VALIDATION_ERROR",
          `Path is not a regular file: ${targetPath}`,
          {
            stage: 8,
          },
        );
      }

      const maxBytes = Math.min(MAX_READ_BYTES, execCtx.input.max_bytes);
      const handle = await fs.open(targetPath, "r");
      let bytesRead = 0;
      let buf: Buffer;
      try {
        const readCap = Math.min(stat.size, maxBytes + 1);
        buf = Buffer.allocUnsafe(readCap);
        const res = await handle.read(buf, 0, readCap, 0);
        bytesRead = res.bytesRead;
      } finally {
        await handle.close();
      }

      const truncatedByBytes = bytesRead > maxBytes;
      const slice = buf.subarray(0, Math.min(bytesRead, maxBytes));
      if (slice.includes(0)) {
        throw new PolicyGuardError(
          "VALIDATION_ERROR",
          `Binary file rejected by read_file: ${targetPath}`,
          { stage: 8 },
        );
      }

      const fullText = slice.toString("utf8");
      const allLines = fullText.split(/\r?\n/);
      const startIdx = Math.max(0, execCtx.input.offset_line - 1);
      const endIdx = Math.min(allLines.length, startIdx + execCtx.input.limit_lines);
      const selectedLines = allLines.slice(startIdx, endIdx);
      const truncatedByLines = endIdx < allLines.length;

      return {
        path: targetPath,
        content: selectedLines.join("\n"),
        offset_line: execCtx.input.offset_line,
        lines_returned: selectedLines.length,
        total_lines_read: allLines.length,
        bytes_read: slice.byteLength,
        truncated: truncatedByBytes || truncatedByLines,
      };
    },
  };

  const writeFile: McpToolDefinition<WriteFileInput, Record<string, unknown>> = {
    name: "write_file",
    aliases: ["blackveil_fs_write"],
    description:
      "Atomically write a file under an exclusive FileLockManager lease and pre-mutation shadow snapshot.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["coding", "full"],
    inputZodSchema: WriteFileInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, WriteFileInputSchema),
    policyDescriptor: {
      toolName: "write_file",
      category: "fs",
      operation: "write",
      isMutation: true,
      reversibility: "reversible_snapshot",
      defaultLockMode: "write",
      inputSchema: WriteFileInputSchema,
      extractTargets: (input) => ({
        paths: [{ raw: input.path, lockMode: "write", acquireLock: true }],
      }),
      classifyRisk: ({ trustPreset, isOutsideWorkspace }) => {
        if (isOutsideWorkspace) {
          return {
            baseTier: 3,
            riskTrigger: "OUTSIDE_ROOT_FS",
            reason: "Writing outside workspace root requires Tier 3 approval",
          };
        }
        if (trustPreset === "strict") {
          return {
            baseTier: 3,
            riskTrigger: "STRICT_FS_WRITE",
            reason: "strict preset requires Tier 3 approval for file writes",
          };
        }
        return {
          baseTier: 2,
          reason: "Workspace file mutation (exclusive lock + pre-mutation snapshot)",
        };
      },
    },
    execute: async (execCtx) => {
      const targetPath = assertSafePreOpPath(execCtx.canonicalPaths[0], execCtx.workspaceRoot);

      if (fsSync.existsSync(targetPath)) {
        const lstat = await fs.lstat(targetPath);
        if (lstat.isSymbolicLink()) {
          throw new PolicyGuardError(
            "BLACKLIST_DENIED",
            `Stage 8 symlink target blocked in write_file: ${targetPath}`,
            { stage: 8 },
          );
        }
        if (lstat.isDirectory()) {
          throw new PolicyGuardError(
            "VALIDATION_ERROR",
            `Cannot overwrite directory with write_file: ${targetPath}`,
            { stage: 8 },
          );
        }
      } else if (!execCtx.input.create_parents) {
        const parent = path.dirname(targetPath);
        if (!fsSync.existsSync(parent)) {
          throw new PolicyGuardError("NOT_FOUND", `Parent directory does not exist: ${parent}`, {
            stage: 8,
          });
        }
      }

      assertSafePreOpPath(execCtx.canonicalPaths[0], execCtx.workspaceRoot);
      await atomicWriteFile(targetPath, execCtx.input.content);
      return {
        path: targetPath,
        bytes_written: Buffer.byteLength(execCtx.input.content, "utf8"),
        snapshot_id: execCtx.snapshotId,
      };
    },
  };

  const listDirectory: McpToolDefinition<ListDirectoryInput, Record<string, unknown>> = {
    name: "list_directory",
    aliases: ["blackveil_fs_list"],
    description:
      "List files and subdirectories in a path (capped at 500 entries; excludes .git and node_modules by default).",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["coding", "full"],
    inputZodSchema: ListDirectoryInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, ListDirectoryInputSchema),
    policyDescriptor: {
      toolName: "list_directory",
      category: "fs",
      operation: "list",
      isMutation: false,
      reversibility: "reversible_snapshot",
      defaultLockMode: "read",
      inputSchema: ListDirectoryInputSchema,
      extractTargets: (input) => ({
        paths: [{ raw: input.path, lockMode: "read", acquireLock: false }],
      }),
      classifyRisk: ({ isOutsideWorkspace }) => ({
        baseTier: isOutsideWorkspace ? 3 : 1,
        ...(isOutsideWorkspace ? { riskTrigger: "OUTSIDE_ROOT_FS" } : {}),
        reason: isOutsideWorkspace
          ? "Listing directory outside workspace root requires Tier 3 approval"
          : "Read-only workspace directory listing",
      }),
      taintOutputOnSuccess: ({ output, isOutsideWorkspace }) => {
        if (!isOutsideWorkspace) return null;
        return {
          untrustedSource: "fs:outside_root",
          contentToWrap: JSON.stringify(output),
        };
      },
    },
    execute: async (execCtx) => {
      const targetPath = assertSafePreOpPath(execCtx.canonicalPaths[0], execCtx.workspaceRoot);

      let stat: fsSync.Stats;
      try {
        const lstat = await fs.lstat(targetPath);
        if (lstat.isSymbolicLink()) {
          throw new PolicyGuardError(
            "BLACKLIST_DENIED",
            `Stage 8 symlink target blocked in list_directory: ${targetPath}`,
            { stage: 8 },
          );
        }
        stat = lstat;
      } catch (err) {
        if (err instanceof PolicyGuardError) throw err;
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          throw new PolicyGuardError("NOT_FOUND", `Directory not found: ${targetPath}`, {
            stage: 8,
          });
        }
        throw err;
      }

      if (!stat.isDirectory()) {
        throw new PolicyGuardError("VALIDATION_ERROR", `Path is not a directory: ${targetPath}`, {
          stage: 8,
        });
      }

      const dirents = await fs.readdir(targetPath, { withFileTypes: true });
      const entries: Array<{ name: string; type: "file" | "directory" | "other" }> = [];
      let truncated = false;

      const sorted = [...dirents].sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of sorted) {
        if (
          !execCtx.input.include_hidden &&
          (entry.name === ".git" || entry.name === "node_modules" || entry.name.startsWith("."))
        ) {
          continue;
        }
        if (entries.length >= execCtx.input.limit) {
          truncated = true;
          break;
        }
        entries.push({
          name: entry.name,
          type: entry.isDirectory() ? "directory" : entry.isFile() ? "file" : "other",
        });
      }

      return {
        path: targetPath,
        entries,
        count: entries.length,
        truncated,
      };
    },
  };

  const createDirectory: McpToolDefinition<CreateDirectoryInput, Record<string, unknown>> = {
    name: "create_directory",
    description: "Create a directory inside the governed workspace.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["coding", "full"],
    inputZodSchema: CreateDirectoryInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, CreateDirectoryInputSchema),
    policyDescriptor: {
      toolName: "create_directory",
      category: "fs",
      operation: "write",
      isMutation: true,
      reversibility: "reversible_snapshot",
      defaultLockMode: "write",
      inputSchema: CreateDirectoryInputSchema,
      extractTargets: (input) => ({
        paths: [{ raw: input.path, lockMode: "write", acquireLock: true }],
      }),
      classifyRisk: ({ trustPreset, isOutsideWorkspace }) => {
        if (isOutsideWorkspace) {
          return {
            baseTier: 3,
            riskTrigger: "OUTSIDE_ROOT_FS",
            reason: "Creating directory outside workspace root requires Tier 3 approval",
          };
        }
        if (trustPreset === "strict") {
          return {
            baseTier: 3,
            riskTrigger: "STRICT_FS_WRITE",
            reason: "strict preset requires Tier 3 approval for directory creation",
          };
        }
        return {
          baseTier: 2,
          reason: "Workspace directory creation",
        };
      },
    },
    execute: async (execCtx) => {
      const targetPath = assertSafePreOpPath(execCtx.canonicalPaths[0], execCtx.workspaceRoot);
      await fs.mkdir(targetPath, { recursive: execCtx.input.recursive });
      return {
        path: targetPath,
        created: true,
      };
    },
  };

  const deleteFile: McpToolDefinition<DeleteFileInput, Record<string, unknown>> = {
    name: "delete_file",
    description:
      "Delete a file under exclusive FileLockManager lease and pre-mutation shadow snapshot (Tier 3 in strict/balanced).",
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
    profiles: ["coding", "full"],
    inputZodSchema: DeleteFileInputSchema,
    inputJsonSchema: buildMcpInputJsonSchema(z, DeleteFileInputSchema),
    policyDescriptor: {
      toolName: "delete_file",
      category: "fs",
      operation: "delete",
      isMutation: true,
      reversibility: "reversible_snapshot",
      defaultLockMode: "write",
      inputSchema: DeleteFileInputSchema,
      extractTargets: (input) => ({
        paths: [{ raw: input.path, lockMode: "write", acquireLock: true }],
      }),
      classifyRisk: ({ trustPreset, isOutsideWorkspace, canonicalPaths, workspaceRoot }) => {
        if (isOutsideWorkspace) {
          return {
            baseTier: 3,
            riskTrigger: "OUTSIDE_ROOT_FS",
            reason: "Deleting outside workspace root requires Tier 3 approval",
          };
        }
        const targetPosix = canonicalPaths[0]?.posixLower ?? "";
        if (trustPreset === "dev_fast" && isInsideDevFastBuildDir(targetPosix, workspaceRoot)) {
          return {
            baseTier: 2,
            reason: "dev_fast allows deleting workspace build/cache artifact with snapshot",
          };
        }
        return {
          baseTier: 3,
          riskTrigger: "FILE_DELETE",
          reason: "File deletion requires Tier 3 human approval",
        };
      },
    },
    execute: async (execCtx) => {
      const targetPath = assertSafePreOpPath(execCtx.canonicalPaths[0], execCtx.workspaceRoot);

      let lstat: fsSync.Stats;
      try {
        lstat = await fs.lstat(targetPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          throw new PolicyGuardError("NOT_FOUND", `File not found: ${targetPath}`, { stage: 8 });
        }
        throw err;
      }

      if (lstat.isSymbolicLink()) {
        throw new PolicyGuardError(
          "BLACKLIST_DENIED",
          `Stage 8 symlink target blocked in delete_file: ${targetPath}`,
          { stage: 8 },
        );
      }

      if (lstat.isDirectory()) {
        throw new PolicyGuardError(
          "VALIDATION_ERROR",
          `delete_file cannot remove directories: ${targetPath}`,
          { stage: 8 },
        );
      }

      assertSafePreOpPath(execCtx.canonicalPaths[0], execCtx.workspaceRoot);
      await fs.unlink(targetPath);
      return {
        path: targetPath,
        deleted: true,
        snapshot_id: execCtx.snapshotId,
      };
    },
  };

  return [readFile, writeFile, listDirectory, createDirectory, deleteFile] as McpToolDefinition[];
}
