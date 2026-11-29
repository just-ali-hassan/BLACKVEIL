import fsSync from "node:fs";
import path from "node:path";
import { PolicyGuardError } from "./errors.js";

export interface CanonicalPathResult {
  readonly rawPath: string;
  readonly canonicalPath: string;
  readonly normalizedLower: string;
  readonly posixLower: string;
  readonly hadSymlinkOrJunction: boolean;
}

export interface CanonicalizePathOptions {
  workspaceRoot?: string;
}

export interface CanonicalUrlResult {
  readonly rawUrl: string;
  readonly href: string;
  readonly origin: string;
  readonly protocol: string;
  readonly hostname: string;
  readonly port: string;
  readonly pathname: string;
  readonly isLoopback: boolean;
  readonly isDangerousScheme: boolean;
}

export interface WindowMetadataInput {
  hwnd: string;
  pid: number;
  exe_name: string;
  exe_path?: string;
  title: string;
  class_name?: string;
  is_elevated: boolean;
}

export interface CanonicalWindowMeta {
  readonly hwnd: string;
  readonly pid: number;
  readonly exeNameLower: string;
  readonly exeStemLower: string;
  readonly exePath: CanonicalPathResult | null;
  readonly title: string;
  readonly titleLower: string;
  readonly classNameLower: string;
  readonly isElevated: boolean;
}

const DRIVE_RELATIVE_REGEX = /^[A-Za-z]:(?![\\/])/;
const DANGEROUS_URL_SCHEMES = new Set(["file", "javascript", "data", "vbscript", "blob"]);

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function stripTrailingSeparators(targetPath: string): string {
  const parsed = path.parse(targetPath);
  if (
    targetPath.length > parsed.root.length &&
    (targetPath.endsWith("\\") || targetPath.endsWith("/"))
  ) {
    return targetPath.slice(0, -1);
  }
  return targetPath;
}

function detectAncestorSymlinkOrJunction(targetPath: string): boolean {
  const parsed = path.parse(targetPath);
  const remainder = targetPath.slice(parsed.root.length);
  if (!remainder) {
    return false;
  }

  const parts = remainder.split(/[\\/]+/).filter((part) => part.length > 0);
  let cursor = parsed.root;
  for (const part of parts) {
    cursor = path.join(cursor, part);
    try {
      const stat = fsSync.lstatSync(cursor);
      if (stat.isSymbolicLink()) {
        return true;
      }
    } catch {
      // Remaining segments do not exist yet on disk.
      break;
    }
  }
  return false;
}

function resolveNativeWithAncestorFallback(resolvedPath: string): string {
  if (fsSync.existsSync(resolvedPath)) {
    return fsSync.realpathSync.native(resolvedPath);
  }

  const tailSegments: string[] = [];
  let current = resolvedPath;

  while (!fsSync.existsSync(current)) {
    const parent = path.dirname(current);
    if (parent === current) {
      // Root does not exist (e.g. unmounted drive); return resolved path.
      return resolvedPath;
    }
    const rawSegment = path.basename(current);
    // Strip Windows Win32 trailing dots/spaces on non-existent segments so `server.pem.`
    // canonicalizes identically to `server.pem` (matching CreateFileW semantics).
    const normalizedSegment = rawSegment.replace(/[. ]+$/, "");
    if (normalizedSegment.length === 0) {
      throw new PolicyGuardError(
        "VALIDATION_ERROR",
        `Invalid Windows trailing-dot/space path segment: '${rawSegment}'`,
        { stage: 3, details: { path: resolvedPath } },
      );
    }
    tailSegments.unshift(normalizedSegment);
    current = parent;
  }

  const realAncestor = fsSync.realpathSync.native(current);
  return tailSegments.length > 0 ? path.join(realAncestor, ...tailSegments) : realAncestor;
}

/**
 * Canonicalizes a filesystem path (`docs/ARCHITECTURE.md` §6 Stage 3):
 * - Rejects null bytes, control chars, extended/device paths (`\\?\`, `\\.\`, `\??\`),
 *   raw UNC paths (`\\server\share`), Windows drive-relative paths (`C:foo`), and ADS (`file:stream`).
 * - Resolves `..`, relative paths (against `workspaceRoot` if provided), symlinks, and NTFS junctions.
 * - Produces case-insensitive normalized comparisons for Windows path safety.
 */
export function canonicalizeTargetPath(
  rawPath: string,
  options: CanonicalizePathOptions = {},
): CanonicalPathResult {
  if (typeof rawPath !== "string" || rawPath.trim().length === 0) {
    throw new PolicyGuardError("VALIDATION_ERROR", "Target path must be a non-empty string", {
      stage: 3,
    });
  }

  if (hasControlChar(rawPath)) {
    throw new PolicyGuardError(
      "VALIDATION_ERROR",
      "Target path contains forbidden null byte or control character",
      { stage: 3 },
    );
  }

  const trimmed = rawPath.trim();

  // Reject Windows extended-length, device namespace, NT object paths, and UNC network paths
  // (including mixed-slash forms like `/\server\share`).
  if (/^[\\/]{2}/.test(trimmed) || trimmed.startsWith("\\??\\") || trimmed.startsWith("/??/")) {
    throw new PolicyGuardError(
      "BLACKLIST_DENIED",
      "Extended-length, device, or UNC network paths are blocked by policy",
      { stage: 3, details: { path: trimmed } },
    );
  }

  // Reject ambiguous drive-relative paths (e.g., `C:secret.env`).
  if (DRIVE_RELATIVE_REGEX.test(trimmed)) {
    throw new PolicyGuardError(
      "VALIDATION_ERROR",
      "Drive-relative Windows paths are not permitted; supply a rooted or workspace-relative path",
      { stage: 3, details: { path: trimmed } },
    );
  }

  // Reject Windows Alternate Data Streams (`file.txt:hidden`, `.env::$DATA`).
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx !== -1) {
    const isSingleDriveColon = colonIdx === 1 && /^[A-Za-z]:/.test(trimmed);
    if (!isSingleDriveColon || trimmed.indexOf(":", 2) !== -1) {
      throw new PolicyGuardError(
        "BLACKLIST_DENIED",
        "Alternate Data Stream or invalid colon syntax in path is blocked by policy",
        { stage: 3, details: { path: trimmed } },
      );
    }
  }

  let baseResolved: string;
  if (path.isAbsolute(trimmed)) {
    baseResolved = path.resolve(trimmed);
  } else if (options.workspaceRoot !== undefined) {
    const canonicalRoot = canonicalizeTargetPath(options.workspaceRoot);
    baseResolved = path.resolve(canonicalRoot.canonicalPath, trimmed);
  } else {
    baseResolved = path.resolve(trimmed);
  }

  const hadSymlinkOrJunction = detectAncestorSymlinkOrJunction(baseResolved);
  const nativeResolved = stripTrailingSeparators(resolveNativeWithAncestorFallback(baseResolved));

  return {
    rawPath,
    canonicalPath: nativeResolved,
    normalizedLower: nativeResolved.toLowerCase(),
    posixLower: nativeResolved.replace(/\\/g, "/").toLowerCase(),
    hadSymlinkOrJunction,
  };
}

/**
 * Checks whether `canonicalTarget` is equal to or strictly inside `canonicalRoot`
 * using case-insensitive forward-slash comparison.
 */
export function isPathWithinRoot(
  canonicalTarget: CanonicalPathResult,
  canonicalRoot: CanonicalPathResult,
): boolean {
  const target = canonicalTarget.posixLower;
  const root = canonicalRoot.posixLower;
  if (target === root) {
    return true;
  }
  const prefix = root.endsWith("/") ? root : `${root}/`;
  return target.startsWith(prefix);
}

/**
 * Canonicalizes a URL / origin for Stage 3-4 domain blacklist & Local-Only checks.
 */
export function canonicalizeTargetUrl(rawUrl: string): CanonicalUrlResult {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new PolicyGuardError("VALIDATION_ERROR", "Target URL must be a non-empty string", {
      stage: 3,
    });
  }
  if (hasControlChar(rawUrl)) {
    throw new PolicyGuardError(
      "VALIDATION_ERROR",
      "Target URL contains forbidden control characters",
      { stage: 3 },
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new PolicyGuardError("VALIDATION_ERROR", `Malformed target URL: ${rawUrl}`, {
      stage: 3,
    });
  }

  const protocol = parsed.protocol.replace(/:$/, "").toLowerCase();
  const hostname = parsed.hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "")
    .toLowerCase();
  const isDangerousScheme = DANGEROUS_URL_SCHEMES.has(protocol);
  const isLoopback =
    hostname === "127.0.0.1" ||
    hostname === "localhost" ||
    hostname === "::1" ||
    hostname.startsWith("127.");

  return {
    rawUrl,
    href: parsed.href,
    origin: parsed.origin.toLowerCase(),
    protocol,
    hostname,
    port: parsed.port,
    pathname: parsed.pathname.toLowerCase(),
    isLoopback,
    isDangerousScheme,
  };
}

/**
 * Canonicalizes window metadata returned by `blackveil-driver` for Stage 3-4 UIA/OCR checks.
 */
export function canonicalizeWindowMeta(meta: WindowMetadataInput): CanonicalWindowMeta {
  const exeBase = path.win32.basename(meta.exe_name.trim()).toLowerCase();
  const exeStemLower = exeBase.replace(/\.(exe|com|bat|cmd)$/i, "");
  let exePath: CanonicalPathResult | null = null;
  if (meta.exe_path !== undefined && meta.exe_path.trim().length > 0) {
    exePath = canonicalizeTargetPath(meta.exe_path);
  }

  return {
    hwnd: meta.hwnd.trim().toLowerCase(),
    pid: meta.pid,
    exeNameLower: exeBase,
    exeStemLower,
    exePath,
    title: meta.title,
    titleLower: meta.title.trim().toLowerCase(),
    classNameLower: (meta.class_name ?? "").trim().toLowerCase(),
    isElevated: meta.is_elevated,
  };
}
