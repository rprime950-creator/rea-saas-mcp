import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";

export class SandboxViolationError extends Error {
  readonly code = "sandbox_violation";
  constructor(message: string) {
    super(message);
    this.name = "SandboxViolationError";
  }
}

export interface TenantWorkspacePaths {
  readonly tenantId: string;
  readonly root: string;
  readonly artifactsDir: string;
  readonly outputsDir: string;
  readonly runtimeDir: string;
  readonly homeDir: string;
  readonly tmpDir: string;
}

const VIRTUAL_ARTIFACTS_PREFIX = "/artifacts";
const VIRTUAL_OUTPUTS_PREFIX = "/outputs";
const VIRTUAL_WORKSPACE_PREFIX = "/workspace";

/**
 * Validates that a resolved absolute path is strictly equal to or inside `baseDir`.
 */
export function isWithinDir(baseDir: string, targetPath: string): boolean {
  const rel = path.relative(baseDir, targetPath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Ensures the isolated directory layout exists for a tenant.
 */
export async function ensureTenantWorkspace(
  dataDir: string,
  tenantId: string,
): Promise<TenantWorkspacePaths> {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(tenantId)) {
    throw new SandboxViolationError(`Invalid tenant id: "${tenantId}"`);
  }

  const resolvedDataDir = path.resolve(dataDir);
  const tenantsRoot = path.join(resolvedDataDir, "tenants");
  const root = path.join(tenantsRoot, tenantId);
  if (!isWithinDir(tenantsRoot, root) || root === tenantsRoot) {
    throw new SandboxViolationError("Tenant root escapes data directory");
  }

  const artifactsDir = path.join(root, "artifacts");
  const outputsDir = path.join(root, "outputs");
  const runtimeDir = path.join(root, ".runtime");
  const homeDir = path.join(runtimeDir, "home");
  const tmpDir = path.join(runtimeDir, "tmp");

  await Promise.all([
    fsp.mkdir(artifactsDir, { recursive: true, mode: 0o700 }),
    fsp.mkdir(outputsDir, { recursive: true, mode: 0o700 }),
    fsp.mkdir(homeDir, { recursive: true, mode: 0o700 }),
    fsp.mkdir(tmpDir, { recursive: true, mode: 0o700 }),
  ]);

  const realRoot = await fsp.realpath(root);
  return {
    tenantId,
    root: realRoot,
    artifactsDir: path.join(realRoot, "artifacts"),
    outputsDir: path.join(realRoot, "outputs"),
    runtimeDir: path.join(realRoot, ".runtime"),
    homeDir: path.join(realRoot, ".runtime", "home"),
    tmpDir: path.join(realRoot, ".runtime", "tmp"),
  };
}

/**
 * Walks up from `candidate` until an existing path is found, resolves its
 * realpath, and verifies it stays inside `allowedRealBase`.
 * This blocks both `..` traversal and symlinks pointing outside the sandbox.
 */
export async function assertRealPathWithin(
  allowedRealBase: string,
  candidate: string,
): Promise<string> {
  const realBase = await fsp.realpath(allowedRealBase);
  const normalizedCandidate = path.resolve(candidate);
  if (!isWithinDir(realBase, normalizedCandidate)) {
    throw new SandboxViolationError("Path escapes tenant workspace boundary");
  }

  let probe = normalizedCandidate;
  const suffixParts: string[] = [];
  while (true) {
    try {
      const stat = await fsp.lstat(probe);
      if (stat.isSymbolicLink()) {
        const realProbe = await fsp.realpath(probe);
        if (!isWithinDir(realBase, realProbe)) {
          throw new SandboxViolationError(
            "Symbolic link resolves outside tenant workspace boundary",
          );
        }
        const rebuilt = path.resolve(realProbe, ...suffixParts.reverse());
        if (!isWithinDir(realBase, rebuilt)) {
          throw new SandboxViolationError(
            "Path escapes tenant workspace boundary after symlink resolution",
          );
        }
        return rebuilt;
      }
      const realProbe = await fsp.realpath(probe);
      if (!isWithinDir(realBase, realProbe)) {
        throw new SandboxViolationError(
          "Resolved path escapes tenant workspace boundary",
        );
      }
      const rebuilt = path.resolve(realProbe, ...suffixParts.reverse());
      if (!isWithinDir(realBase, rebuilt)) {
        throw new SandboxViolationError("Path escapes tenant workspace boundary");
      }
      return rebuilt;
    } catch (err: unknown) {
      if (err instanceof SandboxViolationError) throw err;
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOENT") {
        throw err;
      }
      const parent = path.dirname(probe);
      if (parent === probe) {
        throw new SandboxViolationError("Cannot resolve path inside tenant workspace");
      }
      suffixParts.push(path.basename(probe));
      probe = parent;
    }
  }
}

export type PathAccessMode = "read" | "write";

/**
 * Resolves a client-supplied virtual or relative path into a verified real path
 * inside the tenant's isolated workspace.
 *
 * Accepted client path forms:
 * - `/artifacts/<rel>` -> `<tenant>/artifacts/<rel>` (read-only)
 * - `/outputs/<rel>`   -> `<tenant>/outputs/<rel>`   (read/write)
 * - `artifacts/<rel>`  -> `<tenant>/artifacts/<rel>` (read-only)
 * - `outputs/<rel>`    -> `<tenant>/outputs/<rel>`   (read/write)
 * - `<rel>`            -> read: `<tenant>/artifacts/<rel>`, write: `<tenant>/outputs/<rel>`
 *
 * Any other absolute path (e.g. `/etc/passwd`, `/data/tenants/other/...`),
 * null bytes, Windows drive letters, or `..` traversal is rejected.
 */
export async function resolveTenantPath(
  workspace: TenantWorkspacePaths,
  rawInput: string,
  mode: PathAccessMode,
): Promise<string> {
  if (typeof rawInput !== "string" || rawInput.trim().length === 0) {
    throw new SandboxViolationError("Path must be a non-empty string");
  }
  if (rawInput.includes("\0")) {
    throw new SandboxViolationError("Path must not contain null bytes");
  }
  if (/^[a-zA-Z]:[\\/]/.test(rawInput)) {
    throw new SandboxViolationError("Windows drive paths are not permitted");
  }

  // Convert backslashes only for safety inspection
  const posixLike = rawInput.replace(/\\/g, "/");
  if (posixLike.split("/").includes("..")) {
    throw new SandboxViolationError("Parent directory traversal ('..') is not permitted");
  }

  let baseDir: string;
  let relPart: string;

  if (posixLike.startsWith("/")) {
    if (
      posixLike === VIRTUAL_ARTIFACTS_PREFIX ||
      posixLike.startsWith(`${VIRTUAL_ARTIFACTS_PREFIX}/`)
    ) {
      if (mode === "write") {
        throw new SandboxViolationError(
          "Write operations must target /outputs/... rather than /artifacts/...",
        );
      }
      baseDir = workspace.artifactsDir;
      relPart = posixLike.slice(VIRTUAL_ARTIFACTS_PREFIX.length).replace(/^\/+/, "");
    } else if (
      posixLike === VIRTUAL_OUTPUTS_PREFIX ||
      posixLike.startsWith(`${VIRTUAL_OUTPUTS_PREFIX}/`)
    ) {
      baseDir = workspace.outputsDir;
      relPart = posixLike.slice(VIRTUAL_OUTPUTS_PREFIX.length).replace(/^\/+/, "");
    } else if (
      posixLike === VIRTUAL_WORKSPACE_PREFIX ||
      posixLike.startsWith(`${VIRTUAL_WORKSPACE_PREFIX}/`)
    ) {
      throw new SandboxViolationError(
        "Use /artifacts/... for reading uploaded inputs or /outputs/... for generated outputs",
      );
    } else if (isWithinDir(workspace.artifactsDir, posixLike)) {
      if (mode === "write") {
        throw new SandboxViolationError(
          "Write operations must target /outputs/... rather than /artifacts/...",
        );
      }
      baseDir = workspace.artifactsDir;
      relPart = path.relative(workspace.artifactsDir, posixLike);
    } else if (isWithinDir(workspace.outputsDir, posixLike)) {
      baseDir = workspace.outputsDir;
      relPart = path.relative(workspace.outputsDir, posixLike);
    } else {
      throw new SandboxViolationError(
        "Absolute paths outside /artifacts and /outputs are not permitted",
      );
    }
  } else {
    const trimmed = posixLike.replace(/^\.\/+/, "");
    if (trimmed === "artifacts" || trimmed.startsWith("artifacts/")) {
      if (mode === "write") {
        throw new SandboxViolationError(
          "Write operations must target /outputs/... rather than /artifacts/...",
        );
      }
      baseDir = workspace.artifactsDir;
      relPart = trimmed.slice("artifacts".length).replace(/^\/+/, "");
    } else if (trimmed === "outputs" || trimmed.startsWith("outputs/")) {
      baseDir = workspace.outputsDir;
      relPart = trimmed.slice("outputs".length).replace(/^\/+/, "");
    } else {
      baseDir = mode === "write" ? workspace.outputsDir : workspace.artifactsDir;
      relPart = trimmed;
    }
  }

  const candidate = relPart.length > 0 ? path.resolve(baseDir, relPart) : baseDir;
  if (!isWithinDir(baseDir, candidate)) {
    throw new SandboxViolationError("Resolved path escapes permitted tenant directory");
  }

  // Prevent writing directly over the outputs root itself if a file path is expected? Caller handles.
  const verified = await assertRealPathWithin(baseDir, candidate);
  if (mode === "read") {
    // Reject access to hidden gateway metadata files inside artifacts root (e.g. .manifest.json)
    const relFromArtifacts = path.relative(workspace.artifactsDir, verified);
    if (
      relFromArtifacts.split(path.sep).some((segment) => segment === ".rea-saas-meta.json")
    ) {
      throw new SandboxViolationError("Access to internal artifact metadata is denied");
    }
  }
  return verified;
}

/**
 * Replaces real host filesystem paths inside a string with clean tenant-virtual
 * paths so server layout and tenant directory paths are never leaked to callers.
 */
export function scrubHostPaths(
  text: string,
  workspace: TenantWorkspacePaths,
): string {
  let out = text;
  // Replace longest prefixes first
  const replacements: Array<[string, string]> = [
    [workspace.artifactsDir, VIRTUAL_ARTIFACTS_PREFIX],
    [workspace.outputsDir, VIRTUAL_OUTPUTS_PREFIX],
    [workspace.runtimeDir, "/.runtime"],
    [workspace.root, VIRTUAL_WORKSPACE_PREFIX],
  ];

  // Also scrub any non-realpath form just in case
  for (const [hostPrefix, virtualPrefix] of replacements) {
    if (hostPrefix && out.includes(hostPrefix)) {
      out = out.split(hostPrefix).join(virtualPrefix);
    }
    const jsonEscaped = hostPrefix.replace(/\//g, "\\/");
    if (jsonEscaped !== hostPrefix && out.includes(jsonEscaped)) {
      out = out.split(jsonEscaped).join(virtualPrefix.replace(/\//g, "\\/"));
    }
  }

  // Scrub the parent dataDir root if somehow surfaced in error messages
  const tenantsRoot = path.dirname(workspace.root);
  const dataRoot = path.dirname(tenantsRoot);
  if (dataRoot && dataRoot !== "/" && out.includes(dataRoot)) {
    out = out.split(dataRoot).join("/sandbox");
  }
  return out;
}

/**
 * Recursively scrubs real host paths in any JSON-serializable value.
 */
export function scrubHostPathsDeep<T>(
  value: T,
  workspace: TenantWorkspacePaths,
): T {
  if (typeof value === "string") {
    return scrubHostPaths(value, workspace) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubHostPathsDeep(item, workspace)) as T;
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scrubHostPathsDeep(v, workspace);
    }
    return out as T;
  }
  return value;
}

/**
 * Recursively calculates total byte size of regular files under `dir`.
 */
export async function computeDirectorySizeBytes(dir: string): Promise<number> {
  let total = 0;
  let entries: fs.Dirent[];
  try {
    entries = await fsp.readdir(dir, { withFileTypes: true });
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return 0;
    throw err;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      total += await computeDirectorySizeBytes(full);
    } else if (entry.isFile()) {
      const stat = await fsp.stat(full);
      total += stat.size;
    }
  }
  return total;
}
