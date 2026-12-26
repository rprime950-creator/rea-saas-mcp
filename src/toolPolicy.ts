import {
  resolveTenantPath,
  SandboxViolationError,
  type PathAccessMode,
  type TenantWorkspacePaths,
} from "./sandbox.js";

/**
 * Default curated tool allowlist scoped to static JavaScript, Electron,
 * web bundle, source map, artifact, and Evidence workflows.
 *
 * Explicitly EXCLUDES:
 * - Native decompilers/debuggers (Ghidra/Hopper/IDA/Cutter/GDB/Rizin)
 * - Dynamic instrumentation and execution (Frida, process scenarios, desktop capture)
 * - Live browser / CDP / Electron runtime attachment (SSRF & code execution surface)
 * - ADB/Android device mutations
 * - Host environment/settings mutation tools
 */
export const DEFAULT_ALLOWED_REA_TOOLS: readonly string[] = [
  // Core static JS / Electron / web bundle analysis
  "analyze_javascript_application",
  "recover_javascript_sources",
  "inspect_electron_fuses",
  "inspect_v8_code_cache",
  "trace_web_source_location",
  "trace_web_module_imports",
  "trace_application_feature",
  "trace_javascript_semantics",
  "compare_application_versions",
  "compare_source_to_bundle",
  "compare_javascript_export_shapes",
  "compare_static_and_observed_endpoints",
  "export_web_scripts",

  // Static container / archive / API contract inspection
  "inspect_artifact",
  "extract_artifact",
  "compare_artifacts",
  "cluster_artifacts",
  "inspect_api_contract",

  // Evidence paging, bundle I/O, and investigation tracking
  "inspect_analysis_view",
  "get_evidence_bundle",
  "export_evidence_bundle",
  "import_evidence_bundle",
  "compare_bundles",
  "list_unknowns",
  "record_unknown",
  "update_unknown",
  "verify_unknown_resolution",

  // Read-only guidance and session info
  "search_guidance",
  "read_guidance_section",
  "binary_session",
];

/**
 * Built-in gateway tools exposed alongside allowlisted REA tools.
 */
export const BUILTIN_TOOL_NAMES = {
  LIST_ARTIFACTS: "list_tenant_artifacts",
  GET_ARTIFACT: "get_tenant_artifact",
} as const;

const WRITE_PATH_KEYS = new Set([
  "output_directory",
  "output_root",
  "snapshot_path",
  "save_path",
]);

const READ_PATH_KEYS = new Set([
  "path",
  "input_path",
  "manifest_path",
  "capture_path",
  "operations_path",
  "left_bundle_path",
  "right_bundle_path",
  "evidence_path",
  "file_path",
  "bundle_path",
  "artifact_path",
  "archive_path",
  "mft_path",
  "journal_path",
]);

const READ_PATH_ARRAY_KEYS = new Set([
  "additional_paths",
  "paths",
  "allowed_file_paths",
  "glue_paths",
  "candidate_paths",
]);

/**
 * Keys that represent logical/relative module or source names inside an analyzed
 * bundle (e.g. `analyze_javascript_application.source_paths`), NOT host paths —
 * we still block `..` traversal and null bytes on them without rewriting to disk.
 */
const LOGICAL_PATH_ARRAY_KEYS = new Set(["source_paths"]);

function getPathMode(toolName: string, key: string): PathAccessMode | null {
  if (WRITE_PATH_KEYS.has(key)) return "write";
  if (toolName === "export_evidence_bundle" && key === "path") return "write";
  if (READ_PATH_KEYS.has(key)) return "read";
  return null;
}

function validateLogicalRelativePath(value: string, fieldName: string): void {
  if (value.includes("\0")) {
    throw new SandboxViolationError(`${fieldName} must not contain null bytes`);
  }
  if (value.startsWith("/") || /^[a-zA-Z]:[\\/]/.test(value)) {
    throw new SandboxViolationError(
      `${fieldName} must contain relative archive/bundle paths, not absolute host paths`,
    );
  }
  if (value.replace(/\\/g, "/").split("/").includes("..")) {
    throw new SandboxViolationError(
      `${fieldName} must not contain parent directory traversal ('..')`,
    );
  }
}

export class ToolPolicy {
  private readonly allowed: Set<string>;

  constructor(options?: {
    readonly extraAllowedTools?: readonly string[];
    readonly blockedTools?: readonly string[];
  }) {
    this.allowed = new Set(DEFAULT_ALLOWED_REA_TOOLS);
    for (const extra of options?.extraAllowedTools ?? []) {
      this.allowed.add(extra);
    }
    for (const blocked of options?.blockedTools ?? []) {
      this.allowed.delete(blocked);
    }
  }

  isAllowed(toolName: string, tenantDisabled?: ReadonlySet<string>): boolean {
    if (tenantDisabled?.has(toolName)) return false;
    return this.allowed.has(toolName);
  }

  listAllowedNames(): string[] {
    return [...this.allowed].sort();
  }

  /**
   * Deeply validates and rewrites all path arguments inside a tool call payload
   * so the underlying REA worker can only read `/artifacts/...` and write `/outputs/...`
   * inside the authenticated tenant's isolated workspace.
   */
  async sanitizeArguments(
    toolName: string,
    rawArgs: Record<string, unknown> | undefined,
    workspace: TenantWorkspacePaths,
  ): Promise<Record<string, unknown>> {
    if (!rawArgs) return {};
    return (await this.sanitizeObject(toolName, rawArgs, workspace, [])) as Record<
      string,
      unknown
    >;
  }

  private async sanitizeValue(
    toolName: string,
    key: string | null,
    value: unknown,
    workspace: TenantWorkspacePaths,
    pathStack: string[],
  ): Promise<unknown> {
    if (typeof value === "string") {
      if (key !== null) {
        const mode = getPathMode(toolName, key);
        if (mode) {
          return resolveTenantPath(workspace, value, mode);
        }
      }
      // Extra guard: reject references to host tenant directories anywhere in strings
      if (value.includes("/tenants/") && !value.startsWith("/artifacts/")) {
        throw new SandboxViolationError(
          `Disallowed cross-tenant path reference in "${pathStack.join(".")}"`,
        );
      }
      return value;
    }

    if (Array.isArray(value)) {
      if (key !== null && LOGICAL_PATH_ARRAY_KEYS.has(key)) {
        for (const item of value) {
          if (typeof item === "string") {
            validateLogicalRelativePath(item, key);
          }
        }
        return value;
      }
      if (key !== null && READ_PATH_ARRAY_KEYS.has(key)) {
        const out: unknown[] = [];
        for (const item of value) {
          if (typeof item === "string") {
            out.push(await resolveTenantPath(workspace, item, "read"));
          } else {
            out.push(item);
          }
        }
        return out;
      }
      const out: unknown[] = [];
      for (let i = 0; i < value.length; i += 1) {
        out.push(
          await this.sanitizeValue(
            toolName,
            null,
            value[i],
            workspace,
            [...pathStack, `[${i}]`],
          ),
        );
      }
      return out;
    }

    if (value !== null && typeof value === "object") {
      return this.sanitizeObject(
        toolName,
        value as Record<string, unknown>,
        workspace,
        pathStack,
      );
    }

    return value;
  }

  private async sanitizeObject(
    toolName: string,
    obj: Record<string, unknown>,
    workspace: TenantWorkspacePaths,
    pathStack: string[],
  ): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      out[k] = await this.sanitizeValue(
        toolName,
        k,
        v,
        workspace,
        [...pathStack, k],
      );
    }
    return out;
  }
}
