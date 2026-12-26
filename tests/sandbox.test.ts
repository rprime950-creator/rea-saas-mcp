import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  ensureTenantWorkspace,
  resolveTenantPath,
  SandboxViolationError,
  scrubHostPathsDeep,
} from "../src/sandbox.js";
import { ToolPolicy } from "../src/toolPolicy.js";

const tempDirs: string[] = [];

async function makeTempDataDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "rea-saas-sandbox-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => fs.rm(dir, { recursive: true, force: true })),
  );
});

describe("sandbox path isolation", () => {
  it("resolves virtual and relative read/write paths inside tenant workspace", async () => {
    const dataDir = await makeTempDataDir();
    const ws = await ensureTenantWorkspace(dataDir, "tenant-alpha");

    expect(await resolveTenantPath(ws, "/artifacts/abc/app.js", "read")).toBe(
      path.join(ws.artifactsDir, "abc/app.js"),
    );
    expect(await resolveTenantPath(ws, "artifacts/abc/app.js", "read")).toBe(
      path.join(ws.artifactsDir, "abc/app.js"),
    );
    expect(await resolveTenantPath(ws, "abc/app.js", "read")).toBe(
      path.join(ws.artifactsDir, "abc/app.js"),
    );
    expect(await resolveTenantPath(ws, "/outputs/recovered", "write")).toBe(
      path.join(ws.outputsDir, "recovered"),
    );
    expect(await resolveTenantPath(ws, "evidence.json", "write")).toBe(
      path.join(ws.outputsDir, "evidence.json"),
    );
  });

  it("blocks traversal, absolute host paths, null bytes, and writes to /artifacts", async () => {
    const dataDir = await makeTempDataDir();
    const ws = await ensureTenantWorkspace(dataDir, "tenant-alpha");

    await expect(
      resolveTenantPath(ws, "/artifacts/../../etc/passwd", "read"),
    ).rejects.toThrow(SandboxViolationError);
    await expect(resolveTenantPath(ws, "../other/secret.js", "read")).rejects.toThrow(
      SandboxViolationError,
    );
    await expect(resolveTenantPath(ws, "/etc/passwd", "read")).rejects.toThrow(
      SandboxViolationError,
    );
    await expect(
      resolveTenantPath(ws, "/artifacts/abc/app.js\0.png", "read"),
    ).rejects.toThrow(SandboxViolationError);
    await expect(
      resolveTenantPath(ws, "C:\\Windows\\System32\\cmd.exe", "read"),
    ).rejects.toThrow(SandboxViolationError);
    await expect(
      resolveTenantPath(ws, "/artifacts/abc/overwrite.js", "write"),
    ).rejects.toThrow(SandboxViolationError);
    await expect(
      resolveTenantPath(ws, "/artifacts/abc/.rea-saas-meta.json", "read"),
    ).rejects.toThrow(SandboxViolationError);
  });

  it("blocks symlinks escaping the tenant workspace", async () => {
    const dataDir = await makeTempDataDir();
    const wsA = await ensureTenantWorkspace(dataDir, "tenant-a");
    const wsB = await ensureTenantWorkspace(dataDir, "tenant-b");

    const secretFile = path.join(wsB.artifactsDir, "secret.js");
    await fs.writeFile(secretFile, "export const secret = 'tenant-b';\n");

    const evilLink = path.join(wsA.artifactsDir, "escape.js");
    await fs.symlink(secretFile, evilLink);

    await expect(
      resolveTenantPath(wsA, "/artifacts/escape.js", "read"),
    ).rejects.toThrow(SandboxViolationError);
  });

  it("scrubs host paths deeply in tool responses", async () => {
    const dataDir = await makeTempDataDir();
    const ws = await ensureTenantWorkspace(dataDir, "tenant-a");

    const raw = {
      message: `Analyzed ${ws.artifactsDir}/123/bundle.js and wrote ${ws.outputsDir}/out`,
      nested: {
        arr: [`${ws.root}/foo`, `escaped:${ws.artifactsDir.replace(/\//g, "\\/")}/x.js`],
      },
    };

    const scrubbed = scrubHostPathsDeep(raw, ws);
    expect(scrubbed.message).toBe(
      "Analyzed /artifacts/123/bundle.js and wrote /outputs/out",
    );
    expect(scrubbed.nested.arr[0]).toBe("/workspace/foo");
    expect(scrubbed.nested.arr[1]).toBe("escaped:\\/artifacts/x.js");
    expect(JSON.stringify(scrubbed)).not.toContain(dataDir);
  });
});

describe("ToolPolicy", () => {
  it("allows static JS/Electron/source-map tools and blocks dangerous tools", () => {
    const policy = new ToolPolicy();
    expect(policy.isAllowed("analyze_javascript_application")).toBe(true);
    expect(policy.isAllowed("recover_javascript_sources")).toBe(true);
    expect(policy.isAllowed("trace_web_source_location")).toBe(true);
    expect(policy.isAllowed("inspect_electron_fuses")).toBe(true);
    expect(policy.isAllowed("inspect_analysis_view")).toBe(true);

    expect(policy.isAllowed("start_frida_session")).toBe(false);
    expect(policy.isAllowed("start_gdb_session")).toBe(false);
    expect(policy.isAllowed("open_binary")).toBe(false);
    expect(policy.isAllowed("analyze_web_bundle")).toBe(false);
    expect(policy.isAllowed("capture_process_scenario")).toBe(false);
    expect(policy.isAllowed("install_adb_package")).toBe(false);
    expect(policy.isAllowed("update_analysis_settings")).toBe(false);
  });

  it("rewrites nested path fields and validates logical source_paths", async () => {
    const dataDir = await makeTempDataDir();
    const ws = await ensureTenantWorkspace(dataDir, "tenant-a");
    const policy = new ToolPolicy();

    const rewritten = await policy.sanitizeArguments(
      "trace_web_source_location",
      {
        manifest_path: "/artifacts/id1/manifest.json",
        script_index: 0,
        source_map: {
          path: "/artifacts/id1/app.js.map",
          url: "https://example.com/app.js.map",
        },
      },
      ws,
    );

    expect(rewritten.manifest_path).toBe(path.join(ws.artifactsDir, "id1/manifest.json"));
    expect((rewritten.source_map as { path: string }).path).toBe(
      path.join(ws.artifactsDir, "id1/app.js.map"),
    );

    const exportArgs = await policy.sanitizeArguments(
      "export_evidence_bundle",
      { path: "/outputs/bundle.json", overwrite: true },
      ws,
    );
    expect(exportArgs.path).toBe(path.join(ws.outputsDir, "bundle.json"));

    await expect(
      policy.sanitizeArguments(
        "analyze_javascript_application",
        {
          input_path: "/artifacts/id1/app.js",
          source_paths: ["../escape.js"],
        },
        ws,
      ),
    ).rejects.toThrow(SandboxViolationError);
  });
});
