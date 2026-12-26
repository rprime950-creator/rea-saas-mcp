import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { sha256Hex } from "../src/auth.js";
import { parseConfig } from "../src/config.js";
import { startGatewayServer, type GatewayRuntime } from "../src/httpServer.js";
import { createLogger } from "../src/logger.js";

const TENANT_A_KEY = "sk_test_tenant_alpha_1234567890";
const TENANT_B_KEY = "sk_test_tenant_bravo_0987654321";

/**
 * Minimal ZIP builder for testing safe archive extraction and zip-slip rejection
 * without adding extra devDependencies.
 */
function buildSingleFileZip(entryName: string, content: Buffer): Buffer {
  const nameBuf = Buffer.from(entryName, "utf8");
  const compressed = zlib.deflateRawSync(content);
  const crc = crc32(content);

  const localHeader = Buffer.alloc(30);
  localHeader.writeUInt32LE(0x04034b50, 0); // signature
  localHeader.writeUInt16LE(20, 4); // version needed
  localHeader.writeUInt16LE(0, 6); // flags
  localHeader.writeUInt16LE(8, 8); // deflate
  localHeader.writeUInt16LE(0, 10);
  localHeader.writeUInt16LE(0, 12);
  localHeader.writeUInt32LE(crc, 14);
  localHeader.writeUInt32LE(compressed.length, 18);
  localHeader.writeUInt32LE(content.length, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  localHeader.writeUInt16LE(0, 28);

  const centralHeader = Buffer.alloc(46);
  centralHeader.writeUInt32LE(0x02014b50, 0);
  centralHeader.writeUInt16LE(20, 4);
  centralHeader.writeUInt16LE(20, 6);
  centralHeader.writeUInt16LE(0, 8);
  centralHeader.writeUInt16LE(8, 10);
  centralHeader.writeUInt16LE(0, 12);
  centralHeader.writeUInt16LE(0, 14);
  centralHeader.writeUInt32LE(crc, 16);
  centralHeader.writeUInt32LE(compressed.length, 20);
  centralHeader.writeUInt32LE(content.length, 24);
  centralHeader.writeUInt16LE(nameBuf.length, 28);
  centralHeader.writeUInt16LE(0, 30);
  centralHeader.writeUInt16LE(0, 32);
  centralHeader.writeUInt16LE(0, 34);
  centralHeader.writeUInt16LE(0, 36);
  centralHeader.writeUInt32LE(0, 38);
  centralHeader.writeUInt32LE(0, 42);

  const centralDirOffset = localHeader.length + nameBuf.length + compressed.length;
  const centralDirSize = centralHeader.length + nameBuf.length;

  const endRecord = Buffer.alloc(22);
  endRecord.writeUInt32LE(0x06054b50, 0);
  endRecord.writeUInt16LE(0, 4);
  endRecord.writeUInt16LE(0, 6);
  endRecord.writeUInt16LE(1, 8);
  endRecord.writeUInt16LE(1, 10);
  endRecord.writeUInt32LE(centralDirSize, 12);
  endRecord.writeUInt32LE(centralDirOffset, 16);
  endRecord.writeUInt16LE(0, 20);

  return Buffer.concat([localHeader, nameBuf, compressed, centralHeader, nameBuf, endRecord]);
}

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i]!;
    for (let j = 0; j < 8; j += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

describe("REA SaaS Remote MCP Gateway (e2e)", () => {
  let dataDir: string;
  let gateway: GatewayRuntime;

  beforeAll(async () => {
    dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "rea-saas-e2e-"));
    const config = parseConfig({
      host: "127.0.0.1",
      port: 0,
      logLevel: "silent",
      dataDir,
      tenants: [
        { id: "tenant-a", name: "Tenant Alpha", apiKey: TENANT_A_KEY },
        {
          id: "tenant-b",
          name: "Tenant Bravo",
          apiKeySha256: sha256Hex(TENANT_B_KEY),
          rateLimitPerMinute: 100,
        },
      ],
      rateLimitPerMinute: 120,
      allowedOrigins: ["https://app.example.com"],
    });
    gateway = await startGatewayServer(config, createLogger("silent"));
  });

  afterAll(async () => {
    if (gateway) await gateway.close();
    if (dataDir) await fs.rm(dataDir, { recursive: true, force: true });
  });

  it("serves healthz/readyz without auth and rejects unauthorized API/MCP calls", async () => {
    const health = await fetch(`${gateway.url}/healthz`);
    expect(health.status).toBe(200);

    const ready = await fetch(`${gateway.url}/readyz`);
    expect(ready.status).toBe(200);

    const noAuth = await fetch(`${gateway.url}/api/v1/artifacts`);
    expect(noAuth.status).toBe(401);

    const badAuth = await fetch(`${gateway.url}/api/v1/artifacts`, {
      headers: { Authorization: "Bearer invalid-key-value-12345" },
    });
    expect(badAuth.status).toBe(401);

    const badOrigin = await fetch(`${gateway.url}/api/v1/info`, {
      headers: {
        Authorization: `Bearer ${TENANT_A_KEY}`,
        Origin: "https://evil.example.net",
      },
    });
    expect(badOrigin.status).toBe(403);
  });

  it("isolates uploaded artifacts between tenants and blocks zip-slip archives", async () => {
    // Tenant A uploads a JS file via JSON
    const uploadA = await fetch(`${gateway.url}/api/v1/artifacts`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TENANT_A_KEY}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        filename: "app.js",
        content:
          'export async function fetchOrders(token) { return fetch("https://api.acme.test/v1/orders", { headers: { Authorization: "Bearer " + token } }); }\n',
      }),
    });
    expect(uploadA.status).toBe(201);
    const artifactA = (await uploadA.json()) as {
      id: string;
      entryPath: string;
      virtualPath: string;
    };
    expect(artifactA.entryPath).toBe(`/artifacts/${artifactA.id}/app.js`);

    // Tenant B (using SHA-256 pre-hashed credential) cannot see or delete Tenant A's artifact
    const listB = await fetch(`${gateway.url}/api/v1/artifacts`, {
      headers: { "X-API-Key": TENANT_B_KEY },
    });
    expect(listB.status).toBe(200);
    const listBJson = (await listB.json()) as { artifacts: Array<{ id: string }> };
    expect(listBJson.artifacts).toHaveLength(0);

    const getB = await fetch(`${gateway.url}/api/v1/artifacts/${artifactA.id}`, {
      headers: { "X-API-Key": TENANT_B_KEY },
    });
    expect(getB.status).toBe(404);

    const delB = await fetch(`${gateway.url}/api/v1/artifacts/${artifactA.id}`, {
      method: "DELETE",
      headers: { "X-API-Key": TENANT_B_KEY },
    });
    expect(delB.status).toBe(404);

    // Safe ZIP extraction works
    const goodZip = buildSingleFileZip(
      "src/index.js",
      Buffer.from('export const version = "1.0.0";\n'),
    );
    const uploadZip = await fetch(
      `${gateway.url}/api/v1/artifacts?filename=bundle.zip`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${TENANT_B_KEY}`,
          "content-type": "application/zip",
        },
        body: new Uint8Array(goodZip),
      },
    );
    expect(uploadZip.status).toBe(201);
    const zipArtifact = (await uploadZip.json()) as { kind: string; files: string[] };
    expect(zipArtifact.kind).toBe("archive");
    expect(zipArtifact.files).toContain("src/index.js");

    // Zip-slip archive is rejected
    const evilZip = buildSingleFileZip(
      "../../escaped.js",
      Buffer.from("console.log('pwned');"),
    );
    const uploadEvil = await fetch(
      `${gateway.url}/api/v1/artifacts?filename=evil.zip`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${TENANT_B_KEY}`,
          "content-type": "application/zip",
        },
        body: new Uint8Array(evilZip),
      },
    );
    expect(uploadEvil.status).toBe(400);
    const evilBody = (await uploadEvil.json()) as { error: { code: string } };
    expect(evilBody.error.code).toBe("zip_slip_detected");
  });

  it(
    "serves isolated Streamable HTTP MCP sessions, filters tools, blocks cross-tenant sessions, and analyzes JS via real REA",
    async () => {
      // Upload a target JS bundle for Tenant A
      const uploadRes = await fetch(`${gateway.url}/api/v1/artifacts`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${TENANT_A_KEY}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          filename: "service.js",
          content: [
            'export async function login(email, password) {',
            '  const res = await fetch("https://auth.example.com/api/login", {',
            '    method: "POST",',
            '    body: JSON.stringify({ email, password }),',
            "  });",
            "  return res.json();",
            "}",
          ].join("\n"),
        }),
      });
      expect(uploadRes.status).toBe(201);
      const artifact = (await uploadRes.json()) as {
        id: string;
        entryPath: string;
        virtualPath: string;
      };

      // Connect Tenant A via Streamable HTTP MCP SDK client
      const transportA = new StreamableHTTPClientTransport(new URL(`${gateway.url}/mcp`), {
        requestInit: {
          headers: { Authorization: `Bearer ${TENANT_A_KEY}` },
        },
      });
      const clientA = new Client({ name: "tenant-a-test", version: "0.1.0" });
      await clientA.connect(transportA);

      try {
        const sessionIdA = transportA.sessionId;
        expect(sessionIdA).toBeTruthy();

        // Cross-tenant session hijacking attempt by Tenant B must fail with 404
        const hijackAttempt = await fetch(`${gateway.url}/mcp`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${TENANT_B_KEY}`,
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            "mcp-session-id": sessionIdA!,
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 99,
            method: "tools/list",
            params: {},
          }),
        });
        expect(hijackAttempt.status).toBe(404);

        // Verify filtered tool catalog
        const toolList = await clientA.listTools();
        const names = new Set(toolList.tools.map((t) => t.name));
        expect(names.has("list_tenant_artifacts")).toBe(true);
        expect(names.has("get_tenant_artifact")).toBe(true);
        expect(names.has("analyze_javascript_application")).toBe(true);
        expect(names.has("recover_javascript_sources")).toBe(true);
        expect(names.has("trace_web_source_location")).toBe(true);
        expect(names.has("inspect_electron_fuses")).toBe(true);
        expect(names.has("start_frida_session")).toBe(false);
        expect(names.has("open_binary")).toBe(false);
        expect(names.has("analyze_web_bundle")).toBe(false);
        expect(names.has("capture_process_scenario")).toBe(false);

        // Direct call to disallowed tool must fail
        await expect(
          clientA.callTool({ name: "start_frida_session", arguments: {} }),
        ).rejects.toThrow(/not enabled/i);

        // Traversal attempt must fail with sandbox_violation
        const traversalResult = await clientA.callTool({
          name: "analyze_javascript_application",
          arguments: { input_path: "/artifacts/../../etc/passwd" },
        });
        expect(traversalResult.isError).toBe(true);
        const traversalText = (
          traversalResult.content as Array<{ text?: string }>
        )[0]?.text ?? "";
        expect(traversalText).toContain("sandbox_violation");

        // Real static JS analysis through REA worker subprocess!
        // analyze_javascript_application expects a directory or .asar file, so pass virtualPath.
        const analysis = await clientA.callTool({
          name: "analyze_javascript_application",
          arguments: { input_path: artifact.virtualPath, detail: "summary" },
        });
        expect(analysis.isError).toBeFalsy();
        const analysisText = (
          analysis.content as Array<{ text?: string }>
        )[0]?.text ?? "";
        expect(analysisText).toContain("evidence_id");
        // Verify host filesystem path is scrubbed to virtual path
        expect(analysisText).not.toContain(dataDir);
        expect(analysisText).toContain(artifact.virtualPath);
      } finally {
        await clientA.close();
      }
    },
    30_000,
  );
});
