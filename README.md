# rea-saas-mcp

Multi-tenant **Remote MCP (Streamable HTTP) plugin** that wraps [morluto/rea](https://github.com/morluto/rea) (`rea-agents`) for **static JavaScript, Electron, web bundle, and source map analysis** inside SaaS products.

Upstream REA's built-in `--http` mode is single-tenant, unauthenticated, and shares active target/Evidence state across sessions (per [REA's security policy](https://github.com/morluto/rea/blob/main/SECURITY.md)). `rea-saas-mcp` adds the SaaS control plane required to expose REA safely over HTTP:

- **Per-tenant authentication** — Bearer token or `X-API-Key` verified with constant-time SHA-256 comparison (`apiKeySha256` recommended).
- **Strict tenant isolation** — Every active tenant gets its own workspace directory (`/data/tenants/<id>`) and its own dedicated `rea mcp` stdio worker subprocess with stripped environment variables (no gateway secrets leaked into workers) and isolated `HOME`/`TMPDIR`/`cwd`.
- **Streamable HTTP session binding** — Each `Mcp-Session-Id` is strictly bound to its owning `tenantId`; cross-tenant session reuse is rejected with `404`.
- **Curated static tool allowlist** — Exposes only static JS/Electron/web-bundle/source-map, artifact, and Evidence tools. Native decompilers, debuggers, Frida, live browser/CDP tools, ADB, and runtime execution tools are blocked by default.
- **Virtual path sandboxing & scrubbing** — Callers pass `/artifacts/<id>/...` (read-only) and `/outputs/...` (write-only). Path traversal (`..`), null bytes, Windows drive paths, arbitrary absolute paths, and symlink escapes are blocked; real host paths are scrubbed out of tool results.
- **Artifact Upload API with zip-slip/zip-bomb guards** — Upload single JS/MJS/CJS/MAP/ASAR/JSON/HTML files or ZIP archives with streaming extraction, symlink rejection, entry count caps, and per-tenant storage quotas.
- **Rate limiting, concurrency caps, & idle worker eviction** — Sliding-window per-tenant rate limits (`429` + `Retry-After`), max concurrent tool calls per tenant, max active workers, and automatic idle TTL cleanup.

## Quick Start

```bash
git clone https://github.com/rprime950-creator/rea-saas-mcp.git
cd rea-saas-mcp
npm install --ignore-scripts
npm run build
```

Generate a SHA-256 API key hash for a tenant:

```bash
API_KEY="sk_live_$(openssl rand -hex 24)"
KEY_HASH=$(node -e "console.log(require('crypto').createHash('sha256').update(process.argv[1]).digest('hex'))" "$API_KEY")
echo "API_KEY=$API_KEY"
echo "KEY_HASH=$KEY_HASH"
```

Run the gateway:

```bash
export REA_SAAS_TENANTS_JSON="[{\"id\":\"acme\",\"name\":\"Acme Corp\",\"apiKeySha256\":\"$KEY_HASH\"}]"
export HOST=127.0.0.1
export PORT=3100
npm start
```

Or deploy with Docker Compose:

```bash
cp .env.example .env
# Edit .env with your tenant API key SHA-256 hashes
docker compose up -d --build
```

## Architecture

```text
SaaS Agent / MCP Client (Claude, Cursor, OpenAI, LangGraph, custom SaaS)
        │  HTTPS (reverse proxy) + Authorization: Bearer <api-key>
        ▼
┌─────────────────────────────────────────────────────────────┐
│ rea-saas-mcp (Streamable HTTP + Artifact REST API)          │
│  • Host / Origin CORS allowlist + SHA-256 timing-safe auth  │
│  • Per-tenant sliding-window rate limiter & audit logging   │
│  • /api/v1/artifacts (upload, safe zip extract, list, del)  │
│  • /mcp (tenant-bound Streamable HTTP sessions)             │
│  • Static JS/Electron/source-map tool allowlist             │
│  • Virtual /artifacts & /outputs path sandbox + scrubber    │
└─────────────────────────┬───────────────────────────────────┘
                          │ stdio (isolated env, cwd, HOME, TMPDIR)
            ┌─────────────┴─────────────┐
            ▼                           ▼
   rea mcp (tenant-a)          rea mcp (tenant-b)
   /data/tenants/tenant-a      /data/tenants/tenant-b
```

## API Endpoints

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/healthz` | No | Liveness probe |
| `GET` | `/readyz` | No | Readiness probe with active worker/session counts |
| `GET` | `/api/v1/info` | Yes | Tenant metadata, limits, and enabled tool list |
| `POST` | `/api/v1/artifacts` | Yes | Upload an artifact (JSON `{ filename, content \| contentBase64 }` or raw binary with `?filename=` / `X-Filename`) |
| `GET` | `/api/v1/artifacts` | Yes | List the tenant's uploaded artifacts |
| `GET` | `/api/v1/artifacts/:id` | Yes | Inspect artifact metadata and extracted file list |
| `DELETE` | `/api/v1/artifacts/:id` | Yes | Delete an artifact |
| `POST/GET/DELETE` | `/mcp` | Yes | Streamable HTTP MCP endpoint |

### Upload a JS Bundle or ZIP

JSON upload:

```bash
curl -X POST http://127.0.0.1:3100/api/v1/artifacts \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "filename": "app.js",
    "content": "export const api = \"https://example.com/v1/orders\";"
  }'
```

Binary / ZIP upload (automatically extracted safely into `/artifacts/<id>`):

```bash
curl -X POST "http://127.0.0.1:3100/api/v1/artifacts?filename=dist.zip" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/zip" \
  --data-binary @dist.zip
```

## Connecting an MCP Client

### Standard Remote MCP Config

```json
{
  "mcpServers": {
    "rea-saas": {
      "type": "streamable-http",
      "url": "https://your-gateway.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${REA_SAAS_API_KEY}"
      }
    }
  }
}
```

### TypeScript (`@modelcontextprotocol/sdk`)

```ts
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const transport = new StreamableHTTPClientTransport(
  new URL("https://your-gateway.example.com/mcp"),
  {
    requestInit: {
      headers: { Authorization: `Bearer ${process.env.REA_SAAS_API_KEY}` },
    },
  },
);

const client = new Client({ name: "my-saas-agent", version: "1.0.0" });
await client.connect(transport);

const artifacts = await client.callTool({ name: "list_tenant_artifacts", arguments: {} });
const result = await client.callTool({
  name: "analyze_javascript_application",
  arguments: {
    // Pass the artifact directory (or an .asar file path)
    input_path: "/artifacts/<artifact-id>",
    detail: "summary",
  },
});
```

## Enabled Tools (Default Allowlist)

Built-in workspace tools:
- `list_tenant_artifacts`
- `get_tenant_artifact`

Allowlisted REA static tools:
- **JS / Electron / Web bundles / Source maps**: `analyze_javascript_application`, `recover_javascript_sources`, `inspect_electron_fuses`, `inspect_v8_code_cache`, `trace_web_source_location`, `trace_web_module_imports`, `trace_application_feature`, `trace_javascript_semantics`, `compare_application_versions`, `compare_source_to_bundle`, `compare_javascript_export_shapes`, `compare_static_and_observed_endpoints`, `export_web_scripts`
- **Artifacts & API contracts**: `inspect_artifact`, `extract_artifact`, `compare_artifacts`, `cluster_artifacts`, `inspect_api_contract`
- **Evidence & investigation state**: `inspect_analysis_view`, `get_evidence_bundle`, `export_evidence_bundle`, `import_evidence_bundle`, `compare_bundles`, `list_unknowns`, `record_unknown`, `update_unknown`, `verify_unknown_resolution`
- **Read-only guidance & session status**: `search_guidance`, `read_guidance_section`, `binary_session`

Tune per deployment with `BLOCKED_TOOLS` / `EXTRA_ALLOWED_TOOLS` or per tenant with `disabledTools`.

## Production Deployment Checklist

- **Terminate TLS** in front of the gateway (e.g., Caddy, Nginx, Cloud Run, ALB, or Cloudflare).
- **Use `apiKeySha256`** instead of plaintext `apiKey` in `REA_SAAS_TENANTS_JSON`.
- **Set `ALLOWED_HOSTS` and `ALLOWED_ORIGINS`** explicitly if browser-based clients connect directly.
- **Run untrusted tenant inputs in isolated compute** (container/gVisor/Firecracker/VM). Although static JS analysis does not execute target scripts, defense-in-depth is recommended for multi-tenant SaaS.
- **Horizontal scaling**: replace the in-memory `TenantRateLimiter` and sticky MCP session map with Redis + session affinity if running multiple replicas.

## Development

```bash
npm run typecheck
npm run build
npm test
```

## License

MIT. Powered by [morluto/rea](https://github.com/morluto/rea) (`rea-agents`, MIT).
