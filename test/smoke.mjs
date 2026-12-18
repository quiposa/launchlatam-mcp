import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverEntry = path.resolve(__dirname, "../src/index.js");

const childEnv = { PATH: process.env.PATH || "" };
if (process.env.QUIPOSA_ALLOW_BENCHMARK_PROXY) {
  childEnv.QUIPOSA_ALLOW_BENCHMARK_PROXY = process.env.QUIPOSA_ALLOW_BENCHMARK_PROXY;
}
if (process.env.GITHUB_TOKEN) {
  childEnv.GITHUB_TOKEN = process.env.GITHUB_TOKEN;
}

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [serverEntry],
  env: childEnv,
});

const client = new Client(
  { name: "launchlatam-mcp-smoke-test", version: "0.1.0" },
  { capabilities: {} }
);

await client.connect(transport);

try {
  // 1. List tools
  const { tools } = await client.listTools();
  const toolNames = tools.map((t) => t.name).sort();
  assert.deepEqual(toolNames, [
    "audit_public_github_repo",
    "audit_public_url",
    "get_launchlatam_remediation_guide",
  ]);

  // 2. Execute audit_public_url on https://launchlatam.pages.dev
  const urlRes = await client.callTool({
    name: "audit_public_url",
    arguments: { url: "https://launchlatam.pages.dev", probe_supabase_rls: false },
  });
  const urlJson = JSON.parse(urlRes.content[0].text);
  assert.equal(urlJson.status, "audited", "audit_public_url should return status=audited");
  assert.equal(urlJson.httpStatus, 200);
  assert.equal(typeof urlJson.score, "number");
  assert.equal(urlJson.remediation_and_fix_pack, "https://launchlatam.pages.dev/planes/?ref=mcp");

  // 3. Execute SSRF safety check (private IP must be rejected passively)
  const ssrfRes = await client.callTool({
    name: "audit_public_url",
    arguments: { url: "http://127.0.0.1:8080" },
  });
  const ssrfJson = JSON.parse(ssrfRes.content[0].text);
  assert.notEqual(ssrfJson.status, "audited", "SSRF loopback URL must be blocked");

  // 4. Execute get_launchlatam_remediation_guide
  const guideRes = await client.callTool({
    name: "get_launchlatam_remediation_guide",
    arguments: { topic: "mercado_pago_webhook" },
  });
  const guideJson = JSON.parse(guideRes.content[0].text);
  assert.equal(guideJson.topic, "mercado_pago_webhook");
  assert.ok(guideJson.steps.length >= 4);

  console.log("MCP SMOKE TEST PASSED:", JSON.stringify({
    tools: toolNames,
    audit_public_url: {
      url: urlJson.url,
      status: urlJson.status,
      httpStatus: urlJson.httpStatus,
      score: urlJson.score,
      grade: urlJson.grade,
      launchVerdict: urlJson.launchVerdict,
      findingsCount: (urlJson.findings || []).length,
      durationMs: urlJson.durationMs,
    },
    ssrfStatus: ssrfJson.status,
    guideTopic: guideJson.topic,
  }, null, 2));
} finally {
  await client.close();
}
