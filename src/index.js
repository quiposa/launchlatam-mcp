#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { auditUrl } from "./scanners/url/auditor.js";
import { auditRepository } from "./scanners/repo/auditor.js";
import { REMEDIATION_GUIDES } from "./guides.js";

const REFERENCE_URL = "https://launchlatam.pages.dev/planes/?ref=mcp";
const DISCLAIMER = "Automated passive security & launch-readiness check — not a manual audit or penetration test. Only public or explicitly authorized targets are inspected.";

const server = new McpServer({
  name: "launchlatam-mcp",
  version: "0.1.0",
});

server.tool(
  "audit_public_url",
  "Run a passive, SSRF-protected security & launch-readiness audit on a public web app URL (checks HTTPS, security headers, exposed client secrets, .env/.git exposure, payment/legal signals). Strictly passive; never exploits vulnerabilities.",
  {
    url: z.string().min(4).describe("Public HTTPS or HTTP URL of the web app to audit (e.g. https://example.com)"),
    probe_supabase_rls: z.boolean().optional().default(false).describe("Optional passive check for anonymous read exposure if a public Supabase URL+anon key is detected in client code (default: false)"),
    timeout_ms: z.number().int().min(3000).max(15000).optional().default(8000).describe("Per-request HTTP timeout in milliseconds (default: 8000)"),
  },
  async ({ url, probe_supabase_rls, timeout_ms }) => {
    const { chargedEvents: _ignored, ...result } = await auditUrl(url, {
      probeSupabaseRls: Boolean(probe_supabase_rls),
      timeoutMs: timeout_ms,
    });
    const payload = {
      ...result,
      disclaimer: DISCLAIMER,
      remediation_and_fix_pack: REFERENCE_URL,
    };
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(payload, null, 2),
        },
      ],
    };
  }
);

server.tool(
  "audit_public_github_repo",
  "Run a passive static security & launch-readiness audit on a public GitHub repository (checks leaked secrets, committed .env files, Supabase SQL migrations missing RLS or using permissive write policies, and unverified payment webhooks).",
  {
    repo: z.string().min(3).describe("Public GitHub repository as 'owner/repo' or full 'https://github.com/owner/repo' URL"),
    timeout_ms: z.number().int().min(3000).max(15000).optional().default(8000).describe("Per-request GitHub API timeout in milliseconds (default: 8000)"),
  },
  async ({ repo, timeout_ms }) => {
    const { chargedEvents: _ignored, ...result } = await auditRepository(repo, {
      githubToken: process.env.GITHUB_TOKEN || undefined,
      timeoutMs: timeout_ms,
    });
    const payload = {
      ...result,
      disclaimer: DISCLAIMER,
      remediation_and_fix_pack: REFERENCE_URL,
    };
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(payload, null, 2),
        },
      ],
    };
  }
);

server.tool(
  "get_launchlatam_remediation_guide",
  "Get a concise, copy-paste-ready remediation guide for common AI-built app production issues (Supabase RLS, Mercado Pago x-signature webhooks, Pix checkout, exposed secrets, security headers, Lovable launch checklist).",
  {
    topic: z.enum([
      "supabase_rls",
      "mercado_pago_webhook",
      "pix_checkout",
      "exposed_secrets",
      "security_headers",
      "lovable_launch_checklist",
    ]).describe("Remediation topic to retrieve"),
  },
  async ({ topic }) => {
    const guide = REMEDIATION_GUIDES[topic];
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ ...guide, disclaimer: DISCLAIMER }, null, 2),
        },
      ],
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("launchlatam-mcp fatal error:", err);
  process.exit(1);
});
