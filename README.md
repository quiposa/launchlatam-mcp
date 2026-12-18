# launchlatam-mcp

Standalone Model Context Protocol (MCP) server by **Quiposa / LaunchLatam** for passive security & launch-readiness audits of AI-built web apps (Lovable, Bolt, Cursor, v0 + Supabase + Mercado Pago / Pix / Stripe) and public GitHub repositories.

> **Passive & Authorized Only:** Performs read-only HTTP header/HTML/public-bundle checks and public GitHub API static analysis. Blocks private/loopback IPs (SSRF protection) and never exploits vulnerabilities or accesses private data.

## Exposed Tools

| Tool | Purpose |
|---|---|
| `audit_public_url` | Passive security & launch-readiness scan of a public URL (HTTPS, headers, exposed client secrets, `.env`/`.git` exposure, payment/legal signals, optional passive Supabase anon probe). |
| `audit_public_github_repo` | Passive static scan of a public GitHub repository (`owner/repo`) for leaked secrets, missing Supabase RLS in SQL migrations, permissive write policies, and unverified payment webhooks. |
| `get_launchlatam_remediation_guide` | Structured remediation guides & code snippets for `supabase_rls`, `mercado_pago_webhook`, `pix_checkout`, `exposed_secrets`, `security_headers`, and `lovable_launch_checklist`. |

## Quick Start (Stdio)

### Claude Desktop / Cursor / Windsurf
```json
{
  "mcpServers": {
    "launchlatam": {
      "command": "npx",
      "args": ["-y", "launchlatam-mcp"]
    }
  }
}
```

### Local Development
```bash
npm install
npm test
npm start
```

### Docker
```bash
docker build -t launchlatam-mcp .
docker run --rm -i launchlatam-mcp
```

## Links
- Free browser scanner: https://launchlatam.pages.dev/escaneo/
- Fix Pack ($29 USD) & Supabase RLS + Mercado Pago Security Kit: https://launchlatam.pages.dev/planes/?ref=mcp
