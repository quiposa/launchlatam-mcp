# LaunchLatam MCP Server — Directory Submission Metadata

Ready-to-submit metadata for **Smithery**, **Glama**, and **mcp.so**.
Zero-cost distribution channel targeting AI coding agents (Cursor, Claude Desktop, Windsurf, Cline) and vibe-coding builders.

---

## Core Listing Fields (Shared Across All 3 Directories)

- **Server Name:** `launchlatam-mcp` (Display Name: **LaunchLatam AI App Security & Launch Auditor**)
- **Publisher / Organization:** Quiposa / LaunchLatam
- **Homepage URL:** `https://launchlatam.pages.dev/planes/?ref=mcp`
- **Repository URL:** `https://github.com/<QUIPOSA_ORG>/launchlatam-mcp` *(fill after pushing repo)*
- **npm Package:** `launchlatam-mcp` *(name verified available on npm)*
- **Transport:** `stdio` (Node.js >= 18, Docker-ready via `Dockerfile` + `smithery.yaml`)
- **License:** MIT
- **Pricing:** Free & Open-Source MCP server (optional paid Fix Pack $29 USD & Production Security Kits at LaunchLatam)
- **Short Tagline (<= 80 chars):**
  `Passive security & launch-readiness auditor for AI-built apps & GitHub repos.`
- **Full Description:**
  LaunchLatam MCP gives AI coding assistants (Cursor, Claude Desktop, Windsurf, Cline) three passive, read-only tools to catch production blockers before shipping AI-built apps (Lovable, Bolt, Cursor, v0 + Supabase + Mercado Pago / Pix / Stripe):
  1. `audit_public_url` — SSRF-protected passive scan of any public URL for HTTPS, security headers, leaked client keys, `.env`/`.git` exposure, and payment/legal readiness.
  2. `audit_public_github_repo` — Passive static scan of any public GitHub repo for committed secrets, Supabase SQL migrations missing RLS or using permissive write policies, and unverified payment webhooks.
  3. `get_launchlatam_remediation_guide` — Copy-paste remediation playbooks for Supabase RLS, Mercado Pago `x-signature` webhooks, Pix checkout, security headers, and launch checklists.
- **Categories / Tags:** `security`, `developer-tools`, `supabase`, `audit`, `vibe-coding`, `lovable`, `mercadopago`, `github`, `devops`

---

## 1. Smithery (https://smithery.ai)
- **Submission URL:** https://smithery.ai/new
- **Requirements Already Met:**
  - `smithery.yaml` present at repo root (stdio transport + optional `githubToken` configSchema).
  - `Dockerfile` present at repo root (non-root `node:22-alpine`).
- **Steps for Rodrigo (once GitHub repo is pushed):**
  1. Go to https://smithery.ai/new and connect the public `launchlatam-mcp` GitHub repository.
  2. Smithery auto-reads `smithery.yaml` and `Dockerfile`.
  3. Paste the **Short Tagline**, **Full Description**, and **Homepage URL** above and publish.

## 2. Glama (https://glama.ai/mcp/servers)
- **Submission URL:** https://glama.ai/mcp/servers (click **Add Server** / submit GitHub repo URL)
- **Requirements Already Met:**
  - Clean `README.md` with tool table and JSON config snippet.
  - `Dockerfile` present for Glama automated container inspection & security score.
  - MIT `LICENSE` present.
- **Steps for Rodrigo (once GitHub repo is pushed):**
  1. Submit `https://github.com/<QUIPOSA_ORG>/launchlatam-mcp`.
  2. Verify Glama builds the Dockerfile and lists all 3 tools.

## 3. mcp.so (https://mcp.so)
- **Submission URL:** https://mcp.so/submit
- **Fields to Paste:**
  - **Name:** LaunchLatam AI App Security & Launch Auditor
  - **Server URL / Repo:** `https://github.com/<QUIPOSA_ORG>/launchlatam-mcp`
  - **Category:** Security / Developer Tools
  - **Description:** Paste **Full Description** above.
  - **Install Command:** `npx -y launchlatam-mcp`
