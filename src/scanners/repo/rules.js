// Quiposa GitHub Repository Auditor — Pure detection rules, repo parser, SQL RLS & webhook checks.
// Reuses LaunchLatam's proven repo scanner rules (/workspace/launchlatam/site/assets/scan.js).
// Never stores or returns raw secret values; all evidence is masked.

export const UA = "QuiposaGitHubRepoAuditor/1.0 (+https://launchlatam.pages.dev)";

export function parseRepoInput(raw) {
  const v = String(raw || "")
    .trim()
    .replace(/\.git$/i, "")
    .replace(/\/+$/, "");
  if (!v || v.length > 300) return null;
  const m =
    v.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/.*)?$/i) ||
    v.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
  if (!m) return null;
  return { owner: m[1], repo: m[2], slug: `${m[1]}/${m[2]}` };
}

export function mask(s) {
  s = String(s || "");
  if (s.length >= 20) return s.slice(0, 6) + "…" + s.slice(-4);
  if (s.length >= 8) return s.slice(0, 4) + "…";
  return "…";
}

function b64urlDecode(p) {
  p = p.replace(/-/g, "+").replace(/_/g, "/");
  p += "===".slice((p.length + 3) % 4);
  try {
    return Buffer.from(p, "base64").toString("utf8");
  } catch {
    return "";
  }
}

export function jwtPayload(jwt) {
  const parts = String(jwt).split(".");
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(b64urlDecode(parts[1]));
  } catch {
    return null;
  }
}

export const SECRET_DETECTORS = [
  { id: "stripe_secret", category: "secrets", sev: "critical", title: "Live Stripe secret key committed to repository", re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}/g },
  { id: "stripe_test_secret", category: "secrets", sev: "high", title: "Test Stripe secret key committed to repository", re: /\bsk_test_[0-9a-zA-Z]{16,}/g },
  { id: "mp_access_token", category: "secrets", sev: "critical", title: "Live Mercado Pago access token committed to repository", re: /\bAPP_USR-\d{10,20}-\d{6}-[a-f0-9]{32}-\d{6,12}\b/g },
  { id: "mp_test_access_token", category: "secrets", sev: "high", title: "Test Mercado Pago access token committed to repository", re: /\bTEST-\d{10,20}-\d{6}-[a-f0-9]{32}-\d{6,12}\b/g },
  { id: "supabase_secret_key", category: "supabase", sev: "critical", title: "Supabase secret key (sb_secret_) committed to repository", re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  { id: "openai_key", category: "secrets", sev: "critical", title: "OpenAI API key committed to repository", re: /\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|\bsk-[A-Za-z0-9]{48}\b/g },
  { id: "anthropic_key", category: "secrets", sev: "critical", title: "Anthropic Claude API key committed to repository", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: "aws_access_key", category: "secrets", sev: "high", title: "AWS Access Key ID committed to repository", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "github_token", category: "secrets", sev: "critical", title: "GitHub personal access token committed to repository", re: /\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}/g },
  { id: "resend_key", category: "secrets", sev: "high", title: "Resend API key committed to repository", re: /\bre_[A-Za-z0-9_]{24,}\b/g },
  { id: "sendgrid_key", category: "secrets", sev: "critical", title: "SendGrid API key committed to repository", re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}\b/g },
  { id: "slack_token", category: "secrets", sev: "high", title: "Slack token committed to repository", re: /\bxox[baprs]-[0-9A-Za-z-]{18,}\b/g },
  { id: "db_connection_string", category: "secrets", sev: "critical", title: "Database connection string with credentials committed", re: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql):\/\/[^:\s"'`]+:[^@\s"'`]+@[^\s"'`]+/g },
  { id: "private_key", category: "secrets", sev: "critical", title: "PEM private key committed to repository", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
];

const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
const CLIENT_ENV_SECRET_RE = /\b(?:VITE|NEXT_PUBLIC|REACT_APP|PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET_KEY|PRIVATE_KEY|ACCESS_TOKEN|API_SECRET)\b/g;

export function scanFileContent(text, filePath) {
  const findings = [];
  for (const d of SECRET_DETECTORS) {
    d.re.lastIndex = 0;
    let m;
    let n = 0;
    while ((m = d.re.exec(text)) && n < 3) {
      n++;
      findings.push({
        id: d.id,
        category: d.category,
        severity: d.sev,
        title: d.title,
        evidence: d.id === "private_key" ? "-----BEGIN…KEY-----" : mask(m[0]),
        where: filePath,
      });
    }
  }

  JWT_RE.lastIndex = 0;
  let m;
  let n = 0;
  while ((m = JWT_RE.exec(text)) && n < 15) {
    n++;
    const payload = jwtPayload(m[0]);
    if (payload?.role === "service_role") {
      findings.push({
        id: "supabase_service_role",
        category: "supabase",
        severity: "critical",
        title: "Supabase service_role JWT committed to repository (bypasses all RLS)",
        evidence: mask(m[0]),
        where: filePath,
      });
    }
  }

  CLIENT_ENV_SECRET_RE.lastIndex = 0;
  n = 0;
  while ((m = CLIENT_ENV_SECRET_RE.exec(text)) && n < 3) {
    n++;
    findings.push({
      id: "client_env_secret_name",
      category: "secrets",
      severity: "high",
      title: "Secret-like environment variable exposed to client bundle via VITE_/NEXT_PUBLIC_ prefix",
      evidence: m[0],
      where: filePath,
    });
  }

  if (/["'`]\/api\/(?:debug|seed|test-data)\b/.test(text)) {
    findings.push({
      id: "debug_route_exposed",
      category: "exposure",
      severity: "medium",
      title: "Debug or seed API route found in source code",
      where: filePath,
    });
  }

  return findings;
}

export function extractSqlTablesAndPolicies(sqlText, filePath) {
  const createdTables = [];
  const createRe = /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?"?([a-zA-Z0-9_]+)"?/gi;
  let m;
  while ((m = createRe.exec(sqlText))) {
    createdTables.push({ table: m[1], where: filePath });
  }
  const hasPermissivePolicy = /create\s+policy[\s\S]{0,400}?using\s*\(\s*true\s*\)/i.test(sqlText) || /\busing\s*\(\s*true\s*\)/i.test(sqlText);
  return { createdTables, hasPermissivePolicy };
}

export function hasRlsEnabledForTable(allSqlText, tableName) {
  const escaped = tableName.replace(/[.*+?^$()|[\]\\]/g, "\\$&");
  return new RegExp(`alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:public\\.)?"?${escaped}"?\\s+enable\\s+row\\s+level\\s+security`, "i").test(allSqlText);
}

export function checkWebhookVerification(text, filePath) {
  const looksLikeWebhook =
    /webhook/i.test(filePath) &&
    /stripe|mercadopago|mercado_pago|whop|paddle|lemonsqueezy|payment|checkout/i.test(text);
  if (!looksLikeWebhook) return null;
  const hasVerification =
    /constructEvent|stripe-signature|x-signature|createHmac|crypto\.subtle|verifySignature|webhook_secret|WEBHOOK_SECRET|svix/i.test(text);
  if (hasVerification) return null;
  return {
    id: "webhook_unverified",
    category: "payments",
    severity: "high",
    title: "Payment webhook handler appears to lack cryptographic signature verification",
    where: filePath,
  };
}

export function detectStackFromRepo(paths, joinedCode) {
  const stack = new Set();
  const hasPath = (re) => paths.some((p) => re.test(p));
  if (hasPath(/supabase\/migrations\/|supabase\/functions\//i) || /@supabase\/supabase-js|supabase\.co/i.test(joinedCode)) stack.add("Supabase");
  if (hasPath(/next\.config\./i) || /"next"\s*:/i.test(joinedCode)) stack.add("Next.js");
  if (hasPath(/vite\.config\./i) || /"vite"\s*:/i.test(joinedCode)) stack.add("Vite");
  if (/lovable-tagger|gptengineer|lovable\.dev/i.test(joinedCode)) stack.add("Lovable");
  if (/stackblitz|bolt\.new/i.test(joinedCode)) stack.add("Bolt.new");
  if (hasPath(/wrangler\.toml|_headers/i)) stack.add("Cloudflare");
  if (hasPath(/vercel\.json/i)) stack.add("Vercel");
  if (hasPath(/netlify\.toml/i)) stack.add("Netlify");
  if (hasPath(/\.tsx?$/i)) stack.add("TypeScript");
  if (hasPath(/\.py$/i)) stack.add("Python");
  return [...stack];
}

const REMEDIATIONS = {
  committed_env_file:
    "IMMEDIATE: Remove the committed .env file from git (git rm --cached .env), add .env* (except .env.example) to .gitignore, and rotate every credential that was ever committed.",
  supabase_service_role:
    "IMMEDIATE: Rotate your Supabase service_role key in Project Settings > API and load it strictly from server-side environment variables.",
  supabase_sql_missing_rls:
    "Add a migration enabling Row Level Security on every public table:\nALTER TABLE public.<table_name> ENABLE ROW LEVEL SECURITY;\nCREATE POLICY 'Users access own rows' ON public.<table_name> FOR ALL TO authenticated USING (auth.uid() = user_id);",
  supabase_permissive_rls:
    "Replace USING (true) policies on user/payment tables with explicit ownership checks such as USING (auth.uid() = user_id).",
  webhook_unverified:
    "Verify the webhook HMAC signature (stripe.webhooks.constructEvent for Stripe or x-signature HMAC-SHA256 for Mercado Pago) using raw request body bytes before updating orders or subscriptions.",
  client_env_secret_name:
    "Rename secret env vars to remove VITE_/NEXT_PUBLIC_ prefixes so bundlers never inline them into client JavaScript.",
  headers_config_missing:
    "Add a _headers (Cloudflare Pages), vercel.json, or netlify.toml config setting Content-Security-Policy, HSTS, X-Content-Type-Options, and Referrer-Policy.",
  legal_missing:
    "Add Privacy Policy and Terms of Service pages before accepting signups or payments.",
  debug_route_exposed:
    "Remove or guard debug/seed endpoints with production environment checks and admin authentication before deploying.",
};

export function attachRemediation(finding) {
  if (finding.remediation) return finding;
  const rem = REMEDIATIONS[finding.id];
  return rem ? { ...finding, remediation: rem } : finding;
}

const SEV_WEIGHT = { critical: 30, high: 15, medium: 6, low: 2, info: 0, ok: 0 };
export const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, ok: 5 };

export function computeScore(findings) {
  return Math.max(0, Math.min(100, findings.reduce((s, f) => s - (SEV_WEIGHT[f.severity] || 0), 100)));
}

export function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}

export function launchVerdictFrom(findings, score) {
  if (findings.some((f) => f.severity === "critical")) return "DO_NOT_LAUNCH_CRITICAL_LEAK";
  if (findings.some((f) => f.severity === "high") || score < 70) return "NEEDS_FIXES_BEFORE_LAUNCH";
  if (score < 88) return "LAUNCHABLE_WITH_HARDENING";
  return "PRODUCTION_READY";
}
