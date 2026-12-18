// Quiposa AI App Auditor — Pure rules, SSRF guard, secret detectors, stack detection & remediation.
// Reuses and extends LaunchLatam's battle-tested scanner rules. Never stores or outputs raw secret values.

export const UA = "QuiposaAIAppAuditor/1.0 (+https://launchlatam.pages.dev)";

export const LIMITS = Object.freeze({
  defaultTimeoutMs: 8000,
  maxRedirects: 3,
  maxJsDefault: 10,
  maxFileBytes: 2 * 1024 * 1024,
  maxTotalBytes: 6 * 1024 * 1024,
  maxUrlLength: 2048,
});

// ---------- SSRF guard ----------
const BLOCKED_SUFFIXES = [
  "localhost", "local", "internal", "intranet", "lan", "home", "corp", "private", "localdomain",
  "home.arpa", "arpa", "test", "example", "invalid", "onion", "alt",
];
const BLOCKED_DOMAINS = [
  "nip.io", "sslip.io", "xip.io", "traefik.me", "localtest.me", "lvh.me", "vcap.me", "lacolhost.com",
];
const NUMERIC_HOST = /^(0x[0-9a-f]*|\d+)(\.(0x[0-9a-f]*|\d+)){0,3}\.?$/i;

export function isIPv4(h) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(h || ""));
  if (!m) return false;
  return m.slice(1).every((x) => Number(x) <= 255);
}

export function isIPv6Literal(h) {
  return String(h || "").startsWith("[") || String(h || "").includes(":");
}

export function isPrivateIPv4(ip) {
  if (!isIPv4(ip)) return true;
  const [a, b, c] = ip.split(".").map(Number);
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  );
}

export function isPrivateIPv6(ip) {
  const h = String(ip).toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (/(\d+\.\d+\.\d+\.\d+)$/.test(h)) return true;
  const first = parseInt(h.split(":")[0] || "0", 16) || 0;
  if ((first & 0xe000) !== 0x2000) return true;
  if (h.startsWith("2001:db8") || h.startsWith("2001:0db8")) return true;
  if (/^2001:0{0,4}:/.test(h) || h.startsWith("2001::")) return true;
  if (h.startsWith("2002:")) return true;
  return false;
}

export function isPrivateIp(ip) {
  return isIPv4(ip) ? isPrivateIPv4(ip) : isPrivateIPv6(ip);
}

function rawHost(input) {
  const m = String(input).trim().match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i);
  if (!m) return "";
  return m[1].replace(/^.*@/, "").replace(/:\d*$/, "").toLowerCase();
}

export function checkHostname(hostname) {
  let h = String(hostname || "").toLowerCase();
  if (h.endsWith(".")) h = h.slice(0, -1);
  if (!h || h.length > 253) return { ok: false, reason: "invalid_url" };
  if (isIPv6Literal(h) || isIPv4(h) || NUMERIC_HOST.test(h)) return { ok: false, reason: "blocked_target" };
  const labels = h.split(".");
  if (labels.length < 2) return { ok: false, reason: "blocked_target" };
  if (!labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return { ok: false, reason: "invalid_url" };
  const tld = labels[labels.length - 1];
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) return { ok: false, reason: "invalid_url" };
  for (const suf of BLOCKED_SUFFIXES) if (h === suf || h.endsWith("." + suf)) return { ok: false, reason: "blocked_target" };
  for (const d of BLOCKED_DOMAINS) if (h === d || h.endsWith("." + d)) return { ok: false, reason: "blocked_target" };
  return { ok: true, hostname: h };
}

export function checkTarget(input) {
  if (typeof input !== "string" || !input.trim()) return { ok: false, reason: "invalid_url" };
  let s = input.trim();
  if (s.length > LIMITS.maxUrlLength) return { ok: false, reason: "invalid_url" };
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = "https://" + s;
  if (/[\u0000-\u001f\\]/.test(s)) return { ok: false, reason: "invalid_url" };
  const raw = rawHost(s);
  if (raw && (NUMERIC_HOST.test(raw) || raw.startsWith("["))) return { ok: false, reason: "blocked_target" };
  let u;
  try {
    u = new URL(s);
  } catch {
    return { ok: false, reason: "invalid_url" };
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return { ok: false, reason: "invalid_url" };
  if (u.username || u.password) return { ok: false, reason: "invalid_url" };
  if (u.port !== "") return { ok: false, reason: "blocked_target" };
  const r = checkHostname(u.hostname);
  if (!r.ok) return r;
  u.hash = "";
  return { ok: true, url: u };
}

// ---------- registrable domain & same-site script extraction ----------
const MULTI_SUFFIX = new Set([
  "com.ar", "net.ar", "org.ar", "com.br", "net.br", "org.br", "com.bo", "com.py", "com.mx",
  "com.co", "com.pe", "com.uy", "com.ec", "co.uk", "org.uk", "com.au", "co.nz", "co.jp", "com.cl",
  "lovable.app", "lovableproject.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
  "github.io", "web.app", "firebaseapp.com", "replit.app", "repl.co", "onrender.com",
  "herokuapp.com", "fly.dev", "bolt.new", "stackblitz.io", "supabase.co", "railway.app", "up.railway.app",
]);

export function registrableDomain(host) {
  const labels = String(host).toLowerCase().replace(/\.$/, "").split(".");
  for (let n = 3; n >= 2; n--) {
    if (labels.length > n && MULTI_SUFFIX.has(labels.slice(-n).join("."))) return labels.slice(-(n + 1)).join(".");
  }
  return labels.slice(-2).join(".");
}

const APP_CDN = [/\.cloudfront\.net$/, /\.azureedge\.net$/, /\.b-cdn\.net$/, /\.vercel-storage\.com$/, /\.r2\.dev$/];

export function isSameSiteScript(scriptUrl, pageUrl) {
  let s, p;
  try {
    s = new URL(scriptUrl);
    p = new URL(pageUrl);
  } catch {
    return false;
  }
  if (s.protocol !== "https:" && s.protocol !== "http:") return false;
  if (registrableDomain(s.hostname) === registrableDomain(p.hostname)) return true;
  return APP_CDN.some((re) => re.test(s.hostname));
}

export function extractScriptUrls(html, pageUrl) {
  const out = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)/gi;
  const re2 = /<link\b[^>]*\brel\s*=\s*["']?(?:modulepreload|preload)["']?[^>]*>/gi;
  let m;
  while ((m = re.exec(html))) push(m[1]);
  while ((m = re2.exec(html))) {
    const tag = m[0];
    if (/\brel\s*=\s*["']?preload/i.test(tag) && !/\bas\s*=\s*["']?script/i.test(tag)) continue;
    const h = tag.match(/\bhref\s*=\s*["']?([^"'\s>]+)/i);
    if (h) push(h[1]);
  }
  function push(src) {
    try {
      const u = new URL(src.replace(/&amp;/g, "&"), pageUrl);
      u.hash = "";
      if (!out.includes(u.href)) out.push(u.href);
    } catch {
      /* ignore */
    }
  }
  return out;
}

export function extractChunkUrls(js, jsUrl) {
  const out = [];
  const re = /["'`]((?:\.{1,2}\/|\/)[A-Za-z0-9_\-./]+?\.m?js)["'`]/g;
  let m;
  let n = 0;
  while ((m = re.exec(js)) && n < 200) {
    n++;
    try {
      const u = new URL(m[1], jsUrl);
      if (!out.includes(u.href)) out.push(u.href);
    } catch {
      /* ignore */
    }
  }
  return out;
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

// ---------- Secret & credential detectors ----------
export const DETECTORS = [
  { id: "stripe_secret", category: "secrets", sev: "critical", title: "Live Stripe secret key exposed in frontend", re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}/g },
  { id: "stripe_test_secret", category: "secrets", sev: "high", title: "Test Stripe secret key exposed in frontend", re: /\bsk_test_[0-9a-zA-Z]{16,}/g },
  { id: "mp_access_token", category: "secrets", sev: "critical", title: "Live Mercado Pago access token exposed in frontend", re: /\bAPP_USR-\d{10,20}-\d{6}-[a-f0-9]{32}-\d{6,12}\b/g },
  { id: "mp_test_access_token", category: "secrets", sev: "high", title: "Test Mercado Pago access token exposed in frontend", re: /\bTEST-\d{10,20}-\d{6}-[a-f0-9]{32}-\d{6,12}\b/g },
  { id: "supabase_secret_key", category: "supabase", sev: "critical", title: "Supabase secret key (sb_secret_) exposed in frontend", re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  { id: "openai_key", category: "secrets", sev: "critical", title: "OpenAI API key exposed in frontend", re: /\bsk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|\bsk-[A-Za-z0-9]{48}\b/g },
  { id: "anthropic_key", category: "secrets", sev: "critical", title: "Anthropic Claude API key exposed in frontend", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: "aws_access_key", category: "secrets", sev: "high", title: "AWS Access Key ID exposed in frontend", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "github_token", category: "secrets", sev: "critical", title: "GitHub personal access token exposed in frontend", re: /\bgh[pousr]_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}/g },
  { id: "resend_key", category: "secrets", sev: "high", title: "Resend API key exposed in frontend", re: /\bre_[A-Za-z0-9_]{24,}\b/g },
  { id: "sendgrid_key", category: "secrets", sev: "critical", title: "SendGrid API key exposed in frontend", re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}\b/g },
  { id: "slack_token", category: "secrets", sev: "high", title: "Slack bot/user token exposed in frontend", re: /\bxox[baprs]-[0-9A-Za-z-]{18,}\b/g },
  { id: "clerk_secret", category: "secrets", sev: "critical", title: "Clerk secret key exposed in frontend", re: /\bsk_(?:live|test)_[A-Za-z0-9]{28,}\b/g },
  { id: "db_connection_string", category: "secrets", sev: "critical", title: "Database connection string with credentials exposed", re: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql):\/\/[^:\s"'`]+:[^@\s"'`]+@[^\s"'`]+/g },
  { id: "private_key", category: "secrets", sev: "critical", title: "PEM private key exposed in frontend", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { id: "google_api_key", category: "secrets", sev: "low", title: "Google API key present in frontend (verify HTTP referrer restrictions)", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
];

const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
const SUPABASE_URL_RE = /https:\/\/([a-z0-9]{20})\.supabase\.co\b/g;

function shortWhere(where) {
  try {
    const u = new URL(where);
    const p = u.pathname || "/";
    return p.length > 80 ? "…" + p.slice(-79) : p;
  } catch {
    return String(where || "");
  }
}

export function scanText(text, where) {
  const findings = [];
  const discoveredSupabase = { urls: [], anonKeys: [] };
  const w = shortWhere(where);

  for (const d of DETECTORS) {
    d.re.lastIndex = 0;
    let m;
    let n = 0;
    while ((m = d.re.exec(text)) && n < 5) {
      n++;
      // Avoid double-flagging stripe keys under generic clerk_secret pattern
      if (d.id === "clerk_secret" && /^sk_(?:live|test)_/.test(m[0])) continue;
      findings.push({
        id: d.id,
        category: d.category,
        severity: d.sev,
        title: d.title,
        evidence: d.id === "private_key" ? "-----BEGIN…KEY-----" : mask(m[0]),
        where: w,
      });
    }
  }

  JWT_RE.lastIndex = 0;
  let m;
  let n = 0;
  while ((m = JWT_RE.exec(text)) && n < 25) {
    n++;
    const payload = jwtPayload(m[0]);
    if (!payload) continue;
    if (payload.role === "service_role") {
      findings.push({
        id: "supabase_service_role",
        category: "supabase",
        severity: "critical",
        title: "Supabase service_role JWT exposed in client bundle (bypasses all RLS)",
        evidence: mask(m[0]),
        where: w,
      });
    } else if (payload.role === "anon" && payload.iss === "supabase") {
      if (!discoveredSupabase.anonKeys.includes(m[0])) discoveredSupabase.anonKeys.push(m[0]);
      findings.push({
        id: "supabase_anon_key",
        category: "supabase",
        severity: "info",
        title: "Supabase anon key detected (public by design — verify RLS on all tables)",
        evidence: mask(m[0]),
        where: w,
      });
    }
  }

  SUPABASE_URL_RE.lastIndex = 0;
  n = 0;
  while ((m = SUPABASE_URL_RE.exec(text)) && n < 3) {
    n++;
    const fullUrl = "https://" + m[1] + ".supabase.co";
    if (!discoveredSupabase.urls.includes(fullUrl)) discoveredSupabase.urls.push(fullUrl);
  }

  return { findings, discoveredSupabase };
}

// ---------- Stack & checkout/legal signal detection ----------
export function detectSignals(text, url, headers) {
  const host = (() => {
    try { return new URL(url).hostname.toLowerCase(); } catch { return ""; }
  })();
  const server = (headers?.get?.("server") || "").toLowerCase();
  const poweredBy = (headers?.get?.("x-powered-by") || "").toLowerCase();

  const stack = new Set();
  if (host.endsWith(".lovable.app") || /lovable/i.test(text) && /gptengineer|lovable\.dev/i.test(text)) stack.add("Lovable");
  if (host.endsWith(".bolt.new") || /bolt\.new|stackblitz/i.test(text)) stack.add("Bolt.new");
  if (/v0\.dev|__NEXT_DATA__|_next\/static/i.test(text) || poweredBy.includes("next.js")) stack.add("Next.js");
  if (host.endsWith(".replit.app") || host.endsWith(".repl.co")) stack.add("Replit");
  if (/__vite__|\/assets\/index-[A-Za-z0-9_-]+\.js/i.test(text)) stack.add("Vite");
  if (/\.supabase\.co/i.test(text)) stack.add("Supabase");
  if (/firebaseapp\.com|firebaseConfig|initializeApp/i.test(text)) stack.add("Firebase");
  if (host.endsWith(".pages.dev") || server.includes("cloudflare")) stack.add("Cloudflare");
  if (host.endsWith(".vercel.app") || headers?.get?.("x-vercel-id")) stack.add("Vercel");
  if (host.endsWith(".netlify.app") || headers?.get?.("x-nf-request-id")) stack.add("Netlify");

  return {
    stack: [...stack],
    legal:
      /href\s*=\s*["'][^"']*(privac|terms|termin|termos|legal|aviso-de-privacidad)[^"']*["']/i.test(text) ||
      /["'`]\/(privacy|privacy-policy|privacidad|privacidade|terms|terms-of-service|terminos|termos|legal)\/?["'`]/i.test(text),
    stripe: /js\.stripe\.com|\bpk_(live|test)_[0-9a-zA-Z]{8,}|@stripe\/stripe-js|loadStripe\(/i.test(text),
    mercadopago: /sdk\.mercadopago\.com|mercadopago|mercado-pago|\b(APP_USR|TEST)-[a-f0-9]{8}-/i.test(text),
    pix: /\bpix\b|copia e cola|brcode/i.test(text),
    whop: /whop\.com\/checkout|whop\.com\//i.test(text),
    paddle: /cdn\.paddle\.com|Paddle\.Initialize/i.test(text),
    lemonsqueezy: /lemonsqueezy\.com/i.test(text),
  };
}

// ---------- Security headers ----------
export function checkHeaders(headers, isHttps) {
  const f = [];
  const get = (k) => (typeof headers?.get === "function" ? headers.get(k) : headers?.[k.toLowerCase()]) || "";
  const hsts = get("strict-transport-security");
  const csp = get("content-security-policy");
  const xfo = get("x-frame-options");
  const xcto = get("x-content-type-options");
  const ref = get("referrer-policy");
  const perm = get("permissions-policy");
  const poweredBy = get("x-powered-by");

  if (isHttps) {
    if (!hsts) f.push({ id: "hsts_missing", category: "headers", severity: "medium", title: "Missing Strict-Transport-Security (HSTS) header" });
    else {
      const ma = Number((hsts.match(/max-age\s*=\s*(\d+)/i) || [])[1] || 0);
      if (ma < 15552000) f.push({ id: "hsts_short", category: "headers", severity: "low", title: "HSTS max-age is shorter than 6 months (15552000s)" });
    }
  }
  if (!csp) f.push({ id: "csp_missing", category: "headers", severity: "medium", title: "Missing Content-Security-Policy (CSP) header" });
  else if (/unsafe-eval/.test(csp) || /script-src[^;]*\*(?![.\w])/.test(csp)) {
    f.push({ id: "csp_weak", category: "headers", severity: "low", title: "Weak Content-Security-Policy (unsafe-eval or wildcard script-src)" });
  }
  if (!xfo && !(csp && /frame-ancestors/i.test(csp))) {
    f.push({ id: "frame_missing", category: "headers", severity: "low", title: "Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors)" });
  }
  if (!/nosniff/i.test(xcto)) f.push({ id: "nosniff_missing", category: "headers", severity: "low", title: "Missing X-Content-Type-Options: nosniff" });
  if (!ref) f.push({ id: "referrer_missing", category: "headers", severity: "low", title: "Missing Referrer-Policy header" });
  if (!perm) f.push({ id: "permissions_missing", category: "headers", severity: "info", title: "Missing Permissions-Policy header" });
  if (poweredBy) f.push({ id: "powered_by_exposed", category: "headers", severity: "info", title: "X-Powered-By header exposes backend framework", evidence: poweredBy });
  return f;
}

// ---------- Remediation snippets (AI-agent & developer ready) ----------
const REMEDIATIONS = {
  supabase_service_role:
    "IMMEDIATE: Rotate your Supabase service_role key in Project Settings > API. Remove it from VITE_/NEXT_PUBLIC_ env vars and move privileged queries into a server route or Supabase Edge Function.",
  supabase_secret_key:
    "IMMEDIATE: Rotate your sb_secret_ key in Supabase Dashboard > Settings > API Keys. Never prefix secret keys with VITE_ or NEXT_PUBLIC_.",
  supabase_rls_exposed_tables:
    "Run in Supabase SQL Editor for each exposed table:\nALTER TABLE public.<table_name> ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"Users read own rows\" ON public.<table_name> FOR SELECT TO authenticated USING (auth.uid() = user_id);",
  stripe_secret:
    "IMMEDIATE: Roll the compromised sk_live_/rk_live_ key in Stripe Dashboard > Developers > API keys. Keep only pk_live_ in frontend code.",
  mp_access_token:
    "IMMEDIATE: Regenerate your Mercado Pago Access Token in Tus Integraciones > Credenciales de producción and move payment creation to a backend / Edge Function.",
  openai_key:
    "IMMEDIATE: Revoke this OpenAI key at platform.openai.com/api-keys and proxy LLM calls through a server endpoint with rate limiting.",
  anthropic_key:
    "IMMEDIATE: Revoke this Anthropic key at console.anthropic.com and move Claude API calls to a server-side endpoint.",
  exposed_env_file:
    "IMMEDIATE: Remove .env from your public web root / build output, rotate all credentials inside it, and block dotfiles in your hosting config.",
  exposed_git_config:
    "IMMEDIATE: Block public access to /.git/* on your web server or CDN so repository metadata and source history cannot be downloaded.",
  exposed_sourcemap:
    "Disable public source maps in production builds (e.g. build: { sourcemap: false } in vite.config.ts or productionBrowserSourceMaps: false in next.config.js).",
  hsts_missing:
    "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
  csp_missing:
    "Add a Content-Security-Policy header restricting script-src, connect-src, and frame-ancestors to trusted origins.",
  legal_missing:
    "Publish accessible Privacy Policy and Terms of Service links in your footer before accepting payments or user signups.",
  no_https:
    "Enable HTTPS with automatic HTTP->HTTPS redirect on your hosting provider (Cloudflare, Vercel, Netlify).",
};

export function attachRemediation(finding) {
  if (finding.remediation) return finding;
  const rem = REMEDIATIONS[finding.id];
  return rem ? { ...finding, remediation: rem } : finding;
}

// ---------- Scoring & grading ----------
const SEV_WEIGHT = { critical: 30, high: 15, medium: 6, low: 2, info: 0, ok: 0 };
export const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, ok: 5 };

export function computeScore(findings) {
  const raw = findings.reduce((s, f) => s - (SEV_WEIGHT[f.severity] || 0), 100);
  return Math.max(0, Math.min(100, raw));
}

export function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}

export function launchVerdictFrom(findings, score) {
  const hasCritical = findings.some((f) => f.severity === "critical");
  const hasHigh = findings.some((f) => f.severity === "high");
  if (hasCritical) return "DO_NOT_LAUNCH_CRITICAL_LEAK";
  if (hasHigh || score < 70) return "NEEDS_FIXES_BEFORE_LAUNCH";
  if (score < 88) return "LAUNCHABLE_WITH_HARDENING";
  return "PRODUCTION_READY";
}
