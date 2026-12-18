// Quiposa AI App Auditor — Network & read-only inspection engine (zero headless browser, <5s/URL).
import { lookup } from "node:dns/promises";
import {
  UA,
  LIMITS,
  checkTarget,
  isPrivateIp,
  isSameSiteScript,
  extractScriptUrls,
  extractChunkUrls,
  scanText,
  detectSignals,
  checkHeaders,
  attachRemediation,
  computeScore,
  gradeFromScore,
  launchVerdictFrom,
  SEV_ORDER,
} from "./rules.js";

async function assertPublicDns(hostname) {
  const records = await lookup(hostname, { all: true, verbatim: true });
  if (!records.length) throw new Error("dns_no_records");
  const allowBenchProxy = process.env.QUIPOSA_ALLOW_BENCHMARK_PROXY === "1";
  for (const r of records) {
    if (allowBenchProxy && /^198\.1[89]\./.test(r.address)) continue;
    if (isPrivateIp(r.address)) throw new Error("ssrf_private_ip_blocked");
  }
}

async function safeFetch(urlStr, { method = "GET", headers = {}, timeoutMs = LIMITS.defaultTimeoutMs, maxBytes = LIMITS.maxFileBytes } = {}) {
  let current = urlStr;
  for (let hop = 0; hop <= LIMITS.maxRedirects; hop++) {
    const check = checkTarget(current);
    if (!check.ok) throw new Error(check.reason);
    await assertPublicDns(check.url.hostname);

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(check.url.href, {
        method,
        redirect: "manual",
        signal: ctrl.signal,
        headers: { "user-agent": UA, ...headers },
      });

      if (res.status >= 300 && res.status < 400 && res.headers.get("location")) {
        current = new URL(res.headers.get("location"), check.url.href).href;
        continue;
      }

      if (method === "HEAD") {
        return { ok: res.ok, status: res.status, url: check.url.href, headers: res.headers, text: "" };
      }

      const reader = res.body?.getReader();
      if (!reader) {
        return { ok: res.ok, status: res.status, url: check.url.href, headers: res.headers, text: "" };
      }
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          chunks.push(value.subarray(0, value.byteLength - (total - maxBytes)));
          await reader.cancel().catch(() => {});
          break;
        }
        chunks.push(value);
      }
      const text = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
      return { ok: res.ok, status: res.status, url: check.url.href, headers: res.headers, text };
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error("too_many_redirects");
}

// Strictly non-destructive, read-only metadata probe against Supabase PostgREST OpenAPI spec & HEAD row counts.
async function probeSupabaseRls(supabaseUrl, anonKey, timeoutMs) {
  const result = {
    checked: true,
    projectHost: new URL(supabaseUrl).hostname,
    openApiAccessible: false,
    exposedTables: [],
    note: "Read-only metadata probe (OpenAPI paths + HEAD count=exact). Zero user rows downloaded or mutated.",
  };

  try {
    const res = await safeFetch(`${supabaseUrl}/rest/v1/`, {
      headers: { apikey: anonKey, Authorization: `Bearer ${anonKey}`, Accept: "application/openapi+json" },
      timeoutMs,
      maxBytes: 512 * 1024,
    });
    if (!res.ok) return result;
    result.openApiAccessible = true;
    const spec = JSON.parse(res.text);
    const paths = Object.keys(spec.paths || {})
      .filter((p) => p.startsWith("/") && p.length > 1 && !p.startsWith("/rpc/"))
      .map((p) => p.slice(1))
      .slice(0, 15);

    const probes = await Promise.all(
      paths.map(async (table) => {
        try {
          const headRes = await safeFetch(`${supabaseUrl}/rest/v1/${encodeURIComponent(table)}?select=*`, {
            method: "HEAD",
            headers: { apikey: anonKey, Authorization: `Bearer ${anonKey}`, Prefer: "count=exact" },
            timeoutMs: Math.min(timeoutMs, 5000),
          });
          if (headRes.status === 200 || headRes.status === 206) {
            const cr = headRes.headers.get("content-range") || "";
            const totalMatch = cr.match(/\/(\d+)$/);
            const rowCount = totalMatch ? Number(totalMatch[1]) : null;
            return { table, anonymousReadable: true, rowCount };
          }
          return null;
        } catch {
          return null;
        }
      })
    );
    result.exposedTables = probes.filter(Boolean);
  } catch (err) {
    result.error = err.message || "supabase_probe_failed";
  }
  return result;
}

export async function auditUrl(rawUrl, options = {}) {
  const startedAt = Date.now();
  const maxJsBundles = options.maxJsBundles ?? LIMITS.maxJsDefault;
  const timeoutMs = options.timeoutMs ?? LIMITS.defaultTimeoutMs;
  const checkSupabaseRls = options.checkSupabaseRls ?? true;
  const checkSourceMaps = options.checkSourceMaps ?? true;
  const checkExposedFiles = options.checkExposedFiles ?? true;
  const includeRemediation = options.includeRemediation ?? true;

  const target = checkTarget(rawUrl);
  if (!target.ok) {
    return {
      url: String(rawUrl || ""),
      status: "skipped",
      reason: target.reason,
      chargedEvents: [],
      auditedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
    };
  }

  let page;
  try {
    page = await safeFetch(target.url.href, { timeoutMs });
  } catch (err) {
    return {
      url: target.url.href,
      status: "unreachable",
      reason: err.name === "AbortError" ? "timeout" : err.message || "fetch_failed",
      chargedEvents: [],
      auditedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
    };
  }

  const finalUrlObj = new URL(page.url);
  const isHttps = finalUrlObj.protocol === "https:";
  const findings = [];
  if (!isHttps) {
    findings.push({ id: "no_https", category: "transport", severity: "high", title: "App is not served over HTTPS" });
  }
  findings.push(...checkHeaders(page.headers, isHttps));

  const htmlScan = scanText(page.text, page.url);
  findings.push(...htmlScan.findings);
  const supaUrls = new Set(htmlScan.discoveredSupabase.urls);
  const supaAnons = new Set(htmlScan.discoveredSupabase.anonKeys);
  const sig = detectSignals(page.text, page.url, page.headers);
  const stackSet = new Set(sig.stack);

  // Extract & scan same-site JS bundles (up to maxJsBundles)
  const scriptUrls = extractScriptUrls(page.text, page.url).filter((u) => isSameSiteScript(u, page.url));
  const scannedScripts = [];
  const queue = [...scriptUrls];
  let totalBytes = Buffer.byteLength(page.text, "utf8");

  while (queue.length > 0 && scannedScripts.length < maxJsBundles && totalBytes < LIMITS.maxTotalBytes) {
    const jsUrl = queue.shift();
    if (scannedScripts.includes(jsUrl)) continue;
    scannedScripts.push(jsUrl);
    try {
      const jsRes = await safeFetch(jsUrl, { timeoutMs, maxBytes: LIMITS.maxFileBytes });
      if (!jsRes.ok) continue;
      totalBytes += Buffer.byteLength(jsRes.text, "utf8");
      const s = scanText(jsRes.text, jsUrl);
      findings.push(...s.findings);
      s.discoveredSupabase.urls.forEach((u) => supaUrls.add(u));
      s.discoveredSupabase.anonKeys.forEach((k) => supaAnons.add(k));
      const jsSig = detectSignals(jsRes.text, jsUrl, jsRes.headers);
      jsSig.stack.forEach((st) => stackSet.add(st));
      sig.legal = sig.legal || jsSig.legal;
      sig.stripe = sig.stripe || jsSig.stripe;
      sig.mercadopago = sig.mercadopago || jsSig.mercadopago;
      sig.pix = sig.pix || jsSig.pix;
      sig.whop = sig.whop || jsSig.whop;
      sig.paddle = sig.paddle || jsSig.paddle;
      sig.lemonsqueezy = sig.lemonsqueezy || jsSig.lemonsqueezy;

      for (const chunk of extractChunkUrls(jsRes.text, jsUrl)) {
        if (isSameSiteScript(chunk, page.url) && !scannedScripts.includes(chunk) && !queue.includes(chunk)) {
          queue.push(chunk);
        }
      }
    } catch {
      /* skip broken individual bundle */
    }
  }

  // Parallel lightweight probes: source maps + exposed dotfiles + launch assets
  const origin = finalUrlObj.origin;
  const sideProbes = [];

  if (checkSourceMaps && scannedScripts.length > 0) {
    const mapTargets = scannedScripts.slice(0, 3);
    sideProbes.push(
      ...mapTargets.map(async (jsUrl) => {
        try {
          const r = await safeFetch(jsUrl + ".map", { method: "HEAD", timeoutMs: Math.min(timeoutMs, 4000) });
          const ct = (r.headers.get("content-type") || "").toLowerCase();
          if (r.status === 200 && !ct.includes("text/html")) {
            findings.push({
              id: "exposed_sourcemap",
              category: "exposure",
              severity: "medium",
              title: "Public JavaScript source map (.js.map) exposes original source code",
              where: new URL(jsUrl + ".map").pathname,
            });
          }
        } catch {
          /* ignore */
        }
      })
    );
  }

  let hasRobots = false;
  let hasSitemap = false;
  if (checkExposedFiles) {
    sideProbes.push(
      safeFetch(`${origin}/.env`, { timeoutMs: Math.min(timeoutMs, 4000), maxBytes: 16384 })
        .then((r) => {
          const ct = (r.headers.get("content-type") || "").toLowerCase();
          if (r.status === 200 && !ct.includes("text/html") && /^[A-Z0-9_]{3,}\s*=/m.test(r.text)) {
            findings.push({ id: "exposed_env_file", category: "exposure", severity: "critical", title: "Public /.env file is accessible over HTTP", where: "/.env" });
          }
        })
        .catch(() => {}),
      safeFetch(`${origin}/.git/config`, { timeoutMs: Math.min(timeoutMs, 4000), maxBytes: 16384 })
        .then((r) => {
          if (r.status === 200 && /\[core\]/i.test(r.text)) {
            findings.push({ id: "exposed_git_config", category: "exposure", severity: "critical", title: "Public /.git/config repository metadata is exposed", where: "/.git/config" });
          }
        })
        .catch(() => {}),
      safeFetch(`${origin}/robots.txt`, { method: "HEAD", timeoutMs: Math.min(timeoutMs, 4000) })
        .then((r) => { hasRobots = r.status === 200; })
        .catch(() => {}),
      safeFetch(`${origin}/sitemap.xml`, { method: "HEAD", timeoutMs: Math.min(timeoutMs, 4000) })
        .then((r) => { hasSitemap = r.status === 200; })
        .catch(() => {})
    );
  }

  await Promise.all(sideProbes);

  // Optional Supabase read-only RLS exposure probe
  let supabaseAudit = { checked: false, projectDetected: supaUrls.size > 0, exposedTables: [] };
  const chargedEvents = ["app-audited"];
  if (checkSupabaseRls && supaUrls.size > 0 && supaAnons.size > 0) {
    supabaseAudit = await probeSupabaseRls([...supaUrls][0], [...supaAnons][0], timeoutMs);
    chargedEvents.push("supabase-rls-audit");
    const riskyTables = supabaseAudit.exposedTables.filter((t) => t.rowCount === null || t.rowCount > 0);
    if (riskyTables.length > 0) {
      findings.push({
        id: "supabase_rls_exposed_tables",
        category: "supabase",
        severity: "critical",
        title: `${riskyTables.length} Supabase table(s) readable anonymously via PostgREST`,
        evidence: riskyTables.map((t) => `${t.table}(${t.rowCount ?? "rows"})`).join(", "),
      });
    } else if (supabaseAudit.openApiAccessible && supabaseAudit.exposedTables.length > 0) {
      findings.push({
        id: "supabase_rls_empty_exposed",
        category: "supabase",
        severity: "medium",
        title: `${supabaseAudit.exposedTables.length} Supabase table(s) exposed in PostgREST OpenAPI (0 rows currently)`,
        evidence: supabaseAudit.exposedTables.map((t) => t.table).join(", "),
      });
    }
  }

  // Launch & checkout readiness signals
  const paymentProviders = [];
  if (sig.stripe) paymentProviders.push("stripe");
  if (sig.mercadopago) paymentProviders.push("mercadopago");
  if (sig.pix) paymentProviders.push("pix");
  if (sig.whop) paymentProviders.push("whop");
  if (sig.paddle) paymentProviders.push("paddle");
  if (sig.lemonsqueezy) paymentProviders.push("lemonsqueezy");

  if (!sig.legal) {
    findings.push({ id: "legal_missing", category: "launch", severity: "medium", title: "No Privacy Policy or Terms of Service link detected" });
  }
  if (checkExposedFiles && !hasRobots) {
    findings.push({ id: "robots_missing", category: "launch", severity: "info", title: "No /robots.txt found" });
  }
  if (checkExposedFiles && !hasSitemap) {
    findings.push({ id: "sitemap_missing", category: "launch", severity: "info", title: "No /sitemap.xml found" });
  }

  // De-duplicate findings
  const seen = new Set();
  const deduped = [];
  for (const f of findings) {
    const key = `${f.id}|${f.evidence || ""}|${f.where || ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(includeRemediation ? attachRemediation(f) : f);
  }
  deduped.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));

  const score = computeScore(deduped);
  const grade = gradeFromScore(score);
  const launchVerdict = launchVerdictFrom(deduped, score);
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of deduped) if (severityCounts[f.severity] !== undefined) severityCounts[f.severity]++;

  return {
    url: target.url.href,
    finalUrl: page.url,
    httpStatus: page.status,
    status: "audited",
    score,
    grade,
    launchVerdict,
    detectedStack: [...stackSet],
    jsBundlesScanned: scannedScripts.length,
    severityCounts,
    findings: deduped,
    supabaseAudit,
    checkoutReadiness: {
      paymentProviders,
      hasLegalLinks: sig.legal,
      hasRobotsTxt: hasRobots,
      hasSitemapXml: hasSitemap,
    },
    chargedEvents,
    auditedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
  };
}
