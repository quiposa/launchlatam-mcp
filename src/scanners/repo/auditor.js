// Quiposa GitHub Repository Auditor — Fast GitHub REST API + raw.githubusercontent.com engine (zero git clone).
import {
  UA,
  parseRepoInput,
  scanFileContent,
  extractSqlTablesAndPolicies,
  hasRlsEnabledForTable,
  checkWebhookVerification,
  detectStackFromRepo,
  attachRemediation,
  computeScore,
  gradeFromScore,
  launchVerdictFrom,
  SEV_ORDER,
} from "./rules.js";

async function fetchWithTimeout(url, { headers = {}, timeoutMs = 8000 } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { headers: { "user-agent": UA, ...headers }, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function ghApi(path, { githubToken, timeoutMs }) {
  const headers = { Accept: "application/vnd.github+json" };
  if (githubToken) headers.Authorization = `Bearer ${githubToken}`;
  const res = await fetchWithTimeout(`https://api.github.com${path}`, { headers, timeoutMs });
  if (res.status === 403 || res.status === 429) {
    const reset = Number(res.headers.get("x-ratelimit-reset") || 0);
    const err = new Error("github_rate_limited");
    err.kind = "rate_limited";
    err.resetAt = reset > 0 ? new Date(reset * 1000).toISOString() : null;
    throw err;
  }
  if (res.status === 404) {
    const err = new Error("repo_not_found_or_private");
    err.kind = "not_found";
    throw err;
  }
  if (!res.ok) {
    const err = new Error(`github_http_${res.status}`);
    err.kind = "error";
    throw err;
  }
  return res.json();
}

export async function auditRepository(rawRepo, options = {}) {
  const startedAt = Date.now();
  const maxCodeFiles = options.maxCodeFiles ?? 60;
  const maxSqlFiles = options.maxSqlFiles ?? 40;
  const timeoutMs = options.timeoutMs ?? 8000;
  const includeRemediation = options.includeRemediation !== false;
  const githubToken = options.githubToken || "";

  const parsed = parseRepoInput(rawRepo);
  if (!parsed) {
    return {
      repository: String(rawRepo || ""),
      status: "skipped",
      reason: "invalid_repository_format",
      chargedEvents: [],
      auditedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
    };
  }

  let meta;
  let treeData;
  try {
    meta = await ghApi(`/repos/${parsed.owner}/${parsed.repo}`, { githubToken, timeoutMs });
    const branch = meta.default_branch || "main";
    treeData = await ghApi(
      `/repos/${parsed.owner}/${parsed.repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
      { githubToken, timeoutMs }
    );
  } catch (err) {
    return {
      repository: parsed.slug,
      status: err.kind === "rate_limited" ? "rate_limited" : "unreachable",
      reason: err.message || "github_api_failed",
      resetAt: err.resetAt || undefined,
      chargedEvents: [],
      auditedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
    };
  }

  const branch = meta.default_branch || "main";
  const paths = (treeData.tree || [])
    .filter((x) => x.type === "blob")
    .map((x) => x.path)
    .filter((p) => !/(^|\/)(node_modules|dist|build|\.next|vendor|coverage|\.git)\//.test(p));

  const findings = [];

  // 1. Committed .env files (excluding example/sample/template)
  const committedEnvs = paths.filter(
    (p) => /(^|\/)\.env(\.[\w-]+)?$/.test(p) && !/example|sample|template/i.test(p)
  );
  for (const envPath of committedEnvs) {
    findings.push({
      id: "committed_env_file",
      category: "secrets",
      severity: "critical",
      title: "Environment file (.env) committed directly to repository",
      where: envPath,
    });
  }

  // 2. Select priority code/config files + SQL migrations
  const codeCandidates = paths.filter(
    (p) =>
      /\.(?:[tj]sx?|mjs|cjs|vue|svelte|py|toml|ya?ml|json)$|(^|\/)\.env(\.[\w-]+)?$|(^|\/)(?:_headers)$/.test(p) &&
      !/package-lock\.json|pnpm-lock\.yaml|yarn\.lock|\.d\.ts$|\.(?:test|spec)\.|__tests__/i.test(p)
  );
  codeCandidates.sort((a, b) => {
    const prio = (p) => (/supabase|webhook|api|server|lib|config|env|integrations|functions|_headers|vercel|netlify/i.test(p) ? 0 : 1);
    return prio(a) - prio(b);
  });
  const selectedCode = codeCandidates.slice(0, maxCodeFiles);
  const selectedSql = paths.filter((p) => /\.sql$/i.test(p)).slice(0, maxSqlFiles);
  const filesToFetch = [...new Set([...selectedCode, ...selectedSql])];

  const rawBase = `https://raw.githubusercontent.com/${parsed.owner}/${parsed.repo}/${encodeURIComponent(branch)}/`;
  let filesScanned = 0;
  let joinedCode = "";
  let joinedSql = "";
  const sqlTables = [];
  const permissiveSqlFiles = [];

  for (let i = 0; i < filesToFetch.length; i += 8) {
    const batch = filesToFetch.slice(i, i + 8);
    const contents = await Promise.all(
      batch.map(async (p) => {
        const url = rawBase + p.split("/").map(encodeURIComponent).join("/");
        try {
          const r = await fetchWithTimeout(url, { timeoutMs });
          if (!r.ok) return "";
          const txt = await r.text();
          return txt.length > 400_000 ? txt.slice(0, 400_000) : txt;
        } catch {
          return "";
        }
      })
    );

    contents.forEach((txt, idx) => {
      const p = batch[idx];
      if (!txt) return;
      filesScanned++;
      joinedCode += txt.slice(0, 20_000) + "\n";

      findings.push(...scanFileContent(txt, p));

      const whFinding = checkWebhookVerification(txt, p);
      if (whFinding) findings.push(whFinding);

      if (/\.sql$/i.test(p)) {
        joinedSql += txt + "\n";
        const { createdTables, hasPermissivePolicy } = extractSqlTablesAndPolicies(txt, p);
        sqlTables.push(...createdTables);
        if (hasPermissivePolicy) permissiveSqlFiles.push(p);
      }
    });
  }

  // 3. Cross-file SQL RLS validation
  const tablesMissingRls = [];
  for (const t of sqlTables) {
    if (!hasRlsEnabledForTable(joinedSql, t.table) && !tablesMissingRls.includes(t.table)) {
      tablesMissingRls.push(t.table);
    }
  }
  if (tablesMissingRls.length > 0) {
    findings.push({
      id: "supabase_sql_missing_rls",
      category: "supabase",
      severity: "critical",
      title: `${tablesMissingRls.length} SQL table(s) created without ENABLE ROW LEVEL SECURITY`,
      evidence: tablesMissingRls.slice(0, 10).join(", "),
    });
  }
  if (permissiveSqlFiles.length > 0) {
    findings.push({
      id: "supabase_permissive_rls",
      category: "supabase",
      severity: "high",
      title: "Overly permissive RLS policy (USING (true)) found in SQL migrations",
      evidence: [...new Set(permissiveSqlFiles)].slice(0, 5).join(", "),
    });
  }

  // 4. Security headers config, legal & payments launch readiness
  const hasHeadersConfig =
    paths.some((p) => /(^|\/)(?:_headers|vercel\.json|netlify\.toml|next\.config\.[a-z]+)$/.test(p)) &&
    /content-security-policy/i.test(joinedCode);
  if (!hasHeadersConfig) {
    findings.push({
      id: "headers_config_missing",
      category: "headers",
      severity: "medium",
      title: "No Content-Security-Policy header configuration found (_headers / vercel.json / netlify.toml)",
    });
  }

  const hasLegalPages = paths.some((p) => /privac|terms|termin|termos|legal/i.test(p));
  if (!hasLegalPages) {
    findings.push({
      id: "legal_missing",
      category: "launch",
      severity: "medium",
      title: "No Privacy Policy or Terms of Service file detected in repository",
    });
  }

  const paymentProviders = [];
  if (/stripe/i.test(joinedCode)) paymentProviders.push("stripe");
  if (/mercadopago|mercado-pago|mercado_pago/i.test(joinedCode)) paymentProviders.push("mercadopago");
  if (/\bpix\b/i.test(joinedCode)) paymentProviders.push("pix");
  if (/whop\.com/i.test(joinedCode)) paymentProviders.push("whop");
  if (/paddle/i.test(joinedCode)) paymentProviders.push("paddle");
  if (/lemonsqueezy/i.test(joinedCode)) paymentProviders.push("lemonsqueezy");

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
    repository: parsed.slug,
    htmlUrl: meta.html_url || `https://github.com/${parsed.slug}`,
    defaultBranch: branch,
    stars: meta.stargazers_count ?? 0,
    language: meta.language || null,
    status: "audited",
    score,
    grade,
    launchVerdict,
    detectedStack: detectStackFromRepo(paths, joinedCode),
    totalRepoFiles: paths.length,
    filesScanned,
    sqlFilesScanned: selectedSql.length,
    severityCounts,
    findings: deduped,
    launchReadiness: {
      hasHeadersConfig,
      hasLegalPages,
      paymentProviders,
      tablesMissingRls,
    },
    chargedEvents: ["repo-audited"],
    auditedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
  };
}
