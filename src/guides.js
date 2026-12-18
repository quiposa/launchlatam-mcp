export const REMEDIATION_GUIDES = {
  "supabase_rls": {
    "topic": "supabase_rls",
    "title": "Supabase Row Level Security (RLS) Hardening",
    "summary": "Enable RLS on every public table and replace permissive USING (true) write policies with auth.uid()-scoped checks.",
    "steps": [
      "Enable RLS on every table in the public schema: ALTER TABLE public.<table_name> ENABLE ROW LEVEL SECURITY;",
      "Remove wildcard write policies (USING (true) / WITH CHECK (true)) for anon or authenticated roles.",
      "Scope user-owned rows with: CREATE POLICY \"users_own_rows\" ON public.<table_name> FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);",
      "Never expose SUPABASE_SERVICE_ROLE_KEY in VITE_*, NEXT_PUBLIC_*, or client-side bundles; restrict it to server/Edge Functions only."
    ],
    "snippet": "ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;\n\nCREATE POLICY \"orders_select_own\"\n  ON public.orders FOR SELECT TO authenticated\n  USING (auth.uid() = user_id);\n\nCREATE POLICY \"orders_insert_own\"\n  ON public.orders FOR INSERT TO authenticated\n  WITH CHECK (auth.uid() = user_id);",
    "docs_url": "https://launchlatam.pages.dev/en/lovable-security-audit/?ref=mcp",
    "plans_url": "https://launchlatam.pages.dev/planes/?ref=mcp"
  },
  "mercado_pago_webhook": {
    "topic": "mercado_pago_webhook",
    "title": "Mercado Pago Webhook x-signature Verification (Supabase Edge Function)",
    "summary": "Always validate the HMAC-SHA256 x-signature header against your webhook secret and verify payment status via Mercado Pago API before granting access.",
    "steps": [
      "Extract ts and v1 from the x-signature header (format: ts=...,v1=...) and x-request-id from request headers.",
      "Build the manifest string: id:<data.id>;request-id:<x-request-id>;ts:<ts>; (lowercase data.id).",
      "Compute HMAC-SHA256 with your MERCADOPAGO_WEBHOOK_SECRET and compare using constant-time comparison.",
      "Fetch the payment from https://api.mercadopago.com/v1/payments/<id> with your server-side access token and confirm status === 'approved' and amount matches your order.",
      "Make fulfillment idempotent by storing processed payment IDs in a unique column."
    ],
    "snippet": "// Manifest format per Mercado Pago docs\nconst manifest = `id:${dataId.toLowerCase()};request-id:${xRequestId};ts:${ts};`;\n// Compute HMAC-SHA256(secret, manifest) and compare in constant time with v1.",
    "docs_url": "https://launchlatam.pages.dev/en/blog/mercado-pago-webhooks-supabase/?ref=mcp",
    "plans_url": "https://launchlatam.pages.dev/planes/?ref=mcp"
  },
  "pix_checkout": {
    "topic": "pix_checkout",
    "title": "Pix Checkout Production Checklist (Brazil / LATAM)",
    "summary": "Ensure Pix QR codes expire cleanly, webhooks reconcile asynchronously, and users see clear payment confirmation states.",
    "steps": [
      "Set explicit date_of_expiration (e.g., 15–30 minutes) on Pix payment intents.",
      "Render both QR code image and copy-paste ('Pix Copia e Cola') payload.",
      "Never trust client-side redirects alone; reconcile payment via verified webhook + server-side status check.",
      "Display clear currency, taxes, and refund policy before checkout."
    ],
    "docs_url": "https://launchlatam.pages.dev/pt/planos/?ref=mcp",
    "plans_url": "https://launchlatam.pages.dev/planes/?ref=mcp"
  },
  "exposed_secrets": {
    "topic": "exposed_secrets",
    "title": "Remediating Exposed Secrets in Client Bundles or Git",
    "summary": "Rotate compromised keys immediately, move privileged calls server-side, and purge secrets from git history.",
    "steps": [
      "Immediately rotate any leaked Supabase service_role, Stripe sk_live_, Mercado Pago APP_USR-, or OpenAI/Anthropic keys.",
      "Remove .env from git tracking (git rm --cached .env) and add .env* to .gitignore.",
      "Move privileged API calls into backend routes, Cloudflare Workers, or Supabase Edge Functions.",
      "Add launchlatam-audit in GitHub Actions (--fail-on-critical) to prevent regressions."
    ],
    "docs_url": "https://launchlatam.pages.dev/escaneo/?ref=mcp",
    "plans_url": "https://launchlatam.pages.dev/planes/?ref=mcp"
  },
  "security_headers": {
    "topic": "security_headers",
    "title": "Baseline HTTP Security Headers for Production",
    "summary": "Add standard defense-in-depth HTTP headers at your CDN/edge (Cloudflare Pages, Vercel, Netlify).",
    "steps": [
      "Strict-Transport-Security: max-age=31536000; includeSubDomains",
      "X-Content-Type-Options: nosniff",
      "Referrer-Policy: strict-origin-when-cross-origin",
      "X-Frame-Options: DENY (or frame-ancestors 'none' in CSP)",
      "Content-Security-Policy: restrict default-src, script-src, and connect-src to trusted origins."
    ],
    "docs_url": "https://launchlatam.pages.dev/escaneo/?ref=mcp",
    "plans_url": "https://launchlatam.pages.dev/planes/?ref=mcp"
  },
  "lovable_launch_checklist": {
    "topic": "lovable_launch_checklist",
    "title": "AI-Built App (Lovable / Bolt / Cursor) Launch Readiness Checklist",
    "summary": "Top checks before charging real customers on an AI-generated web app.",
    "steps": [
      "1. Zero service_role or live payment secret keys in frontend bundles or public git commits.",
      "2. RLS enabled on 100% of user/billing tables in Supabase with strict auth.uid() policies.",
      "3. Payment webhooks verify cryptographic signatures (Mercado Pago x-signature / Stripe-Signature) and are idempotent.",
      "4. HTTPS enforced with HSTS, CSP, X-Content-Type-Options, and Referrer-Policy headers.",
      "5. Visible Privacy Policy, Terms of Service, pricing currency/tax disclosure, and working post-payment redirect."
    ],
    "docs_url": "https://launchlatam.pages.dev/en/lovable-security-audit/?ref=mcp",
    "plans_url": "https://launchlatam.pages.dev/planes/?ref=mcp"
  }
};
