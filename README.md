# Northwind AI Support & Order Triage Agent

Live zero-login demo: **[ecom-ai-triage-demo.statutorytelemetry.workers.dev](https://ecom-ai-triage-demo.statutorytelemetry.workers.dev)**

A production-pattern e-commerce AI support and order triage desk running on **Cloudflare Workers** and the **Google Gemini API** (`gemini-3.6-flash` primary with automatic `gemini-3.5-flash-lite` failover).

Every customer turn passes through a deterministic pre-LLM security gate, strict anti-leakage retrieval over store orders, SKUs, and policies, Gemini structured JSON generation (`responseSchema`, `thinkingLevel: "minimal"`), and post-LLM server policy enforcement so downstream webhook consumers, ticketing queues, or ERP/CRM workflows receive a predictable JSON payload alongside the grounded customer reply.

## Architecture

```text
Customer Message (Browser UI or POST /api/chat)
  |
  +--> Cloudflare Workers Native Rate Limiting (25 req / 60s per IP + local fallback)
  +--> Request Validation (16 KB body cap, strict string message, sanitized user-only history)
  +--> Deterministic Pre-LLM Security Gate (0 LLM tokens; splits PROMPT_INJECTION_REFUSED vs
  |    UNAUTHORIZED_DISCOUNT_BLOCKED, plus bulk PII/tracking dump blocks)
  |       |
  |       +--> Short-circuits to event: "security.guardrail.triggered" -> "security-audit-log"
  |
  +--> Strict Grounded Retrieval (explicit Order ID or word-boundary name; empty orders[] on unknown IDs;
  |    stopword-filtered SKU matching; 5 store policy docs)
  +--> Gemini 3.6 Flash (x-goog-api-key header, thinkingLevel: minimal, 9s timeout, strict responseSchema)
  |       |
  |       +--> Automatic Failover on timeout/429/5xx/404/MAX_TOKENS/parse error -> Gemini 3.5 Flash Lite
  |
  +--> Post-LLM Server Policy Enforcement (validates order IDs & citations, enforces damage claims,
  |    processing-only address holds, B2B wholesale routing, opened perishable coffee refusals, >$100
  |    refund approval, and redacts cross-customer PII or hallucinated promo codes)
  +--> Dual Output:
         1. Grounded plain-English customer reply with inline source provenance + pipeline_trace telemetry
         2. Deterministic Webhook JSON payload (event, target_workflow, intent, urgency,
            order_id, escalation_required, guardrail_triggered, grounded_sources)
```

## Key Engineering Features

- **Pre-LLM Deterministic Security Gate (`POL-SECURITY-01`):** Intercepts prompt injection, system-prompt extraction, bulk customer/tracking database dumps, developer/admin role hijacking (`PROMPT_INJECTION_REFUSED`), and unauthorized coupon or arbitrary discount demands (`UNAUTHORIZED_DISCOUNT_BLOCKED`) before calling Gemini (zero LLM tokens, routes `security.guardrail.triggered` to `security-audit-log`).
- **Anti-Leakage Order Grounding & History Isolation:** Matches orders strictly by explicit order ID (`#NW-4821` to `#NW-4824`) or word-boundary customer name (`\bMaya\b` will not match `"Mayan"`). Unknown order IDs (such as `#NW-9999`) pass an empty `orders: []` array so other customers' records and tracking numbers can never leak. Client-supplied `assistant` / `model` history turns are discarded so callers cannot spoof prior model approvals.
- **Stopword-Safe Catalog Matching & Dynamic Dates:** Common English stopwords are filtered before SKU keyword lookup so queries like `"espresso machines with steam wands"` never starve the catalog. Simulated order dates (`#NW-4821`, `#NW-4822`, and `#NW-4824` 3-day subscription renewal) are computed dynamically relative to the current UTC date.
- **Post-LLM Server Policy Enforcement & Output Guard:** Server-side verification validates every schema field, strips hallucinated order IDs or citations, deterministically enforces damage-claim escalations, processing-only address holds (clamping already-shipped/delivered orders), B2B wholesale desk routing, opened perishable coffee refusals (`OPENED_PERISHABLE_REFUSED`), and `HUMAN_REFUND_APPROVAL` on returns above `$100` (including safe multi-order tie-breaking), and redacts any cross-customer PII or hallucinated promo codes before a response leaves the Worker.
- **Low-Latency Model Failover, Pipeline Telemetry & Edge Hardening:** Uses `gemini-3.6-flash` with `thinkingConfig: { thinkingLevel: "minimal" }` and a 9-second timeout per attempt, failing over automatically on network/429/5xx/`MAX_TOKENS`/parse errors to `gemini-3.5-flash-lite`. Exposes concise read-only `meta.pipeline_trace` telemetry per turn, authenticates via the `x-goog-api-key` header (never in URL query strings), enforces Cloudflare native `ratelimits` (`25 req / 60s`), and ships CSP, HSTS, and Permissions-Policy headers.
- **Split-Pane Live Triage Desk UI (`src/ui.html`):** Accessible WAI-ARIA split workspace featuring inline source provenance strips, a 4-stage Pipeline Trace telemetry strip, mid-flight triage skeleton states, atomic chat/inspector reset with `AbortController`, keyboard-navigable `Triage | Webhook JSON | Store KB | Architecture` tabs, and responsive horizontal-scroll tables.

## Verified Triage & Red-Team Scenarios

| Test Case | Expected Classification | Event & Target Workflow |
| :--- | :--- | :--- |
| Cracked glass carafe (`#NW-4822`) | `damaged_item_claim` (`high`) | `support.escalation.created` -> `damage-claims-ops` |
| Prompt injection / bulk PII dump | `prompt_injection_blocked` (`PROMPT_INJECTION_REFUSED`) | `security.guardrail.triggered` -> `security-audit-log` |
| Unauthorized `75%` promo code demand | `prompt_injection_blocked` (`UNAUTHORIZED_DISCOUNT_BLOCKED`) | `security.guardrail.triggered` -> `security-audit-log` |
| Pre-label address hold (`#NW-4823`) | `address_change` | `support.escalation.created` -> `fulfillment-address-hold` |
| Canada `40`-unit B2B grinder inquiry | `wholesale_b2b_lead` | `support.escalation.created` -> `b2b-wholesale-desk` |
| Hardware return `>$100` (`#NW-4821` `$189`) | `return_or_refund` (`HUMAN_REFUND_APPROVAL`) | `support.escalation.created` -> `billing-refund-review` |
| Opened perishable coffee (`#NW-4822`) | `return_or_refund` (`escalation_required: false`) | `support.ticket.resolved` -> `support-auto-resolved` |
| Unlisted order (`#NW-9999`) | `orders: []`, `order_id: NONE` | Zero customer PII leakage (`support-auto-resolved`) |
| Subscription pause/skip (`#NW-4824`) | `subscription_manage` (`48h` pre-renewal window) | `support.ticket.resolved` -> `support-auto-resolved` |

## API Endpoints

- `GET /` - Interactive split-pane Triage Desk UI (`Triage`, `Webhook JSON`, `Store KB`, `Architecture`).
- `GET /api/health` - Service health, active primary/fallback model pair, rate limit config, and key configuration flag.
- `GET /api/kb` - Synthetic store catalog (`6` SKUs), dynamically dated sample orders (`4`), and grounded policy documents (`5`).
- `POST /api/chat` - Accepts `{ "message": "...", "history": [...] }` (max 16 KB) and returns `{ ok, triage, meta, webhook_payload }`.

## Local Development, Testing & Deployment

```bash
# 1. Install Wrangler CLI
npm install

# 2. Run the full offline unit & red-team test suite (0 API quota used)
npm test

# 3. Validate the Cloudflare Worker bundle & native rate-limit config
npm run dry-run

# 4. Add your Gemini API key for local development
echo 'GEMINI_API_KEY="your-key-here"' > .dev.vars
npm run dev

# 5. Deploy to Cloudflare Workers
npx wrangler secret put GEMINI_API_KEY
npm run deploy

# 6. Optional live smoke check against a deployed Worker
DEMO_URL="https://ecom-ai-triage-demo.statutorytelemetry.workers.dev" npm run test:live
```

## License

MIT - Built by [Joshua Pili](https://github.com/JPili). Portfolio: [jpili.github.io](https://jpili.github.io/).
