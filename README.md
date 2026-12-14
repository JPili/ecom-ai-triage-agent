# Northwind AI Support & Order Triage Agent

[![CI](https://github.com/JPili/ecom-ai-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/JPili/ecom-ai-triage-agent/actions/workflows/ci.yml)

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

- **Pre-LLM Deterministic Security Gate (`POL-SECURITY-01`):** Normalizes invisible, bidirectional, and Unicode compatibility obfuscation before intercepting prompt injection, delimiter-tag spoofing, system-prompt extraction, bulk customer/tracking dumps, admin role hijacking (`PROMPT_INJECTION_REFUSED`), and unauthorized discount demands (`UNAUTHORIZED_DISCOUNT_BLOCKED`) before calling Gemini (zero LLM tokens; routes `security.guardrail.triggered` to `security-audit-log`).

- **Anti-Leakage Order Grounding & History Isolation:** Matches orders strictly by explicit order ID (`#NW-4821` to `#NW-4824`) or word-boundary customer name (`\bMaya\b` will not match `"Mayan"`). Unknown IDs (`#NW-9999`) pass an empty `orders: []` array so other customers' records never leak, and client-supplied `assistant` / `model` turns are stripped to prevent approval spoofing.

- **Stopword-Safe Catalog Matching & Dynamic Dates:** Common English stopwords are filtered before SKU lookup so queries like `"espresso machines with steam wands"` never starve catalog retrieval. Simulated order dates (`#NW-4821`, `#NW-4822`, and `#NW-4824` 3-day renewal) are computed dynamically relative to the current UTC date.

- **Post-LLM Server Policy Enforcement & Output Guard:** Server-side checks validate every schema field, strip hallucinated IDs or citations, enforce damage escalations, processing-only address holds, B2B wholesale routing, opened perishable refusals (`OPENED_PERISHABLE_REFUSED`), and `HUMAN_REFUND_APPROVAL` on returns above `$100`, and redact cross-customer PII or fake promo codes.

- **Low-Latency Model Failover, Pipeline Telemetry & Edge Hardening:** Calls `gemini-3.6-flash` (`thinkingLevel: "minimal"`, 9s timeout) with automatic failover to `gemini-3.5-flash-lite` on timeout, 429, 5xx, `MAX_TOKENS`, or parse errors. Exposes read-only `meta.pipeline_trace` per turn, authenticates via `x-goog-api-key`, enforces native `ratelimits` (`25 req / 60s`), and emits CSP, HSTS, and Permissions-Policy headers.

- **Split-Pane Live Triage Desk UI (`src/ui.html`):** Accessible WAI-ARIA split workspace built with DOM-only rendering (zero `.innerHTML` sinks), a skip-to-main-content link, `>=44px` mobile/touch targets, WCAG 2.1 AA contrast, `@media print` styling, JSON-LD `WebApplication` metadata, inline source provenance strips, a 4-stage Pipeline Trace bar, atomic `AbortController` reset, keyboard-navigable `Triage | Webhook JSON | Store KB | Architecture` tabs, and responsive scroll tables.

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

## Related Repositories

- [JPili/ecom-agent-orchestrator](https://github.com/JPili/ecom-agent-orchestrator) - Cloudflare Workers multi-store AI supervisor with single-use `HMAC-SHA256` write approvals
- [JPili/idempotent-webhook-ledger](https://github.com/JPili/idempotent-webhook-ledger) - Clean-room Python 3 idempotent payment webhook and integer-cent ledger engine
- [JPili/ai-lead-ops-agent](https://github.com/JPili/ai-lead-ops-agent) - Cloudflare Workers multi-channel lead qualification agent with pre-LLM TCPA and prompt-injection gates

## License

MIT - Built by [Joshua Pili](https://github.com/JPili). Portfolio & engineering notes: [jpili.github.io](https://jpili.github.io/).
