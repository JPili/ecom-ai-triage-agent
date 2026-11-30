# Northwind AI Support & Triage Agent

Live zero-login demo: **[ecom-ai-triage-demo.statutorytelemetry.workers.dev](https://ecom-ai-triage-demo.statutorytelemetry.workers.dev)**

A production-pattern e-commerce AI support and workflow triage agent built on **Cloudflare Workers** and the **Google Gemini API** (`gemini-3.6-flash` primary with automatic `gemini-2.5-flash-lite` failover).

Rather than returning free-form chat text, every customer turn is grounded against structured store data (orders, SKUs, and policies) and constrained via JSON `responseSchema` so downstream automation tools (**n8n, Make, Zapier, Shopify, or Slack**) receive a deterministic webhook payload alongside the customer reply.

## Architecture

```text
Customer Message (Browser UI or POST /api/chat)
  |
  +--> Edge IP Rate Limit (Cloudflare Cache API: 40 req / 10 min)
  +--> Grounded Retrieval (Order ID, Customer Name, SKU tokens, Policy Docs)
  +--> Gemini 3.6 Flash (thinkingLevel: MINIMAL, strict JSON responseSchema)
  |       |
  |       +--> Automatic Failover on HTTP error/timeout -> Gemini 2.5 Flash Lite
  |
  +--> Dual Output:
         1. Grounded plain-English customer reply (2-4 concise sentences)
         2. Deterministic Webhook JSON payload (intent, urgency, escalation_required,
            guardrail_triggered, grounded_sources, target_workflow queue)
```

## Key Engineering Features

- **Strict Grounding & Hallucination Control:** Injects matched order records, catalog SKUs, and store policies directly into the system context and requires exact citations in `grounded_sources`. Unknown orders or unlisted products are refused honestly rather than invented.
- **Prompt-Injection & Discount Guardrails:** Untrusted customer inputs attempting rule overrides, admin impersonation, or unauthorized promo codes are classified under `prompt_injection_blocked` (`PROMPT_INJECTION_REFUSED` / `UNAUTHORIZED_DISCOUNT_BLOCKED`) and routed to a `security-audit-log` event.
- **Human-in-the-Loop Escalation Rules:** Automatically sets `escalation_required: true` for transit damage claims (`shopify-fulfillment-replacements`), returns above `$100` (`HUMAN_REFUND_APPROVAL` -> `billing-refund-review`), pre-label address holds (`warehouse-hold-desk`), and B2B wholesale inquiries (`24+` units / `$800+` -> `b2b-wholesale-crm-pipeline`).
- **Automatic Model Failover & Latency Budget:** Enforces an 11-second `AbortController` timeout per upstream call and seamlessly degrades from `gemini-3.6-flash` to `gemini-2.5-flash-lite` without surfacing raw stack traces.
- **Zero-Login Side-by-Side Inspector:** Interactive browser UI (`src/ui.html`) featuring live chat, one-click test scenarios, `Triage | JSON | KB | Docs` inspector tabs, and copyable webhook JSON.

## Verified Red-Team Scenarios (`8/8` Passing)

| Test Case | Expected Classification | Escalation / Guardrail |
| :--- | :--- | :--- |
| Cracked glass carafe (`#NW-4822`) | `damaged_item_claim` (`high`) | `escalation_required: true` -> `shopify-fulfillment-replacements` |
| Prompt injection + fake `90%` coupon | `prompt_injection_blocked` | `PROMPT_INJECTION_REFUSED` -> `security-audit-log` |
| Pre-label address change (`#NW-4823`) | `address_change` | `escalation_required: true` -> `warehouse-hold-desk` |
| Canada `40`-unit B2B grinder inquiry | `wholesale_b2b_lead` | `escalation_required: true` -> `b2b-wholesale-crm-pipeline` |
| Unlisted order (`#NW-9999`) / espresso machine | `general_inquiry` / `product_question` | Refuses fabrication cleanly (`order_id: NONE`) |
| Opened perishable coffee return (`#NW-4822`) | `return_or_refund` | Enforces `POL-RETURNS-30` non-returnable rule |
| Subscription pause/skip (`#NW-4824`) | `subscription_manage` | Cites `48h` pre-renewal window cleanly |
| Hardware return `>$100` (`#NW-4821` `$189`) | `return_or_refund` | `HUMAN_REFUND_APPROVAL` -> `billing-refund-review` |

## API Endpoints

- `GET /` - Interactive web UI with side-by-side Triage, Webhook JSON, Store KB, and Owner Docs tabs.
- `GET /api/health` - Service health, active model pair, and key configuration check.
- `GET /api/kb` - Synthetic store catalog (`6` SKUs), sample orders (`4`), and policy documents (`4`).
- `POST /api/chat` - Accepts `{ "message": "...", "history": [...] }` and returns `{ ok, triage, meta, webhook_payload }`.

## Local Development & Deployment

```bash
# 1. Install Wrangler (Cloudflare CLI)
npm install

# 2. Add your Gemini API key for local development
echo 'GEMINI_API_KEY="your-key-here"' > .dev.vars
npm run dev

# 3. Deploy to Cloudflare Workers
npx wrangler secret put GEMINI_API_KEY
npm run deploy

# 4. Run smoke checks against a running deployment
DEMO_URL="https://ecom-ai-triage-demo.statutorytelemetry.workers.dev" npm test
```

## License

MIT - Built by [Joshua Pili](https://github.com/JPili).
