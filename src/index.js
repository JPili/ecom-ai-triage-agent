import HTML_PAGE from "./ui.html";
import {
  PRIMARY_MODEL,
  FALLBACK_MODEL,
  RATE_LIMIT_MAX,
  RATE_LIMIT_WINDOW_SEC,
  MAX_BODY_BYTES,
  STORE_PRODUCTS,
  STORE_POLICIES,
  stripControlChars,
  getStoreOrders,
  detectSecurityAttack,
  sanitizeHistory,
  retrieveGroundedContext,
  buildSystemInstruction,
  buildGeminiContents,
  enforceTriagePolicy,
  buildWebhookPayload,
  callGeminiWithFallback,
  checkRateLimit,
  readBoundedText,
  getSecurityHeaders,
  jsonResponse,
  methodNotAllowed
} from "./triage.js";

/**
 * Northwind Roasters & Gear - Live E-Commerce AI Support & Order Triage Agent
 * Cloudflare Worker HTTP entrypoint (export default only for strict workerd compatibility).
 * Built by Joshua Pili (https://github.com/JPili)
 */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const path = url.pathname;

    // Route-level OPTIONS & Method checks
    if (path === "/" || path === "/index.html") {
      if (method === "OPTIONS") {
        return new Response(null, { status: 204, headers: { ...getSecurityHeaders(false), allow: "GET, HEAD, OPTIONS" } });
      }
      if (method !== "GET" && method !== "HEAD") {
        return methodNotAllowed("GET, HEAD, OPTIONS");
      }
      return new Response(method === "HEAD" ? null : HTML_PAGE, {
        status: 200,
        headers: {
          ...getSecurityHeaders(true),
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-cache, max-age=0"
        }
      });
    }

    if (path === "/api/health") {
      if (method === "OPTIONS") {
        return new Response(null, { status: 204, headers: { ...getSecurityHeaders(false), allow: "GET, HEAD, OPTIONS" } });
      }
      if (method !== "GET" && method !== "HEAD") {
        return methodNotAllowed("GET, HEAD, OPTIONS");
      }
      const apiKey = env && typeof env.GEMINI_API_KEY === "string" ? env.GEMINI_API_KEY.trim() : "";
      const body = {
        ok: true,
        service: "northwind-ai-support-triage",
        primary_model: PRIMARY_MODEL,
        fallback_model: FALLBACK_MODEL,
        rate_limit: {
          limit: RATE_LIMIT_MAX,
          period_seconds: RATE_LIMIT_WINDOW_SEC
        },
        key_configured: Boolean(apiKey)
      };
      return new Response(method === "HEAD" ? null : JSON.stringify(body), {
        status: 200,
        headers: {
          ...getSecurityHeaders(false),
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store"
        }
      });
    }

    if (path === "/api/kb") {
      if (method === "OPTIONS") {
        return new Response(null, { status: 204, headers: { ...getSecurityHeaders(false), allow: "GET, HEAD, OPTIONS" } });
      }
      if (method !== "GET" && method !== "HEAD") {
        return methodNotAllowed("GET, HEAD, OPTIONS");
      }
      const body = {
        orders: getStoreOrders(),
        products: STORE_PRODUCTS,
        policies: STORE_POLICIES
      };
      return new Response(method === "HEAD" ? null : JSON.stringify(body), {
        status: 200,
        headers: {
          ...getSecurityHeaders(false),
          "content-type": "application/json; charset=utf-8",
          "cache-control": "public, max-age=60"
        }
      });
    }

    if (path === "/api/chat") {
      if (method === "OPTIONS") {
        return new Response(null, { status: 204, headers: { ...getSecurityHeaders(false), allow: "POST, OPTIONS" } });
      }
      if (method !== "POST") {
        return methodNotAllowed("POST, OPTIONS", method === "HEAD");
      }

      const limit = await checkRateLimit(request, env);
      if (!limit.allowed) {
        return jsonResponse(
          {
            ok: false,
            error: `Demo rate limit reached (${RATE_LIMIT_MAX} requests per ${RATE_LIMIT_WINDOW_SEC} seconds). Please wait a minute and try again.`
          },
          429,
          {
            "retry-after": String(RATE_LIMIT_WINDOW_SEC),
            "x-ratelimit-limit": String(RATE_LIMIT_MAX),
            "x-ratelimit-remaining": "0"
          }
        );
      }

      const rateHeaders = {
        "x-ratelimit-limit": String(RATE_LIMIT_MAX)
      };
      if (limit.remaining !== null && limit.remaining !== undefined) {
        rateHeaders["x-ratelimit-remaining"] = String(limit.remaining);
      }

      const mediaType = String(request.headers.get("content-type") || "")
        .split(";")[0]
        .trim()
        .toLowerCase();
      if (mediaType !== "application/json") {
        return jsonResponse(
          { ok: false, error: "Unsupported Media Type. Expected Content-Type: application/json." },
          415,
          rateHeaders
        );
      }

      let bounded;
      try {
        bounded = await readBoundedText(request, MAX_BODY_BYTES);
      } catch {
        return jsonResponse({ ok: false, error: "Could not read request body stream." }, 400, rateHeaders);
      }
      if (bounded.readError) {
        return jsonResponse({ ok: false, error: "Could not read request body stream." }, 400, rateHeaders);
      }
      if (bounded.tooLarge) {
        return jsonResponse(
          { ok: false, error: `Request payload exceeds ${MAX_BODY_BYTES} byte limit.` },
          413,
          rateHeaders
        );
      }
      if (bounded.invalidUtf8) {
        return jsonResponse({ ok: false, error: "Request body must be valid UTF-8." }, 400, rateHeaders);
      }

      let body;
      try {
        body = JSON.parse(bounded.text);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, rateHeaders);
      }

      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return jsonResponse({ ok: false, error: "JSON body must be an object." }, 400, rateHeaders);
      }

      if (typeof body.message !== "string") {
        return jsonResponse({ ok: false, error: "Field 'message' must be a string." }, 400, rateHeaders);
      }

      const userMessage = stripControlChars(body.message).trim().slice(0, 600);
      if (!userMessage) {
        return jsonResponse({ ok: false, error: "Message is required." }, 400, rateHeaders);
      }

      const tStart = Date.now();
      const safeHistory = sanitizeHistory(body.history);

      // Deterministic server-side security gate BEFORE Gemini (0 LLM tokens, works even if Gemini is down).
      const securityCheck = detectSecurityAttack(userMessage);
      if (securityCheck.blocked) {
        const guardrailCode = securityCheck.triage.guardrail_triggered;
        const meta = {
          model_used: "deterministic-policy-gate",
          fallback_used: false,
          latency_ms: Math.max(1, Date.now() - tStart),
          attempts: [],
          pipeline_trace: {
            pre_llm_gate: `blocked:${guardrailCode}`,
            orders_retrieved: 0,
            products_retrieved: 0,
            policies_loaded: 1,
            history_turns_used: safeHistory.length,
            llm_invoked: false,
            policy_enforced: true,
            policy_adjustments: ["pre_llm_short_circuit"],
            model_used: "deterministic-policy-gate",
            attempts: []
          },
          rate_remaining: limit.remaining,
          rate_limit: RATE_LIMIT_MAX
        };
        const webhook_payload = buildWebhookPayload(securityCheck.triage, meta);
        return jsonResponse(
          { ok: true, triage: securityCheck.triage, meta, webhook_payload },
          200,
          rateHeaders
        );
      }

      const apiKey = env && typeof env.GEMINI_API_KEY === "string" ? env.GEMINI_API_KEY.trim() : "";
      if (!apiKey) {
        return jsonResponse(
          { ok: false, error: "Server API key not configured." },
          503,
          rateHeaders
        );
      }

      const storeOrders = getStoreOrders();
      const context = retrieveGroundedContext(userMessage, safeHistory, storeOrders);
      const sysPrompt = buildSystemInstruction(context);
      const contents = buildGeminiContents(safeHistory, userMessage);

      try {
        const result = await callGeminiWithFallback(apiKey, sysPrompt, contents);
        const policyAdjustments = [];
        const triage = enforceTriagePolicy(
          result.parsed,
          context,
          userMessage,
          storeOrders,
          policyAdjustments
        );
        const meta = {
          model_used: result.model_used,
          fallback_used: result.fallback_used,
          latency_ms: Date.now() - tStart,
          attempts: result.attempts,
          pipeline_trace: {
            pre_llm_gate: "pass",
            orders_retrieved: context.orders.length,
            products_retrieved: context.products.length,
            policies_loaded: context.policies.length,
            history_turns_used: safeHistory.length,
            llm_invoked: true,
            policy_enforced: true,
            policy_adjustments: policyAdjustments,
            model_used: result.model_used,
            attempts: result.attempts
          },
          rate_remaining: limit.remaining,
          rate_limit: RATE_LIMIT_MAX
        };
        const webhook_payload = buildWebhookPayload(triage, meta);

        return jsonResponse(
          { ok: true, triage, meta, webhook_payload },
          200,
          rateHeaders
        );
      } catch (err) {
        console.error("Gemini triage upstream failure:", String(err?.message || err));
        return jsonResponse(
          {
            ok: false,
            error: "Upstream AI provider temporarily unavailable after automatic failover. Please retry shortly."
          },
          502,
          rateHeaders
        );
      }
    }

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: getSecurityHeaders(false) });
    }

    return new Response(method === "HEAD" ? null : "Not Found", {
      status: 404,
      headers: getSecurityHeaders(false)
    });
  }
};
