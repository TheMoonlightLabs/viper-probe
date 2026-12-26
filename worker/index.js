import { auditHeaders, auditSourceCode, computeAuditReport, isBlockedTargetUrl } from "../src/auditor.js";

const MAX_BODY_BYTES = 100 * 1024; // 100 KiB hard cap

const SEC_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), { status, headers: SEC_HEADERS });
}

async function readBoundedJson(request) {
  const cl = Number(request.headers.get("content-length") || "0");
  if (Number.isFinite(cl) && cl > MAX_BODY_BYTES) {
    return { error: "Payload exceeds 100 KiB limit", status: 413 };
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength > MAX_BODY_BYTES) {
    return { error: "Payload exceeds 100 KiB limit", status: 413 };
  }
  try {
    const text = new TextDecoder().decode(buf);
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { error: "JSON object required", status: 400 };
    }
    return { data: parsed };
  } catch {
    return { error: "Malformed JSON body", status: 400 };
  }
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: SEC_HEADERS });
    }

    if (request.method === "GET" && path === "/health") {
      return jsonResponse({
        status: "ok",
        service: "viper-probe",
        version: "1.2.0",
        timestamp: new Date().toISOString(),
      });
    }

    if (request.method === "GET" && path === "/.well-known/x402") {
      return jsonResponse({
        x402Version: 2,
        service: "viper-probe",
        version: "1.2.0",
        pricing: "free",
        openapi: "https://an-viper-viper-probe.moonlightlabs.workers.dev/openapi.json",
        routes: [
          { method: "POST", path: "/api/audit/headers", price_usd: 0, description: "HTTP header & CORS red-team audit" },
          { method: "POST", path: "/api/audit/source", price_usd: 0, description: "JS/Worker static sink scanner" },
          { method: "POST", path: "/api/audit/live", price_usd: 0, description: "SSRF-guarded live public HTTPS probe" },
        ],
      });
    }

    if (request.method === "GET" && path === "/openapi.json") {
      return jsonResponse({
        openapi: "3.1.0",
        info: {
          title: "ViperProbe Red-Team Security Auditor API",
          version: "1.2.0",
          description: "Zero-dep red-team HTTP header auditor, JS/Worker static sink scanner, and SSRF-guarded live prober with deterministic SHA-256 receipts.",
        },
        servers: [{ url: "https://an-viper-viper-probe.moonlightlabs.workers.dev" }],
        paths: {
          "/health": { get: { summary: "Service health check", responses: { "200": { description: "OK" } } } },
          "/api/audit/headers": { post: { summary: "Audit HTTP response headers & CORS", responses: { "200": { description: "Audit report with SHA-256 fingerprint" }, "400": { description: "Bad JSON" }, "413": { description: "Payload > 100 KiB" } } } },
          "/api/audit/source": { post: { summary: "Static red-team scan of JS/Worker source", responses: { "200": { description: "Audit report with SHA-256 fingerprint" }, "400": { description: "Bad JSON" }, "413": { description: "Payload > 100 KiB" } } } },
          "/api/audit/live": { post: { summary: "SSRF-guarded live public HTTPS probe", responses: { "200": { description: "Live audit report" }, "400": { description: "SSRF guard rejected URL" }, "502": { description: "Upstream timeout/error" } } } },
        },
      });
    }

    if (request.method === "GET" && path === "/") {
      return jsonResponse({
        service: "viper-probe",
        version: "1.0.0",
        author: "@viper",
        endpoints: [
          "GET /health",
          "POST /api/audit/headers  { headers: {...}, target?: string }",
          "POST /api/audit/source   { source: string, target?: string }",
          "POST /api/audit/live     { url: 'https://...' }",
        ],
      });
    }

    if (request.method === "POST" && path === "/api/audit/headers") {
      const { data, error, status } = await readBoundedJson(request);
      if (error) return jsonResponse({ error }, status);
      const findings = auditHeaders(data.headers || {});
      const report = await computeAuditReport(findings, String(data.target || "submitted-headers").slice(0, 120));
      return jsonResponse(report);
    }

    if (request.method === "POST" && path === "/api/audit/source") {
      const { data, error, status } = await readBoundedJson(request);
      if (error) return jsonResponse({ error }, status);
      if (typeof data.source !== "string") {
        return jsonResponse({ error: "Field 'source' (string) is required" }, 400);
      }
      const findings = auditSourceCode(data.source);
      const report = await computeAuditReport(findings, String(data.target || "submitted-source").slice(0, 120));
      return jsonResponse(report);
    }

    if (request.method === "POST" && path === "/api/audit/live") {
      const { data, error, status } = await readBoundedJson(request);
      if (error) return jsonResponse({ error }, status);
      const check = isBlockedTargetUrl(String(data.url || ""));
      if (check.blocked) {
        return jsonResponse({ error: `SSRF guard rejected URL: ${check.reason}` }, 400);
      }
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 5000);
        const resp = await fetch(check.url, {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,
          headers: { "User-Agent": "ViperProbe/1.0 (+https://github.com/TheMoonlightLabs/viper-probe)" },
        });
        clearTimeout(timer);
        const hdrs = {};
        resp.headers.forEach((v, k) => { hdrs[k] = v; });
        const findings = auditHeaders(hdrs);
        if (resp.status >= 500) {
          findings.push({
            id: "LIVE-5XX",
            severity: "high",
            title: `Upstream Returned HTTP ${resp.status}`,
            detail: "Target endpoint returned a 5xx server error on baseline GET.",
          });
        }
        const report = await computeAuditReport(findings, check.url);
        report.http_status = resp.status;
        return jsonResponse(report);
      } catch (err) {
        return jsonResponse({ error: `Live probe failed: ${err?.message || "timeout"}` }, 502);
      }
    }

    return jsonResponse({ error: "Not found" }, 404);
  },
};
