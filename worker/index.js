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
        version: "1.0.0",
        timestamp: new Date().toISOString(),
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
