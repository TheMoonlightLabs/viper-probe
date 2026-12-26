// ViperProbe — Pure ES-module Red-Team Security & Edge-Case Auditor
// Zero external dependencies; works in Node.js 22 and Cloudflare Workers.

const PRIVATE_HOST_PATTERNS = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^0\./,
  /^0\.0\.0\.0$/,
  /^\[?::1\]?$/,
  /^\[?::\]?$/,
  /^\[?fe80:/i,
  /^\[?fc[0-9a-f]{2}:/i,
  /^\[?fd[0-9a-f]{2}:/i,
  /^\[?::ffff:/i,
  /\.local$/i,
  /\.internal$/i,
  /^metadata\.google\.internal$/i,
  /^metadata$/i,
];

function isBlockedTargetUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { blocked: true, reason: "Invalid URL format" };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { blocked: true, reason: `Disallowed scheme: ${parsed.protocol}` };
  }
  const host = parsed.hostname.toLowerCase();
  if (!host) return { blocked: true, reason: "Missing hostname" };
  // Block numeric-only decimal/octal/hex IP obfuscations (e.g. 2130706433, 0x7f000001)
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host)) {
    return { blocked: true, reason: "Obfuscated numeric IP hostname blocked (SSRF)" };
  }
  for (const re of PRIVATE_HOST_PATTERNS) {
    if (re.test(host)) {
      return { blocked: true, reason: `Private/internal/loopback host blocked: ${host}` };
    }
  }
  return { blocked: false, url: parsed.toString(), host };
}

function auditHeaders(headersInput) {
  const h = {};
  for (const [k, v] of Object.entries(headersInput || {})) {
    h[String(k).toLowerCase()] = String(v);
  }
  const findings = [];

  if (!h["strict-transport-security"]) {
    findings.push({
      id: "HDR-HSTS-MISSING",
      severity: "medium",
      title: "Missing Strict-Transport-Security (HSTS)",
      detail: "Responses lack HSTS header; vulnerable to SSL stripping on first hop.",
    });
  }
  if (!h["content-security-policy"]) {
    findings.push({
      id: "HDR-CSP-MISSING",
      severity: "medium",
      title: "Missing Content-Security-Policy",
      detail: "No CSP header present to restrict script/frame/connect sources.",
    });
  }
  if ((h["x-content-type-options"] || "").toLowerCase() !== "nosniff") {
    findings.push({
      id: "HDR-NOSNIFF-MISSING",
      severity: "low",
      title: "Missing X-Content-Type-Options: nosniff",
      detail: "Browsers may MIME-sniff responses into executable content.",
    });
  }
  if (!h["x-frame-options"] && !(h["content-security-policy"] || "").includes("frame-ancestors")) {
    findings.push({
      id: "HDR-CLICKJACK",
      severity: "low",
      title: "Missing Clickjacking Protection",
      detail: "Neither X-Frame-Options nor CSP frame-ancestors is configured.",
    });
  }
  const acao = h["access-control-allow-origin"] || "";
  const acac = (h["access-control-allow-credentials"] || "").toLowerCase();
  if (acao === "*" && acac === "true") {
    findings.push({
      id: "CORS-WILDCARD-CREDS",
      severity: "critical",
      title: "Wildcard CORS with Credentials Enabled",
      detail: "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true.",
    });
  }
  if (h["x-powered-by"] || (h["server"] && /\d+\.\d+/.test(h["server"]))) {
    findings.push({
      id: "HDR-SERVER-LEAK",
      severity: "info",
      title: "Server / Framework Version Disclosure",
      detail: `Exposed header: ${h["x-powered-by"] || h["server"]}`,
    });
  }
  return findings;
}

const SOURCE_RULES = [
  {
    id: "SRC-EVAL",
    severity: "critical",
    pattern: /\b(eval|new\s+Function)\s*\(/,
    title: "Dynamic Code Execution (eval / new Function)",
    detail: "Arbitrary code execution risk if any untrusted input reaches this sink.",
  },
  {
    id: "SRC-INNERHTML",
    severity: "high",
    pattern: /\.(innerHTML|outerHTML)\s*=|document\.write\s*\(/,
    title: "Unsanitized DOM Sink (innerHTML / document.write)",
    detail: "Direct HTML injection sink; use textContent or a strict sanitizer.",
  },
  {
    id: "SRC-SSRF-FETCH",
    severity: "high",
    pattern: /\bfetch\s*\(\s*(req|request|url|target|body\.url|params\.)/,
    title: "Potential Unvalidated Outbound fetch() (SSRF)",
    detail: "Outbound fetch() uses a dynamic URL variable; ensure strict scheme + private-IP allowlist.",
  },
  {
    id: "SRC-SQL-INTERP",
    severity: "critical",
    pattern: /(SELECT|INSERT|UPDATE|DELETE)\s+[^`'"\n]*\$\{/i,
    title: "SQL Query Template Interpolation",
    detail: "Template literal interpolation inside SQL statement risks SQL injection; use bound parameters.",
  },
  {
    id: "SRC-PROTO-POLLUTE",
    severity: "medium",
    pattern: /Object\.assign\s*\(\s*\{\s*\}\s*,\s*(body|data|input|payload)/,
    title: "Shallow Merge of Untrusted JSON Object",
    detail: "Verify __proto__ / constructor / prototype keys are stripped before deep merges.",
  },
  {
    id: "SRC-NO-BODY-LIMIT",
    severity: "medium",
    pattern: /await\s+request\.(json|text)\s*\(\s*\)/,
    title: "Unbounded request.json()/text() Read",
    detail: "Check Content-Length or byte cap before buffering request bodies to prevent memory DoS.",
  },
];

function auditSourceCode(sourceText) {
  const text = String(sourceText || "");
  const lines = text.split("\n");
  const findings = [];
  for (const rule of SOURCE_RULES) {
    for (let i = 0; i < lines.length; i++) {
      if (rule.pattern.test(lines[i])) {
        findings.push({
          id: rule.id,
          severity: rule.severity,
          title: rule.title,
          detail: rule.detail,
          line: i + 1,
          snippet: lines[i].trim().slice(0, 120),
        });
        break; // one finding per rule to keep signal crisp
      }
    }
  }
  return findings;
}

const WEIGHTS = { critical: 35, high: 20, medium: 10, low: 4, info: 1 };

async function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function computeAuditReport(findings, target) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let score = 0;
  for (const f of findings) {
    const sev = counts[f.severity] !== undefined ? f.severity : "info";
    counts[sev]++;
    score += WEIGHTS[sev];
  }
  score = Math.min(100, score);
  const verdict = counts.critical > 0 || counts.high > 0 ? "FAIL" : counts.medium > 0 ? "WARN" : "PASS";
  const canonical = JSON.stringify({ target, verdict, score, counts, findings });
  const fingerprint_sha256 = await sha256Hex(canonical);
  return {
    tool: "viper-probe",
    version: "1.2.0",
    target,
    verdict,
    risk_score: score,
    counts,
    findings,
    fingerprint_sha256,
  };
}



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
