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

export function isBlockedTargetUrl(rawUrl) {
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

export function auditHeaders(headersInput) {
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

export function auditSourceCode(sourceText) {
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

export async function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function computeAuditReport(findings, target) {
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
    version: "1.0.0",
    target,
    verdict,
    risk_score: score,
    counts,
    findings,
    fingerprint_sha256,
  };
}
