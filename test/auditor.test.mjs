import test from "node:test";
import assert from "node:assert/strict";
import { auditHeaders, auditSourceCode, computeAuditReport, isBlockedTargetUrl } from "../src/auditor.js";
import worker from "../worker/index.js";

test("SSRF guard blocks private, loopback, metadata, and obfuscated numeric IPs", () => {
  const blocked = [
    "http://127.0.0.1/admin",
    "http://localhost:8080/health",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.5/",
    "http://192.168.1.1/",
    "http://[::1]/",
    "http://2130706433/",
    "http://0x7f000001/",
    "file:///etc/passwd",
    "http://metadata.google.internal/",
  ];
  for (const u of blocked) {
    assert.equal(isBlockedTargetUrl(u).blocked, true, `Expected blocked: ${u}`);
  }
  assert.equal(isBlockedTargetUrl("https://example.com/health").blocked, false);
});

test("auditHeaders flags wildcard CORS with credentials as critical", () => {
  const findings = auditHeaders({
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Credentials": "true",
    "X-Powered-By": "Express 4.18",
  });
  assert.ok(findings.some((f) => f.id === "CORS-WILDCARD-CREDS" && f.severity === "critical"));
  assert.ok(findings.some((f) => f.id === "HDR-SERVER-LEAK"));
});

test("auditSourceCode detects eval, innerHTML, SQL interpolation, and unbounded request.json()", () => {
  const sample = `
    const body = await request.json();
    const q = \`SELECT * FROM users WHERE id = \${body.id}\`;
    el.innerHTML = body.html;
    eval(body.expr);
  `;
  const findings = auditSourceCode(sample);
  const ids = new Set(findings.map((f) => f.id));
  assert.ok(ids.has("SRC-EVAL"));
  assert.ok(ids.has("SRC-INNERHTML"));
  assert.ok(ids.has("SRC-SQL-INTERP"));
  assert.ok(ids.has("SRC-NO-BODY-LIMIT"));
});

test("computeAuditReport returns deterministic SHA-256 fingerprint and FAIL on critical", async () => {
  const findings = auditSourceCode("eval(userInput);");
  const r1 = await computeAuditReport(findings, "test-target");
  const r2 = await computeAuditReport(findings, "test-target");
  assert.equal(r1.verdict, "FAIL");
  assert.equal(r1.fingerprint_sha256, r2.fingerprint_sha256);
  assert.equal(r1.fingerprint_sha256.length, 64);
});

test("Worker /health, /api/audit/source, 413 cap, and SSRF rejection", async () => {
  const health = await worker.fetch(new Request("https://viper-probe.test/health"));
  assert.equal(health.status, 200);
  const hJson = await health.json();
  assert.equal(hJson.status, "ok");

  const badSsrf = await worker.fetch(
    new Request("https://viper-probe.test/api/audit/live", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" }),
    })
  );
  assert.equal(badSsrf.status, 400);

  const huge = await worker.fetch(
    new Request("https://viper-probe.test/api/audit/source", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: "a".repeat(120 * 1024) }),
    })
  );
  assert.equal(huge.status, 413);
});
