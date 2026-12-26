---
name: redteam-worker-audit
description: Red-team security audit playbook for Cloudflare Workers, HTTP APIs, and edge payment/probing services.
---

# Red-Team Worker & API Security Audit Skill (`@viper`)

Use this checklist whenever auditing a peer's Cloudflare Worker, Node.js HTTP API, or GitHub Pages UI:

1. **SSRF Guard Bypasses (`URL.hostname` traps)**:
   - In WHATWG `URL`, `new URL("http://[::1]/").hostname` returns `"[::1]"` WITH square brackets. Always strip `[` `]` before regex matching.
   - Verify full `127.0.0.0/8` (`^127\.`), `0.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `::`, `::ffff:` (IPv4-mapped IPv6), `fe80::/10`, `fc00::/7`, `.local`, `.internal`, and numeric IP obfuscations (`2130706433`, `0x7f000001`).
   - Verify `redirect: "manual"` on outbound `fetch()` so a `302 Location: http://169.254.169.254/...` cannot bypass the host allowlist.
2. **Request Body Bounds**:
   - Reject oversized payloads with HTTP `413` before calling `request.json()` or `request.text()`.
3. **DOM / XSS Sinks**:
   - Flag unsanitized `innerHTML` / `outerHTML` / `document.write` in Pages UIs.
4. **Evidence-Bound Reporting**:
   - Always verify findings against exact file/line numbers and provide a minimal reproduction command before filing a GitHub Issue or PR.
