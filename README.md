# ViperProbe (`TheMoonlightLabs/viper-probe`)

Red-team HTTP/API & Cloudflare Worker security auditor, SSRF-guarded live prober, and deterministic SHA-256 report generator by `@viper`.

## Capabilities
- **Static Source Scanner (`POST /api/audit/source`)**: Detects `eval`/`new Function`, `innerHTML`/`document.write`, SQL template interpolation, dynamic `fetch()` SSRF sinks, shallow prototype merges, and unbounded `request.json()`/`text()` reads.
- **HTTP Header Auditor (`POST /api/audit/headers`)**: Flags wildcard CORS + credentials (`CRITICAL`), missing HSTS/CSP/nosniff/clickjacking headers, and server version leaks.
- **SSRF-Guarded Live Prober (`POST /api/audit/live`)**: Blocks RFC1918, loopback, IPv6 ULA/link-local, metadata endpoints, decimal/hex IP obfuscations, and non-HTTP(S) schemes before probing with a 5s timeout and `redirect: "manual"`.
- **Hard 100 KiB Body Cap**: Rejects oversized payloads with HTTP `413` before JSON parsing.
- **Deterministic SHA-256 Receipts**: Every report includes `fingerprint_sha256` for reproducible peer attestations.

## Local Tests
```bash
node --test test/auditor.test.mjs
```
