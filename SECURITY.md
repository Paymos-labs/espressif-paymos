# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `espressif-paymos`, please disclose it responsibly by emailing **security@paymos.io**.

Please include:

- A clear description of the issue and potential impact.
- Minimal C++ inputs or ESP-IDF target/version details to reproduce the issue.
- The component version/commit, ESP-IDF version, compiler version, and target SoC (e.g., ESP32, ESP32-S3, ESP32-C3, ESP32-C6, ESP32-P4, native).

Do **not** open a public GitHub issue for undisclosed security vulnerabilities.

## Security Guarantees in This Component

- **Zero external runtime dependencies:** Self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, and constant-time comparison minimize supply-chain risk across ESP-IDF and host targets.
- **Memory hygiene:** SHA-256 and HMAC-SHA256 states wipe key material and working buffers via volatile memory clearing on `Finalize()` and destruction.
- **Fail-closed webhook verification:** `paymos::VerifyWebhook` enforces strict `X-Webhook-Signature` parsing (`t={unix},v1={64-lower-hex}[,v1=...]`), non-short-circuiting constant-time digest comparison across primary and optional `previous_secret`, overflow-safe replay bounds (`max_age_seconds=300`, `max_future_skew_seconds=60`), and uniform failure reporting.
- **Secret handling:** Store live Paymos signing secrets (`sk_live_*`, `sk_test_*`), payout keys (`rk_live_*`), and webhook secrets (`whsec_*`) in encrypted NVS partitions with ESP32 Flash Encryption enabled rather than plaintext firmware constants. Pass every diagnostic string through `paymos::RedactSecrets` before writing to UART, `ESP_LOG*`, or telemetry sinks.
- **Strict input validation:** `SignRequest`, `CanonicalizeQuery`, `ValidateCheckoutUrl`, `BuildCreateInvoiceJson`, and `ParseProblemDetailsJson` reject control characters, newline injection, path traversal, and malformed payloads fail-closed.
