# Paymos for ESP-IDF (`espressif-paymos`)

Official zero-dependency, embedded-safe C++17 ESP-IDF component for [Paymos](https://paymos.io) crypto payment signing, webhook verification, invoice payload building, and catalog validation.

Designed for ESP32-family POS terminals, vending machines, IoT kiosks, smart lockers, and edge payment gateways — compiles cleanly with `-fno-exceptions -fno-rtti` and zero external library dependencies across **ESP32, ESP32-S2, ESP32-S3, ESP32-C3, ESP32-C6, ESP32-H2, ESP32-P4**, and native Linux/macOS/Windows hosts.

## Features

- **Zero third-party runtime dependencies:** Pure C++17 standard library only — no external JSON parser or extra crypto component required.
- **Self-contained cryptography:** FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, constant-time byte comparison, and volatile key-material wiping on finalization and destruction.
- **Canonical Paymos wire contract:**
  - Single shared Merchant API host: `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`).
  - Canonical request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp: {unix}`) with RFC 3986 query canonicalization and empty-body hash semantics (`""` when body is empty, never `sha256("")`).
  - Fail-closed `X-Webhook-Signature` verification (`t={unix},v1={64-lower-hex}[,v1=...]`) with non-short-circuiting constant-time comparison, asymmetric replay protection (`max_age_seconds=300`, `max_future_skew_seconds=60`), and optional `previous_secret` zero-downtime rotation.
- **Canonical Paymos domain catalog:**
  - Exact 9 `InvoiceStatus` states (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`).
  - Strict separation between the **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimal places) and **gold-backed `XAUT`** (6 invoice decimal places).
  - **13 mainnet deposit networks** and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only).
  - Exact **45 ISO 4217 fiat currencies** and minor units (`0` for `JPY`, `KRW`, `VND`, `CLP`; `3` for `BHD`, `KWD`; `2` for the remaining 39).
- **Defensive firmware utilities:**
  - Strict Hosted Checkout URL builder and validator (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
  - Safe RFC 8259 JSON escaping and `POST /v1/invoices` payload builder (supports optional line-item `products`).
  - Linear-time `O(N)` `RedactSecrets` scrubber for UART/`ESP_LOG` sinks (zero regex backtracking).
  - Zero-dependency RFC 9457 `ProblemDetails` builder, strict parser, and single-line formatter.

## About Paymos

[Paymos](https://paymos.io) is a **custodial** crypto payment processor with unified double-entry merchant balances per asset:

- **Incoming processing fee:** **1.0%** standard per settled incoming transfer (floored/rounded down; configurable 0–100% payer pass-through), reduced down to **0.3%** on request for high-volume merchants (see [Paymos Pricing](https://paymos.io/pricing)).
- **Withdrawals:** **0% Paymos withdrawal commission** (disclosed subsidised network fee only).
- **Supported assets:** **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`**.
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).

## Installation (ESP-IDF >= 5.0)

### ESP-IDF Component Registry

Add the component to your ESP-IDF project via `idf.py`:

```bash
idf.py add-dependency "paymos-dev/paymos^1.0.0"
```

Or declare it in `main/idf_component.yml`:

```yaml
dependencies:
  paymos-dev/paymos: "^1.0.0"
```

### Direct Component Integration

Clone or copy this repository into your project's `components/paymos/` directory and `#include "Paymos.h"` in any C++17 source file.

## Quick Start

### 1. Build an Invoice Payload & Sign a Request (`https://api.paymos.io`)

```cpp
#include "Paymos.h"
#include "esp_log.h"

paymos::CreateInvoiceRequest req;
req.project_id = "prj_1";
req.amount = "47.00";
req.currency = "USD";
req.external_order_id = "esp-pos-001";
req.products.push_back({"Studio Pro", "One-month access", 2, "24.50"});

std::string body, err;
if (!paymos::BuildCreateInvoiceJson(req, body, err)) {
    ESP_LOGE("paymos", "Invalid invoice request: %s", err.c_str());
}

paymos::SignedHeaders headers;
if (paymos::SignRequest("POST", paymos::kPathInvoices, "", body,
                        unix_now, api_key, api_secret, headers, err)) {
    // Pass headers to esp_http_client for https://api.paymos.io/v1/invoices:
    //   Authorization:       headers.authorization
    //   X-Request-Timestamp: headers.request_timestamp
    //   Content-Type:        application/json
}
```

When `body` is empty (`""`, e.g., `GET /v1/time` or `POST /v1/invoices/{id}/cancel`), the canonical signing string `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}` uses the empty string `""` for `body_hash` (never `sha256("")`).

### 2. Verify Incoming Webhooks (`X-Webhook-Signature`)

```cpp
#include "Paymos.h"

paymos::WebhookVerifyOptions opts;
opts.now_timestamp = unix_now;
opts.max_age_seconds = paymos::kDefaultWebhookMaxAgeSeconds;             // 300s
opts.max_future_skew_seconds = paymos::kDefaultWebhookMaxFutureSkewSeconds; // 60s
opts.previous_secret = previous_webhook_secret; // optional zero-downtime rotation

if (!paymos::VerifyWebhook(raw_body, x_webhook_signature, active_webhook_secret, opts)) {
    paymos::ProblemDetails problem;
    problem.title = "Unauthorized";
    problem.status = 401;
    problem.detail = "Invalid webhook signature.";
    problem.code = "invalid_webhook_signature";
    // Return HTTP 401 with Content-Type: application/problem+json; charset=utf-8
    const std::string response_json = paymos::BuildProblemDetailsJson(problem);
}
```

### 3. Validate Hosted Checkout URLs, Assets, Networks & Currencies

```cpp
if (auto invoice_id = paymos::ExtractCheckoutInvoiceId(payment_url)) {
    // Verified https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}
}

paymos::IsStablecoin("USDT");        // true  (AssetDecimals -> 2)
paymos::IsGoldBackedAsset("XAUT");   // true  (AssetCategory::GoldBacked, AssetDecimals -> 6)
paymos::IsDepositNetwork("NEAR");    // true
paymos::IsWithdrawalNetwork("NEAR"); // false (NEAR and SUI are deposit-only)
paymos::FiatMinorUnits("JPY");       // 0
paymos::FiatMinorUnits("KWD");       // 3
paymos::FiatMinorUnits("USD");       // 2
```

### 4. Parse RFC 9457 `ProblemDetails` & Redact `ESP_LOG` Output

```cpp
paymos::ProblemDetails problem;
if (paymos::ParseProblemDetailsJson(http_response_body, http_status, problem)) {
    // All parsed text fields are automatically redacted and stripped of ANSI/control bytes
    const std::string safe_log = paymos::FormatProblemDetails(problem);
    ESP_LOGW("paymos", "%s", safe_log.c_str());
}

const std::string safe_line = paymos::RedactSecrets(raw_debug_message);
```

## Example Project

See [`examples/sign_and_verify/`](examples/sign_and_verify/) for a complete ESP-IDF `app_main()` project demonstrating:

- Validated `POST /v1/invoices` JSON serialization and canonical HMAC-SHA256 signing
- Constant-time `X-Webhook-Signature` verification with dual-`v1=` rotation
- `RedactSecrets` UART log hygiene and RFC 9457 `ProblemDetails` responses

## Supported Currencies & Networks

- **5 Supported Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI` — 2 decimals) and gold-backed `XAUT` (6 decimals).
- **13 Deposit Networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`.
- **11 Withdrawal Networks:** Same set excluding deposit-only `NEAR` and `SUI`.
- **45 ISO 4217 Fiat Currencies:**
  - **0 decimals (4):** `JPY`, `KRW`, `VND`, `CLP`
  - **3 decimals (2):** `BHD`, `KWD`
  - **2 decimals (39):** `AED`, `ARS`, `AUD`, `BDT`, `BMD`, `BRL`, `CAD`, `CHF`, `CNY`, `CZK`, `DKK`, `EUR`, `GBP`, `GEL`, `HKD`, `HUF`, `IDR`, `ILS`, `INR`, `LKR`, `MMK`, `MXN`, `MYR`, `NGN`, `NOK`, `NZD`, `PHP`, `PKR`, `PLN`, `RUB`, `SAR`, `SEK`, `SGD`, `THB`, `TRY`, `TWD`, `UAH`, `USD`, `ZAR`

## Building & Testing

### Standalone C++17 Conformance Suite + Sanitizers

```bash
g++ -std=c++17 -O2 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -pedantic -Wconversion -Wshadow \
  -Iinclude src/Paymos.cpp tests/test_main.cpp -o test_paymos
./test_paymos

g++ -std=c++17 -O1 -g -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Iinclude src/Paymos.cpp tests/test_main.cpp -o test_paymos_asan
./test_paymos_asan
```

### ESP-IDF Component Archive Check (`compote`)

```bash
pip install idf-component-manager
compote component pack --name paymos
```

## Documentation & Links

- [Paymos Homepage](https://paymos.io)
- [Paymos Pricing](https://paymos.io/pricing)
- [API Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Testing & Sandbox](https://paymos.io/docs/testing)
- [API Error Codes](https://paymos.io/docs/errors/codes)
- [Merchant MCP Documentation](https://paymos.io/docs/mcp)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)

## Security & License

- Security disclosures: see [SECURITY.md](SECURITY.md) (`security@paymos.io`).
- License: [MIT](LICENSE) — Copyright (c) 2026 Paymos Labs.
