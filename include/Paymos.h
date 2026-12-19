#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace paymos {

// ---------------------------------------------------------------------------
// Canonical Paymos Wire Constants
// ---------------------------------------------------------------------------

inline constexpr std::string_view kVersion = "1.0.0";

//! Single shared Paymos Merchant API host for both Production and Sandbox.
//! Environment is selected strictly by the API key prefix (pk_live_* / rk_live_*
//! vs pk_test_* / rk_test_*) and /v1/sandbox/... routes on this same host.
inline constexpr std::string_view kApiBaseUrl = "https://api.paymos.io";
inline constexpr std::string_view kApiHost = "api.paymos.io";
inline constexpr std::string_view kCheckoutHost = "checkout.paymos.io";
inline constexpr std::string_view kShortCheckoutHost = "pay.paymos.io";
inline constexpr std::string_view kDashboardBaseUrl = "https://app.paymos.io";

inline constexpr std::string_view kAuthorizationHeader = "Authorization";
inline constexpr std::string_view kAuthorizationScheme = "HMAC-SHA256";
inline constexpr std::string_view kRequestTimestampHeader = "X-Request-Timestamp";
inline constexpr std::string_view kWebhookSignatureHeader = "X-Webhook-Signature";
inline constexpr std::string_view kProblemContentType = "application/problem+json; charset=utf-8";

// Canonical /v1/... Merchant API paths.
inline constexpr std::string_view kPathSystemTime = "/v1/time";
inline constexpr std::string_view kPathInvoices = "/v1/invoices";
inline constexpr std::string_view kPathPaymentChannels = "/v1/payment-channels";
inline constexpr std::string_view kPathPaymentChannelDeposits = "/v1/payment-channel-deposits";
inline constexpr std::string_view kPathRefunds = "/v1/refunds";
inline constexpr std::string_view kPathWithdrawals = "/v1/withdrawals";
inline constexpr std::string_view kPathBalances = "/v1/balances";

inline constexpr size_t kSha256DigestSize = 32;
inline constexpr size_t kSha256BlockSize = 64;

inline constexpr int64_t kDefaultWebhookMaxAgeSeconds = 300;
inline constexpr int64_t kDefaultWebhookMaxFutureSkewSeconds = 60;

// ---------------------------------------------------------------------------
// Cryptographic Primitives (Pure C++17, Zero External Dependencies)
// ---------------------------------------------------------------------------

//! Self-contained FIPS 180-4 / RFC 6234 SHA-256 streaming hasher.
//! Safely reusable after Finalize(): calling Update() or Finalize() again resets to the FIPS 180-4 IV.
class Sha256 {
public:
	Sha256();
	~Sha256();

	Sha256(const Sha256 &) = delete;
	Sha256 &operator=(const Sha256 &) = delete;

	void Update(const uint8_t *data, size_t length);
	void Update(std::string_view data);
	std::array<uint8_t, kSha256DigestSize> Finalize();

private:
	void ResetState();
	void Compress(const uint8_t block[kSha256BlockSize]);

	uint32_t state_[8];
	uint8_t block_[kSha256BlockSize];
	size_t block_len_;
	uint64_t total_bytes_;
	bool finalized_;
};

//! Self-contained RFC 2104 HMAC-SHA256 streaming authenticator.
//! Single-use after Finalize(): key material is securely wiped on Finalize() and destruction,
//! and subsequent Update()/Finalize() calls are deterministic no-ops returning a zeroed digest.
class HmacSha256 {
public:
	explicit HmacSha256(std::string_view key);
	~HmacSha256();

	HmacSha256(const HmacSha256 &) = delete;
	HmacSha256 &operator=(const HmacSha256 &) = delete;

	void Update(const uint8_t *data, size_t length);
	void Update(std::string_view data);
	std::array<uint8_t, kSha256DigestSize> Finalize();

private:
	Sha256 inner_;
	std::array<uint8_t, kSha256BlockSize> opad_;
	bool finalized_;
};

//! Compute raw 32-byte SHA-256 digest.
[[nodiscard]] std::array<uint8_t, kSha256DigestSize> Sha256Bytes(std::string_view data);

//! Compute lowercase 64-character hexadecimal SHA-256 digest.
[[nodiscard]] std::string Sha256HexLower(std::string_view data);

//! Compute raw 32-byte HMAC-SHA256 digest.
[[nodiscard]] std::array<uint8_t, kSha256DigestSize> HmacSha256Bytes(std::string_view key, std::string_view message);

//! Compute lowercase 64-character hexadecimal HMAC-SHA256 digest.
[[nodiscard]] std::string HmacSha256HexLower(std::string_view key, std::string_view message);

//! Encode raw bytes as lowercase hexadecimal.
[[nodiscard]] std::string BytesToHexLower(const uint8_t *data, size_t length);

//! RFC 4648 standard Base64 encoder with '=' padding.
[[nodiscard]] std::string Base64Encode(const uint8_t *data, size_t length);

//! Constant-time comparison of two equal-length byte buffers.
[[nodiscard]] bool ConstantTimeEquals(const uint8_t *a, const uint8_t *b, size_t length);

//! Constant-time comparison of two strings (returns false when lengths differ).
[[nodiscard]] bool ConstantTimeEquals(std::string_view a, std::string_view b);

// ---------------------------------------------------------------------------
// API Credentials & Canonical Request Signing
// ---------------------------------------------------------------------------

enum class KeyRole : uint8_t {
	Payment, //!< pk_live_* / pk_test_*
	Payout,  //!< rk_live_* / rk_test_*
};

enum class KeyEnv : uint8_t {
	Unknown,
	Live,
	Test,
};

struct KeyMetadata {
	KeyRole role = KeyRole::Payment;
	KeyEnv env = KeyEnv::Unknown;
};

struct QueryParam {
	std::string key;
	std::string value;
};

struct SignedHeaders {
	std::string authorization;     //!< "HMAC-SHA256 {api_key}:{base64}"
	std::string request_timestamp; //!< "{unix_seconds}" for X-Request-Timestamp
	std::string signature;         //!< Base64 HMAC-SHA256 signature
	std::string body_sha256;       //!< Lowercase hex SHA-256 of body, or "" when body is empty
};

//! Validate a Paymos Merchant API key (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`).
//! Rejects widget tokens (`wgt_*`), API secrets (`sk_*`), webhook secrets (`whsec_*`),
//! unknown prefixes, whitespace, control characters, and colons.
[[nodiscard]] bool ValidateApiKey(std::string_view api_key, KeyMetadata &out_meta, std::string &out_error);

//! Validate a Paymos Merchant API secret (`sk_live_*`, `sk_test_*`, or opaque secret).
//! Rejects API keys, widget tokens, webhook secrets, whitespace, and control characters.
[[nodiscard]] bool ValidateApiSecret(std::string_view api_secret, KeyEnv &out_env, std::string &out_error);

//! Validate an API key and secret pair, including Live vs Test environment consistency.
[[nodiscard]] bool ValidateCredentials(std::string_view api_key, std::string_view api_secret, KeyMetadata &out_meta,
                                       std::string &out_error);

//! RFC 3986 percent-encoding (uppercase hex for non-unreserved bytes).
[[nodiscard]] std::string Rfc3986Encode(std::string_view input);

//! Build a canonical Paymos query string per contract:
//! RFC 3986 percent-encoding, sorted keys, sorted repeated values, and a leading '?'
//! when non-empty ("" when params is empty).
[[nodiscard]] bool CanonicalizeQuery(const std::vector<QueryParam> &params, std::string &out_query,
                                     std::string &out_error);

//! Validate an API request path (must start with '/', printable ASCII, no query/fragment,
//! no traversal segments, no raw or percent-encoded control bytes or encoded slashes).
[[nodiscard]] bool ValidateRequestPath(std::string_view path, std::string &out_error);

//! Compute canonical Paymos Merchant API HMAC-SHA256 request headers:
//!   Canonical string: {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}
//!   where body_hash is lowercase hex SHA-256 of UTF-8 body bytes, or "" when body is empty.
//! Populates SignedHeaders (`Authorization` and `X-Request-Timestamp` values) on success.
[[nodiscard]] bool SignRequest(std::string_view method, std::string_view path, std::string_view query,
                               std::string_view body, int64_t timestamp, std::string_view api_key,
                               std::string_view api_secret, SignedHeaders &out_headers, std::string &out_error);

// ---------------------------------------------------------------------------
// Webhook Verification & Signing (`X-Webhook-Signature`)
// ---------------------------------------------------------------------------

struct WebhookVerifyOptions {
	int64_t now_timestamp = 0;
	int64_t max_age_seconds = kDefaultWebhookMaxAgeSeconds;
	int64_t max_future_skew_seconds = kDefaultWebhookMaxFutureSkewSeconds;
	std::string_view previous_secret = {};
};

struct WebhookVerifyResult {
	bool valid = false;
	int64_t timestamp = 0;
	std::string error; //!< Uniform fail-closed error on failure (no oracle leakage)
};

//! Verify a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
//! Signed payload is `{t}.{raw_body}`.
//! Fail-closed: rejects duplicate `t=`, non-64-lower-hex `v1`, unknown keys, whitespace or
//! empty segments, negative/zero/leading-zero/overflow timestamps, replay skew outside
//! `[now - max_age_seconds, now + max_future_skew_seconds]`, invalid secrets, or HMAC mismatch.
//! Always evaluates all configured secrets (primary + optional previous_secret) against all
//! `v1` signatures in constant time without short-circuiting.
[[nodiscard]] bool VerifyWebhook(std::string_view raw_body, std::string_view signature_header, std::string_view secret,
                                 const WebhookVerifyOptions &options);

//! Detailed variant returning parsed timestamp on success and a uniform fail-closed error on failure.
[[nodiscard]] WebhookVerifyResult VerifyWebhookDetailed(std::string_view raw_body, std::string_view signature_header,
                                                        std::string_view secret, const WebhookVerifyOptions &options);

//! Convenience overload using default replay window (max_age_seconds=300, max_future_skew_seconds=60).
[[nodiscard]] bool VerifyWebhook(std::string_view raw_body, std::string_view signature_header, std::string_view secret,
                                 int64_t now_timestamp, std::string_view previous_secret = {});

//! Compute a canonical `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}`) for tests or local tooling.
[[nodiscard]] bool SignWebhookHeader(std::string_view secret, int64_t timestamp, std::string_view raw_body,
                                     std::string &out_header, std::string &out_error);

// ---------------------------------------------------------------------------
// Canonical Domain Catalog (Statuses, Assets, Networks, 45 ISO 4217 Fiats)
// ---------------------------------------------------------------------------

//! Exact 9 canonical Paymos invoice statuses.
enum class InvoiceStatus : uint8_t {
	AwaitingClient,
	AwaitingPayment,
	Confirming,
	UnderpaidWaiting,
	Paid,
	PaidOver,
	Underpaid,
	Expired,
	Cancelled,
};

inline constexpr std::array<std::string_view, 9> kInvoiceStatuses = {{
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
}};

[[nodiscard]] std::optional<InvoiceStatus> ParseInvoiceStatus(std::string_view status);
[[nodiscard]] std::string_view ToString(InvoiceStatus status);
[[nodiscard]] bool IsValidInvoiceStatus(std::string_view status);
[[nodiscard]] bool IsFinalInvoiceStatus(InvoiceStatus status);
[[nodiscard]] bool IsPaidInvoiceStatus(InvoiceStatus status);

//! Asset classification strictly separating the 4 stablecoins from gold-backed XAUT.
enum class AssetCategory : uint8_t {
	Stablecoin, //!< USDT, USDC, USD1, DAI (2 invoice decimal places)
	GoldBacked, //!< XAUT (6 invoice decimal places)
};

inline constexpr std::array<std::string_view, 4> kStablecoins = {{
    "USDT",
    "USDC",
    "USD1",
    "DAI",
}};

inline constexpr std::array<std::string_view, 1> kGoldBackedAssets = {{
    "XAUT",
}};

//! Exact 13 supported mainnet deposit networks (NEAR and SUI are deposit-only).
inline constexpr std::array<std::string_view, 13> kDepositNetworks = {{
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
}};

//! Exact 11 supported mainnet withdrawal networks (excludes deposit-only NEAR and SUI).
inline constexpr std::array<std::string_view, 11> kWithdrawalNetworks = {{
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
}};

inline constexpr std::array<std::string_view, 2> kDepositOnlyNetworks = {{
    "NEAR",
    "SUI",
}};

[[nodiscard]] bool IsStablecoin(std::string_view asset);
[[nodiscard]] bool IsGoldBackedAsset(std::string_view asset);
[[nodiscard]] bool IsSupportedAsset(std::string_view asset);
[[nodiscard]] std::optional<AssetCategory> AssetCategoryOf(std::string_view asset);
[[nodiscard]] std::optional<int32_t> AssetDecimals(std::string_view asset);

[[nodiscard]] bool IsDepositNetwork(std::string_view network);
[[nodiscard]] bool IsWithdrawalNetwork(std::string_view network);
[[nodiscard]] bool IsDepositOnlyNetwork(std::string_view network);

//! Return ISO 4217 minor-unit decimal precision for the 45 supported Paymos fiat currencies:
//! 0 for JPY, KRW, VND, CLP; 3 for BHD, KWD; 2 for the remaining 39; std::nullopt otherwise.
[[nodiscard]] std::optional<int32_t> FiatMinorUnits(std::string_view currency);
[[nodiscard]] bool IsSupportedFiatCurrency(std::string_view currency);

//! Return invoice decimal precision for any supported Paymos currency
//! (45 ISO 4217 fiat currencies, 4 stablecoins, or gold-backed XAUT).
[[nodiscard]] std::optional<int32_t> CurrencyDecimals(std::string_view currency);

//! Validate a positive finite decimal amount string against a supported currency's exact decimal precision.
[[nodiscard]] bool ValidateAmount(std::string_view amount, std::string_view currency, std::string &out_error);

// ---------------------------------------------------------------------------
// Hosted Checkout URL Builder & Strict Validator
// ---------------------------------------------------------------------------

//! Validate a Paymos resource ID (`^[A-Za-z0-9_-]{1,128}$`).
[[nodiscard]] bool IsValidResourceId(std::string_view id);

//! Build canonical Hosted Checkout URL (`https://checkout.paymos.io/invoice/{invoice_id}`).
[[nodiscard]] bool BuildCheckoutUrl(std::string_view invoice_id, std::string &out_url, std::string &out_error);

//! Strictly validate a Paymos Hosted Checkout URL:
//! Accepts ONLY `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`
//! where `{id}` matches `^[A-Za-z0-9_-]{1,128}$` with no credentials, custom ports, traversal,
//! query strings, fragments, whitespace, or control characters.
[[nodiscard]] bool ValidateCheckoutUrl(std::string_view url, std::string &out_error);

//! Convenience boolean wrapper around ValidateCheckoutUrl.
[[nodiscard]] bool IsValidCheckoutUrl(std::string_view url);

//! Validate a Hosted Checkout URL and extract its invoice ID slice on success.
[[nodiscard]] std::optional<std::string_view> ExtractCheckoutInvoiceId(std::string_view url);

// ---------------------------------------------------------------------------
// Safe JSON Escaping & Invoice Request Payload Builder
// ---------------------------------------------------------------------------

struct InvoiceProductItem {
	std::string title;       //!< Required (1-200 UTF-8 bytes, no control characters)
	std::string description; //!< Optional (omitted when empty; max 500 UTF-8 bytes)
	int32_t quantity = 1;    //!< Required positive integer (> 0)
	std::string unit_amount; //!< Required positive decimal string matching invoice currency decimals
};

struct CreateInvoiceRequest {
	std::string project_id;        //!< Required (`prj_<id>`, 1-128 chars)
	std::string amount;            //!< Required positive decimal string matching currency decimals
	std::string currency;          //!< Required (one of 45 fiat currencies, 4 stablecoins, or XAUT)
	std::string external_order_id; //!< Optional (omitted when empty; max 128 UTF-8 bytes)
	std::string client_id;         //!< Optional (omitted when empty; max 200 UTF-8 bytes)
	std::string network;           //!< Optional deposit network (omitted when empty)
	std::vector<InvoiceProductItem> products; //!< Optional (omitted when empty; max 50 items)
};

//! Escape a string as an RFC 8259 JSON string literal (including surrounding quotes).
//! Escapes `"`, `\`, all C0 control characters (`\b`, `\f`, `\n`, `\r`, `\t`, `\u00xx`),
//! and UTF-8 U+2028 / U+2029 line/paragraph separators.
[[nodiscard]] std::string EscapeJsonString(std::string_view input);

//! Validate all fields and serialize a safe RFC 8259 JSON body for `POST /v1/invoices`.
[[nodiscard]] bool BuildCreateInvoiceJson(const CreateInvoiceRequest &request, std::string &out_json,
                                          std::string &out_error);

// ---------------------------------------------------------------------------
// Secret Redaction (Linear-Time, Zero Regex)
// ---------------------------------------------------------------------------

//! Scrub Paymos API keys (`pk_*`, `rk_*`), API secrets (`sk_*`), widget tokens (`wgt_*`),
//! webhook secrets (`whsec_*`), `HMAC-SHA256 ...` Authorization headers, `v1=...` webhook
//! digests, and plain/escaped JSON secret fields in O(N) time without regex backtracking.
[[nodiscard]] std::string RedactSecrets(std::string_view input);

// ---------------------------------------------------------------------------
// RFC 9457 ProblemDetails Builder & Parser
// ---------------------------------------------------------------------------

struct ProblemFieldError {
	std::string code;
	std::string field;
	std::string message;
};

struct ProblemDetails {
	std::string type;
	std::string title;
	int32_t status = 0;
	std::string detail;
	std::string code;
	std::string field;
	std::string instance;
	std::vector<ProblemFieldError> errors;
};

//! Map HTTP status codes to canonical Paymos error kinds from contract.json.
[[nodiscard]] std::string_view ErrorKindForStatus(int32_t status);

//! Serialize a sanitized RFC 9457 ProblemDetails JSON payload.
//! Automatically defaults `type` to `https://paymos.io/docs/errors/codes#<code>` when `type`
//! is empty and `code` is a safe ASCII identifier (otherwise `about:blank`), and scrubs
//! secrets from text fields.
[[nodiscard]] std::string BuildProblemDetailsJson(const ProblemDetails &problem);

//! Parse an RFC 9457 ProblemDetails JSON response body without external JSON libraries.
//! Scrubs all parsed text fields through RedactSecrets and strips control/ANSI sequences.
//! Returns false on invalid JSON, oversized input, or objects lacking canonical ProblemDetails keys.
[[nodiscard]] bool ParseProblemDetailsJson(std::string_view json, int32_t fallback_status,
                                           ProblemDetails &out_problem);

//! Format a concise single-line redacted log summary for a ProblemDetails object.
[[nodiscard]] std::string FormatProblemDetails(const ProblemDetails &problem);

} // namespace paymos
