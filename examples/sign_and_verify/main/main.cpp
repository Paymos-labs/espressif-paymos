#include "Paymos.h"
#include "esp_log.h"

#include <cinttypes>
#include <string>

namespace {

constexpr const char *kTag = "paymos_example";

void RunSignRequestDemo() {
	// 1. Build a validated RFC 8259 JSON body for POST /v1/invoices.
	paymos::CreateInvoiceRequest req;
	req.project_id = "prj_1";
	req.amount = "47.00";
	req.currency = "USD";
	req.external_order_id = "esp-pos-001";
	req.products.push_back({"Espresso Pass", "Monthly coffee plan", 2, "23.50"});

	std::string body;
	std::string error;
	if (!paymos::BuildCreateInvoiceJson(req, body, error)) {
		ESP_LOGE(kTag, "Failed to build invoice JSON: %s", error.c_str());
		return;
	}

	// 2. Sign the request for https://api.paymos.io (single shared host for Production & Sandbox).
	// Load real credentials from encrypted NVS partition in production and get timestamp via SNTP.
	const std::string api_key = "pk_test_key";
	const std::string api_secret = "sk_test_secret";
	const int64_t unix_timestamp = 1700000000;

	paymos::SignedHeaders headers;
	if (!paymos::SignRequest("POST", paymos::kPathInvoices, "", body, unix_timestamp, api_key, api_secret, headers,
	                         error)) {
		ESP_LOGE(kTag, "Failed to sign request: %s", error.c_str());
		return;
	}

	// 3. Redact secrets before emitting any diagnostic output to UART/ESP_LOG.
	const std::string redacted_auth = paymos::RedactSecrets(headers.authorization);
	ESP_LOGI(kTag, "Target URL:          %.*s%.*s", static_cast<int>(paymos::kApiBaseUrl.size()),
	         paymos::kApiBaseUrl.data(), static_cast<int>(paymos::kPathInvoices.size()), paymos::kPathInvoices.data());
	ESP_LOGI(kTag, "X-Request-Timestamp: %s", headers.request_timestamp.c_str());
	ESP_LOGI(kTag, "Authorization (log): %s", redacted_auth.c_str());
	ESP_LOGI(kTag, "Payload:             %s", body.c_str());
}

void RunVerifyWebhookDemo() {
	const std::string raw_body =
	    "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,"
	    "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}";

	// Dual-v1 rotation header: first v1 belongs to another key, second matches active secret.
	const std::string signature_header =
	    "t=1700000000,"
	    "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
	    "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";

	paymos::WebhookVerifyOptions opts;
	opts.now_timestamp = 1700000060;
	opts.max_age_seconds = paymos::kDefaultWebhookMaxAgeSeconds;             // 300 s
	opts.max_future_skew_seconds = paymos::kDefaultWebhookMaxFutureSkewSeconds; // 60 s
	opts.previous_secret = "whsec_previous";

	const paymos::WebhookVerifyResult result =
	    paymos::VerifyWebhookDetailed(raw_body, signature_header, "whsec_test_secret", opts);

	if (!result.valid) {
		paymos::ProblemDetails problem;
		problem.title = "Unauthorized";
		problem.status = 401;
		problem.detail = "Invalid webhook signature.";
		problem.code = "invalid_webhook_signature";
		const std::string problem_json = paymos::BuildProblemDetailsJson(problem);
		ESP_LOGE(kTag, "Webhook rejected: %s", problem_json.c_str());
		return;
	}

	ESP_LOGI(kTag, "Webhook verified! Signed timestamp: %" PRId64, result.timestamp);
}

} // namespace

extern "C" void app_main(void) {
	RunSignRequestDemo();
	RunVerifyWebhookDemo();
}
