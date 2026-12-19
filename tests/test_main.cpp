#include "Paymos.h"

#include <array>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;
int g_assertions = 0;

void Expect(bool condition, const char *expr, int line, const std::string &detail = "") {
	++g_assertions;
	if (!condition) {
		++g_failures;
		std::cerr << "FAIL [line " << line << "]: " << expr;
		if (!detail.empty()) {
			std::cerr << " (" << detail << ")";
		}
		std::cerr << "\n";
	}
}

#define EXPECT_TRUE(expr) Expect(static_cast<bool>(expr), #expr, __LINE__)
#define EXPECT_FALSE(expr) Expect(!static_cast<bool>(expr), "!(" #expr ")", __LINE__)
#define EXPECT_EQ(a, b)                                                                                                \
	do {                                                                                                               \
		const auto &_a = (a);                                                                                          \
		const auto &_b = (b);                                                                                          \
		if (!(_a == _b)) {                                                                                             \
			++g_assertions;                                                                                            \
			++g_failures;                                                                                              \
			std::cerr << "FAIL [line " << __LINE__ << "]: " #a " == " #b "\n";                                         \
		} else {                                                                                                       \
			++g_assertions;                                                                                            \
		}                                                                                                              \
	} while (false)

void TestCryptoPrimitives() {
	// FIPS 180-4 / RFC 6234 SHA-256 Known Answer Tests
	EXPECT_EQ(paymos::Sha256HexLower(""),
	          std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
	EXPECT_EQ(paymos::Sha256HexLower("abc"),
	          std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	EXPECT_EQ(paymos::Sha256HexLower("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
	          std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

	// SHA-256 block boundary lengths: 55, 56, 63, 64, 65 bytes
	EXPECT_EQ(paymos::Sha256HexLower(std::string(55, 'a')),
	          std::string("9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"));
	EXPECT_EQ(paymos::Sha256HexLower(std::string(56, 'a')),
	          std::string("b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"));
	EXPECT_EQ(paymos::Sha256HexLower(std::string(63, 'a')),
	          std::string("7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"));
	EXPECT_EQ(paymos::Sha256HexLower(std::string(64, 'a')),
	          std::string("ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"));
	EXPECT_EQ(paymos::Sha256HexLower(std::string(65, 'a')),
	          std::string("635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"));
	// 119-byte (2 blocks) and 120-byte (3 blocks) boundary KATs
	EXPECT_EQ(paymos::Sha256HexLower(std::string(119, 'a')),
	          std::string("31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb"));
	EXPECT_EQ(paymos::Sha256HexLower(std::string(120, 'a')),
	          std::string("2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"));

	// Streaming SHA-256 with embedded NUL bytes + safe reuse after Finalize()
	const std::string with_nul("abc\0def", 7);
	paymos::Sha256 stream_hasher;
	stream_hasher.Update(std::string_view(with_nul.data(), 4));
	stream_hasher.Update(std::string_view(with_nul.data() + 4, 3));
	EXPECT_EQ(stream_hasher.Finalize(), paymos::Sha256Bytes(with_nul));
	// Reuse after Finalize() transparently resets to FIPS 180-4 IV
	stream_hasher.Update("abc");
	EXPECT_EQ(stream_hasher.Finalize(), paymos::Sha256Bytes("abc"));
	EXPECT_EQ(stream_hasher.Finalize(), paymos::Sha256Bytes(""));

	// HmacSha256 single-use safety after Finalize() (key wiped; subsequent Update/Finalize deterministic zero)
	{
		paymos::HmacSha256 mac("Jefe");
		mac.Update("what do ya want for nothing?");
		const auto first = mac.Finalize();
		EXPECT_EQ(paymos::BytesToHexLower(first.data(), first.size()),
		          std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
		mac.Update("extra");
		const auto second = mac.Finalize();
		const std::array<uint8_t, paymos::kSha256DigestSize> zeros{};
		EXPECT_EQ(second, zeros);
	}

	// RFC 4231 / RFC 2104 HMAC-SHA256 KATs (short, exact block, >64-byte, empty key)
	EXPECT_EQ(paymos::HmacSha256HexLower(std::string(20, '\x0b'), "Hi There"),
	          std::string("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
	EXPECT_EQ(paymos::HmacSha256HexLower("Jefe", "what do ya want for nothing?"),
	          std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
	EXPECT_EQ(paymos::HmacSha256HexLower(std::string(64, '\x5a'), "exact block size key"),
	          std::string("3785d017368ba79106199f48618d041e43762a95862ef990a61994162d28ba99"));
	EXPECT_EQ(paymos::HmacSha256HexLower("", "empty key message"),
	          std::string("d6a80de4f37ab194b8fdc49394b4046bdcfe6900d69b204e1942c74351aa62a6"));
	EXPECT_EQ(paymos::HmacSha256HexLower(std::string(131, '\xaa'),
	                                     "Test Using Larger Than Block-Size Key - Hash Key First"),
	          std::string("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));

	// RFC 4648 Base64 KATs
	auto b64 = [](std::string_view s) {
		return paymos::Base64Encode(reinterpret_cast<const uint8_t *>(s.data()), s.size());
	};
	EXPECT_EQ(b64(""), std::string(""));
	EXPECT_EQ(b64("f"), std::string("Zg=="));
	EXPECT_EQ(b64("fo"), std::string("Zm8="));
	EXPECT_EQ(b64("foo"), std::string("Zm9v"));
	EXPECT_EQ(b64("foob"), std::string("Zm9vYg=="));
	EXPECT_EQ(b64("fooba"), std::string("Zm9vYmE="));
	EXPECT_EQ(b64("foobar"), std::string("Zm9vYmFy"));

	// Constant-time comparison
	EXPECT_TRUE(paymos::ConstantTimeEquals("abc", "abc"));
	EXPECT_FALSE(paymos::ConstantTimeEquals("abc", "abd"));
	EXPECT_FALSE(paymos::ConstantTimeEquals("abc", "ab"));
	EXPECT_TRUE(paymos::ConstantTimeEquals("", ""));
}

void TestContractRequestSigningVectors() {
	// Canonical wire constants
	EXPECT_EQ(paymos::kApiBaseUrl, std::string_view("https://api.paymos.io"));
	EXPECT_EQ(paymos::kRequestTimestampHeader, std::string_view("X-Request-Timestamp"));
	EXPECT_EQ(paymos::kWebhookSignatureHeader, std::string_view("X-Webhook-Signature"));

	paymos::SignedHeaders headers;
	std::string err;

	// [1/20] post_signing
	EXPECT_EQ(paymos::Sha256HexLower("{\"amount\":\"10.00\"}"),
	          std::string("e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"));
	EXPECT_TRUE(paymos::SignRequest("POST", "/v1/invoices", "", "{\"amount\":\"10.00\"}", 1700000000, "pk_test_key",
	                                "sk_test_secret", headers, err));
	EXPECT_EQ(headers.body_sha256, std::string("e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"));
	EXPECT_EQ(headers.signature, std::string("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="));
	EXPECT_EQ(headers.authorization,
	          std::string("HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="));
	EXPECT_EQ(headers.request_timestamp, std::string("1700000000"));

	// Lowercase method normalizes to UPPERCASE identically
	paymos::SignedHeaders lower_headers;
	EXPECT_TRUE(paymos::SignRequest("post", "/v1/invoices", "", "{\"amount\":\"10.00\"}", 1700000000, "pk_test_key",
	                                "sk_test_secret", lower_headers, err));
	EXPECT_EQ(lower_headers.authorization, headers.authorization);

	// [2/20] post_empty_body_signing (body_hash MUST be empty string "", never sha256(""))
	EXPECT_TRUE(paymos::SignRequest("POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", "", 1700000000,
	                                "pk_test_key", "sk_test_secret", headers, err));
	EXPECT_EQ(headers.body_sha256, std::string(""));
	EXPECT_EQ(headers.signature, std::string("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="));
	EXPECT_EQ(headers.authorization,
	          std::string("HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="));

	// [3/20] get_query_signing (also verifies RFC 3986 CanonicalizeQuery sorting)
	std::string canonical_query;
	const std::vector<paymos::QueryParam> unsorted_params = {
	    {"status", "paid_over"},
	    {"project_id", "prj/a"},
	    {"status", "paid"},
	    {"limit", "50"},
	};
	EXPECT_TRUE(paymos::CanonicalizeQuery(unsorted_params, canonical_query, err));
	EXPECT_EQ(canonical_query, std::string("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"));

	EXPECT_TRUE(paymos::SignRequest("GET", "/v1/invoices", canonical_query, "", 1700000000, "pk_test_key",
	                                "sk_test_secret", headers, err));
	EXPECT_EQ(headers.signature, std::string("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="));
	EXPECT_EQ(headers.authorization,
	          std::string("HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="));

	// Empty query params produce empty query string ""
	std::string empty_q;
	EXPECT_TRUE(paymos::CanonicalizeQuery({}, empty_q, err));
	EXPECT_EQ(empty_q, std::string(""));

	// UTF-8 multi-byte body hashes exact UTF-8 bytes
	const std::string utf8_body = "{\"note\":\"caf\xC3\xA9 \xE2\x82\xAC\"}";
	EXPECT_EQ(paymos::Sha256HexLower(utf8_body),
	          std::string("d6ce3a0c44760cb7805e5f52327742483e6cea5258d92e9f99d6dd8204cd9e16"));
	EXPECT_TRUE(paymos::SignRequest("POST", "/v1/invoices", "", utf8_body, 1700000000, "pk_test_key", "sk_test_secret",
	                                headers, err));
	EXPECT_EQ(headers.authorization,
	          std::string("HMAC-SHA256 pk_test_key:qaC0c4qb6OQSL3fz3mOELzhlckYk4gx0Xs35tFteo1U="));
}

void TestContractWebhookVectors() {
	// [4/20] Canonical multi-v1 rotation webhook vector
	const std::string_view wh_secret = "whsec_test_secret";
	const std::string_view wh_body =
	    "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{"
	    "\"invoice_id\":\"inv_123\"}}";
	const std::string_view wh_header =
	    "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
	    "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
	EXPECT_TRUE(paymos::VerifyWebhook(wh_body, wh_header, wh_secret, 1700000000));

	paymos::WebhookVerifyOptions opts;
	opts.now_timestamp = 1700000000;
	const auto detailed = paymos::VerifyWebhookDetailed(wh_body, wh_header, wh_secret, opts);
	EXPECT_TRUE(detailed.valid);
	EXPECT_EQ(detailed.timestamp, static_cast<int64_t>(1700000000));
	EXPECT_EQ(detailed.error, std::string(""));

	// [5..20/20] All 16 TON webhook conformance vectors (raw, friendly, v1, v2)
	struct TonVector {
		const char *name;
		const char *header;
		const char *raw_body;
	};
	const std::string_view ton_secret = "whsec_sdk_fixture";
	const int64_t ton_now = 1700000000;
	const std::array<TonVector, 16> ton_vectors = {{
	    {"invoice_raw",
	     "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
	     "{\"event_id\":\"evt_invoice_raw\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
	     "\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
	     "\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\","
	     "\"expected\":\"10.50\"}}}"},
	    {"withdrawal_raw",
	     "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
	     "{\"event_id\":\"evt_withdrawal_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"refund_raw",
	     "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
	     "{\"event_id\":\"evt_refund_raw\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\","
	     "\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,"
	     "\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"created_at\":1700000000,\"completed_at\":1700000000}}"},
	    {"channel_deposit_raw",
	     "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
	     "{\"event_id\":\"evt_channel_deposit_raw\",\"event_type\":\"payment_channel.deposit.confirmed\","
	     "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\","
	     "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
	     "\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\","
	     "\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"invoice_friendly",
	     "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
	     "{\"event_id\":\"evt_invoice_friendly\",\"event_type\":\"invoice.paid\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,"
	     "\"payment\":{\"network\":\"TON\",\"currency\":\"USDT\","
	     "\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}"},
	    {"withdrawal_friendly",
	     "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
	     "{\"event_id\":\"evt_withdrawal_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	    {"refund_friendly",
	     "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
	     "{\"event_id\":\"evt_refund_friendly\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\","
	     "\"mode\":\"overpayment\",\"external_order_id\":\"refund-order-1\",\"status\":\"completed\",\"is_final\":true,"
	     "\"is_test\":false,\"amount\":\"10.50\",\"currency\":\"USDT\",\"network\":\"TON\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\",\"created_at\":1700000000,"
	     "\"completed_at\":1700000000,\"type\":\"refund\",\"project_id\":\"prj_1\"}}"},
	    {"channel_deposit_friendly",
	     "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
	     "{\"event_id\":\"evt_channel_deposit_friendly\",\"event_type\":\"payment_channel.deposit.confirmed\","
	     "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\","
	     "\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
	     "\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\","
	     "\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	    {"invoice_v1",
	     "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
	     "{\"event_id\":\"evt_invoice_v1\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,"
	     "\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
	     "\"currency\":\"USDT\",\"address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\","
	     "\"expected\":\"10.50\"}}}"},
	    {"withdrawal_v1",
	     "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
	     "{\"event_id\":\"evt_withdrawal_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"refund_v1",
	     "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
	     "{\"event_id\":\"evt_refund_v1\",\"event_type\":\"withdrawal.completed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\","
	     "\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"first_sender\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"channel_deposit_v1",
	     "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
	     "{\"event_id\":\"evt_channel_deposit_v1\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":1,"
	     "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
	     "\"contract_address\":\"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe\","
	     "\"source_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\","
	     "\"destination_address\":\"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e\"}}"},
	    {"invoice_v2",
	     "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
	     "{\"event_id\":\"evt_invoice_v2\",\"event_type\":\"invoice.paid\",\"version\":2,\"occurred_at\":1700000000,"
	     "\"data\":{\"invoice_id\":\"inv_1\",\"status\":\"paid\",\"is_test\":false,\"payment\":{\"network\":\"TON\","
	     "\"currency\":\"USDT\",\"address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\",\"expected\":\"10.50\"}}}"},
	    {"withdrawal_v2",
	     "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
	     "{\"event_id\":\"evt_withdrawal_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_1\",\"status\":\"completed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	    {"refund_v2",
	     "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
	     "{\"event_id\":\"evt_refund_v2\",\"event_type\":\"withdrawal.completed\",\"version\":2,"
	     "\"occurred_at\":1700000000,\"data\":{\"withdrawal_id\":\"wdr_2\",\"invoice_id\":\"inv_1\",\"type\":\"refund\","
	     "\"status\":\"completed\",\"is_test\":false,\"network\":\"TON\",\"currency\":\"USDT\",\"amount\":\"10.50\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"first_sender\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	    {"channel_deposit_v2",
	     "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
	     "{\"event_id\":\"evt_channel_deposit_v2\",\"event_type\":\"payment_channel.deposit.confirmed\",\"version\":2,"
	     "\"occurred_at\":1700000000,\"data\":{\"id\":\"pcd_1\",\"status\":\"confirmed\",\"is_test\":false,"
	     "\"network\":\"TON\",\"currency\":\"USDT\",\"gross\":\"10.50\","
	     "\"contract_address\":\"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs\","
	     "\"source_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\","
	     "\"destination_address\":\"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA\"}}"},
	}};

	for (const auto &tv : ton_vectors) {
		Expect(paymos::VerifyWebhook(tv.raw_body, tv.header, ton_secret, ton_now), "TON vector verify", __LINE__,
		       tv.name);
		Expect(!paymos::VerifyWebhook(tv.raw_body, tv.header, "whsec_wrong", ton_now), "TON vector wrong secret",
		       __LINE__, tv.name);
		const std::string tampered = std::string(tv.raw_body) + " ";
		Expect(!paymos::VerifyWebhook(tampered, tv.header, ton_secret, ton_now), "TON vector tampered", __LINE__,
		       tv.name);
	}
}

void TestAdversarialWebhookVerification() {
	const std::string_view secret = "whsec_test_secret";
	const std::string_view body =
	    "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{"
	    "\"invoice_id\":\"inv_123\"}}";
	const std::string_view valid_sig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
	const std::string valid_header = "t=1700000000,v1=" + std::string(valid_sig);

	// SignWebhookHeader round-trip
	std::string signed_hdr;
	std::string sign_err;
	EXPECT_TRUE(paymos::SignWebhookHeader(secret, 1700000000, body, signed_hdr, sign_err));
	EXPECT_EQ(signed_hdr, valid_header);

	// Default asymmetric replay window: max_age=300s (past), max_future_skew=60s (future)
	EXPECT_TRUE(paymos::VerifyWebhook(body, valid_header, secret, 1700000300));  // exact +300s age
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, 1700000301)); // 301s too old
	EXPECT_TRUE(paymos::VerifyWebhook(body, valid_header, secret, 1699999940));  // exact +60s future skew
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, 1699999939)); // 61s too far in future

	// Zero-skew exact match window
	{
		paymos::WebhookVerifyOptions exact_opts{};
		exact_opts.now_timestamp = 1700000000;
		exact_opts.max_age_seconds = 0;
		exact_opts.max_future_skew_seconds = 0;
		EXPECT_TRUE(paymos::VerifyWebhook(body, valid_header, secret, exact_opts));
		exact_opts.now_timestamp = 1700000001;
		EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, exact_opts));
		exact_opts.now_timestamp = 1699999999;
		EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, exact_opts));
	}

	// Secret rotation via previous_secret
	EXPECT_TRUE(paymos::VerifyWebhook(body, valid_header, "whsec_new_active", 1700000000, secret));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, "whsec_new_active", 1700000000, "whsec_also_wrong"));
	// Malformed previous_secret (API key) fails closed even if primary matches
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, 1700000000, "pk_test_key"));

	// Multi-v1 signature ordering
	const std::string fake_sig(64, '0');
	EXPECT_TRUE(paymos::VerifyWebhook(body, "t=1700000000,v1=" + std::string(valid_sig) + ",v1=" + fake_sig, secret,
	                                  1700000000));
	EXPECT_TRUE(paymos::VerifyWebhook(body, "v1=" + fake_sig + ",t=1700000000,v1=" + std::string(valid_sig), secret,
	                                  1700000000));

	// Overflow-safe timestamp checks across full int64_t range (UBSan clean) + non-positive now_timestamp fail-closed
	constexpr int64_t kMin64 = INT64_MIN;
	constexpr int64_t kMax64 = INT64_MAX;
	{
		paymos::WebhookVerifyOptions ov{};
		// Zero and negative now_timestamp MUST fail closed even with max skew windows
		ov.now_timestamp = 0;
		ov.max_age_seconds = kMax64;
		ov.max_future_skew_seconds = kMax64;
		EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, ov));
		ov.now_timestamp = -50;
		EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, ov));
		ov.now_timestamp = kMin64;
		EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, ov));

		ov.now_timestamp = kMax64;
		ov.max_age_seconds = 300;
		ov.max_future_skew_seconds = 60;
		EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, ov));

		const std::string max_t = std::to_string(kMax64);
		const std::string max_sig = paymos::HmacSha256HexLower(secret, max_t + "." + std::string(body));
		ov.now_timestamp = kMax64;
		ov.max_age_seconds = 0;
		ov.max_future_skew_seconds = 0;
		EXPECT_TRUE(paymos::VerifyWebhook(body, "t=" + max_t + ",v1=" + max_sig, secret, ov));
		ov.now_timestamp = 1;
		ov.max_future_skew_seconds = kMax64;
		EXPECT_TRUE(paymos::VerifyWebhook(body, "t=" + max_t + ",v1=" + max_sig, secret, ov));
		ov.max_future_skew_seconds = 60;
		EXPECT_FALSE(paymos::VerifyWebhook(body, "t=" + max_t + ",v1=" + max_sig, secret, ov));
		ov.now_timestamp = kMin64;
		ov.max_future_skew_seconds = kMax64;
		EXPECT_FALSE(paymos::VerifyWebhook(body, "t=" + max_t + ",v1=" + max_sig, secret, ov));
	}

	// Uniform fail-closed error (zero oracle leakage)
	{
		paymos::WebhookVerifyOptions o{};
		o.now_timestamp = 1700000000;
		const auto r1 = paymos::VerifyWebhookDetailed(body, "", secret, o);
		const auto r2 = paymos::VerifyWebhookDetailed(body, valid_header, "", o);
		const auto r3 = paymos::VerifyWebhookDetailed(body, valid_header, "whsec_wrong", o);
		EXPECT_FALSE(r1.valid);
		EXPECT_FALSE(r2.valid);
		EXPECT_FALSE(r3.valid);
		EXPECT_EQ(r1.error, r2.error);
		EXPECT_EQ(r2.error, r3.error);
	}

	// Negative windows rejected
	{
		paymos::WebhookVerifyOptions neg{};
		neg.now_timestamp = 1700000000;
		neg.max_age_seconds = -1;
		EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, neg));
		neg.max_age_seconds = 300;
		neg.max_future_skew_seconds = -1;
		EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, secret, neg));
	}

	// Reject malformed headers, duplicate t=, non-positive/leading-zero/overflow t=, uppercase/bad-len v1, whitespace
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, "", 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, "whsec_", 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header, "pk_test_key", 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,t=1700000000,v1=" + std::string(valid_sig), secret,
	                                   1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=-1700000000,v1=" + std::string(valid_sig), secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=+1700000000,v1=" + std::string(valid_sig), secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=170000000a,v1=" + std::string(valid_sig), secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=9223372036854775808,v1=" + std::string(valid_sig), secret, kMax64));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=,v1=" + std::string(valid_sig), secret, 1700000000));

	// Zero and leading-zero timestamps rejected even with matching HMAC
	{
		const std::string sig0 = paymos::HmacSha256HexLower(secret, "0." + std::string(body));
		EXPECT_FALSE(paymos::VerifyWebhook(body, "t=0,v1=" + sig0, secret, 0));
		const std::string lz_sig = paymos::HmacSha256HexLower(secret, "01700000000." + std::string(body));
		EXPECT_FALSE(paymos::VerifyWebhook(body, "t=01700000000,v1=" + lz_sig, secret, 1700000000));
	}

	// Uppercase hex or wrong length in v1
	const std::string upper_sig = "8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B";
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,v1=" + upper_sig, secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + ",v1=" + upper_sig, secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,v1=" + std::string(valid_sig.substr(0, 63)), secret,
	                                   1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,v1=" + std::string(valid_sig) + "0", secret, 1700000000));

	// Unknown / missing keys, whitespace, empty segments, embedded NUL
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + ",v2=" + std::string(valid_sig), secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + ",foo=bar", secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000", secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "v1=" + std::string(valid_sig), secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, " " + valid_header, secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + " ", secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000, v1=" + std::string(valid_sig), secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000 ,v1=" + std::string(valid_sig), secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, valid_header + ",", secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "," + valid_header, secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook(body, "t=1700000000,,v1=" + std::string(valid_sig), secret, 1700000000));
	const std::string nul_header = valid_header + std::string("\0", 1);
	EXPECT_FALSE(paymos::VerifyWebhook(body, nul_header, secret, 1700000000));

	// Embedded NUL in payload verifies only against exact NUL-preserving HMAC
	const std::string nul_body("{\"a\":\"x\0y\"}", 11);
	const std::string nul_sig = paymos::HmacSha256HexLower(secret, "1700000000." + nul_body);
	EXPECT_TRUE(paymos::VerifyWebhook(nul_body, "t=1700000000,v1=" + nul_sig, secret, 1700000000));
	EXPECT_FALSE(paymos::VerifyWebhook("{\"a\":\"x", "t=1700000000,v1=" + nul_sig, secret, 1700000000));
}

void TestAdversarialSignRequestAndCredentials() {
	paymos::SignedHeaders headers;
	paymos::KeyMetadata meta;
	std::string err;

	// Split synthetic live fixtures to avoid static secret scanner false positives
	const std::string live_pk = std::string("pk_") + "live_demo_fixture";
	const std::string live_rk = std::string("rk_") + "live_demo_fixture";
	const std::string live_sk = std::string("sk_") + "live_demo_fixture";

	EXPECT_TRUE(paymos::ValidateCredentials(live_pk, live_sk, meta, err));
	EXPECT_EQ(meta.role, paymos::KeyRole::Payment);
	EXPECT_EQ(meta.env, paymos::KeyEnv::Live);

	EXPECT_TRUE(paymos::ValidateCredentials(live_rk, live_sk, meta, err));
	EXPECT_EQ(meta.role, paymos::KeyRole::Payout);
	EXPECT_EQ(meta.env, paymos::KeyEnv::Live);

	// Environment mismatch rejected
	EXPECT_FALSE(paymos::ValidateCredentials(live_pk, "sk_test_secret", meta, err));
	EXPECT_FALSE(paymos::ValidateCredentials("pk_test_key", live_sk, meta, err));

	// Wrong token classes rejected
	EXPECT_FALSE(paymos::ValidateApiKey("wgt_demo_token", meta, err));
	EXPECT_FALSE(paymos::ValidateApiKey("whsec_demo_secret", meta, err));
	EXPECT_FALSE(paymos::ValidateApiKey(live_sk, meta, err));
	EXPECT_FALSE(paymos::ValidateApiKey("xx_test_unknown", meta, err));
	EXPECT_FALSE(paymos::ValidateApiKey("pk_test_", meta, err));

	// CRLF/LF/NUL/traversal/query-in-path injection rejected
	EXPECT_FALSE(paymos::SignRequest("GET\r\n", "/v1/time", "", "", 1700000000, "pk_test_key", "sk_test_secret",
	                                 headers, err));
	EXPECT_FALSE(paymos::SignRequest(std::string_view("GE\0T", 4), "/v1/time", "", "", 1700000000, "pk_test_key",
	                                 "sk_test_secret", headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "v1/time", "", "", 1700000000, "pk_test_key", "sk_test_secret", headers,
	                                 err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/../admin", "", "", 1700000000, "pk_test_key", "sk_test_secret",
	                                 headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices%2F..%2Fadmin", "", "", 1700000000, "pk_test_key",
	                                 "sk_test_secret", headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices%252F1", "", "", 1700000000, "pk_test_key", "sk_test_secret",
	                                 headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices?limit=1", "", "", 1700000000, "pk_test_key", "sk_test_secret",
	                                 headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time\r\nX-Injected: 1", "", "", 1700000000, "pk_test_key",
	                                 "sk_test_secret", headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "limit=50", "", 1700000000, "pk_test_key", "sk_test_secret",
	                                 headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "?", "", 1700000000, "pk_test_key", "sk_test_secret",
	                                 headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "?a=1#frag", "", 1700000000, "pk_test_key",
	                                 "sk_test_secret", headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "?a=1%0d%0a", "", 1700000000, "pk_test_key",
	                                 "sk_test_secret", headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/invoices", "?a=%250A", "", 1700000000, "pk_test_key",
	                                 "sk_test_secret", headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/%252e%252e/admin", "", "", 1700000000, "pk_test_key",
	                                 "sk_test_secret", headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/items/100%", "", "", 1700000000, "pk_test_key", "sk_test_secret",
	                                 headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/items/100%ZZ", "", "", 1700000000, "pk_test_key", "sk_test_secret",
	                                 headers, err));

	// Legitimate literal '%' encoded as %25 in query or path MUST succeed
	{
		std::string pct_query;
		EXPECT_TRUE(paymos::CanonicalizeQuery({{"external_order_id", "50% off"}}, pct_query, err));
		EXPECT_EQ(pct_query, std::string("?external_order_id=50%25%20off"));
		EXPECT_TRUE(paymos::SignRequest("GET", "/v1/invoices", pct_query, "", 1700000000, "pk_test_key",
		                                "sk_test_secret", headers, err));
		EXPECT_TRUE(paymos::SignRequest("GET", "/v1/items/100%25", "", "", 1700000000, "pk_test_key",
		                                "sk_test_secret", headers, err));
	}

	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time", "", "", 0, "pk_test_key", "sk_test_secret", headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time", "", "", -1, "pk_test_key", "sk_test_secret", headers, err));
	EXPECT_FALSE(paymos::SignRequest("GET", "/v1/time", "", "", 1700000000, "pk_test:bad", "sk_test_secret", headers,
	                                 err));
}

void TestInvoiceStatusesAssetsNetworksAndFiat45() {
	// Exact 9 canonical InvoiceStatus values
	EXPECT_EQ(paymos::kInvoiceStatuses.size(), static_cast<size_t>(9));
	int final_count = 0;
	int paid_count = 0;
	for (std::string_view s : paymos::kInvoiceStatuses) {
		const auto parsed = paymos::ParseInvoiceStatus(s);
		EXPECT_TRUE(parsed.has_value());
		EXPECT_TRUE(paymos::IsValidInvoiceStatus(s));
		EXPECT_EQ(paymos::ToString(*parsed), s);
		if (paymos::IsFinalInvoiceStatus(*parsed)) {
			++final_count;
		}
		if (paymos::IsPaidInvoiceStatus(*parsed)) {
			++paid_count;
		}
	}
	EXPECT_EQ(final_count, 5);
	EXPECT_EQ(paid_count, 2);
	EXPECT_FALSE(paymos::IsValidInvoiceStatus(""));
	EXPECT_FALSE(paymos::IsValidInvoiceStatus("PAID"));
	EXPECT_FALSE(paymos::IsValidInvoiceStatus("pending"));
	EXPECT_FALSE(paymos::IsValidInvoiceStatus("canceled")); // canonical spelling is "cancelled"

	// Exact 4 stablecoins STRICTLY separated from gold-backed XAUT
	EXPECT_EQ(paymos::kStablecoins.size(), static_cast<size_t>(4));
	EXPECT_EQ(paymos::kGoldBackedAssets.size(), static_cast<size_t>(1));
	for (const char *sc : {"USDT", "USDC", "USD1", "DAI", "usdt", "UsDc", "usd1", "dai"}) {
		EXPECT_TRUE(paymos::IsStablecoin(sc));
		EXPECT_FALSE(paymos::IsGoldBackedAsset(sc));
		EXPECT_TRUE(paymos::IsSupportedAsset(sc));
		EXPECT_EQ(paymos::AssetCategoryOf(sc), std::optional<paymos::AssetCategory>(paymos::AssetCategory::Stablecoin));
		EXPECT_EQ(paymos::AssetDecimals(sc), std::optional<int32_t>(2));
	}
	for (const char *gold : {"XAUT", "xaut", "XauT"}) {
		EXPECT_FALSE(paymos::IsStablecoin(gold));
		EXPECT_TRUE(paymos::IsGoldBackedAsset(gold));
		EXPECT_TRUE(paymos::IsSupportedAsset(gold));
		EXPECT_EQ(paymos::AssetCategoryOf(gold),
		          std::optional<paymos::AssetCategory>(paymos::AssetCategory::GoldBacked));
		EXPECT_EQ(paymos::AssetDecimals(gold), std::optional<int32_t>(6));
	}
	for (std::string_view bad :
	     {std::string_view(""), std::string_view("BTC"), std::string_view("ETH"), std::string_view("USD"),
	      std::string_view(" USDT"), std::string_view("USDT "), std::string_view("US\0DT", 5)}) {
		EXPECT_FALSE(paymos::IsStablecoin(bad));
		EXPECT_FALSE(paymos::IsGoldBackedAsset(bad));
		EXPECT_FALSE(paymos::IsSupportedAsset(bad));
		EXPECT_FALSE(paymos::AssetDecimals(bad).has_value());
	}

	// Exact 13 deposit networks vs 11 withdrawal networks (NEAR and SUI are deposit-only)
	EXPECT_EQ(paymos::kDepositNetworks.size(), static_cast<size_t>(13));
	EXPECT_EQ(paymos::kWithdrawalNetworks.size(), static_cast<size_t>(11));
	EXPECT_EQ(paymos::kDepositOnlyNetworks.size(), static_cast<size_t>(2));
	for (std::string_view net : paymos::kWithdrawalNetworks) {
		EXPECT_TRUE(paymos::IsDepositNetwork(net));
		EXPECT_TRUE(paymos::IsWithdrawalNetwork(net));
		EXPECT_FALSE(paymos::IsDepositOnlyNetwork(net));
	}
	for (const char *dep_only : {"NEAR", "SUI", "near", "sui"}) {
		EXPECT_TRUE(paymos::IsDepositNetwork(dep_only));
		EXPECT_FALSE(paymos::IsWithdrawalNetwork(dep_only));
		EXPECT_TRUE(paymos::IsDepositOnlyNetwork(dep_only));
	}
	for (const char *bad : {"", "BTC", "ETH", "BSC", "TRON", "SOLANA", " TRC20", "TON "}) {
		EXPECT_FALSE(paymos::IsDepositNetwork(bad));
		EXPECT_FALSE(paymos::IsWithdrawalNetwork(bad));
	}

	// Exhaustive 26x26x26 sweep: EXACTLY 45 ISO 4217 fiat currencies (4x0-dec, 2x3-dec, 39x2-dec)
	int total = 0;
	int c0 = 0;
	int c2 = 0;
	int c3 = 0;
	char code[4] = {'A', 'A', 'A', '\0'};
	for (char a = 'A'; a <= 'Z'; ++a) {
		code[0] = a;
		for (char b = 'A'; b <= 'Z'; ++b) {
			code[1] = b;
			for (char c = 'A'; c <= 'Z'; ++c) {
				code[2] = c;
				const auto dec = paymos::FiatMinorUnits(std::string_view(code, 3));
				if (dec.has_value()) {
					++total;
					if (*dec == 0) {
						++c0;
					} else if (*dec == 2) {
						++c2;
					} else if (*dec == 3) {
						++c3;
					} else {
						EXPECT_TRUE(false);
					}
				}
			}
		}
	}
	EXPECT_EQ(total, 45);
	EXPECT_EQ(c0, 4);
	EXPECT_EQ(c2, 39);
	EXPECT_EQ(c3, 2);

	for (const char *z : {"JPY", "KRW", "VND", "CLP"}) {
		EXPECT_EQ(paymos::FiatMinorUnits(z), std::optional<int32_t>(0));
	}
	for (const char *t : {"BHD", "KWD"}) {
		EXPECT_EQ(paymos::FiatMinorUnits(t), std::optional<int32_t>(3));
	}
	EXPECT_EQ(paymos::FiatMinorUnits("usd"), std::optional<int32_t>(2));
	EXPECT_FALSE(paymos::FiatMinorUnits("USDT").has_value());
	EXPECT_FALSE(paymos::FiatMinorUnits("XAUT").has_value());
	EXPECT_FALSE(paymos::FiatMinorUnits("OMR").has_value());

	// Amount precision validation across 0, 2, 3, and 6 decimals
	std::string err;
	EXPECT_TRUE(paymos::ValidateAmount("1000", "JPY", err));
	EXPECT_FALSE(paymos::ValidateAmount("1000.0", "JPY", err));
	EXPECT_TRUE(paymos::ValidateAmount("47.00", "USD", err));
	EXPECT_FALSE(paymos::ValidateAmount("47.001", "USD", err));
	EXPECT_TRUE(paymos::ValidateAmount("12.345", "KWD", err));
	EXPECT_FALSE(paymos::ValidateAmount("12.3456", "KWD", err));
	EXPECT_TRUE(paymos::ValidateAmount("0.000001", "XAUT", err));
	EXPECT_FALSE(paymos::ValidateAmount("0.0000001", "XAUT", err));
	EXPECT_FALSE(paymos::ValidateAmount("0.00", "USD", err));
	EXPECT_FALSE(paymos::ValidateAmount("-10.00", "USD", err));
	EXPECT_FALSE(paymos::ValidateAmount("01.00", "USD", err));
	EXPECT_FALSE(paymos::ValidateAmount("1e2", "USD", err));
	EXPECT_FALSE(paymos::ValidateAmount(".50", "USD", err));
	EXPECT_FALSE(paymos::ValidateAmount("10.", "USD", err));
}

void TestHostedCheckoutUrlValidation() {
	std::string url;
	std::string err;

	EXPECT_TRUE(paymos::BuildCheckoutUrl("inv_74BPZFhr9qy9Uz2fbRkdJX", url, err));
	EXPECT_EQ(url, std::string("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"));
	EXPECT_TRUE(paymos::IsValidCheckoutUrl(url));
	EXPECT_EQ(paymos::ExtractCheckoutInvoiceId(url), std::optional<std::string_view>("inv_74BPZFhr9qy9Uz2fbRkdJX"));

	// Short payment_url host from contract.json
	EXPECT_TRUE(paymos::IsValidCheckoutUrl("https://pay.paymos.io/i/inv_prod_1"));
	EXPECT_EQ(paymos::ExtractCheckoutInvoiceId("https://pay.paymos.io/i/inv_prod_1"),
	          std::optional<std::string_view>("inv_prod_1"));

	// Case-insensitive host accepted while preserving strict path/scheme
	EXPECT_TRUE(paymos::IsValidCheckoutUrl("https://CHECKOUT.PAYMOS.IO/invoice/inv_123"));
	EXPECT_TRUE(paymos::IsValidCheckoutUrl("https://PAY.PAYMOS.IO/i/inv_123"));

	// Reject mismatched path/host, non-HTTPS, credentials, custom ports, traversal, queries, fragments, apex/evil hosts
	const std::string apex_bad_path = std::string("https://paymos.") + "io/invoice/inv_1";
	const std::array<std::string, 20> bad_urls = {
	    "",
	    "http://checkout.paymos.io/invoice/inv_1",
	    "javascript:alert(1)",
	    "https://checkout.paymos.io/i/inv_1",
	    "https://pay.paymos.io/invoice/inv_1",
	    "https://checkout.paymos.io/invoice/",
	    "https://pay.paymos.io/i/",
	    "https://checkout.paymos.io/invoice/../admin",
	    "https://checkout.paymos.io/invoice/inv_1/extra",
	    "https://checkout.paymos.io/invoice/inv_1%2F2",
	    "https://checkout.paymos.io/invoice/inv_1?foo=bar",
	    "https://checkout.paymos.io/invoice/inv_1#frag",
	    "https://user@checkout.paymos.io/invoice/inv_1",
	    "https://checkout.paymos.io:443/invoice/inv_1",
	    "https://checkout.paymos.io.evil.example/invoice/inv_1",
	    "https://api.paymos.io/invoice/inv_1",
	    "https://paymos.io/docs/overview",
	    apex_bad_path,
	    "https://checkout.paymos.io/invoice/" + std::string(129, 'a'),
	    "https://checkout.paymos.io/invoice/inv_1\r\n",
	};
	for (const auto &bad : bad_urls) {
		Expect(!paymos::IsValidCheckoutUrl(bad), "reject invalid checkout URL", __LINE__, bad);
		EXPECT_FALSE(paymos::ExtractCheckoutInvoiceId(bad).has_value());
	}
}

void TestInvoicePayloadBuilderAndJsonEscaping() {
	// RFC 8259 JSON escaping (quotes, backslashes, controls, DEL 0x7F, U+2028/U+2029, invalid UTF-8 -> \ufffd)
	EXPECT_EQ(paymos::EscapeJsonString("a\"b\\c\n\r\t\b\f"), std::string("\"a\\\"b\\\\c\\n\\r\\t\\b\\f\""));
	EXPECT_EQ(paymos::EscapeJsonString(std::string_view("x\x00\x01\x1F\x7Fy", 6)),
	          std::string("\"x\\u0000\\u0001\\u001f\\u007fy\""));
	EXPECT_EQ(paymos::EscapeJsonString("line\xE2\x80\xA8sep\xE2\x80\xA9"),
	          std::string("\"line\\u2028sep\\u2029\""));
	EXPECT_EQ(paymos::EscapeJsonString(std::string("bad\xFF\xFEok", 7)), std::string("\"bad\\ufffd\\ufffdok\""));
	EXPECT_EQ(paymos::EscapeJsonString(std::string("trunc\xE2\x80", 7)), std::string("\"trunc\\ufffd\\ufffd\""));

	std::string json;
	std::string err;

	// Contract vector: create_single_product
	{
		paymos::CreateInvoiceRequest req;
		req.project_id = "prj_1";
		req.amount = "47.00";
		req.currency = "USD";
		req.external_order_id = "order-product-single";
		req.products.push_back({"Studio Pro", "One-month access", 2, "24.50"});
		EXPECT_TRUE(paymos::BuildCreateInvoiceJson(req, json, err));
		EXPECT_EQ(json,
		          std::string("{\"project_id\":\"prj_1\",\"amount\":\"47.00\",\"currency\":\"USD\","
		                      "\"external_order_id\":\"order-product-single\","
		                      "\"products\":[{\"title\":\"Studio Pro\",\"description\":\"One-month access\","
		                      "\"quantity\":2,\"unit_amount\":\"24.50\"}]}"));
	}

	// Contract vector: create_multi_product (omits empty description on item 2)
	{
		paymos::CreateInvoiceRequest req;
		req.project_id = "prj_1";
		req.amount = "59.00";
		req.currency = "USD";
		req.external_order_id = "order-product-multi";
		req.products.push_back({"Studio Pro", "One-month access", 2, "24.50"});
		req.products.push_back({"Priority Support", "", 1, "12.00"});
		EXPECT_TRUE(paymos::BuildCreateInvoiceJson(req, json, err));
		EXPECT_EQ(json,
		          std::string("{\"project_id\":\"prj_1\",\"amount\":\"59.00\",\"currency\":\"USD\","
		                      "\"external_order_id\":\"order-product-multi\","
		                      "\"products\":[{\"title\":\"Studio Pro\",\"description\":\"One-month access\","
		                      "\"quantity\":2,\"unit_amount\":\"24.50\"},"
		                      "{\"title\":\"Priority Support\",\"quantity\":1,\"unit_amount\":\"12.00\"}]}"));
	}

	// Contract vector: legacy_without_products
	{
		paymos::CreateInvoiceRequest req;
		req.project_id = "prj_1";
		req.amount = "30.00";
		req.currency = "USD";
		req.external_order_id = "order-legacy-1";
		EXPECT_TRUE(paymos::BuildCreateInvoiceJson(req, json, err));
		EXPECT_EQ(json, std::string("{\"project_id\":\"prj_1\",\"amount\":\"30.00\",\"currency\":\"USD\","
		                            "\"external_order_id\":\"order-legacy-1\"}"));
	}

	// Escaping special quotes/backslashes inside product title and normalizing currency/network
	{
		paymos::CreateInvoiceRequest req;
		req.project_id = "prj_pos";
		req.amount = "10.50";
		req.currency = "usdt";
		req.network = "near"; // deposit-only network is valid on invoice creation
		req.products.push_back({"Item \"A\" \\ B", "", 1, "10.50"});
		EXPECT_TRUE(paymos::BuildCreateInvoiceJson(req, json, err));
		EXPECT_EQ(json, std::string("{\"project_id\":\"prj_pos\",\"amount\":\"10.50\",\"currency\":\"USDT\","
		                            "\"network\":\"NEAR\",\"products\":[{\"title\":\"Item \\\"A\\\" \\\\ B\","
		                            "\"quantity\":1,\"unit_amount\":\"10.50\"}]}"));
	}

	// Validation failures: bad project_id, >50 products, invalid quantity, control char in title, bad network
	{
		paymos::CreateInvoiceRequest bad;
		bad.project_id = "invalid_proj";
		bad.amount = "10.00";
		bad.currency = "USD";
		EXPECT_FALSE(paymos::BuildCreateInvoiceJson(bad, json, err));

		bad.project_id = "prj_1";
		bad.network = "BTC";
		EXPECT_FALSE(paymos::BuildCreateInvoiceJson(bad, json, err));

		bad.network = "";
		bad.products.assign(51, {"Item", "", 1, "1.00"});
		EXPECT_FALSE(paymos::BuildCreateInvoiceJson(bad, json, err));

		bad.products.assign(1, {"Line\nBreak", "", 1, "1.00"});
		EXPECT_FALSE(paymos::BuildCreateInvoiceJson(bad, json, err));

		bad.products.assign(1, {"Valid", "", 0, "1.00"});
		EXPECT_FALSE(paymos::BuildCreateInvoiceJson(bad, json, err));
	}
}

void TestSecretRedaction() {
	// Split synthetic tokens so static push-protection scanners never false-positive
	const std::string syn_pk = std::string("pk_") + "live_redaction_fixture";
	const std::string syn_rk = std::string("rk_") + "live_redaction_fixture";
	const std::string syn_sk = std::string("sk_") + "live_redaction_fixture";
	const std::string syn_wh = std::string("whsec_") + "redaction_fixture_99";
	const std::string syn_wgt = std::string("wgt_") + "redaction_fixture_42";

	const std::string log_line = "Auth: HMAC-SHA256 " + syn_pk + ":AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak= "
	                             "sig=t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b "
	                             "keys=" + syn_rk + " " + syn_sk + " " + syn_wh + " " + syn_wgt + ".";
	const std::string scrubbed = paymos::RedactSecrets(log_line);

	EXPECT_EQ(scrubbed.find(syn_pk), std::string::npos);
	EXPECT_EQ(scrubbed.find(syn_rk), std::string::npos);
	EXPECT_EQ(scrubbed.find(syn_sk), std::string::npos);
	EXPECT_EQ(scrubbed.find(syn_wh), std::string::npos);
	EXPECT_EQ(scrubbed.find(syn_wgt), std::string::npos);
	EXPECT_EQ(scrubbed.find("8f62822925c2d12a"), std::string::npos);
	EXPECT_EQ(scrubbed.find("AS+pbf8GlSGee9Oh"), std::string::npos);
	EXPECT_TRUE(scrubbed.find("HMAC-SHA256 [REDACTED]") != std::string::npos);
	EXPECT_TRUE(scrubbed.find("v1=[REDACTED]") != std::string::npos);
	// Trailing sentence period preserved
	EXPECT_EQ(scrubbed.back(), '.');

	// Plain JSON secret field (with escaped quote inside value) & nested escaped JSON secret field
	const std::string json_msg =
	    "{\"api_secret\":\"abc\\\"def\",\"nested\":\"{\\\"webhook_secret\\\":\\\"top_secret_val\\\"}\",\"status\":\"ok\"}";
	const std::string json_scrubbed = paymos::RedactSecrets(json_msg);
	EXPECT_EQ(json_scrubbed.find("abc"), std::string::npos);
	EXPECT_EQ(json_scrubbed.find("top_secret_val"), std::string::npos);
	EXPECT_TRUE(json_scrubbed.find("\"api_secret\":\"[REDACTED]\"") != std::string::npos);
	EXPECT_TRUE(json_scrubbed.find("\\\"webhook_secret\\\":\\\"[REDACTED]\\\"") != std::string::npos);
	EXPECT_TRUE(json_scrubbed.find("\"status\":\"ok\"") != std::string::npos);

	// Unpaired quote before secret does not desync redaction
	const std::string unpaired = "unclosed \"quote before {\"secret\":\"must_hide\"}";
	const std::string unpaired_scrubbed = paymos::RedactSecrets(unpaired);
	EXPECT_EQ(unpaired_scrubbed.find("must_hide"), std::string::npos);
	EXPECT_TRUE(unpaired_scrubbed.find("\"secret\":\"[REDACTED]\"") != std::string::npos);

	// Spaced/quoted v1 variants and JSON "v1" key
	const std::string hex_sig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
	EXPECT_EQ(paymos::RedactSecrets("v1 = " + hex_sig), std::string("v1 = [REDACTED]"));
	EXPECT_EQ(paymos::RedactSecrets("v1= " + hex_sig), std::string("v1= [REDACTED]"));
	EXPECT_EQ(paymos::RedactSecrets("v1=\"" + hex_sig + "\""), std::string("v1=\"[REDACTED]\""));
	EXPECT_EQ(paymos::RedactSecrets("v1='" + hex_sig + "'"), std::string("v1='[REDACTED]'"));
	EXPECT_EQ(paymos::RedactSecrets("{\"v1\":\"" + hex_sig + "\",\"ok\":1}"),
	          std::string("{\"v1\":\"[REDACTED]\",\"ok\":1}"));

	// Plain HMAC-SHA256 prose MUST NOT be corrupted, while credentials with ':' or pk_/rk_/sk_ ARE redacted
	EXPECT_EQ(paymos::RedactSecrets("Invalid HMAC-SHA256 signature."), std::string("Invalid HMAC-SHA256 signature."));
	EXPECT_EQ(paymos::RedactSecrets("HMAC-SHA256 verification failed."), std::string("HMAC-SHA256 verification failed."));
	EXPECT_EQ(paymos::RedactSecrets("HMAC-SHA256 " + syn_pk + " : Zm9vYg=="), std::string("HMAC-SHA256 [REDACTED]"));
	EXPECT_EQ(paymos::RedactSecrets("HMAC-SHA256 customkey:Zm9vYg=="), std::string("HMAC-SHA256 [REDACTED]"));
	EXPECT_EQ(paymos::RedactSecrets("HMAC-SHA256 " + syn_pk), std::string("HMAC-SHA256 [REDACTED]"));
	// Idempotency
	EXPECT_EQ(paymos::RedactSecrets(scrubbed), scrubbed);

	// Nested escaped JSON backslash-run parity: k=3 (\\\"), k=5 (\\\\\"), k=7 (\\\\\\\")
	const std::string nested_bs5 = R"({"nested":"{\"secret\":\"foo\\\\\",\"ok\":true}"})";
	const std::string nested_bs5_scrubbed = paymos::RedactSecrets(nested_bs5);
	EXPECT_EQ(nested_bs5_scrubbed.find("foo"), std::string::npos);
	EXPECT_TRUE(nested_bs5_scrubbed.find(R"(\"secret\":\"[REDACTED]\")") != std::string::npos);
	EXPECT_TRUE(nested_bs5_scrubbed.find(R"(\"ok\":true)") != std::string::npos);

	const std::string nested_bs3 = R"({"nested":"{\"secret\":\"foo\\\"bar\",\"ok\":true}"})";
	const std::string nested_bs3_scrubbed = paymos::RedactSecrets(nested_bs3);
	EXPECT_EQ(nested_bs3_scrubbed.find("foo"), std::string::npos);
	EXPECT_EQ(nested_bs3_scrubbed.find("bar"), std::string::npos);
	EXPECT_TRUE(nested_bs3_scrubbed.find(R"(\"ok\":true)") != std::string::npos);

	const std::string nested_bs7 = R"({"nested":"{\"secret\":\"foo\\\\\\\"bar\",\"ok\":true}"})";
	const std::string nested_bs7_scrubbed = paymos::RedactSecrets(nested_bs7);
	EXPECT_EQ(nested_bs7_scrubbed.find("foo"), std::string::npos);
	EXPECT_EQ(nested_bs7_scrubbed.find("bar"), std::string::npos);
	EXPECT_TRUE(nested_bs7_scrubbed.find(R"(\"ok\":true)") != std::string::npos);
}

void TestProblemDetailsBuilderAndParser() {
	// Canonical HTTP status -> error kind mapping from contract.json
	EXPECT_EQ(paymos::ErrorKindForStatus(400), std::string_view("validation"));
	EXPECT_EQ(paymos::ErrorKindForStatus(401), std::string_view("authentication"));
	EXPECT_EQ(paymos::ErrorKindForStatus(403), std::string_view("permission"));
	EXPECT_EQ(paymos::ErrorKindForStatus(404), std::string_view("not_found"));
	EXPECT_EQ(paymos::ErrorKindForStatus(409), std::string_view("conflict"));
	EXPECT_EQ(paymos::ErrorKindForStatus(410), std::string_view("gone"));
	EXPECT_EQ(paymos::ErrorKindForStatus(429), std::string_view("rate_limit"));
	EXPECT_EQ(paymos::ErrorKindForStatus(500), std::string_view("server"));
	EXPECT_EQ(paymos::ErrorKindForStatus(503), std::string_view("unavailable"));

	// Contract vector: problem_details.flat
	{
		const std::string_view flat_json =
		    "{\"type\":\"about:blank\",\"title\":\"Conflict\",\"status\":409,\"detail\":\"Conflict.\","
		    "\"code\":\"conflict\",\"field\":\"client_request_id\"}";
		paymos::ProblemDetails p;
		EXPECT_TRUE(paymos::ParseProblemDetailsJson(flat_json, 409, p));
		EXPECT_EQ(p.type, std::string("about:blank"));
		EXPECT_EQ(p.title, std::string("Conflict"));
		EXPECT_EQ(p.status, 409);
		EXPECT_EQ(p.detail, std::string("Conflict."));
		EXPECT_EQ(p.code, std::string("conflict"));
		EXPECT_EQ(p.field, std::string("client_request_id"));
		EXPECT_TRUE(p.errors.empty());
		EXPECT_EQ(paymos::FormatProblemDetails(p),
		          std::string("Paymos API HTTP 409 [conflict]: Conflict. (field: client_request_id)"));
	}

	// Contract vector: problem_details.multi
	{
		const std::string_view multi_json =
		    "{\"type\":\"about:blank\",\"title\":\"Bad Request\",\"status\":400,\"detail\":\"Validation failed.\","
		    "\"code\":\"validation_failed\",\"errors\":[{\"code\":\"field_required\",\"field\":\"address\","
		    "\"message\":\"Required.\"}]}";
		paymos::ProblemDetails p;
		EXPECT_TRUE(paymos::ParseProblemDetailsJson(multi_json, 400, p));
		EXPECT_EQ(p.status, 400);
		EXPECT_EQ(p.code, std::string("validation_failed"));
		EXPECT_EQ(p.errors.size(), static_cast<size_t>(1));
		EXPECT_EQ(p.errors[0].code, std::string("field_required"));
		EXPECT_EQ(p.errors[0].field, std::string("address"));
		EXPECT_EQ(p.errors[0].message, std::string("Required."));
		EXPECT_EQ(paymos::FormatProblemDetails(p),
		          std::string("Paymos API HTTP 400 [validation_failed]: Validation failed. - address: Required. "
		                      "[field_required]"));
	}

	// Builder defaults type to https://paymos.io/docs/errors/codes#<code> and redacts leaked secrets
	{
		const std::string leaked_secret = std::string("sk_") + "live_leaked_in_detail";
		paymos::ProblemDetails built;
		built.title = "Unauthorized";
		built.status = 401;
		built.detail = "Rejected key " + leaked_secret;
		built.code = "invalid_signature";
		built.errors.push_back({"bad_sig", "authorization", "Do not log " + leaked_secret});

		const std::string serialized = paymos::BuildProblemDetailsJson(built);
		EXPECT_EQ(serialized.find(leaked_secret), std::string::npos);
		EXPECT_TRUE(serialized.find("https://paymos.io/docs/errors/codes#invalid_signature") != std::string::npos);

		paymos::ProblemDetails roundtrip;
		EXPECT_TRUE(paymos::ParseProblemDetailsJson(serialized, 0, roundtrip));
		EXPECT_EQ(roundtrip.type, std::string("https://paymos.io/docs/errors/codes#invalid_signature"));
		EXPECT_EQ(roundtrip.status, 401);
		EXPECT_EQ(roundtrip.detail, std::string("Rejected key [REDACTED]"));
		EXPECT_EQ(roundtrip.errors.size(), static_cast<size_t>(1));
		EXPECT_EQ(roundtrip.errors[0].message, std::string("Do not log [REDACTED]"));
	}

	// Parser scrubs ANSI escapes, decodes Unicode escapes & surrogate pairs, skips unknown extension fields
	{
		const std::string_view ext_json =
		    "{\"type\":\"about:blank\",\"status\":422,\"detail\":\"\\u001b[31mBad\\u001b[0m caf\\u00e9 \\uD83D\\uDE80\","
		    "\"code\":\"bad_input\",\"extra\":{\"nested\":[1,true,false,null,\"ok\"]}}";
		paymos::ProblemDetails p;
		EXPECT_TRUE(paymos::ParseProblemDetailsJson(ext_json, 400, p));
		EXPECT_EQ(p.status, 422);
		EXPECT_EQ(p.detail, std::string("Bad caf\xC3\xA9 \xF0\x9F\x9A\x80"));
	}

	// Invalid UTF-8 bytes in ProblemDetails sanitize cleanly and round-trip through ParseProblemDetailsJson
	{
		paymos::ProblemDetails dirty;
		dirty.title = std::string("Bad\xFF\xFE Title", 11);
		dirty.status = 400;
		dirty.detail = std::string("Detail\x80\xC0\xAF end\x7F", 15);
		dirty.code = "bad_utf8";
		dirty.errors.push_back({"err_code", "field", std::string("msg\xED\xA0\x80ok", 8)});
		const std::string json_out = paymos::BuildProblemDetailsJson(dirty);
		paymos::ProblemDetails rt;
		EXPECT_TRUE(paymos::ParseProblemDetailsJson(json_out, 500, rt));
		EXPECT_EQ(rt.title, std::string("Bad Title"));
		EXPECT_EQ(rt.detail, std::string("Detail end"));
		EXPECT_EQ(rt.status, 400);
		EXPECT_EQ(rt.errors.size(), static_cast<size_t>(1));
		EXPECT_EQ(rt.errors[0].message, std::string("msgok"));
	}

	// Out-of-range HTTP status (outside 100..599) falls back to fallback_status
	{
		paymos::ProblemDetails p;
		EXPECT_TRUE(paymos::ParseProblemDetailsJson("{\"title\":\"Bad\",\"status\":1}", 502, p));
		EXPECT_EQ(p.status, 502);
		EXPECT_TRUE(paymos::ParseProblemDetailsJson("{\"title\":\"Bad\",\"status\":999999}", 503, p));
		EXPECT_EQ(p.status, 503);
		EXPECT_TRUE(paymos::ParseProblemDetailsJson("{\"title\":\"Bad\",\"status\":99}", 400, p));
		EXPECT_EQ(p.status, 400);
		EXPECT_TRUE(paymos::ParseProblemDetailsJson("{\"title\":\"Bad\",\"status\":600}", 500, p));
		EXPECT_EQ(p.status, 500);
		EXPECT_TRUE(paymos::ParseProblemDetailsJson("{\"title\":\"Bad\",\"status\":-5}", 418, p));
		EXPECT_EQ(p.status, 418);
	}

	// Parser rejects malformed JSON, trailing garbage, non-ProblemDetails JSON, lone surrogates (also in skipped ext), deep nesting
	{
		paymos::ProblemDetails p;
		EXPECT_FALSE(paymos::ParseProblemDetailsJson("", 500, p));
		EXPECT_FALSE(paymos::ParseProblemDetailsJson("{\"hello\":\"world\"}", 500, p));
		EXPECT_FALSE(paymos::ParseProblemDetailsJson("{\"title\":\"Bad\"} trailing", 400, p));
		EXPECT_FALSE(paymos::ParseProblemDetailsJson("{\"title\":\"\\uD800\"}", 400, p));
		EXPECT_FALSE(paymos::ParseProblemDetailsJson("{\"title\":\"ok\",\"ext\":\"\\uD800\"}", 400, p));
		std::string deep = "{\"title\":\"x\",\"ext\":";
		for (int i = 0; i < 20; ++i) {
			deep.push_back('[');
		}
		deep.push_back('1');
		for (int i = 0; i < 20; ++i) {
			deep.push_back(']');
		}
		deep.push_back('}');
		EXPECT_FALSE(paymos::ParseProblemDetailsJson(deep, 400, p));
	}
}

void RunSuite(const char *name, void (*fn)()) {
	const int before = g_failures;
	fn();
	if (g_failures == before) {
		std::cout << "[PASS] " << name << "\n";
	} else {
		std::cout << "[FAIL] " << name << "\n";
	}
}

} // namespace

int main() {
	RunSuite("CryptoPrimitives", TestCryptoPrimitives);
	RunSuite("ContractRequestSigningVectors", TestContractRequestSigningVectors);
	RunSuite("ContractWebhookVectors", TestContractWebhookVectors);
	RunSuite("AdversarialWebhookVerification", TestAdversarialWebhookVerification);
	RunSuite("AdversarialSignRequestAndCredentials", TestAdversarialSignRequestAndCredentials);
	RunSuite("InvoiceStatusesAssetsNetworksAndFiat45", TestInvoiceStatusesAssetsNetworksAndFiat45);
	RunSuite("HostedCheckoutUrlValidation", TestHostedCheckoutUrlValidation);
	RunSuite("InvoicePayloadBuilderAndJsonEscaping", TestInvoicePayloadBuilderAndJsonEscaping);
	RunSuite("SecretRedaction", TestSecretRedaction);
	RunSuite("ProblemDetailsBuilderAndParser", TestProblemDetailsBuilderAndParser);

	if (g_failures == 0) {
		std::cout << "PASS: " << g_assertions
		          << " assertions passed (20/20 contract conformance vectors + ProblemDetails + Invoice JSON + "
		          << "catalog + adversarial security suites).\n";
		return 0;
	}
	std::cout << "FAIL: " << g_failures << " failure(s) out of " << g_assertions << " assertions.\n";
	return 1;
}
