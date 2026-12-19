#include "Paymos.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace paymos {

namespace {

constexpr uint32_t kSha256K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

constexpr size_t kMaxApiKeyBytes = 256;
constexpr size_t kMaxApiSecretBytes = 512;
constexpr size_t kMaxMethodLength = 32;
constexpr size_t kMaxPathLength = 2048;
constexpr size_t kMaxQueryLength = 4096;
constexpr size_t kMaxResourceIdLength = 128;
constexpr size_t kMaxCheckoutUrlLength = 2048;
constexpr size_t kMaxWebhookHeaderBytes = 4096;
constexpr size_t kMaxWebhookSegments = 32;
constexpr size_t kMaxWebhookSignatures = 16;
constexpr size_t kMaxWebhookPayloadBytes = 2U * 1024U * 1024U;
constexpr size_t kMaxDecodePasses = 3;
constexpr size_t kMaxProductsPerInvoice = 50;
constexpr size_t kMaxExternalOrderIdBytes = 128;
constexpr size_t kMaxClientIdBytes = 200;
constexpr size_t kMaxProductTitleBytes = 200;
constexpr size_t kMaxProductDescriptionBytes = 500;
constexpr size_t kMaxProblemJsonBytes = 65536;
constexpr size_t kMaxProblemErrors = 128;
constexpr size_t kMaxJsonNestingDepth = 16;

constexpr std::string_view kUniformWebhookError = "webhook signature verification failed";
constexpr std::string_view kRedactedPlaceholder = "[REDACTED]";
constexpr std::string_view kErrorCodesBaseUrl = "https://paymos.io/docs/errors/codes#";

inline size_t MinSize(size_t a, size_t b) {
	return (a < b) ? a : b;
}

inline uint32_t RotR(uint32_t value, uint32_t bits) {
	return (value >> bits) | (value << (32U - bits));
}

void SecureZero(void *ptr, size_t len) {
	volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
	for (size_t i = 0; i < len; ++i) {
		p[i] = 0;
	}
}

inline char AsciiToLower(char c) {
	if (c >= 'A' && c <= 'Z') {
		return static_cast<char>(c + ('a' - 'A'));
	}
	return c;
}

inline char AsciiToUpper(char c) {
	if (c >= 'a' && c <= 'z') {
		return static_cast<char>(c - ('a' - 'A'));
	}
	return c;
}

bool HasPrefixAsciiFold(std::string_view s, std::string_view lower_prefix) {
	if (s.size() < lower_prefix.size()) {
		return false;
	}
	for (size_t i = 0; i < lower_prefix.size(); ++i) {
		if (AsciiToLower(s[i]) != lower_prefix[i]) {
			return false;
		}
	}
	return true;
}

bool EqualsAsciiFold(std::string_view s, std::string_view lower_target) {
	if (s.size() != lower_target.size()) {
		return false;
	}
	return HasPrefixAsciiFold(s, lower_target);
}

//! Decode one RFC 3629 UTF-8 code point starting at s[pos].
//! Rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF), and code points > U+10FFFF.
bool DecodeUtf8CodePoint(std::string_view s, size_t pos, uint32_t &out_cp, size_t &out_len) {
	const size_t n = s.size();
	if (pos >= n) {
		return false;
	}
	const uint8_t b0 = static_cast<uint8_t>(s[pos]);
	if (b0 <= 0x7FU) {
		out_cp = b0;
		out_len = 1U;
		return true;
	}
	if (b0 >= 0xC2U && b0 <= 0xDFU) {
		if (n - pos < 2U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		if ((b1 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x1FU) << 6U) | static_cast<uint32_t>(b1 & 0x3FU);
		out_len = 2U;
		return true;
	}
	if (b0 == 0xE0U) {
		if (n - pos < 3U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		if (b1 < 0xA0U || b1 > 0xBFU || (b2 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) | (static_cast<uint32_t>(b1 & 0x3FU) << 6U) |
		         static_cast<uint32_t>(b2 & 0x3FU);
		out_len = 3U;
		return true;
	}
	if ((b0 >= 0xE1U && b0 <= 0xECU) || (b0 >= 0xEEU && b0 <= 0xEFU)) {
		if (n - pos < 3U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) | (static_cast<uint32_t>(b1 & 0x3FU) << 6U) |
		         static_cast<uint32_t>(b2 & 0x3FU);
		out_len = 3U;
		return true;
	}
	if (b0 == 0xEDU) {
		if (n - pos < 3U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		if (b1 < 0x80U || b1 > 0x9FU || (b2 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) | (static_cast<uint32_t>(b1 & 0x3FU) << 6U) |
		         static_cast<uint32_t>(b2 & 0x3FU);
		out_len = 3U;
		return true;
	}
	if (b0 == 0xF0U) {
		if (n - pos < 4U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		const uint8_t b3 = static_cast<uint8_t>(s[pos + 3U]);
		if (b1 < 0x90U || b1 > 0xBFU || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x07U) << 18U) | (static_cast<uint32_t>(b1 & 0x3FU) << 12U) |
		         (static_cast<uint32_t>(b2 & 0x3FU) << 6U) | static_cast<uint32_t>(b3 & 0x3FU);
		out_len = 4U;
		return true;
	}
	if (b0 >= 0xF1U && b0 <= 0xF3U) {
		if (n - pos < 4U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		const uint8_t b3 = static_cast<uint8_t>(s[pos + 3U]);
		if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x07U) << 18U) | (static_cast<uint32_t>(b1 & 0x3FU) << 12U) |
		         (static_cast<uint32_t>(b2 & 0x3FU) << 6U) | static_cast<uint32_t>(b3 & 0x3FU);
		out_len = 4U;
		return true;
	}
	if (b0 == 0xF4U) {
		if (n - pos < 4U) {
			return false;
		}
		const uint8_t b1 = static_cast<uint8_t>(s[pos + 1U]);
		const uint8_t b2 = static_cast<uint8_t>(s[pos + 2U]);
		const uint8_t b3 = static_cast<uint8_t>(s[pos + 3U]);
		if (b1 < 0x80U || b1 > 0x8FU || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
			return false;
		}
		out_cp = (static_cast<uint32_t>(b0 & 0x07U) << 18U) | (static_cast<uint32_t>(b1 & 0x3FU) << 12U) |
		         (static_cast<uint32_t>(b2 & 0x3FU) << 6U) | static_cast<uint32_t>(b3 & 0x3FU);
		out_len = 4U;
		return true;
	}
	return false;
}

bool IsValidUtf8(std::string_view s) {
	size_t i = 0;
	while (i < s.size()) {
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(s, i, cp, seq_len)) {
			return false;
		}
		i += seq_len;
	}
	return true;
}

bool HasControlOrC1(std::string_view s) {
	size_t i = 0;
	while (i < s.size()) {
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(s, i, cp, seq_len)) {
			return true;
		}
		if (cp <= 0x1FU || cp == 0x7FU || (cp >= 0x80U && cp <= 0x9FU) || cp == 0x2028U || cp == 0x2029U) {
			return true;
		}
		i += seq_len;
	}
	return false;
}

bool HasLeadingOrTrailingAsciiSpace(std::string_view s) {
	if (s.empty()) {
		return false;
	}
	const uint8_t first = static_cast<uint8_t>(s.front());
	const uint8_t last = static_cast<uint8_t>(s.back());
	return first <= 0x20U || last <= 0x20U;
}

bool DecodeHexDigit(char c, uint8_t &out) {
	if (c >= '0' && c <= '9') {
		out = static_cast<uint8_t>(c - '0');
		return true;
	}
	if (c >= 'a' && c <= 'f') {
		out = static_cast<uint8_t>(10 + (c - 'a'));
		return true;
	}
	if (c >= 'A' && c <= 'F') {
		out = static_cast<uint8_t>(10 + (c - 'A'));
		return true;
	}
	return false;
}

bool DecodeLowerHex32(std::string_view hex, std::array<uint8_t, kSha256DigestSize> &out) {
	if (hex.size() != kSha256DigestSize * 2U) {
		return false;
	}
	for (size_t i = 0; i < kSha256DigestSize; ++i) {
		const char hi = hex[i * 2U];
		const char lo = hex[i * 2U + 1U];
		uint8_t hi_val = 0;
		uint8_t lo_val = 0;
		if (hi >= '0' && hi <= '9') {
			hi_val = static_cast<uint8_t>(hi - '0');
		} else if (hi >= 'a' && hi <= 'f') {
			hi_val = static_cast<uint8_t>(10 + (hi - 'a'));
		} else {
			return false;
		}
		if (lo >= '0' && lo <= '9') {
			lo_val = static_cast<uint8_t>(lo - '0');
		} else if (lo >= 'a' && lo <= 'f') {
			lo_val = static_cast<uint8_t>(10 + (lo - 'a'));
		} else {
			return false;
		}
		out[i] = static_cast<uint8_t>((hi_val << 4U) | lo_val);
	}
	return true;
}

bool ParsePositiveInt64Strict(std::string_view text, int64_t &out_value) {
	if (text.empty() || text.size() > 19U || text[0] == '0') {
		return false;
	}
	int64_t acc = 0;
	for (char c : text) {
		if (c < '0' || c > '9') {
			return false;
		}
		const int64_t digit = static_cast<int64_t>(c - '0');
		if (acc > (INT64_MAX - digit) / 10) {
			return false;
		}
		acc = acc * 10 + digit;
	}
	if (acc <= 0) {
		return false;
	}
	out_value = acc;
	return true;
}

bool NormalizeAsciiAlnumUpper(std::string_view input, char *buf, size_t max_len, size_t &out_len) {
	if (input.empty() || input.size() > max_len) {
		return false;
	}
	for (size_t i = 0; i < input.size(); ++i) {
		const unsigned char c = static_cast<unsigned char>(input[i]);
		if (c >= 'a' && c <= 'z') {
			buf[i] = static_cast<char>(c - ('a' - 'A'));
		} else if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			buf[i] = static_cast<char>(c);
		} else {
			return false;
		}
	}
	out_len = input.size();
	return true;
}

bool HasDotSegmentOrBackslash(std::string_view path) {
	if (path.find('\\') != std::string_view::npos) {
		return true;
	}
	size_t pos = 0;
	while (pos <= path.size()) {
		const size_t slash = path.find('/', pos);
		const std::string_view seg =
		    (slash == std::string_view::npos) ? path.substr(pos) : path.substr(pos, slash - pos);
		if (seg == "." || seg == "..") {
			return true;
		}
		if (slash == std::string_view::npos) {
			break;
		}
		pos = slash + 1U;
	}
	return false;
}

bool HasPercentEncodedSlashOrBackslash(std::string_view s) {
	for (size_t i = 0; i + 2U < s.size(); ++i) {
		if (s[i] != '%') {
			continue;
		}
		uint8_t hi = 0;
		uint8_t lo = 0;
		if (DecodeHexDigit(s[i + 1U], hi) && DecodeHexDigit(s[i + 2U], lo)) {
			const uint8_t val = static_cast<uint8_t>((hi << 4U) | lo);
			if (val == '/' || val == '\\') {
				return true;
			}
		}
	}
	return false;
}

bool HasPercentEncodedControlByte(std::string_view s) {
	for (size_t i = 0; i + 2U < s.size(); ++i) {
		if (s[i] != '%') {
			continue;
		}
		uint8_t hi = 0;
		uint8_t lo = 0;
		if (DecodeHexDigit(s[i + 1U], hi) && DecodeHexDigit(s[i + 2U], lo)) {
			const uint8_t val = static_cast<uint8_t>((hi << 4U) | lo);
			if (val <= 0x1FU || val == 0x7FU) {
				return true;
			}
		}
	}
	return false;
}

bool PercentDecodeOnceStrict(std::string_view s, std::string &out, std::string &out_error) {
	if (s.find('%') == std::string_view::npos) {
		out.assign(s.data(), s.size());
		return true;
	}
	out.clear();
	out.reserve(s.size());
	for (size_t i = 0; i < s.size(); ++i) {
		if (s[i] != '%') {
			out.push_back(s[i]);
			continue;
		}
		if (s.size() - i < 3U) {
			out_error = "malformed percent-encoding";
			return false;
		}
		uint8_t hi = 0;
		uint8_t lo = 0;
		if (!DecodeHexDigit(s[i + 1U], hi) || !DecodeHexDigit(s[i + 2U], lo)) {
			out_error = "malformed percent-encoding";
			return false;
		}
		out.push_back(static_cast<char>((hi << 4U) | lo));
		i += 2U;
	}
	return true;
}

//! Decode only valid %XX sequences, leaving literal '%' bytes untouched.
//! Used on anti-double-encoding passes 1+ so legitimate percent literals (e.g. "50%25%20off" -> "50% off")
//! are preserved while multi-encoded traversal/control attacks (%252F, %250A, %252e) are still caught.
void PercentDecodeOnceLenient(std::string_view s, std::string &out) {
	if (s.find('%') == std::string_view::npos) {
		out.assign(s.data(), s.size());
		return;
	}
	out.clear();
	out.reserve(s.size());
	for (size_t i = 0; i < s.size(); ++i) {
		if (s[i] == '%' && s.size() - i >= 3U) {
			uint8_t hi = 0;
			uint8_t lo = 0;
			if (DecodeHexDigit(s[i + 1U], hi) && DecodeHexDigit(s[i + 2U], lo)) {
				out.push_back(static_cast<char>((hi << 4U) | lo));
				i += 2U;
				continue;
			}
		}
		out.push_back(s[i]);
	}
}

bool CheckEncodedComponentNoControl(std::string_view raw, std::string &out_error) {
	if (HasControlOrC1(raw)) {
		out_error = "control characters are not allowed";
		return false;
	}
	if (HasPercentEncodedControlByte(raw)) {
		out_error = "percent-encoded control characters are not allowed";
		return false;
	}
	std::string cur(raw);
	std::string next;
	for (size_t pass = 0; pass < kMaxDecodePasses; ++pass) {
		if (pass == 0U) {
			if (!PercentDecodeOnceStrict(cur, next, out_error)) {
				return false;
			}
		} else {
			PercentDecodeOnceLenient(cur, next);
		}
		if (HasControlOrC1(next)) {
			out_error = "decoded component contains control characters";
			return false;
		}
		if (HasPercentEncodedControlByte(next)) {
			out_error = "multi-encoded control characters are not allowed";
			return false;
		}
		if (next == cur) {
			return true;
		}
		cur.swap(next);
	}
	PercentDecodeOnceLenient(cur, next);
	if (next != cur) {
		out_error = "excessive nested percent-encoding";
		return false;
	}
	return true;
}

bool ValidateWebhookSecret(std::string_view secret) {
	if (secret.empty() || secret.size() > kMaxApiSecretBytes) {
		return false;
	}
	if (HasControlOrC1(secret) || HasLeadingOrTrailingAsciiSpace(secret)) {
		return false;
	}
	if (EqualsAsciiFold(secret, "whsec_") || EqualsAsciiFold(secret, "whsec_live_") ||
	    EqualsAsciiFold(secret, "whsec_test_")) {
		return false;
	}
	static constexpr std::array<std::string_view, 7> kForbiddenPrefixes = {{
	    "pk_live_",
	    "pk_test_",
	    "rk_live_",
	    "rk_test_",
	    "sk_live_",
	    "sk_test_",
	    "wgt_",
	}};
	for (std::string_view prefix : kForbiddenPrefixes) {
		if (HasPrefixAsciiFold(secret, prefix)) {
			return false;
		}
	}
	return true;
}

//! Strip ANSI CSI/OSC/ESC sequences, C0/DEL/C1 controls, U+2028/U+2029, and invalid UTF-8 bytes;
//! normalize CR/LF/TAB to spaces and trim leading/trailing spaces. Output is guaranteed valid UTF-8.
std::string ScrubTerminalText(std::string_view s) {
	if (s.empty()) {
		return "";
	}
	std::string out;
	out.reserve(s.size());
	const size_t n = s.size();
	size_t i = 0;
	while (i < n) {
		const uint8_t b = static_cast<uint8_t>(s[i]);
		// Strip ANSI CSI / OSC / 2-byte ESC sequences.
		if (b == 0x1BU) {
			if (i + 1U < n && s[i + 1U] == '[') {
				size_t j = i + 2U;
				while (j < n && static_cast<uint8_t>(s[j]) >= 0x30U && static_cast<uint8_t>(s[j]) <= 0x3FU) {
					++j;
				}
				while (j < n && static_cast<uint8_t>(s[j]) >= 0x20U && static_cast<uint8_t>(s[j]) <= 0x2FU) {
					++j;
				}
				if (j < n && static_cast<uint8_t>(s[j]) >= 0x40U && static_cast<uint8_t>(s[j]) <= 0x7EU) {
					++j;
				}
				i = j;
				continue;
			}
			if (i + 1U < n && s[i + 1U] == ']') {
				size_t j = i + 2U;
				while (j < n) {
					if (static_cast<uint8_t>(s[j]) == 0x07U) {
						++j;
						break;
					}
					if (static_cast<uint8_t>(s[j]) == 0x1BU && j + 1U < n && s[j + 1U] == '\\') {
						j += 2U;
						break;
					}
					++j;
				}
				i = j;
				continue;
			}
			if (i + 1U < n && static_cast<uint8_t>(s[i + 1U]) >= 0x40U && static_cast<uint8_t>(s[i + 1U]) <= 0x5FU) {
				i += 2U;
				continue;
			}
			++i;
			continue;
		}
		if (b == '\r' || b == '\n' || b == '\t') {
			out.push_back(' ');
			++i;
			continue;
		}
		if (b <= 0x1FU || b == 0x7FU) {
			++i;
			continue;
		}
		if (b <= 0x7FU) {
			out.push_back(s[i]);
			++i;
			continue;
		}
		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(s, i, cp, seq_len)) {
			// Strip invalid UTF-8 byte so output is strictly valid UTF-8.
			++i;
			continue;
		}
		if ((cp >= 0x80U && cp <= 0x9FU) || cp == 0x2028U || cp == 0x2029U) {
			i += seq_len;
			continue;
		}
		out.append(s.data() + i, seq_len);
		i += seq_len;
	}
	size_t start = 0;
	while (start < out.size() && out[start] == ' ') {
		++start;
	}
	size_t end = out.size();
	while (end > start && out[end - 1U] == ' ') {
		--end;
	}
	return out.substr(start, end - start);
}

bool IsSafeErrorCodeToken(std::string_view code) {
	if (code.empty() || code.size() > 64U) {
		return false;
	}
	for (char c : code) {
		const bool ok =
		    (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
		if (!ok) {
			return false;
		}
	}
	return true;
}

// ---------------------------------------------------------------------------
// Secret Redactor Helpers (Linear O(N), Zero Regex)
// ---------------------------------------------------------------------------

constexpr size_t kMaxSensitiveKeyLen = 25;

bool IsSensitiveJsonKey(std::string_view key) {
	if (key.empty() || key.size() > kMaxSensitiveKeyLen) {
		return false;
	}
	char buf[kMaxSensitiveKeyLen];
	for (size_t i = 0; i < key.size(); ++i) {
		buf[i] = AsciiToLower(key[i]);
	}
	const std::string_view norm(buf, key.size());
	// Must remain strictly sorted in ASCII lexicographical order for std::binary_search.
	static constexpr std::array<std::string_view, 20> kKeys = {{
	    "access_token",
	    "api_key",
	    "api_secret",
	    "authorization",
	    "password",
	    "payment_api_key",
	    "payment_api_secret",
	    "payout_api_key",
	    "payout_api_secret",
	    "previous_secret",
	    "private_key",
	    "refresh_token",
	    "secondary_webhook_secret",
	    "secret",
	    "signing_secret",
	    "token",
	    "v1",
	    "webhook_secret",
	    "x-webhook-signature",
	    "x_webhook_signature",
	}};
	return std::binary_search(kKeys.begin(), kKeys.end(), norm);
}

bool IsSensitiveKeyChar(char c) {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}

size_t SkipJsonWhitespace(std::string_view s, size_t i) {
	while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
		++i;
	}
	return i;
}

size_t ScanJsonStringEnd(std::string_view s, size_t start) {
	const size_t n = s.size();
	size_t i = start + 1U;
	while (i < n) {
		if (s[i] == '\\') {
			if (i + 1U < n) {
				i += 2U;
				continue;
			}
			return n;
		}
		if (s[i] == '"') {
			return i + 1U;
		}
		++i;
	}
	return n;
}

//! Scan inside a once-escaped nested JSON string (starting immediately after `\"`),
//! handling arbitrary backslash runs before `"` via exact mod-4 parity:
//!   - even k (`"`, `\\"`, `\\\\"`): unescaped outer closing quote -> leave `"` intact, out_closed = false
//!   - k % 4 == 1 (`\"`, `\\\\\"`, ...): closing quote of the nested JSON string -> consume through `"`, out_closed = true
//!   - k % 4 == 3 (`\\\"`, `\\\\\\\"`, ...): escaped inner quote -> keep scanning
size_t ScanEscapedJsonStringEnd(std::string_view s, size_t start, bool &out_closed) {
	const size_t n = s.size();
	size_t i = start;
	while (i < n) {
		if (s[i] == '"') {
			out_closed = false;
			return i;
		}
		if (s[i] == '\\') {
			size_t bs = 0;
			while (i + bs < n && s[i + bs] == '\\') {
				++bs;
			}
			if (i + bs < n && s[i + bs] == '"') {
				if ((bs % 2U) == 0U) {
					// Even backslashes decode to literal backslashes in outer string; '"' ends outer string.
					out_closed = false;
					return i + bs;
				}
				if ((bs % 4U) == 1U) {
					// 1, 5, 9... backslashes: (bs-1)/2 even backslashes in inner JSON + closing quote.
					out_closed = true;
					return i + bs + 1U;
				}
				// 3, 7, 11... backslashes: escaped quote inside inner JSON string; continue scanning.
				i += bs + 1U;
				continue;
			}
			if ((bs % 2U) == 1U && i + bs < n) {
				// Odd backslashes escape the following non-quote character in outer string.
				i += bs + 1U;
			} else {
				i += bs;
			}
			continue;
		}
		++i;
	}
	out_closed = false;
	return n;
}

bool TryRedactPlainJsonField(std::string &out, std::string_view s, size_t start, size_t &next_idx) {
	const size_t n = s.size();
	const size_t limit = MinSize(n, start + 1U + kMaxSensitiveKeyLen + 1U);
	size_t close_quote = std::string_view::npos;
	for (size_t k = start + 1U; k < limit; ++k) {
		if (s[k] == '"') {
			close_quote = k;
			break;
		}
		if (!IsSensitiveKeyChar(s[k])) {
			return false;
		}
	}
	if (close_quote == std::string_view::npos || close_quote <= start + 1U) {
		return false;
	}
	if (!IsSensitiveJsonKey(s.substr(start + 1U, close_quote - (start + 1U)))) {
		return false;
	}
	size_t j = SkipJsonWhitespace(s, close_quote + 1U);
	if (j >= n || s[j] != ':') {
		return false;
	}
	j = SkipJsonWhitespace(s, j + 1U);
	if (j >= n || s[j] != '"') {
		return false;
	}
	const size_t val_end = ScanJsonStringEnd(s, j);
	out.append(s.data() + start, j - start);
	out.push_back('"');
	out.append(kRedactedPlaceholder.data(), kRedactedPlaceholder.size());
	out.push_back('"');
	next_idx = val_end;
	return true;
}

bool TryRedactEscapedJsonField(std::string &out, std::string_view s, size_t start, size_t &next_idx) {
	const size_t n = s.size();
	const size_t key_start = start + 2U;
	const size_t limit = MinSize(n, key_start + kMaxSensitiveKeyLen + 1U);
	size_t close_backslash = std::string_view::npos;
	for (size_t k = key_start; k < limit; ++k) {
		if (s[k] == '\\') {
			if (k + 1U < n && s[k + 1U] == '"') {
				close_backslash = k;
			}
			break;
		}
		if (!IsSensitiveKeyChar(s[k])) {
			return false;
		}
	}
	if (close_backslash == std::string_view::npos || close_backslash <= key_start) {
		return false;
	}
	if (!IsSensitiveJsonKey(s.substr(key_start, close_backslash - key_start))) {
		return false;
	}
	size_t j = SkipJsonWhitespace(s, close_backslash + 2U);
	if (j >= n || s[j] != ':') {
		return false;
	}
	j = SkipJsonWhitespace(s, j + 1U);
	if (j + 1U >= n || s[j] != '\\' || s[j + 1U] != '"') {
		return false;
	}
	bool closed = false;
	const size_t val_end = ScanEscapedJsonStringEnd(s, j + 2U, closed);
	out.append(s.data() + start, j - start);
	out.append("\\\"");
	out.append(kRedactedPlaceholder.data(), kRedactedPlaceholder.size());
	if (closed) {
		out.append("\\\"");
	}
	next_idx = val_end;
	return true;
}

std::string RedactJsonSecretFields(std::string_view s) {
	std::string out;
	out.reserve(s.size());
	const size_t n = s.size();
	size_t i = 0;
	while (i < n) {
		size_t next_idx = 0;
		if (s[i] == '"' && TryRedactPlainJsonField(out, s, i, next_idx)) {
			i = next_idx;
			continue;
		}
		if (s[i] == '\\' && i + 1U < n && s[i + 1U] == '"' && TryRedactEscapedJsonField(out, s, i, next_idx)) {
			i = next_idx;
			continue;
		}
		out.push_back(s[i]);
		++i;
	}
	return out;
}

bool IsWordBoundaryBefore(std::string_view s, size_t idx) {
	if (idx == 0) {
		return true;
	}
	const char prev = s[idx - 1U];
	const bool is_alnum =
	    (prev >= 'A' && prev <= 'Z') || (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') || prev == '_';
	return !is_alnum;
}

bool IsSecretTokenChar(char c) {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
	       c == '+' || c == '/' || c == '=';
}

size_t ScanSecretTokenEnd(std::string_view s, size_t start) {
	const size_t n = s.size();
	size_t j = start;
	while (j < n) {
		if (IsSecretTokenChar(s[j])) {
			++j;
			continue;
		}
		if (s[j] == '.' && j + 1U < n && IsSecretTokenChar(s[j + 1U])) {
			++j;
			continue;
		}
		break;
	}
	return j;
}

size_t ScanHmacValueEnd(std::string_view s, size_t start) {
	const size_t n = s.size();
	size_t j = start;
	while (j < n) {
		if (IsSecretTokenChar(s[j]) || s[j] == ':') {
			++j;
			continue;
		}
		if (s[j] == '.' && j + 1U < n && (IsSecretTokenChar(s[j + 1U]) || s[j + 1U] == ':')) {
			++j;
			continue;
		}
		break;
	}
	return j;
}

size_t MatchPrefixedSecret(std::string_view tail) {
	static constexpr std::array<std::string_view, 11> kPrefixes = {{
	    "whsec_",
	    "pk_live_",
	    "pk_test_",
	    "rk_live_",
	    "rk_test_",
	    "sk_live_",
	    "sk_test_",
	    "wgt_",
	    "pk_",
	    "rk_",
	    "sk_",
	}};
	for (std::string_view p : kPrefixes) {
		if (HasPrefixAsciiFold(tail, p)) {
			return p.size();
		}
	}
	return 0;
}

std::string RedactTokensAndSignatures(std::string_view s) {
	std::string out;
	out.reserve(s.size());
	const size_t n = s.size();
	size_t i = 0;
	while (i < n) {
		const std::string_view tail = s.substr(i);

		// 1. Scrub "HMAC-SHA256 <key>:<sig>" or "HMAC-SHA256 pk_*/rk_*/sk_*",
		// consuming optional spaces around ':' and full Base64 '=' padding, without
		// corrupting plain error prose such as "Invalid HMAC-SHA256 signature.".
		if (IsWordBoundaryBefore(s, i) && HasPrefixAsciiFold(tail, "hmac-sha256") && n - i > 11U &&
		    (s[i + 11U] == ' ' || s[i + 11U] == '\t')) {
			size_t j = i + 11U;
			while (j < n && (s[j] == ' ' || s[j] == '\t')) {
				++j;
			}
			const std::string_view after_ws = s.substr(j);
			const bool has_known_prefix = HasPrefixAsciiFold(after_ws, "pk_") ||
			                              HasPrefixAsciiFold(after_ws, "rk_") ||
			                              HasPrefixAsciiFold(after_ws, "sk_");
			const size_t end1 = ScanSecretTokenEnd(s, j);
			size_t k = end1;
			while (k < n && (s[k] == ' ' || s[k] == '\t')) {
				++k;
			}
			const bool has_colon = (end1 > j && k < n && s[k] == ':');
			if (has_colon) {
				size_t m = k + 1U;
				while (m < n && (s[m] == ' ' || s[m] == '\t')) {
					++m;
				}
				const size_t end2 = ScanHmacValueEnd(s, m);
				if (end2 > m || has_known_prefix) {
					out.append("HMAC-SHA256 ");
					out.append(kRedactedPlaceholder.data(), kRedactedPlaceholder.size());
					i = (end2 > m) ? end2 : (k + 1U);
					continue;
				}
			} else if (has_known_prefix && end1 > j) {
				out.append("HMAC-SHA256 ");
				out.append(kRedactedPlaceholder.data(), kRedactedPlaceholder.size());
				i = end1;
				continue;
			}
			// Prose mention (not a credential header): emit verbatim through whitespace (O(N)).
			out.append(s.data() + i, j - i);
			i = j;
			continue;
		}

		// 2. Scrub "v1[ \t]*=[ \t]*['\"]?<token>['\"]?" in linear O(N) time.
		if (IsWordBoundaryBefore(s, i) && HasPrefixAsciiFold(tail, "v1") && n - i > 2U) {
			size_t p = i + 2U;
			while (p < n && (s[p] == ' ' || s[p] == '\t')) {
				++p;
			}
			if (p < n && s[p] == '=') {
				++p;
				while (p < n && (s[p] == ' ' || s[p] == '\t')) {
					++p;
				}
				char quote = '\0';
				if (p < n && (s[p] == '"' || s[p] == '\'')) {
					quote = s[p];
					++p;
				}
				if (p < n && IsSecretTokenChar(s[p])) {
					out.append(s.data() + i, p - i);
					out.append(kRedactedPlaceholder.data(), kRedactedPlaceholder.size());
					size_t tok_end = ScanSecretTokenEnd(s, p);
					if (quote != '\0' && tok_end < n && s[tok_end] == quote) {
						out.push_back(quote);
						++tok_end;
					}
					i = tok_end;
					continue;
				}
				out.append(s.data() + i, p - i);
				i = p;
				continue;
			}
		}

		// 3. Scrub prefixed tokens (pk_*, rk_*, sk_*, wgt_*, whsec_*).
		if (IsWordBoundaryBefore(s, i)) {
			const size_t matched = MatchPrefixedSecret(tail);
			if (matched > 0U) {
				const size_t j = i + matched;
				if (j < n && IsSecretTokenChar(s[j])) {
					out.append(kRedactedPlaceholder.data(), kRedactedPlaceholder.size());
					i = ScanSecretTokenEnd(s, j);
					continue;
				}
			}
		}

		out.push_back(s[i]);
		++i;
	}
	return out;
}

// ---------------------------------------------------------------------------
// Minimal Strict RFC 8259 JSON Reader for ProblemDetails (Zero Dependencies)
// ---------------------------------------------------------------------------

void AppendUtf8CodePoint(std::string &out, uint32_t cp) {
	if (cp <= 0x7FU) {
		out.push_back(static_cast<char>(cp));
	} else if (cp <= 0x7FFU) {
		out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
		out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
	} else if (cp <= 0xFFFFU) {
		out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
		out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
		out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
	} else {
		out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
		out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
		out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
		out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
	}
}

class JsonReader {
public:
	explicit JsonReader(std::string_view input) : s_(input), pos_(0) {
	}

	void SkipWs() {
		pos_ = SkipJsonWhitespace(s_, pos_);
	}

	bool AtEnd() const {
		return pos_ >= s_.size();
	}

	bool Consume(char expected) {
		SkipWs();
		if (pos_ < s_.size() && s_[pos_] == expected) {
			++pos_;
			return true;
		}
		return false;
	}

	bool ParseHex4(uint16_t &out) {
		if (s_.size() - pos_ < 4U) {
			return false;
		}
		uint16_t val = 0;
		for (size_t i = 0; i < 4U; ++i) {
			uint8_t nibble = 0;
			if (!DecodeHexDigit(s_[pos_ + i], nibble)) {
				return false;
			}
			val = static_cast<uint16_t>((static_cast<uint32_t>(val) << 4U) | nibble);
		}
		pos_ += 4U;
		out = val;
		return true;
	}

	//! Validate and skip a JSON string literal with zero heap allocations.
	bool SkipString() {
		SkipWs();
		if (pos_ >= s_.size() || s_[pos_] != '"') {
			return false;
		}
		++pos_;
		while (pos_ < s_.size()) {
			const uint8_t b = static_cast<uint8_t>(s_[pos_]);
			if (b == '"') {
				++pos_;
				return true;
			}
			if (b < 0x20U) {
				return false;
			}
			if (b == '\\') {
				++pos_;
				if (pos_ >= s_.size()) {
					return false;
				}
				const char esc = s_[pos_++];
				switch (esc) {
				case '"':
				case '\\':
				case '/':
				case 'b':
				case 'f':
				case 'n':
				case 'r':
				case 't':
					break;
				case 'u': {
					uint16_t unit1 = 0;
					if (!ParseHex4(unit1)) {
						return false;
					}
					if (unit1 >= 0xD800U && unit1 <= 0xDBFFU) {
						if (s_.size() - pos_ < 2U || s_[pos_] != '\\' || s_[pos_ + 1U] != 'u') {
							return false;
						}
						pos_ += 2U;
						uint16_t unit2 = 0;
						if (!ParseHex4(unit2) || unit2 < 0xDC00U || unit2 > 0xDFFFU) {
							return false;
						}
					} else if (unit1 >= 0xDC00U && unit1 <= 0xDFFFU) {
						return false;
					}
					break;
				}
				default:
					return false;
				}
				continue;
			}
			if (b <= 0x7FU) {
				++pos_;
				continue;
			}
			uint32_t cp = 0;
			size_t seq_len = 0;
			if (!DecodeUtf8CodePoint(s_, pos_, cp, seq_len)) {
				return false;
			}
			pos_ += seq_len;
		}
		return false;
	}

	bool ParseString(std::string &out) {
		SkipWs();
		if (pos_ >= s_.size() || s_[pos_] != '"') {
			return false;
		}
		++pos_;
		out.clear();
		while (pos_ < s_.size()) {
			const uint8_t b = static_cast<uint8_t>(s_[pos_]);
			if (b == '"') {
				++pos_;
				return IsValidUtf8(out);
			}
			if (b < 0x20U) {
				return false;
			}
			if (b != '\\') {
				out.push_back(static_cast<char>(b));
				++pos_;
				continue;
			}
			++pos_;
			if (pos_ >= s_.size()) {
				return false;
			}
			const char esc = s_[pos_++];
			switch (esc) {
			case '"':
				out.push_back('"');
				break;
			case '\\':
				out.push_back('\\');
				break;
			case '/':
				out.push_back('/');
				break;
			case 'b':
				out.push_back('\b');
				break;
			case 'f':
				out.push_back('\f');
				break;
			case 'n':
				out.push_back('\n');
				break;
			case 'r':
				out.push_back('\r');
				break;
			case 't':
				out.push_back('\t');
				break;
			case 'u': {
				uint16_t unit1 = 0;
				if (!ParseHex4(unit1)) {
					return false;
				}
				if (unit1 >= 0xD800U && unit1 <= 0xDBFFU) {
					if (s_.size() - pos_ < 2U || s_[pos_] != '\\' || s_[pos_ + 1U] != 'u') {
						return false;
					}
					pos_ += 2U;
					uint16_t unit2 = 0;
					if (!ParseHex4(unit2) || unit2 < 0xDC00U || unit2 > 0xDFFFU) {
						return false;
					}
					const uint32_t cp =
					    0x10000U + ((static_cast<uint32_t>(unit1 - 0xD800U) << 10U) | (unit2 - 0xDC00U));
					AppendUtf8CodePoint(out, cp);
				} else if (unit1 >= 0xDC00U && unit1 <= 0xDFFFU) {
					return false;
				} else {
					AppendUtf8CodePoint(out, static_cast<uint32_t>(unit1));
				}
				break;
			}
			default:
				return false;
			}
		}
		return false;
	}

	bool ParseNull() {
		SkipWs();
		if (s_.substr(pos_, 4U) == "null") {
			pos_ += 4U;
			return true;
		}
		return false;
	}

	bool ParseInt32(int32_t &out) {
		SkipWs();
		if (pos_ >= s_.size()) {
			return false;
		}
		const size_t start = pos_;
		bool negative = false;
		if (s_[pos_] == '-') {
			negative = true;
			++pos_;
		}
		if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
			pos_ = start;
			return false;
		}
		if (s_[pos_] == '0' && pos_ + 1U < s_.size() && s_[pos_ + 1U] >= '0' && s_[pos_ + 1U] <= '9') {
			return false;
		}
		int64_t acc = 0;
		while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
			const int64_t digit = static_cast<int64_t>(s_[pos_] - '0');
			if (acc > (static_cast<int64_t>(INT32_MAX) + 1 - digit) / 10) {
				return false;
			}
			acc = acc * 10 + digit;
			++pos_;
		}
		if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
			return false;
		}
		const int64_t signed_val = negative ? -acc : acc;
		if (signed_val < static_cast<int64_t>(INT32_MIN) || signed_val > static_cast<int64_t>(INT32_MAX)) {
			return false;
		}
		out = static_cast<int32_t>(signed_val);
		return true;
	}

	bool SkipNumber() {
		SkipWs();
		if (pos_ >= s_.size()) {
			return false;
		}
		if (s_[pos_] == '-') {
			++pos_;
		}
		if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
			return false;
		}
		if (s_[pos_] == '0') {
			++pos_;
		} else {
			while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
				++pos_;
			}
		}
		if (pos_ < s_.size() && s_[pos_] == '.') {
			++pos_;
			if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
				return false;
			}
			while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
				++pos_;
			}
		}
		if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
			++pos_;
			if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) {
				++pos_;
			}
			if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') {
				return false;
			}
			while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
				++pos_;
			}
		}
		return true;
	}

	bool SkipValue(size_t depth) {
		if (depth > kMaxJsonNestingDepth) {
			return false;
		}
		SkipWs();
		if (pos_ >= s_.size()) {
			return false;
		}
		const char c = s_[pos_];
		if (c == '"') {
			return SkipString();
		}
		if (c == '{') {
			++pos_;
			SkipWs();
			if (Consume('}')) {
				return true;
			}
			while (true) {
				if (!SkipString() || !Consume(':') || !SkipValue(depth + 1U)) {
					return false;
				}
				if (Consume('}')) {
					return true;
				}
				if (!Consume(',')) {
					return false;
				}
			}
		}
		if (c == '[') {
			++pos_;
			SkipWs();
			if (Consume(']')) {
				return true;
			}
			while (true) {
				if (!SkipValue(depth + 1U)) {
					return false;
				}
				if (Consume(']')) {
					return true;
				}
				if (!Consume(',')) {
					return false;
				}
			}
		}
		if (s_.substr(pos_, 4U) == "true") {
			pos_ += 4U;
			return true;
		}
		if (s_.substr(pos_, 5U) == "false") {
			pos_ += 5U;
			return true;
		}
		if (s_.substr(pos_, 4U) == "null") {
			pos_ += 4U;
			return true;
		}
		return SkipNumber();
	}

private:
	std::string_view s_;
	size_t pos_;
};

} // namespace

// ---------------------------------------------------------------------------
// SHA-256 & HMAC-SHA256
// ---------------------------------------------------------------------------

void Sha256::ResetState() {
	state_[0] = 0x6a09e667U;
	state_[1] = 0xbb67ae85U;
	state_[2] = 0x3c6ef372U;
	state_[3] = 0xa54ff53aU;
	state_[4] = 0x510e527fU;
	state_[5] = 0x9b05688cU;
	state_[6] = 0x1f83d9abU;
	state_[7] = 0x5be0cd19U;
	std::memset(block_, 0, sizeof(block_));
	block_len_ = 0;
	total_bytes_ = 0;
	finalized_ = false;
}

Sha256::Sha256() : state_{}, block_{}, block_len_(0), total_bytes_(0), finalized_(false) {
	ResetState();
}

Sha256::~Sha256() {
	SecureZero(block_, sizeof(block_));
	SecureZero(state_, sizeof(state_));
	block_len_ = 0;
	total_bytes_ = 0;
	finalized_ = true;
}

void Sha256::Compress(const uint8_t block[kSha256BlockSize]) {
	uint32_t w[64];
	for (size_t i = 0; i < 16U; ++i) {
		w[i] = (static_cast<uint32_t>(block[i * 4U]) << 24U) | (static_cast<uint32_t>(block[i * 4U + 1U]) << 16U) |
		       (static_cast<uint32_t>(block[i * 4U + 2U]) << 8U) | static_cast<uint32_t>(block[i * 4U + 3U]);
	}
	for (size_t i = 16U; i < 64U; ++i) {
		const uint32_t s0 = RotR(w[i - 15U], 7U) ^ RotR(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
		const uint32_t s1 = RotR(w[i - 2U], 17U) ^ RotR(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
		w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
	}

	uint32_t a = state_[0];
	uint32_t b = state_[1];
	uint32_t c = state_[2];
	uint32_t d = state_[3];
	uint32_t e = state_[4];
	uint32_t f = state_[5];
	uint32_t g = state_[6];
	uint32_t h = state_[7];

	for (size_t i = 0; i < 64U; ++i) {
		const uint32_t s1 = RotR(e, 6U) ^ RotR(e, 11U) ^ RotR(e, 25U);
		const uint32_t ch = (e & f) ^ ((~e) & g);
		const uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
		const uint32_t s0 = RotR(a, 2U) ^ RotR(a, 13U) ^ RotR(a, 22U);
		const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		const uint32_t temp2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	state_[0] += a;
	state_[1] += b;
	state_[2] += c;
	state_[3] += d;
	state_[4] += e;
	state_[5] += f;
	state_[6] += g;
	state_[7] += h;

	SecureZero(w, sizeof(w));
}

void Sha256::Update(const uint8_t *data, size_t length) {
	if (finalized_) {
		ResetState();
	}
	if (length == 0 || data == nullptr) {
		return;
	}
	total_bytes_ += static_cast<uint64_t>(length);
	size_t offset = 0;

	if (block_len_ > 0U) {
		const size_t space = kSha256BlockSize - block_len_;
		const size_t to_copy = MinSize(space, length);
		std::memcpy(block_ + block_len_, data, to_copy);
		block_len_ += to_copy;
		offset += to_copy;
		if (block_len_ == kSha256BlockSize) {
			Compress(block_);
			block_len_ = 0;
		}
	}

	while (length - offset >= kSha256BlockSize) {
		Compress(data + offset);
		offset += kSha256BlockSize;
	}

	if (offset < length) {
		block_len_ = length - offset;
		std::memcpy(block_, data + offset, block_len_);
	}
}

void Sha256::Update(std::string_view data) {
	if (finalized_) {
		ResetState();
	}
	if (!data.empty()) {
		Update(reinterpret_cast<const uint8_t *>(data.data()), data.size());
	}
}

std::array<uint8_t, kSha256DigestSize> Sha256::Finalize() {
	if (finalized_) {
		ResetState();
	}
	const uint64_t total_bits = total_bytes_ << 3U;

	block_[block_len_++] = 0x80U;
	if (block_len_ > 56U) {
		if (block_len_ < kSha256BlockSize) {
			std::memset(block_ + block_len_, 0, kSha256BlockSize - block_len_);
		}
		Compress(block_);
		block_len_ = 0;
	}
	if (block_len_ < 56U) {
		std::memset(block_ + block_len_, 0, 56U - block_len_);
	}
	for (size_t i = 0; i < 8U; ++i) {
		block_[56U + i] = static_cast<uint8_t>((total_bits >> (56U - i * 8U)) & 0xFFU);
	}
	Compress(block_);

	std::array<uint8_t, kSha256DigestSize> digest{};
	for (size_t i = 0; i < 8U; ++i) {
		digest[i * 4U] = static_cast<uint8_t>((state_[i] >> 24U) & 0xFFU);
		digest[i * 4U + 1U] = static_cast<uint8_t>((state_[i] >> 16U) & 0xFFU);
		digest[i * 4U + 2U] = static_cast<uint8_t>((state_[i] >> 8U) & 0xFFU);
		digest[i * 4U + 3U] = static_cast<uint8_t>(state_[i] & 0xFFU);
	}

	SecureZero(block_, sizeof(block_));
	SecureZero(state_, sizeof(state_));
	block_len_ = 0;
	total_bytes_ = 0;
	finalized_ = true;
	return digest;
}

HmacSha256::HmacSha256(std::string_view key) : inner_(), opad_{}, finalized_(false) {
	std::array<uint8_t, kSha256BlockSize> key_block{};
	if (key.size() > kSha256BlockSize) {
		auto hashed_key = Sha256Bytes(key);
		std::memcpy(key_block.data(), hashed_key.data(), kSha256DigestSize);
		SecureZero(hashed_key.data(), hashed_key.size());
	} else if (!key.empty()) {
		std::memcpy(key_block.data(), key.data(), key.size());
	}

	std::array<uint8_t, kSha256BlockSize> ipad{};
	for (size_t i = 0; i < kSha256BlockSize; ++i) {
		ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36U);
		opad_[i] = static_cast<uint8_t>(key_block[i] ^ 0x5CU);
	}

	inner_.Update(ipad.data(), ipad.size());
	SecureZero(key_block.data(), key_block.size());
	SecureZero(ipad.data(), ipad.size());
}

HmacSha256::~HmacSha256() {
	SecureZero(opad_.data(), opad_.size());
	finalized_ = true;
}

void HmacSha256::Update(const uint8_t *data, size_t length) {
	if (finalized_) {
		return;
	}
	inner_.Update(data, length);
}

void HmacSha256::Update(std::string_view data) {
	if (finalized_) {
		return;
	}
	inner_.Update(data);
}

std::array<uint8_t, kSha256DigestSize> HmacSha256::Finalize() {
	if (finalized_) {
		return {};
	}
	finalized_ = true;
	auto inner_digest = inner_.Finalize();
	Sha256 outer;
	outer.Update(opad_.data(), opad_.size());
	outer.Update(inner_digest.data(), inner_digest.size());
	auto mac = outer.Finalize();
	SecureZero(inner_digest.data(), inner_digest.size());
	SecureZero(opad_.data(), opad_.size());
	return mac;
}

std::array<uint8_t, kSha256DigestSize> Sha256Bytes(std::string_view data) {
	Sha256 hasher;
	hasher.Update(data);
	return hasher.Finalize();
}

std::string BytesToHexLower(const uint8_t *data, size_t length) {
	static constexpr char kHexDigits[] = "0123456789abcdef";
	if (length == 0 || data == nullptr) {
		return "";
	}
	std::string out;
	out.resize(length * 2U);
	for (size_t i = 0; i < length; ++i) {
		out[i * 2U] = kHexDigits[(data[i] >> 4U) & 0x0FU];
		out[i * 2U + 1U] = kHexDigits[data[i] & 0x0FU];
	}
	return out;
}

std::string Sha256HexLower(std::string_view data) {
	const auto digest = Sha256Bytes(data);
	return BytesToHexLower(digest.data(), digest.size());
}

std::array<uint8_t, kSha256DigestSize> HmacSha256Bytes(std::string_view key, std::string_view message) {
	HmacSha256 mac(key);
	mac.Update(message);
	return mac.Finalize();
}

std::string HmacSha256HexLower(std::string_view key, std::string_view message) {
	const auto digest = HmacSha256Bytes(key, message);
	return BytesToHexLower(digest.data(), digest.size());
}

std::string Base64Encode(const uint8_t *data, size_t length) {
	static constexpr char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	if (length == 0 || data == nullptr) {
		return "";
	}
	std::string out;
	out.reserve(((length + 2U) / 3U) * 4U);

	size_t i = 0;
	while (length - i >= 3U) {
		const uint32_t triple = (static_cast<uint32_t>(data[i]) << 16U) |
		                        (static_cast<uint32_t>(data[i + 1U]) << 8U) | static_cast<uint32_t>(data[i + 2U]);
		out.push_back(kTable[(triple >> 18U) & 0x3FU]);
		out.push_back(kTable[(triple >> 12U) & 0x3FU]);
		out.push_back(kTable[(triple >> 6U) & 0x3FU]);
		out.push_back(kTable[triple & 0x3FU]);
		i += 3U;
	}

	const size_t rem = length - i;
	if (rem == 1U) {
		const uint32_t b0 = static_cast<uint32_t>(data[i]);
		out.push_back(kTable[(b0 >> 2U) & 0x3FU]);
		out.push_back(kTable[(b0 & 0x03U) << 4U]);
		out.push_back('=');
		out.push_back('=');
	} else if (rem == 2U) {
		const uint32_t b0 = static_cast<uint32_t>(data[i]);
		const uint32_t b1 = static_cast<uint32_t>(data[i + 1U]);
		out.push_back(kTable[(b0 >> 2U) & 0x3FU]);
		out.push_back(kTable[((b0 & 0x03U) << 4U) | ((b1 >> 4U) & 0x0FU)]);
		out.push_back(kTable[(b1 & 0x0FU) << 2U]);
		out.push_back('=');
	}
	return out;
}

bool ConstantTimeEquals(const uint8_t *a, const uint8_t *b, size_t length) {
	if (length == 0) {
		return true;
	}
	if (a == nullptr || b == nullptr) {
		return false;
	}
	const volatile uint8_t *va = a;
	const volatile uint8_t *vb = b;
	volatile uint8_t diff = 0U;
	for (size_t i = 0; i < length; ++i) {
		diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(va[i] ^ vb[i]));
	}
	return diff == 0U;
}

bool ConstantTimeEquals(std::string_view a, std::string_view b) {
	if (a.size() != b.size()) {
		return false;
	}
	return ConstantTimeEquals(reinterpret_cast<const uint8_t *>(a.data()),
	                          reinterpret_cast<const uint8_t *>(b.data()), a.size());
}

// ---------------------------------------------------------------------------
// API Credentials & Request Signing
// ---------------------------------------------------------------------------

bool ValidateApiKey(std::string_view api_key, KeyMetadata &out_meta, std::string &out_error) {
	if (api_key.empty()) {
		out_error = "api_key is required";
		return false;
	}
	if (api_key.size() > kMaxApiKeyBytes) {
		out_error = "api_key exceeds maximum length";
		return false;
	}
	if (HasControlOrC1(api_key) || HasLeadingOrTrailingAsciiSpace(api_key)) {
		out_error = "api_key must not contain control characters or whitespace";
		return false;
	}
	for (char ch : api_key) {
		const uint8_t c = static_cast<uint8_t>(ch);
		if (c <= 0x20U || c >= 0x7FU || c == ':') {
			out_error = "api_key must contain printable ASCII without whitespace or ':'";
			return false;
		}
	}

	if (HasPrefixAsciiFold(api_key, "wgt_")) {
		out_error = "widget tokens (wgt_*) cannot be used for Merchant API HMAC authentication";
		return false;
	}
	if (HasPrefixAsciiFold(api_key, "sk_")) {
		out_error = "API secret (sk_*) was provided where an API key (pk_* or rk_*) is required";
		return false;
	}
	if (HasPrefixAsciiFold(api_key, "whsec_")) {
		out_error = "webhook signing secret (whsec_*) cannot be used as an API key";
		return false;
	}

	std::string_view suffix;
	if (api_key.substr(0, 8U) == "pk_live_") {
		out_meta = {KeyRole::Payment, KeyEnv::Live};
		suffix = api_key.substr(8U);
	} else if (api_key.substr(0, 8U) == "pk_test_") {
		out_meta = {KeyRole::Payment, KeyEnv::Test};
		suffix = api_key.substr(8U);
	} else if (api_key.substr(0, 8U) == "rk_live_") {
		out_meta = {KeyRole::Payout, KeyEnv::Live};
		suffix = api_key.substr(8U);
	} else if (api_key.substr(0, 8U) == "rk_test_") {
		out_meta = {KeyRole::Payout, KeyEnv::Test};
		suffix = api_key.substr(8U);
	} else {
		out_error = "api_key must use a canonical Paymos prefix: pk_live_, pk_test_, rk_live_, or rk_test_";
		return false;
	}

	if (suffix.empty()) {
		out_error = "api_key must include key material after its prefix";
		return false;
	}
	for (char ch : suffix) {
		const bool ok = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
		                ch == '_' || ch == '-' || ch == '.';
		if (!ok) {
			out_error = "api_key suffix contains invalid characters";
			return false;
		}
	}
	return true;
}

bool ValidateApiSecret(std::string_view api_secret, KeyEnv &out_env, std::string &out_error) {
	out_env = KeyEnv::Unknown;
	if (api_secret.empty()) {
		out_error = "api_secret is required";
		return false;
	}
	if (api_secret.size() > kMaxApiSecretBytes) {
		out_error = "api_secret exceeds maximum length";
		return false;
	}
	if (HasControlOrC1(api_secret) || HasLeadingOrTrailingAsciiSpace(api_secret)) {
		out_error = "api_secret must not contain control characters or whitespace";
		return false;
	}
	if (HasPrefixAsciiFold(api_secret, "wgt_")) {
		out_error = "widget tokens (wgt_*) cannot be used as an API secret";
		return false;
	}
	if (HasPrefixAsciiFold(api_secret, "pk_live_") || HasPrefixAsciiFold(api_secret, "pk_test_") ||
	    HasPrefixAsciiFold(api_secret, "rk_live_") || HasPrefixAsciiFold(api_secret, "rk_test_")) {
		out_error = "API key was provided where an API secret is required";
		return false;
	}
	if (HasPrefixAsciiFold(api_secret, "whsec_")) {
		out_error = "webhook signing secret (whsec_*) cannot be used as an API secret";
		return false;
	}
	if (HasPrefixAsciiFold(api_secret, "sk_live_")) {
		if (api_secret.substr(0, 8U) != "sk_live_") {
			out_error = "api_secret prefix must be lowercase sk_live_";
			return false;
		}
		if (api_secret.size() == 8U) {
			out_error = "api_secret must include secret material after sk_live_";
			return false;
		}
		out_env = KeyEnv::Live;
		return true;
	}
	if (HasPrefixAsciiFold(api_secret, "sk_test_")) {
		if (api_secret.substr(0, 8U) != "sk_test_") {
			out_error = "api_secret prefix must be lowercase sk_test_";
			return false;
		}
		if (api_secret.size() == 8U) {
			out_error = "api_secret must include secret material after sk_test_";
			return false;
		}
		out_env = KeyEnv::Test;
		return true;
	}
	if (HasPrefixAsciiFold(api_secret, "sk_")) {
		out_error = "api_secret prefix must be sk_live_ or sk_test_";
		return false;
	}
	return true;
}

bool ValidateCredentials(std::string_view api_key, std::string_view api_secret, KeyMetadata &out_meta,
                         std::string &out_error) {
	if (!ValidateApiKey(api_key, out_meta, out_error)) {
		return false;
	}
	KeyEnv secret_env = KeyEnv::Unknown;
	if (!ValidateApiSecret(api_secret, secret_env, out_error)) {
		return false;
	}
	if (secret_env != KeyEnv::Unknown && secret_env != out_meta.env) {
		out_error = "API key environment does not match API secret environment";
		return false;
	}
	return true;
}

std::string Rfc3986Encode(std::string_view input) {
	static constexpr char kUpperHex[] = "0123456789ABCDEF";
	std::string out;
	out.reserve(input.size());
	for (char ch : input) {
		const uint8_t b = static_cast<uint8_t>(ch);
		const bool unreserved = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
		                        b == '-' || b == '_' || b == '.' || b == '~';
		if (unreserved) {
			out.push_back(ch);
		} else {
			out.push_back('%');
			out.push_back(kUpperHex[(b >> 4U) & 0x0FU]);
			out.push_back(kUpperHex[b & 0x0FU]);
		}
	}
	return out;
}

bool CanonicalizeQuery(const std::vector<QueryParam> &params, std::string &out_query, std::string &out_error) {
	out_query.clear();
	if (params.empty()) {
		return true;
	}
	struct Pair {
		std::string key;
		std::string value;
	};
	std::vector<Pair> items;
	items.reserve(params.size());
	for (const auto &p : params) {
		if (p.key.empty()) {
			out_error = "query parameter key must not be empty";
			return false;
		}
		if (HasControlOrC1(p.key)) {
			out_error = "query parameter key must not contain control characters";
			return false;
		}
		if (HasControlOrC1(p.value)) {
			out_error = "query parameter value must not contain control characters";
			return false;
		}
		items.push_back({p.key, p.value});
	}
	std::sort(items.begin(), items.end(), [](const Pair &a, const Pair &b) {
		if (a.key != b.key) {
			return a.key < b.key;
		}
		return a.value < b.value;
	});

	for (size_t i = 0; i < items.size(); ++i) {
		out_query.push_back(i == 0 ? '?' : '&');
		out_query.append(Rfc3986Encode(items[i].key));
		out_query.push_back('=');
		out_query.append(Rfc3986Encode(items[i].value));
	}
	if (out_query.size() > kMaxQueryLength) {
		out_query.clear();
		out_error = "canonical query exceeds maximum length";
		return false;
	}
	return true;
}

bool ValidateRequestPath(std::string_view path, std::string &out_error) {
	if (path.empty() || path[0] != '/') {
		out_error = "request path must start with '/'";
		return false;
	}
	if (path.size() > kMaxPathLength) {
		out_error = "request path exceeds maximum length";
		return false;
	}
	if (HasControlOrC1(path)) {
		out_error = "request path must not contain control characters";
		return false;
	}
	for (char ch : path) {
		const uint8_t b = static_cast<uint8_t>(ch);
		if (b <= 0x20U || b >= 0x7FU || ch == '?' || ch == '#' || ch == '\\') {
			out_error = "request path contains disallowed characters";
			return false;
		}
	}
	if (path.find("//") != std::string_view::npos) {
		out_error = "request path must not contain empty segments";
		return false;
	}
	if (HasDotSegmentOrBackslash(path)) {
		out_error = "request path must not contain dot traversal segments";
		return false;
	}
	if (HasPercentEncodedSlashOrBackslash(path)) {
		out_error = "request path must not contain percent-encoded path separators";
		return false;
	}
	if (HasPercentEncodedControlByte(path)) {
		out_error = "request path must not contain percent-encoded control bytes";
		return false;
	}

	std::string cur(path);
	std::string next;
	for (size_t pass = 0; pass < kMaxDecodePasses; ++pass) {
		if (pass == 0U) {
			if (!PercentDecodeOnceStrict(cur, next, out_error)) {
				return false;
			}
		} else {
			PercentDecodeOnceLenient(cur, next);
		}
		if (HasControlOrC1(next)) {
			out_error = "decoded request path contains control characters";
			return false;
		}
		if (HasDotSegmentOrBackslash(next)) {
			out_error = "decoded request path contains traversal segment or backslash";
			return false;
		}
		if (HasPercentEncodedSlashOrBackslash(next)) {
			out_error = "multi-encoded path separators are not allowed";
			return false;
		}
		if (HasPercentEncodedControlByte(next)) {
			out_error = "multi-encoded control characters are not allowed";
			return false;
		}
		if (next == cur) {
			return true;
		}
		cur.swap(next);
	}
	PercentDecodeOnceLenient(cur, next);
	if (next != cur) {
		out_error = "excessive nested percent-encoding in request path";
		return false;
	}
	return true;
}

bool SignRequest(std::string_view method, std::string_view path, std::string_view query, std::string_view body,
                 int64_t timestamp, std::string_view api_key, std::string_view api_secret, SignedHeaders &out_headers,
                 std::string &out_error) {
	out_headers = {};

	KeyMetadata meta{};
	if (!ValidateCredentials(api_key, api_secret, meta, out_error)) {
		return false;
	}
	if (timestamp <= 0) {
		out_error = "timestamp must be a positive Unix epoch in seconds";
		return false;
	}
	if (method.empty() || method.size() > kMaxMethodLength) {
		out_error = "HTTP method must be a non-empty ASCII token (1-32 letters)";
		return false;
	}
	std::string upper_method;
	upper_method.resize(method.size());
	for (size_t i = 0; i < method.size(); ++i) {
		const unsigned char c = static_cast<unsigned char>(method[i]);
		if (c >= 'a' && c <= 'z') {
			upper_method[i] = static_cast<char>(c - ('a' - 'A'));
		} else if (c >= 'A' && c <= 'Z') {
			upper_method[i] = static_cast<char>(c);
		} else {
			out_error = "HTTP method must contain ASCII letters only";
			return false;
		}
	}

	if (!ValidateRequestPath(path, out_error)) {
		return false;
	}

	if (!query.empty()) {
		if (query[0] != '?' || query.size() == 1U) {
			out_error = "non-empty query must start with '?' and include at least one parameter";
			return false;
		}
		if (query.size() > kMaxQueryLength) {
			out_error = "query string exceeds maximum length";
			return false;
		}
		for (char ch : query) {
			const uint8_t b = static_cast<uint8_t>(ch);
			if (b <= 0x20U || b >= 0x7FU || ch == '#') {
				out_error = "query string contains disallowed characters";
				return false;
			}
		}
		if (!CheckEncodedComponentNoControl(query, out_error)) {
			return false;
		}
	}

	const std::string ts_str = std::to_string(timestamp);
	const std::string body_hash = body.empty() ? std::string() : Sha256HexLower(body);

	HmacSha256 mac(api_secret);
	mac.Update(ts_str);
	mac.Update("\n");
	mac.Update(upper_method);
	mac.Update("\n");
	mac.Update(path);
	mac.Update("\n");
	mac.Update(query);
	mac.Update("\n");
	mac.Update(body_hash);
	auto digest = mac.Finalize();

	const std::string sig_b64 = Base64Encode(digest.data(), digest.size());
	SecureZero(digest.data(), digest.size());

	out_headers.request_timestamp = ts_str;
	out_headers.signature = sig_b64;
	out_headers.body_sha256 = body_hash;
	out_headers.authorization.reserve(12U + api_key.size() + 1U + sig_b64.size());
	out_headers.authorization.append("HMAC-SHA256 ");
	out_headers.authorization.append(api_key.data(), api_key.size());
	out_headers.authorization.push_back(':');
	out_headers.authorization.append(sig_b64);
	return true;
}

// ---------------------------------------------------------------------------
// Webhook Verification & Signing
// ---------------------------------------------------------------------------

WebhookVerifyResult VerifyWebhookDetailed(std::string_view raw_body, std::string_view signature_header,
                                          std::string_view secret, const WebhookVerifyOptions &options) {
	WebhookVerifyResult fail{};
	fail.valid = false;
	fail.timestamp = 0;
	fail.error = std::string(kUniformWebhookError);

	if (raw_body.size() > kMaxWebhookPayloadBytes) {
		return fail;
	}
	if (signature_header.empty() || signature_header.size() > kMaxWebhookHeaderBytes) {
		return fail;
	}
	if (options.now_timestamp <= 0 || options.max_age_seconds < 0 || options.max_future_skew_seconds < 0) {
		return fail;
	}
	if (!ValidateWebhookSecret(secret)) {
		return fail;
	}
	if (!options.previous_secret.empty() && !ValidateWebhookSecret(options.previous_secret)) {
		return fail;
	}

	// Reject any control char, space, or non-ASCII byte anywhere in the header.
	for (char ch : signature_header) {
		const uint8_t b = static_cast<uint8_t>(ch);
		if (b <= 0x20U || b >= 0x7FU) {
			return fail;
		}
	}

	bool has_t = false;
	int64_t t_val = 0;
	std::string_view t_str;
	std::vector<std::array<uint8_t, kSha256DigestSize>> v1_candidates;
	v1_candidates.reserve(2U);

	size_t pos = 0;
	size_t segments = 0;
	while (true) {
		const size_t comma = signature_header.find(',', pos);
		const std::string_view part = (comma == std::string_view::npos)
		                                  ? signature_header.substr(pos)
		                                  : signature_header.substr(pos, comma - pos);
		if (part.empty()) {
			return fail;
		}
		if (++segments > kMaxWebhookSegments) {
			return fail;
		}

		const size_t eq = part.find('=');
		if (eq == std::string_view::npos || eq == 0U || eq + 1U >= part.size()) {
			return fail;
		}
		const std::string_view key = part.substr(0, eq);
		const std::string_view val = part.substr(eq + 1U);

		if (key == "t") {
			if (has_t) {
				return fail;
			}
			if (!ParsePositiveInt64Strict(val, t_val)) {
				return fail;
			}
			has_t = true;
			t_str = val;
		} else if (key == "v1") {
			if (v1_candidates.size() >= kMaxWebhookSignatures) {
				return fail;
			}
			std::array<uint8_t, kSha256DigestSize> decoded{};
			if (!DecodeLowerHex32(val, decoded)) {
				return fail;
			}
			v1_candidates.push_back(decoded);
		} else {
			return fail;
		}

		if (comma == std::string_view::npos) {
			break;
		}
		pos = comma + 1U;
	}

	if (!has_t || v1_candidates.empty()) {
		return fail;
	}

	// Overflow-safe replay window check across positive int64_t:
	// [now - max_age_seconds, now + max_future_skew_seconds].
	bool skew_ok = false;
	if (options.now_timestamp >= t_val) {
		const uint64_t age = static_cast<uint64_t>(options.now_timestamp) - static_cast<uint64_t>(t_val);
		skew_ok = (age <= static_cast<uint64_t>(options.max_age_seconds));
	} else {
		const uint64_t future_skew = static_cast<uint64_t>(t_val) - static_cast<uint64_t>(options.now_timestamp);
		skew_ok = (future_skew <= static_cast<uint64_t>(options.max_future_skew_seconds));
	}

	// Constant-time evaluation across all secrets and all v1 candidates without short-circuiting.
	uint8_t matched = 0;
	auto check_secret = [&](std::string_view s) {
		HmacSha256 mac(s);
		mac.Update(t_str);
		mac.Update(".");
		mac.Update(raw_body);
		auto expected = mac.Finalize();
		for (const auto &candidate : v1_candidates) {
			matched = static_cast<uint8_t>(
			    matched | (ConstantTimeEquals(expected.data(), candidate.data(), expected.size()) ? 1U : 0U));
		}
		SecureZero(expected.data(), expected.size());
	};

	check_secret(secret);
	if (!options.previous_secret.empty()) {
		check_secret(options.previous_secret);
	}

	if (!skew_ok || matched == 0U) {
		return fail;
	}

	WebhookVerifyResult ok{};
	ok.valid = true;
	ok.timestamp = t_val;
	return ok;
}

bool VerifyWebhook(std::string_view raw_body, std::string_view signature_header, std::string_view secret,
                   const WebhookVerifyOptions &options) {
	return VerifyWebhookDetailed(raw_body, signature_header, secret, options).valid;
}

bool VerifyWebhook(std::string_view raw_body, std::string_view signature_header, std::string_view secret,
                   int64_t now_timestamp, std::string_view previous_secret) {
	WebhookVerifyOptions opts{};
	opts.now_timestamp = now_timestamp;
	opts.previous_secret = previous_secret;
	return VerifyWebhookDetailed(raw_body, signature_header, secret, opts).valid;
}

bool SignWebhookHeader(std::string_view secret, int64_t timestamp, std::string_view raw_body, std::string &out_header,
                       std::string &out_error) {
	out_header.clear();
	if (!ValidateWebhookSecret(secret)) {
		out_error = "invalid webhook signing secret";
		return false;
	}
	if (timestamp <= 0) {
		out_error = "webhook timestamp must be a positive Unix epoch in seconds";
		return false;
	}
	if (raw_body.size() > kMaxWebhookPayloadBytes) {
		out_error = "webhook payload exceeds maximum 2 MiB size limit";
		return false;
	}
	const std::string ts_str = std::to_string(timestamp);
	HmacSha256 mac(secret);
	mac.Update(ts_str);
	mac.Update(".");
	mac.Update(raw_body);
	auto digest = mac.Finalize();
	const std::string hex = BytesToHexLower(digest.data(), digest.size());
	SecureZero(digest.data(), digest.size());

	out_header.reserve(2U + ts_str.size() + 4U + hex.size());
	out_header.append("t=");
	out_header.append(ts_str);
	out_header.append(",v1=");
	out_header.append(hex);
	return true;
}

// ---------------------------------------------------------------------------
// Canonical Domain Catalog
// ---------------------------------------------------------------------------

std::optional<InvoiceStatus> ParseInvoiceStatus(std::string_view status) {
	if (status == "awaiting_client") {
		return InvoiceStatus::AwaitingClient;
	}
	if (status == "awaiting_payment") {
		return InvoiceStatus::AwaitingPayment;
	}
	if (status == "confirming") {
		return InvoiceStatus::Confirming;
	}
	if (status == "underpaid_waiting") {
		return InvoiceStatus::UnderpaidWaiting;
	}
	if (status == "paid") {
		return InvoiceStatus::Paid;
	}
	if (status == "paid_over") {
		return InvoiceStatus::PaidOver;
	}
	if (status == "underpaid") {
		return InvoiceStatus::Underpaid;
	}
	if (status == "expired") {
		return InvoiceStatus::Expired;
	}
	if (status == "cancelled") {
		return InvoiceStatus::Cancelled;
	}
	return std::nullopt;
}

std::string_view ToString(InvoiceStatus status) {
	switch (status) {
	case InvoiceStatus::AwaitingClient:
		return "awaiting_client";
	case InvoiceStatus::AwaitingPayment:
		return "awaiting_payment";
	case InvoiceStatus::Confirming:
		return "confirming";
	case InvoiceStatus::UnderpaidWaiting:
		return "underpaid_waiting";
	case InvoiceStatus::Paid:
		return "paid";
	case InvoiceStatus::PaidOver:
		return "paid_over";
	case InvoiceStatus::Underpaid:
		return "underpaid";
	case InvoiceStatus::Expired:
		return "expired";
	case InvoiceStatus::Cancelled:
		return "cancelled";
	}
	return "";
}

bool IsValidInvoiceStatus(std::string_view status) {
	return ParseInvoiceStatus(status).has_value();
}

bool IsFinalInvoiceStatus(InvoiceStatus status) {
	switch (status) {
	case InvoiceStatus::Paid:
	case InvoiceStatus::PaidOver:
	case InvoiceStatus::Underpaid:
	case InvoiceStatus::Expired:
	case InvoiceStatus::Cancelled:
		return true;
	case InvoiceStatus::AwaitingClient:
	case InvoiceStatus::AwaitingPayment:
	case InvoiceStatus::Confirming:
	case InvoiceStatus::UnderpaidWaiting:
		return false;
	}
	return false;
}

bool IsPaidInvoiceStatus(InvoiceStatus status) {
	return status == InvoiceStatus::Paid || status == InvoiceStatus::PaidOver;
}

bool IsStablecoin(std::string_view asset) {
	char buf[8];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(asset, buf, sizeof(buf), len)) {
		return false;
	}
	const std::string_view norm(buf, len);
	return norm == "USDT" || norm == "USDC" || norm == "USD1" || norm == "DAI";
}

bool IsGoldBackedAsset(std::string_view asset) {
	char buf[8];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(asset, buf, sizeof(buf), len)) {
		return false;
	}
	const std::string_view norm(buf, len);
	return norm == "XAUT";
}

bool IsSupportedAsset(std::string_view asset) {
	return IsStablecoin(asset) || IsGoldBackedAsset(asset);
}

std::optional<AssetCategory> AssetCategoryOf(std::string_view asset) {
	if (IsStablecoin(asset)) {
		return AssetCategory::Stablecoin;
	}
	if (IsGoldBackedAsset(asset)) {
		return AssetCategory::GoldBacked;
	}
	return std::nullopt;
}

std::optional<int32_t> AssetDecimals(std::string_view asset) {
	if (IsStablecoin(asset)) {
		return 2;
	}
	if (IsGoldBackedAsset(asset)) {
		return 6;
	}
	return std::nullopt;
}

bool IsWithdrawalNetwork(std::string_view network) {
	char buf[16];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(network, buf, sizeof(buf), len)) {
		return false;
	}
	const std::string_view norm(buf, len);
	return norm == "TRC20" || norm == "ERC20" || norm == "BEP20" || norm == "POLYGON" || norm == "ARBITRUM" ||
	       norm == "OPTIMISM" || norm == "BASE" || norm == "TON" || norm == "AVAX" || norm == "SOL" ||
	       norm == "PLASMA";
}

bool IsDepositOnlyNetwork(std::string_view network) {
	char buf[16];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(network, buf, sizeof(buf), len)) {
		return false;
	}
	const std::string_view norm(buf, len);
	return norm == "NEAR" || norm == "SUI";
}

bool IsDepositNetwork(std::string_view network) {
	return IsWithdrawalNetwork(network) || IsDepositOnlyNetwork(network);
}

std::optional<int32_t> FiatMinorUnits(std::string_view currency) {
	char buf[4];
	size_t len = 0;
	if (!NormalizeAsciiAlnumUpper(currency, buf, 3U, len) || len != 3U) {
		return std::nullopt;
	}
	for (size_t i = 0; i < 3U; ++i) {
		if (buf[i] < 'A' || buf[i] > 'Z') {
			return std::nullopt;
		}
	}
	const std::string_view norm(buf, 3U);

	// 4 zero-decimal currencies
	if (norm == "JPY" || norm == "KRW" || norm == "VND" || norm == "CLP") {
		return 0;
	}
	// 2 three-decimal currencies
	if (norm == "BHD" || norm == "KWD") {
		return 3;
	}
	// 39 two-decimal currencies (45 supported ISO 4217 currencies total)
	static constexpr std::array<std::string_view, 39> kTwoDecimalFiat = {{
	    "AED", "ARS", "AUD", "BDT", "BMD", "BRL", "CAD", "CHF", "CNY", "CZK", "DKK", "EUR", "GBP",
	    "GEL", "HKD", "HUF", "IDR", "ILS", "INR", "LKR", "MMK", "MXN", "MYR", "NGN", "NOK", "NZD",
	    "PHP", "PKR", "PLN", "RUB", "SAR", "SEK", "SGD", "THB", "TRY", "TWD", "UAH", "USD", "ZAR",
	}};
	if (std::binary_search(kTwoDecimalFiat.begin(), kTwoDecimalFiat.end(), norm)) {
		return 2;
	}
	return std::nullopt;
}

bool IsSupportedFiatCurrency(std::string_view currency) {
	return FiatMinorUnits(currency).has_value();
}

std::optional<int32_t> CurrencyDecimals(std::string_view currency) {
	if (const auto fiat = FiatMinorUnits(currency); fiat.has_value()) {
		return fiat;
	}
	return AssetDecimals(currency);
}

bool ValidateAmount(std::string_view amount, std::string_view currency, std::string &out_error) {
	const auto decimals = CurrencyDecimals(currency);
	if (!decimals.has_value()) {
		out_error = "unsupported currency";
		return false;
	}
	if (amount.empty()) {
		out_error = "amount is required";
		return false;
	}
	for (char ch : amount) {
		const uint8_t b = static_cast<uint8_t>(ch);
		if (b <= 0x20U || b >= 0x7FU) {
			out_error = "amount must be a positive decimal string without whitespace or control characters";
			return false;
		}
	}

	std::string_view int_part = amount;
	std::string_view frac_part;
	const size_t dot = amount.find('.');
	if (dot != std::string_view::npos) {
		if (amount.find('.', dot + 1U) != std::string_view::npos) {
			out_error = "amount must contain at most one decimal point";
			return false;
		}
		int_part = amount.substr(0, dot);
		frac_part = amount.substr(dot + 1U);
		if (int_part.empty() || frac_part.empty()) {
			out_error = "amount must have digits on both sides of the decimal point";
			return false;
		}
		if (*decimals == 0) {
			out_error = "currency does not allow fractional digits";
			return false;
		}
		if (frac_part.size() > static_cast<size_t>(*decimals)) {
			out_error = "amount exceeds allowed decimal places for currency";
			return false;
		}
	}

	if (int_part.empty() || int_part.size() > 12U) {
		out_error = "amount integer part must be between 1 and 12 digits";
		return false;
	}
	if (int_part.size() > 1U && int_part[0] == '0') {
		out_error = "amount must not contain leading zeros";
		return false;
	}

	bool has_non_zero = false;
	for (char c : int_part) {
		if (c < '0' || c > '9') {
			out_error = "amount must contain ASCII digits only";
			return false;
		}
		if (c != '0') {
			has_non_zero = true;
		}
	}
	for (char c : frac_part) {
		if (c < '0' || c > '9') {
			out_error = "amount fractional part must contain ASCII digits only";
			return false;
		}
		if (c != '0') {
			has_non_zero = true;
		}
	}
	if (!has_non_zero) {
		out_error = "amount must be strictly greater than zero";
		return false;
	}
	return true;
}

// ---------------------------------------------------------------------------
// Hosted Checkout URL Builder & Strict Validator
// ---------------------------------------------------------------------------

bool IsValidResourceId(std::string_view id) {
	if (id.empty() || id.size() > kMaxResourceIdLength) {
		return false;
	}
	for (char ch : id) {
		const bool valid =
		    (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
		if (!valid) {
			return false;
		}
	}
	return true;
}

bool BuildCheckoutUrl(std::string_view invoice_id, std::string &out_url, std::string &out_error) {
	out_url.clear();
	if (!IsValidResourceId(invoice_id)) {
		out_error = "invoice_id must match ^[A-Za-z0-9_-]{1,128}$";
		return false;
	}
	static constexpr std::string_view kPrefix = "https://checkout.paymos.io/invoice/";
	out_url.reserve(kPrefix.size() + invoice_id.size());
	out_url.append(kPrefix.data(), kPrefix.size());
	out_url.append(invoice_id.data(), invoice_id.size());
	return true;
}

bool ValidateCheckoutUrl(std::string_view url, std::string &out_error) {
	if (url.empty()) {
		out_error = "checkout URL is required";
		return false;
	}
	if (url.size() > kMaxCheckoutUrlLength) {
		out_error = "checkout URL exceeds maximum length";
		return false;
	}
	for (char ch : url) {
		const uint8_t b = static_cast<uint8_t>(ch);
		if (b <= 0x20U || b >= 0x7FU || ch == '\\' || ch == '<' || ch == '>' || ch == '"' || ch == '\'' ||
		    ch == '`') {
			out_error = "checkout URL contains disallowed characters";
			return false;
		}
	}
	static constexpr std::string_view kHttpsScheme = "https://";
	if (url.size() <= kHttpsScheme.size() || url.substr(0, kHttpsScheme.size()) != kHttpsScheme) {
		out_error = "checkout URL must use https://";
		return false;
	}

	const std::string_view rest = url.substr(kHttpsScheme.size());
	const size_t slash = rest.find('/');
	if (slash == std::string_view::npos || slash == 0U) {
		out_error = "checkout URL must include a valid host and path";
		return false;
	}

	const std::string_view host = rest.substr(0, slash);
	const std::string_view path = rest.substr(slash);

	if (host.find('@') != std::string_view::npos || host.find(':') != std::string_view::npos ||
	    host.find('[') != std::string_view::npos || host.find(']') != std::string_view::npos) {
		out_error = "checkout URL must not contain credentials, custom ports, or IP literals";
		return false;
	}
	if (path.find('?') != std::string_view::npos || path.find('#') != std::string_view::npos) {
		out_error = "checkout URL must not contain query strings or fragments";
		return false;
	}

	if (EqualsAsciiFold(host, kCheckoutHost)) {
		static constexpr std::string_view kInvoicePrefix = "/invoice/";
		if (path.size() <= kInvoicePrefix.size() || path.substr(0, kInvoicePrefix.size()) != kInvoicePrefix) {
			out_error = "checkout.paymos.io URL must use /invoice/{id}";
			return false;
		}
		const std::string_view id = path.substr(kInvoicePrefix.size());
		if (!IsValidResourceId(id)) {
			out_error = "checkout URL invoice id must match ^[A-Za-z0-9_-]{1,128}$";
			return false;
		}
		return true;
	}

	if (EqualsAsciiFold(host, kShortCheckoutHost)) {
		static constexpr std::string_view kShortPrefix = "/i/";
		if (path.size() <= kShortPrefix.size() || path.substr(0, kShortPrefix.size()) != kShortPrefix) {
			out_error = "pay.paymos.io URL must use /i/{id}";
			return false;
		}
		const std::string_view id = path.substr(kShortPrefix.size());
		if (!IsValidResourceId(id)) {
			out_error = "checkout URL invoice id must match ^[A-Za-z0-9_-]{1,128}$";
			return false;
		}
		return true;
	}

	out_error = "checkout URL host must be checkout.paymos.io or pay.paymos.io";
	return false;
}

bool IsValidCheckoutUrl(std::string_view url) {
	std::string ignored;
	return ValidateCheckoutUrl(url, ignored);
}

std::optional<std::string_view> ExtractCheckoutInvoiceId(std::string_view url) {
	std::string ignored;
	if (!ValidateCheckoutUrl(url, ignored)) {
		return std::nullopt;
	}
	const size_t last_slash = url.rfind('/');
	if (last_slash == std::string_view::npos || last_slash + 1U >= url.size()) {
		return std::nullopt;
	}
	return url.substr(last_slash + 1U);
}

// ---------------------------------------------------------------------------
// Safe JSON Escaping & Invoice Payload Builder
// ---------------------------------------------------------------------------

std::string EscapeJsonString(std::string_view input) {
	static constexpr char kHex[] = "0123456789abcdef";
	std::string out;
	out.reserve(input.size() + 2U);
	out.push_back('"');

	const size_t n = input.size();
	size_t i = 0;
	while (i < n) {
		const uint8_t b = static_cast<uint8_t>(input[i]);
		if (b <= 0x7FU) {
			switch (b) {
			case '"':
				out.append("\\\"");
				break;
			case '\\':
				out.append("\\\\");
				break;
			case '\b':
				out.append("\\b");
				break;
			case '\f':
				out.append("\\f");
				break;
			case '\n':
				out.append("\\n");
				break;
			case '\r':
				out.append("\\r");
				break;
			case '\t':
				out.append("\\t");
				break;
			case 0x7FU:
				out.append("\\u007f");
				break;
			default:
				if (b < 0x20U) {
					out.append("\\u00");
					out.push_back(kHex[(b >> 4U) & 0x0FU]);
					out.push_back(kHex[b & 0x0FU]);
				} else {
					out.push_back(static_cast<char>(b));
				}
				break;
			}
			++i;
			continue;
		}

		uint32_t cp = 0;
		size_t seq_len = 0;
		if (!DecodeUtf8CodePoint(input, i, cp, seq_len)) {
			out.append("\\ufffd");
			++i;
			continue;
		}
		if (cp == 0x2028U) {
			out.append("\\u2028");
		} else if (cp == 0x2029U) {
			out.append("\\u2029");
		} else {
			out.append(input.data() + i, seq_len);
		}
		i += seq_len;
	}
	out.push_back('"');
	return out;
}

bool BuildCreateInvoiceJson(const CreateInvoiceRequest &request, std::string &out_json, std::string &out_error) {
	out_json.clear();

	if (request.project_id.size() <= 4U || request.project_id.compare(0, 4U, "prj_") != 0 ||
	    !IsValidResourceId(request.project_id)) {
		out_error = "project_id must use the prj_<id> format (1-128 ASCII letters, digits, '_', or '-')";
		return false;
	}

	if (!CurrencyDecimals(request.currency).has_value()) {
		out_error = "unsupported invoice currency";
		return false;
	}
	std::string canonical_currency;
	canonical_currency.reserve(request.currency.size());
	for (char c : request.currency) {
		canonical_currency.push_back(AsciiToUpper(c));
	}

	if (!ValidateAmount(request.amount, canonical_currency, out_error)) {
		return false;
	}

	if (!request.external_order_id.empty()) {
		if (request.external_order_id.size() > kMaxExternalOrderIdBytes || HasControlOrC1(request.external_order_id)) {
			out_error = "external_order_id must be valid UTF-8 (<= 128 bytes) without control characters";
			return false;
		}
	}

	if (!request.client_id.empty()) {
		if (request.client_id.size() > kMaxClientIdBytes || HasControlOrC1(request.client_id)) {
			out_error = "client_id must be valid UTF-8 (<= 200 bytes) without control characters";
			return false;
		}
	}

	std::string canonical_network;
	if (!request.network.empty()) {
		if (!IsDepositNetwork(request.network)) {
			out_error = "unsupported deposit network";
			return false;
		}
		canonical_network.reserve(request.network.size());
		for (char c : request.network) {
			canonical_network.push_back(AsciiToUpper(c));
		}
	}

	if (request.products.size() > kMaxProductsPerInvoice) {
		out_error = "products exceeds maximum of 50 items";
		return false;
	}
	for (const auto &item : request.products) {
		if (item.title.empty() || item.title.size() > kMaxProductTitleBytes || HasControlOrC1(item.title)) {
			out_error = "product title must be non-empty valid UTF-8 (<= 200 bytes) without control characters";
			return false;
		}
		if (!item.description.empty() &&
		    (item.description.size() > kMaxProductDescriptionBytes || HasControlOrC1(item.description))) {
			out_error = "product description must be valid UTF-8 (<= 500 bytes) without control characters";
			return false;
		}
		if (item.quantity <= 0) {
			out_error = "product quantity must be a positive integer";
			return false;
		}
		if (!ValidateAmount(item.unit_amount, canonical_currency, out_error)) {
			out_error = "product unit_amount is invalid: " + out_error;
			return false;
		}
	}

	out_json.reserve(160U + request.products.size() * 96U);
	out_json.push_back('{');
	out_json.append("\"project_id\":");
	out_json.append(EscapeJsonString(request.project_id));
	out_json.append(",\"amount\":");
	out_json.append(EscapeJsonString(request.amount));
	out_json.append(",\"currency\":");
	out_json.append(EscapeJsonString(canonical_currency));

	if (!request.external_order_id.empty()) {
		out_json.append(",\"external_order_id\":");
		out_json.append(EscapeJsonString(request.external_order_id));
	}
	if (!request.client_id.empty()) {
		out_json.append(",\"client_id\":");
		out_json.append(EscapeJsonString(request.client_id));
	}
	if (!canonical_network.empty()) {
		out_json.append(",\"network\":");
		out_json.append(EscapeJsonString(canonical_network));
	}
	if (!request.products.empty()) {
		out_json.append(",\"products\":[");
		for (size_t i = 0; i < request.products.size(); ++i) {
			if (i > 0U) {
				out_json.push_back(',');
			}
			const auto &item = request.products[i];
			out_json.append("{\"title\":");
			out_json.append(EscapeJsonString(item.title));
			if (!item.description.empty()) {
				out_json.append(",\"description\":");
				out_json.append(EscapeJsonString(item.description));
			}
			out_json.append(",\"quantity\":");
			out_json.append(std::to_string(item.quantity));
			out_json.append(",\"unit_amount\":");
			out_json.append(EscapeJsonString(item.unit_amount));
			out_json.push_back('}');
		}
		out_json.push_back(']');
	}
	out_json.push_back('}');
	return true;
}

// ---------------------------------------------------------------------------
// Secret Redaction
// ---------------------------------------------------------------------------

std::string RedactSecrets(std::string_view input) {
	if (input.empty()) {
		return "";
	}
	const std::string pass1 = RedactJsonSecretFields(input);
	return RedactTokensAndSignatures(pass1);
}

// ---------------------------------------------------------------------------
// RFC 9457 ProblemDetails Builder, Parser, Formatter
// ---------------------------------------------------------------------------

std::string_view ErrorKindForStatus(int32_t status) {
	switch (status) {
	case 400:
		return "validation";
	case 401:
		return "authentication";
	case 403:
		return "permission";
	case 404:
		return "not_found";
	case 409:
		return "conflict";
	case 410:
		return "gone";
	case 429:
		return "rate_limit";
	case 500:
		return "server";
	case 503:
		return "unavailable";
	default:
		if (status >= 500) {
			return "server";
		}
		return "api";
	}
}

std::string BuildProblemDetailsJson(const ProblemDetails &problem) {
	const std::string safe_code = ScrubTerminalText(RedactSecrets(problem.code));
	std::string safe_type = ScrubTerminalText(RedactSecrets(problem.type));
	if (safe_type.empty()) {
		if (IsSafeErrorCodeToken(safe_code)) {
			safe_type = std::string(kErrorCodesBaseUrl) + safe_code;
		} else {
			safe_type = "about:blank";
		}
	}
	const std::string safe_title = ScrubTerminalText(RedactSecrets(problem.title));
	const std::string safe_detail = ScrubTerminalText(RedactSecrets(problem.detail));
	const std::string safe_field = ScrubTerminalText(RedactSecrets(problem.field));
	const std::string safe_instance = ScrubTerminalText(RedactSecrets(problem.instance));

	std::string out;
	out.reserve(192U + problem.errors.size() * 64U);
	out.push_back('{');
	out.append("\"type\":");
	out.append(EscapeJsonString(safe_type));
	out.append(",\"title\":");
	out.append(EscapeJsonString(safe_title));
	out.append(",\"status\":");
	out.append(std::to_string(problem.status));
	out.append(",\"detail\":");
	out.append(EscapeJsonString(safe_detail));
	if (!safe_code.empty()) {
		out.append(",\"code\":");
		out.append(EscapeJsonString(safe_code));
	}
	if (!safe_field.empty()) {
		out.append(",\"field\":");
		out.append(EscapeJsonString(safe_field));
	}
	if (!safe_instance.empty()) {
		out.append(",\"instance\":");
		out.append(EscapeJsonString(safe_instance));
	}
	if (!problem.errors.empty()) {
		out.append(",\"errors\":[");
		for (size_t i = 0; i < problem.errors.size(); ++i) {
			if (i > 0U) {
				out.push_back(',');
			}
			const std::string fe_code = ScrubTerminalText(RedactSecrets(problem.errors[i].code));
			const std::string fe_field = ScrubTerminalText(RedactSecrets(problem.errors[i].field));
			const std::string fe_msg = ScrubTerminalText(RedactSecrets(problem.errors[i].message));
			out.append("{\"code\":");
			out.append(EscapeJsonString(fe_code));
			if (!fe_field.empty()) {
				out.append(",\"field\":");
				out.append(EscapeJsonString(fe_field));
			}
			out.append(",\"message\":");
			out.append(EscapeJsonString(fe_msg));
			out.push_back('}');
		}
		out.push_back(']');
	}
	out.push_back('}');
	return out;
}

bool ParseProblemDetailsJson(std::string_view json, int32_t fallback_status, ProblemDetails &out_problem) {
	out_problem = {};
	if (json.empty() || json.size() > kMaxProblemJsonBytes) {
		return false;
	}

	JsonReader reader(json);
	if (!reader.Consume('{')) {
		return false;
	}

	ProblemDetails parsed{};
	parsed.status = fallback_status;
	bool has_signal = false;

	reader.SkipWs();
	if (!reader.Consume('}')) {
		while (true) {
			std::string key;
			if (!reader.ParseString(key) || !reader.Consume(':')) {
				return false;
			}
			reader.SkipWs();

			auto parse_opt_string = [&](std::string &target, bool counts_as_signal) -> bool {
				if (reader.ParseNull()) {
					return true;
				}
				std::string raw;
				if (!reader.ParseString(raw)) {
					return false;
				}
				target = ScrubTerminalText(RedactSecrets(raw));
				if (counts_as_signal) {
					has_signal = true;
				}
				return true;
			};

			if (key == "type") {
				if (!parse_opt_string(parsed.type, true)) {
					return false;
				}
			} else if (key == "title") {
				if (!parse_opt_string(parsed.title, true)) {
					return false;
				}
			} else if (key == "detail") {
				if (!parse_opt_string(parsed.detail, true)) {
					return false;
				}
			} else if (key == "code") {
				if (!parse_opt_string(parsed.code, true)) {
					return false;
				}
			} else if (key == "field") {
				if (!parse_opt_string(parsed.field, false)) {
					return false;
				}
			} else if (key == "instance") {
				if (!parse_opt_string(parsed.instance, false)) {
					return false;
				}
			} else if (key == "status") {
				if (!reader.ParseNull()) {
					int32_t st = 0;
					if (!reader.ParseInt32(st)) {
						return false;
					}
					if (st >= 100 && st <= 599) {
						parsed.status = st;
					}
				}
			} else if (key == "errors") {
				if (!reader.ParseNull()) {
					if (!reader.Consume('[')) {
						return false;
					}
					reader.SkipWs();
					if (!reader.Consume(']')) {
						while (true) {
							if (!reader.Consume('{')) {
								return false;
							}
							ProblemFieldError fe{};
							reader.SkipWs();
							if (!reader.Consume('}')) {
								while (true) {
									std::string ek;
									if (!reader.ParseString(ek) || !reader.Consume(':')) {
										return false;
									}
									reader.SkipWs();
									if (ek == "code") {
										if (!parse_opt_string(fe.code, false)) {
											return false;
										}
									} else if (ek == "field") {
										if (!parse_opt_string(fe.field, false)) {
											return false;
										}
									} else if (ek == "message") {
										if (!parse_opt_string(fe.message, false)) {
											return false;
										}
									} else {
										if (!reader.SkipValue(2U)) {
											return false;
										}
									}
									if (reader.Consume('}')) {
										break;
									}
									if (!reader.Consume(',')) {
										return false;
									}
								}
							}
							if (parsed.errors.size() >= kMaxProblemErrors) {
								return false;
							}
							parsed.errors.push_back(std::move(fe));
							if (reader.Consume(']')) {
								break;
							}
							if (!reader.Consume(',')) {
								return false;
							}
						}
					}
				}
			} else {
				if (!reader.SkipValue(1U)) {
					return false;
				}
			}

			if (reader.Consume('}')) {
				break;
			}
			if (!reader.Consume(',')) {
				return false;
			}
		}
	}

	reader.SkipWs();
	if (!reader.AtEnd() || !has_signal) {
		return false;
	}

	out_problem = std::move(parsed);
	return true;
}

std::string FormatProblemDetails(const ProblemDetails &problem) {
	std::string out = "Paymos API HTTP " + std::to_string(problem.status);
	const std::string safe_code = ScrubTerminalText(RedactSecrets(problem.code));
	const std::string safe_detail = ScrubTerminalText(RedactSecrets(problem.detail));
	const std::string safe_title = ScrubTerminalText(RedactSecrets(problem.title));
	const std::string safe_field = ScrubTerminalText(RedactSecrets(problem.field));

	if (!safe_code.empty()) {
		out.append(" [");
		out.append(safe_code);
		out.push_back(']');
	}
	if (!safe_detail.empty()) {
		out.append(": ");
		out.append(safe_detail);
	} else if (!safe_title.empty()) {
		out.append(": ");
		out.append(safe_title);
	}
	if (!safe_field.empty()) {
		out.append(" (field: ");
		out.append(safe_field);
		out.push_back(')');
	}
	if (!problem.errors.empty()) {
		bool any_emitted = false;
		for (const auto &fe : problem.errors) {
			const std::string fc = ScrubTerminalText(RedactSecrets(fe.code));
			const std::string ff = ScrubTerminalText(RedactSecrets(fe.field));
			const std::string fm = ScrubTerminalText(RedactSecrets(fe.message));
			if (fc.empty() && ff.empty() && fm.empty()) {
				continue;
			}
			out.append(any_emitted ? "; " : " - ");
			any_emitted = true;
			if (!ff.empty()) {
				out.append(ff);
				out.append(": ");
			}
			if (!fm.empty()) {
				out.append(fm);
				if (!fc.empty()) {
					out.append(" [");
					out.append(fc);
					out.push_back(']');
				}
			} else if (!fc.empty()) {
				out.append(fc);
			}
		}
	}
	return out;
}

} // namespace paymos
