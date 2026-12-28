/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_random.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/crypto/sample.hpp>

namespace hotplace {
namespace crypto {
class openssl_prng_test {
   public:
    static void set_random_source(int (*source)(unsigned char*, int)) { openssl_prng::set_random_source(source); }
};
}  // namespace crypto
}  // namespace hotplace

static bool is_base16(const std::string& value) {
    if (value.empty() || (value.size() % 2)) {
        return false;
    }
    for (auto ch : value) {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) {
            return false;
        }
    }
    return true;
}

static bool is_base64(const std::string& value, bool url) {
    if (value.empty()) {
        return false;
    }
    for (auto ch : value) {
        bool valid = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
        if (url) {
            valid = valid || ('-' == ch) || ('_' == ch);
        } else {
            valid = valid || ('+' == ch) || ('/' == ch) || ('=' == ch);
        }
        if (!valid) {
            return false;
        }
    }
    return true;
}

static thread_local int random_failure_result = 0;
static int random_failure_bytes(unsigned char*, int) { return random_failure_result; }

class random_source_scope {
   public:
    explicit random_source_scope(int (*source)(unsigned char*, int)) { openssl_prng_test::set_random_source(source); }
    ~random_source_scope() { openssl_prng_test::set_random_source(nullptr); }
};

void test_random() {
    _test_case.begin("random");
    const OPTION& option = _cmdline->value();

    return_t ret = errorcode_t::success;
    int32 value32 = 0;
    int64 value64 = 0;
    uint32 masked = 0;
    byte_t raw[16] = {
        0,
    };
    binary_t bytes;

    if (errorcode_t::success != openssl_prng::rand32(value32)) {
        ret = errorcode_t::failed;
    }
    if (errorcode_t::success != openssl_prng::rand64(value64)) {
        ret = errorcode_t::failed;
    }
    if (errorcode_t::success != openssl_prng::random(masked, 0x00ffffff) || (0 != (masked & 0xff000000))) {
        ret = errorcode_t::failed;
    }
    if (errorcode_t::success != openssl_prng::random(raw, sizeof(raw))) {
        ret = errorcode_t::failed;
    }
    if (errorcode_t::invalid_parameter != openssl_prng::random(nullptr, sizeof(raw)) || errorcode_t::invalid_parameter != openssl_prng::random(raw, 0)) {
        ret = errorcode_t::failed;
    }
    if (errorcode_t::success != openssl_prng::random(bytes, sizeof(raw)) || bytes.size() != sizeof(raw)) {
        ret = errorcode_t::failed;
    }

    for (int i = 0; i < 30; i++) {
        int32 current = 0;
        if (errorcode_t::success != openssl_prng::rand32(current)) {
            ret = errorcode_t::failed;
        }
        if (option.verbose) {
            _logger->writeln("rand %08x", (int)current);
        }
    }

    _test_case.test(ret, __FUNCTION__, "random API success and output contract");
}

void test_nonce() {
    _test_case.begin("random");
    return_t ret = errorcode_t::success;

    std::string nonce = openssl_prng::nonce(16, encoding_t::encoding_base16);
    if (32 != nonce.size() || !is_base16(nonce)) {
        ret = errorcode_t::failed;
    }

    std::string nonce_time = openssl_prng::rand(16, encoding_t::encoding_base16, true);
    if (48 != nonce_time.size() || !is_base16(nonce_time)) {
        ret = errorcode_t::failed;
    }

    std::string nonce64 = openssl_prng::nonce(16, encoding_t::encoding_base64);
    if (24 != nonce64.size() || !is_base64(nonce64, false) || '=' != nonce64[22] || '=' != nonce64[23] ||
        base64_decode(nonce64, encoding_t::encoding_base64).size() != 16) {
        ret = errorcode_t::failed;
    }

    std::string nonce64url = openssl_prng::nonce(16, encoding_t::encoding_base64url);
    if (22 != nonce64url.size() || !is_base64(nonce64url, true) || base64_decode(nonce64url, encoding_t::encoding_base64url).size() != 16) {
        ret = errorcode_t::failed;
    }

    std::string minimum_nonce = openssl_prng::nonce(1, encoding_t::encoding_base16);
    if (16 != minimum_nonce.size() || !is_base16(minimum_nonce)) {
        ret = errorcode_t::failed;
    }

    if (_cmdline->value().verbose) {
        _logger->writeln("nonce %s", nonce.c_str());
        _logger->writeln("nonce-time %s", nonce_time.c_str());
        _logger->writeln("nonce-base64 %s", nonce64.c_str());
        _logger->writeln("nonce-base64url %s", nonce64url.c_str());
    }

    _test_case.test(ret, __FUNCTION__, "nonce encoding and size");
}

void test_token() {
    _test_case.begin("random");
    return_t ret = errorcode_t::success;

    std::string token = openssl_prng::token(16, encoding_t::encoding_base64url);
    if (22 != token.size() || !is_base64(token, true) || base64_decode(token, encoding_t::encoding_base64url).size() != 16) {
        ret = errorcode_t::failed;
    }

    std::string token_time = openssl_prng::rand(16, encoding_t::encoding_base64url, true);
    if (33 != token_time.size() || !is_base64(token_time, true) || base64_decode(token_time.substr(0, 11), encoding_t::encoding_base64url).size() != 8 ||
        base64_decode(token_time.substr(11), encoding_t::encoding_base64url).size() != 16) {
        ret = errorcode_t::failed;
    }

    std::string minimum_token = openssl_prng::token(1, encoding_t::encoding_base64url);
    if (11 != minimum_token.size() || !is_base64(minimum_token, true)) {
        ret = errorcode_t::failed;
    }

    if (_cmdline->value().verbose) {
        _logger->writeln("token %s", token.c_str());
        _logger->writeln("token-time %s", token_time.c_str());
    }

    _test_case.test(ret, __FUNCTION__, "token encoding and size");
}

void test_random_failure() {
    _test_case.begin("random");
    return_t ret = errorcode_t::success;

    const int failure_results[] = {0, -1};
    for (auto failure_result : failure_results) {
        random_failure_result = failure_result;
        random_source_scope source(random_failure_bytes);

        byte_t raw[16];
        memset(raw, 0xa5, sizeof(raw));
        if (errorcode_t::failed != openssl_prng::random(raw, sizeof(raw))) {
            ret = errorcode_t::failed;
        }
        for (auto value : raw) {
            if (0 != value) {
                ret = errorcode_t::failed;
            }
        }

        binary_t bytes(16, 0xa5);
        if (errorcode_t::failed != openssl_prng::random(bytes, 16) || !bytes.empty()) {
            ret = errorcode_t::failed;
        }

        uint32 masked = 0xa5a5a5a5;
        if (errorcode_t::failed != openssl_prng::random(masked, 0xffffffff) || 0 != masked) {
            ret = errorcode_t::failed;
        }

        int32 value32 = 0x12345678;
        if (errorcode_t::failed != openssl_prng::rand32(value32) || 0 != value32) {
            ret = errorcode_t::failed;
        }

        int64 value64 = 0x123456789abcdef0LL;
        if (errorcode_t::failed != openssl_prng::rand64(value64) || 0 != value64) {
            ret = errorcode_t::failed;
        }
        if (0 != openssl_prng::rand32() || 0 != openssl_prng::rand64()) {
            ret = errorcode_t::failed;
        }

        if (!openssl_prng::rand(16, encoding_t::encoding_base16).empty() || !openssl_prng::nonce(16, encoding_t::encoding_base16).empty() ||
            !openssl_prng::token(16, encoding_t::encoding_base64url).empty() || !openssl_prng::rand(16, encoding_t::encoding_base16, true).empty()) {
            ret = errorcode_t::failed;
        }
    }

    _test_case.test(ret, __FUNCTION__, "PRNG provider failure propagation and output cleanup");
}

void testcase_random() {
    test_random();
    test_nonce();
    test_token();
    test_random_failure();
}
