/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_prng.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/system/datetime.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>

namespace hotplace {
namespace crypto {

namespace {
using random_source_t = int (*)(unsigned char*, int);
thread_local random_source_t g_random_source = nullptr;
}  // namespace

openssl_prng::openssl_prng() {}

openssl_prng::~openssl_prng() {}

void openssl_prng::set_random_source(int (*source)(unsigned char*, int)) { g_random_source = source; }

int openssl_prng::random_bytes(unsigned char* buf, int size) {
    auto source = g_random_source;
    return source ? source(buf, size) : RAND_bytes(buf, size);
}

int32 openssl_prng::rand32() {
    int32 val = 0;
    rand32(val);
    return val;
}

return_t openssl_prng::rand32(int32& value) {
    value = 0;
    if (1 != random_bytes((unsigned char*)&value, sizeof(value))) {
        value = 0;
        return errorcode_t::failed;
    }
    return errorcode_t::success;
}

int64 openssl_prng::rand64() {
    int64 val = 0;
    rand64(val);
    return val;
}

return_t openssl_prng::rand64(int64& value) {
    value = 0;
    if (1 != random_bytes((unsigned char*)&value, sizeof(value))) {
        value = 0;
        return errorcode_t::failed;
    }
    return errorcode_t::success;
}

return_t openssl_prng::random(unsigned char* buf, size_t size) {
    if (nullptr == buf || 0 == size) {
        return errorcode_t::invalid_parameter;
    }

    if (1 != random_bytes(buf, t_narrow_cast(size))) {
        OPENSSL_cleanse(buf, size);
        return errorcode_t::failed;
    }

    return errorcode_t::success;
}

return_t openssl_prng::random(binary_t& buffer, size_t size) {
    if (0 == size) {
        return errorcode_t::do_nothing;
    } else {
        buffer.resize(size);
        if (1 != random_bytes(buffer.data(), t_narrow_cast(buffer.size()))) {
            OPENSSL_cleanse(buffer.data(), buffer.size());
            buffer.clear();
            return errorcode_t::failed;
        }
    }
    return errorcode_t::success;
}

return_t openssl_prng::random(uint32& i, uint32 mask) {
    i = 0;
    if (1 != random_bytes((unsigned char*)&i, sizeof(i))) {
        i = 0;
        return errorcode_t::failed;
    }
    i &= mask;
    return errorcode_t::success;
}

std::string openssl_prng::rand(size_t size, encoding_t expr, bool usetime) {
    std::string ret_value;

    if (size < 8) {
        size = 8;
    }

    if (usetime) {
        datetime dt;
        struct timespec ts = {
            0,
        };
        dt.gettimespec(&ts);
        uint64 sec = hton64(ts.tv_sec);
        if (encoding_t::encoding_base64 == expr) {
            ret_value = base64_encode((byte_t*)&sec, sizeof(sec), encoding_t::encoding_base64);
        } else if (encoding_t::encoding_base64url == expr) {
            ret_value = base64_encode((byte_t*)&sec, sizeof(sec), encoding_t::encoding_base64url);
        } else {  // encoding_t::encoding_base16
            base16_encode((byte_t*)&sec, sizeof(sec), ret_value);
        }
    }

    binary_t buffer;
    if (errorcode_t::success != random(buffer, size)) {
        return std::string();
    }
    if (encoding_t::encoding_base64 == expr) {
        ret_value += base64_encode(buffer, encoding_t::encoding_base64);
    } else if (encoding_t::encoding_base64url == expr) {
        ret_value += base64_encode(buffer, encoding_t::encoding_base64url);
    } else {  // encoding_t::encoding_base16
        ret_value += base16_encode(buffer);
    }

    return ret_value;
}

std::string openssl_prng::nonce(size_t size, encoding_t expr) { return rand(size, expr, false); }

std::string openssl_prng::token(size_t size, encoding_t expr) { return rand(size, expr, false); }

}  // namespace crypto
}  // namespace hotplace
