/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   time_otp.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 6238 TOTP: Time-Based One-Time Password Algorithm
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_BASIC_TIMEOTP__
#define __HOTPLACE_SDK_CRYPTO_BASIC_TIMEOTP__

#include <hotplace/sdk/crypto/basic/types.hpp>

namespace hotplace {
namespace crypto {

class HOTPLACE_CRYPTO_API time_otp {
   public:
    time_otp();
    ~time_otp();
    /**
     * @brief open
     * @param[out] handle - (otp_context_t**)
     * @param[in] digit_length - (unsigned int)
     * @param[in] interval - (time_t) 0 is ignored
     * @param[in] algorithm - (hash_algorithm_t)
     * @param[in] key_data - (const byte_t*)
     * @param[in] key_size - (size_t)
     * @return error code (see error.hpp)
     * @example
     *        otp.open(&handle, 8, 30, HASH_ALGORITHM_SHA_512, key, keysize);
     *        otp.close(handle);
     */
    static return_t open(otp_context_t** handle, unsigned int digit_length, time_t interval, hash_algorithm_t algorithm, const byte_t* key_data, size_t key_size);
    /**
     * @brief close
     * @param[in] handle - (otp_context_t*)
     * @return error code (see error.hpp)
     */
    static return_t close(otp_context_t* handle);
    /**
     * @brief close
     * @param[in] handle - (otp_context_t*)
     * @param[in] time - (time64_t)
     * @param[out] code - (uint32&)
     * @return error code (see error.hpp)
     * @example
     *        otp.get(handle, time, code);
     */
    static return_t get(otp_context_t* handle, time64_t time, uint32& code);
    /**
     * @brief close
     * @param[in] handle - (otp_context_t*)
     * @param[in] time - (time64_t)
     * @param[in] code - (uint32)
     * @return error code (see error.hpp)
     */
    static return_t verify(otp_context_t* handle, time64_t time, uint32 code);
};

}  // namespace crypto
}  // namespace hotplace

#endif
