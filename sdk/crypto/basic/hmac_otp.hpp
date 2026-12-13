/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   hmac_otp.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 4226 HOTP: An HMAC-Based One-Time Password Algorithm
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_BASIC_HMACOTP__
#define __HOTPLACE_SDK_CRYPTO_BASIC_HMACOTP__

#include <hotplace/sdk/crypto/basic/types.hpp>

namespace hotplace {
namespace crypto {

class HOTPLACE_CRYPTO_API hmac_otp {
   public:
    hmac_otp();
    ~hmac_otp();
    /**
     * @brief open
     * @param[out] handle - (otp_context_t**) Receives the opened OTP context.
     * @param[in] digit_length - (unsigned int)
     * @param[in] algorithm - (hash_algorithm_t)
     * @param[in] key_data - (const byte_t*)
     * @param[in] key_size - (size_t)
     * @return error code (see error.hpp)
     * @example
     *        uint32 code = 0;
     *        otp.open (&handle, 6, HASH_ALGORITHM_SHA_256, key, keysize);
     *        otp.get (handle, code);
     *        printf ("%06u", code);
     *        otp.close(handle);
     */
    static return_t open(otp_context_t** handle, unsigned int digit_length, hash_algorithm_t algorithm, const byte_t* key_data, size_t key_size);
    /**
     * @brief close
     * @param[in] handle - (otp_context_t*)
     * @return error code (see error.hpp)
     */
    static return_t close(otp_context_t* handle);
    /**
     * @brief set count
     * @param[in] handle - (otp_context_t*)
     * @param[in] count - (uint32)
     * @return error code (see error.hpp)
     * @example
     *        otp.set(handle, 100);
     *        otp.get(handle, code); // otp.get(handle, 100, code) - same expression
     *        otp.get(handle, code); // otp.get(handle, 101, code) - same expression
     */
    static return_t set(otp_context_t* handle, uint32 count);
    /**
     * @brief get code
     * @param[in] handle - (otp_context_t*)
     * @param[out] code - (uint32&)
     * @return error code (see error.hpp)
     * @remarks
     *        internal counter is increased automatically
     */
    static return_t get(otp_context_t* handle, uint32& code);
    /**
     * @brief set count and get code
     * @param[in] handle - (otp_context_t*)
     * @param[in] counter - (uint32)
     * @param[out] code - (uint32&)
     * @return error code (see error.hpp)
     * @example
     *        otp.get(handle, 100, code);
     */
    static return_t get(otp_context_t* handle, uint32 counter, uint32& code);
    /**
     * @brief set count and get code
     * @param[in] handle - (otp_context_t*)
     * @param[in] counter - (binary_t)
     * @param[out] code - (uint32&)
     * @return error code (see error.hpp)
     */
    static return_t get(otp_context_t* handle, binary_t counter, uint32& code);
    /**
     * @brief verify
     * @param[in] handle - (otp_context_t*)
     * @param[in] counter - (uint32)
     * @param[in] code - (uint32)
     * @return error code (see error.hpp)
     */
    static return_t verify(otp_context_t* handle, uint32 counter, uint32 code);
};

}  // namespace crypto
}  // namespace hotplace

#endif
