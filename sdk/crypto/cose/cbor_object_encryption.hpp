/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   cbor_object_encryption.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_CRYPTO_COSE_CBOROBJECTENCRYPTION__
#define __HOTPLACE_SDK_CRYPTO_COSE_CBOROBJECTENCRYPTION__

#include <hotplace/sdk/crypto/cose/types.hpp>

namespace hotplace {
namespace crypto {

class HOTPLACE_CRYPTO_API cbor_object_encryption {
   public:
    cbor_object_encryption();
    ~cbor_object_encryption() = default;

    /**
     * @brief   encrypt ("Encrypt0")
     * @param[in] handle - (cose_context_t*)
     * @param[in] key - (crypto_key*)
     * @param[in] method - (cose_alg_t) must specify an encryption algoritm (see cose_group_t::enc_aesgcm/cose_group_t::enc_aesccm)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @return  error code (see error.hpp)
     * @example
     *          encrypt (handle, key, cose_aes128gcm, input, output);
     */
    static return_t encrypt(cose_context_t* handle, crypto_key* key, cose_alg_t method, const binary_t& input, binary_t& output);
    /**
     * @brief   encrypt ("Encrypt")
     * @param[in] handle - (cose_context_t*)
     * @param[in] key - (crypto_key*)
     * @param[in] methods - (std::list<cose_alg_t>) at least one encryption algorithm
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @return  error code (see error.hpp)
     * @example
     *          algs.push_back(cose_aes256gcm); // one of cose_group_enc_xxx
     *          algs.push_back(cose_group_t::key_ecdhss_hmac); // cose_group_key_xxx
     *          encrypt (handle, key, algs, input, output);
     */
    static return_t encrypt(cose_context_t* handle, crypto_key* key, std::list<cose_alg_t> methods, const binary_t& input, binary_t& output);
    /**
     * @brief   encrypt
     * @param[in] handle - (cose_context_t*)
     * @param[in] key - (crypto_key*)
     * @param[in] methods - (cose_alg_t*)
     * @param[in] size_method - (size_t)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @return  error code (see error.hpp)
     * @example
     *          cose_alg_t algs[] = { cose_aesccm_16_64_256 };
     *          cose.encrypt (handle, key, algs, 1, input, output);
     *          cose_alg_t algs2[] = { cose_aesccm_64_64_256, cose_group_t::key_ecdhss_hmac, cose_group_t::key_hkdf_aes, };
     *          encrypt (handle, key, algs2, 2, input, output);
     */
    static return_t encrypt(cose_context_t* handle, crypto_key* key, cose_alg_t* methods, size_t size_method, const binary_t& input, binary_t& output);
    /**
     * @brief   decrypt
     * @param[in] handle - (cose_context_t*)
     * @param[in] key - (crypto_key*)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @param[out] result - (bool&)
     * @return  error code (see error.hpp)
     */
    static return_t decrypt(cose_context_t* handle, crypto_key* key, const binary_t& input, binary_t& output, bool& result);

   protected:
};

}  // namespace crypto
}  // namespace hotplace

#endif
