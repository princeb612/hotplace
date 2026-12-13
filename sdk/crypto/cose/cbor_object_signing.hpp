/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   cbor_object_signing.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_CRYPTO_COSE_CBOROBJECTSIGNING__
#define __HOTPLACE_SDK_CRYPTO_COSE_CBOROBJECTSIGNING__

#include <hotplace/sdk/crypto/cose/types.hpp>
#include <hotplace/sdk/crypto/types.hpp>

namespace hotplace {
namespace crypto {

class HOTPLACE_CRYPTO_API cbor_object_signing {
   public:
    cbor_object_signing();
    ~cbor_object_signing() = default;

    /**
     * @brief   sign
     * @param[in] handle - (cose_context_t*)
     * @param[in] key - (crypto_key*)
     * @param[in] method - (cose_alg_t)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @return  error code (see error.hpp)
     * @remarks see json_object_signing_encryption::sign
     */
    static return_t sign(cose_context_t* handle, crypto_key* key, cose_alg_t method, const binary_t& input, binary_t& output);
    /**
     * @brief   sign
     * @param[in] handle - (cose_context_t*)
     * @param[in] key - (crypto_key*)
     * @param[in] methods - (std::list<cose_alg_t>)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @return  error code (see error.hpp)
     * @remarks see json_object_signing_encryption::sign
     */
    static return_t sign(cose_context_t* handle, crypto_key* key, std::list<cose_alg_t> methods, const binary_t& input, binary_t& output);
    /**
     * @brief   mac
     * @param[in] handle - (cose_context_t*)
     * @param[in] key - (crypto_key*)
     * @param[in] methods - (std::list<cose_alg_t>)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @return  error code (see error.hpp)
     */
    static return_t mac(cose_context_t* handle, crypto_key* key, std::list<cose_alg_t> methods, const binary_t& input, binary_t& output);

    /**
     * @brief   verify with kid
     * @param[in] handle - (cose_context_t*)
     * @param[in] key - (crypto_key*)
     * @param[in] input - (const binary_t&) CBOR
     * @param[out] result - (bool&)
     * @return  error code (see error.hpp)
     * @remarks see json_object_signing_encryption::verify
     */
    static return_t verify(cose_context_t* handle, crypto_key* key, const binary_t& input, bool& result);

   protected:
};

}  // namespace crypto
}  // namespace hotplace

#endif
