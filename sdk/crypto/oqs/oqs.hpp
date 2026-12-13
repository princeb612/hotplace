/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   oqs.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_OQS_OQS__
#define __HOTPLACE_SDK_CRYPTO_OQS_OQS__

#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/crypto/oqs/types.hpp>

namespace hotplace {
namespace crypto {

enum oqs_alg_flag_t {
    oqs_alg_oid_registered = 1,
};

/**
 * key encapsulation mechanism
 *      Alice                                       Bob
 *      generate KEM key pair
 *      encode public key and distribute  --->
 *                                                  decode public key
 *                                        <---      encapsulate key
 *                                                  calc shared key
 *      decapsulate
 *      calc shared secret
 *
 *      generate DSA key pair
 *      encode public key and distribute  --->
 *                                                  decode public key
 *      sign message                      --->      verify message
 */
class HOTPLACE_CRYPTO_API pqc_oqs {
   public:
    pqc_oqs();
    ~pqc_oqs();

    return_t open(oqs_context** context);
    return_t close(oqs_context* context);

    /**
     * @example
     *          pqc.for_each(context, OSSL_OP_KEM, [&](const std::string& alg, int flags) -> void {});
     *          pqc.for_each(context, OSSL_OP_SIGNATURE, [&](const std::string& alg, int flags) -> void {});
     */
    return_t for_each(oqs_context* context, int opid, std::function<void(const std::string&, int)> func);
    return_t keygen(oqs_context* context, EVP_PKEY** pkey, const std::string& alg);
    /**
     * @brief   encode key
     * @param[in] context - (oqs_context*)
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[out] keydata - (binary_t&)
     * @param[in] encoding - (key_encoding_t)
     * @param[in] password - (const char* optional)
     * @remarks
     *          password must not be nullptr in following cases
     *              key_encoding_encrypted_priv_pem
     *              key_encoding_encrypted_priv_der
     */
    return_t encode(oqs_context* context, const EVP_PKEY* pkey, binary_t& keydata, key_encoding_t encoding, const char* password = nullptr);
    /**
     * @param[in] context - (oqs_context*)
     * @param[out] pkey - (EVP_PKEY**)
     * @param[in] keydata - (const binary_t&)
     * @param[in] encoding - (key_encoding_t)
     * @param[in] password - (const char* optional)
     * @remarks
     *          password must not be nullptr in following cases
     *              key_encoding_encrypted_priv_pem
     *              key_encoding_encrypted_priv_der
     */
    return_t decode(oqs_context* context, EVP_PKEY** pkey, const binary_t& keydata, key_encoding_t encoding, const char* password = nullptr);

    /**
     * @brfief encaps
     * @param[in] context - (oqs_context*)
     * @param[in] pkey - (const EVP_PKEY*) public key
     * @param[out] keycapsule - (binary_t&)
     * @param[out] sharedsecret - (binary_t&)
     */
    return_t encapsule(oqs_context* context, const EVP_PKEY* pkey, binary_t& keycapsule, binary_t& sharedsecret);
    /**
     * @brief decaps
     * @param[in] context - (oqs_context*)
     * @param[in] pkey - (const EVP_PKEY*) private key
     * @param[in] keycapsule - (const binary_t&)
     * @param[out] sharedsecret - (binary_t&)
     */
    return_t decapsule(oqs_context* context, const EVP_PKEY* pkey, const binary_t& keycapsule, binary_t& sharedsecret);

    /**
     * @brief sign
     * @param[in] context - (oqs_context*)
     * @param[in] pkey - (EVP_PKEY*)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[out] signature - (binary_t&)
     */
    return_t sign(oqs_context* context, EVP_PKEY* pkey, const byte_t* stream, size_t size, binary_t& signature);
    /**
     * @brief verify
     * @param[in] context - (oqs_context*)
     * @param[in] pkey - (EVP_PKEY*)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] signature - (const binary_t&)
     */
    return_t verify(oqs_context* context, EVP_PKEY* pkey, const byte_t* stream, size_t size, const binary_t& signature);

   protected:
};

}  // namespace crypto
}  // namespace hotplace

#endif
