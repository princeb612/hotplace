/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_sign.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2009.06.18   Soo Han, Kim        implemented (codename.merlin)
 */

#ifndef __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLSIGN__
#define __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLSIGN__

#include <hotplace/sdk/crypto/basic/types.hpp>
#include <hotplace/sdk/crypto/crypto.hpp>

namespace hotplace {
namespace crypto {

/**
 * @remarks
 *
 *          if (sign_flag_format_der & flags) { ... }
 *              // handle DER
 *          } else {
 *              // sign_flag_format_der is not set
 *              // handle R || S
 *          }
 */
enum sign_flag_t : uint32 {
    /**
     * @brief   R || S signature (ECDSA, DSA)
     */
    sign_flag_format_rs = 0,
    /**
     * @brief   DER signature (ECDSA, DSA)
     */
    sign_flag_format_der = 1,
};

/**
 * @brief openssl_sign
 */
class HOTPLACE_CRYPTO_API openssl_sign {
   public:
    /**
     * @brief constructor
     */
    openssl_sign();
    /**
     * @brief destructor
     */
    virtual ~openssl_sign();

    /**
     * @brief   sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] mode - (signature_t)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&)
     * @param[in] flags - (uint32 optional)
     */
    static return_t sign(const EVP_PKEY* pkey, signature_t mode, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign(const EVP_PKEY* pkey, signature_t mode, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief   verify
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] mode - (signature_t)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @param[in] flags - (uint32 optional)
     */
    static return_t verify(const EVP_PKEY* pkey, signature_t mode, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify(const EVP_PKEY* pkey, signature_t mode, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);

    /**
     * @brief   sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     * @desc    HS256, HS384, HS512
     */
    static return_t sign_digest(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign_digest(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief   sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     * @desc    HS256, HS384, HS512
     */
    static return_t sign_hmac(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign_hmac(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief   sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     * @desc    RS256, RS384, RS512
     */
    static return_t sign_rsassa_pkcs15(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign_rsassa_pkcs15(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief   sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     * @param[in] flags - (uint32 optional)
     * @desc    ES256, ES384, ES512, ES256K
     */
    static return_t sign_ecdsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign_ecdsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief   sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     * @desc    PS256, PS384, PS512
     */
    static return_t sign_rsassa_pss(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign_rsassa_pss(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, binary_t& signature, int saltlen);
    static return_t sign_rsassa_pss(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    static return_t sign_rsassa_pss(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, binary_t& signature, int saltlen);

    /**
     * @brief   sign (EdDSA, MLDSA, SLHDSA)
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     * @param[in] flags - (uint32 optional) reserved
     * @desc    intrinsic hash (includes shake-256)
     */
    static return_t sign_digestsign(const EVP_PKEY* pkey, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign_digestsign(const EVP_PKEY* pkey, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief   sign EdDSA
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     * @desc    intrinsic hash (includes shake-256)
     */
    static return_t sign_eddsa(const EVP_PKEY* pkey, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign_eddsa(const EVP_PKEY* pkey, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief   sign MLDSA
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     * @desc    intrinsic hash (includes shake-256)
     */
    static return_t sign_mldsa(const EVP_PKEY* pkey, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign_mldsa(const EVP_PKEY* pkey, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief   sign SLHDSA
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     * @desc    intrinsic hash (includes shake-256)
     */
    static return_t sign_slhdsa(const EVP_PKEY* pkey, const binary_t& input, binary_t& signature, uint32 flags = 0);
    static return_t sign_slhdsa(const EVP_PKEY* pkey, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief   verify
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @desc    HS256, HS384, HS512
     */
    static return_t verify_digest(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify_digest(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);
    /**
     * @brief   verify
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @desc    HS256, HS384, HS512
     */
    static return_t verify_hmac(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify_hmac(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);
    /**
     * @brief   verify
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @desc    RS256, RS384, RS512
     */
    static return_t verify_rsassa_pkcs15(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify_rsassa_pkcs15(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);
    /**
     * @brief   verify
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @param[in] flags - (uint32 optional)
     * @desc    ES256, ES384, ES512, ES256K
     */
    static return_t verify_ecdsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify_ecdsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);
    /**
     * @brief   verify
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @desc    PS256, PS384, PS512
     */
    static return_t verify_rsassa_pss(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify_rsassa_pss(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, const binary_t& signature, int saltlen);
    static return_t verify_rsassa_pss(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);
    static return_t verify_rsassa_pss(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, const binary_t& signature, int saltlen);
    /**
     * @brief   verify (EdDSA, MLDSA, SLHDSA)
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @param[in] flags - (uint32 optional) reserved
     * @desc    intrinsic hash (includes shake-256)
     */
    static return_t verify_digestsign(const EVP_PKEY* pkey, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify_digestsign(const EVP_PKEY* pkey, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);
    /**
     * @brief   verify (EdDSA)
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @desc    intrinsic hash (includes shake-256)
     */
    static return_t verify_eddsa(const EVP_PKEY* pkey, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify_eddsa(const EVP_PKEY* pkey, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);
    /**
     * @brief   verify (MLDSA)
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @desc    intrinsic hash (includes shake-256)
     */
    static return_t verify_mldsa(const EVP_PKEY* pkey, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify_mldsa(const EVP_PKEY* pkey, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);
    /**
     * @brief   verify (SLHDSA)
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&)
     * @desc    intrinsic hash (includes shake-256)
     */
    static return_t verify_slhdsa(const EVP_PKEY* pkey, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    static return_t verify_slhdsa(const EVP_PKEY* pkey, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);

    /**
     * @brief sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[out] r - (binary_t&)
     * @param[out] s - (binary_t&)
     */
    static return_t sign_dsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, binary_t& r, binary_t& s);
    /**
     * @brief sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[out] r - (binary_t&)
     * @param[out] s - (binary_t&)
     */
    static return_t sign_dsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, binary_t& r, binary_t& s);
    /**
     * @brief sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[in] r - (const binary_t&)
     * @param[in] s - (const binary_t&)
     */
    static return_t verify_dsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, const binary_t& r, const binary_t& s);
    /**
     * @brief sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] r - (const binary_t&)
     * @param[in] s - (const binary_t&)
     */
    static return_t verify_dsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, const binary_t& r, const binary_t& s);

    /**
     * @brief sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[out] signature - (binary_t&) Generated signature bytes.
     */
    static return_t sign_dsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, binary_t& signature, uint32 flags = 0);
    /**
     * @brief sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[out] signature - (binary_t&) Receives the generated signature.
     */
    static return_t sign_dsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, binary_t& signature, uint32 flags = 0);
    /**
     * @brief sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] input - (const binary_t&)
     * @param[in] signature - (const binary_t&) Signature bytes to verify.
     */
    static return_t verify_dsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const binary_t& input, const binary_t& signature, uint32 flags = 0);
    /**
     * @brief sign
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] hashalg - (hash_algorithm_t)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] signature - (const binary_t&) Signature bytes to verify.
     */
    static return_t verify_dsa(const EVP_PKEY* pkey, hash_algorithm_t hashalg, const byte_t* stream, size_t size, const binary_t& signature, uint32 flags = 0);
};

/**
 * @brief ASN.1 DER
 * @param[in] r - (const binary_t&)
 * @param[in] s - (const binary_t&)
 * @param[out] asn1der - (binary_t&)
 */
return_t rs2der(const binary_t& r, const binary_t& s, binary_t& asn1der);
/**
 * @brief ASN.1 DER
 * @param[in] asn1der - (const binary_t&)
 * @param[in] unitsize - (uint16)
 * @param[out] r - (binary_t&)
 * @param[out] s - (binary_t&)
 */
return_t der2rs(const binary_t& asn1der, uint16 unitsize, binary_t& r, binary_t& s);
/**
 * @brief R || S
 * @param[in] sig - (const binary_t&) Concatenated R || S signature.
 * @param[out] r - (binary_t&)
 * @param[out] s - (binary_t&)
 */
return_t sig2rs(const binary_t& sig, binary_t& r, binary_t& s);
/**
 * @brief R || S
 * @param[in] r - (const binary_t&)
 * @param[in] s - (const binary_t&)
 * @param[in] unitsize - (uint16)
 * @param[out] s - (binary_t&)ignature
 */
return_t rs2sig(const binary_t& r, const binary_t& s, uint16 unitsize, binary_t& signature);
/**
 * @brief R || S
 * @param[in] asn1der - (const binary_t&)
 * @param[in] unitsize - (uint16)
 * @param[out] s - (binary_t&)ignature
 */
return_t der2sig(const binary_t& asn1der, uint16 unitsize, binary_t& signature);
/**
 * @brief R || S to ASN.1 DER
 * @param[in] signature - (const binary_t&) Concatenated R || S signature.
 * @param[out] asn1der - (binary_t&)
 */
return_t sig2der(const binary_t& signature, binary_t& asn1der);

}  // namespace crypto
}  // namespace hotplace

#endif
