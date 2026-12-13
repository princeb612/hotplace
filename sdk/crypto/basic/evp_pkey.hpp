/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   evp_pkey.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_BASIC_EVPPKEY__
#define __HOTPLACE_SDK_CRYPTO_BASIC_EVPPKEY__

#include <hotplace/sdk/crypto/basic/types.hpp>

namespace hotplace {
namespace crypto {

/**
 * @brief curve
 * @param[in] key - (const EVP_PKEY*)
 * @param[out] nid - (uint32&)
 *    415 : NID_X9_62_prime256v1 (prime256v1)
 *    715 : NID_secp384r1 (secp384r1)
 *    716 : NID_secp521r1 (secp521r1)
 *    1087: NID_ED25519
 *    1088: NID_ED448
 * @remarks
 *    opensource native type
 *
 *    # define EVP_PKEY_HMAC     NID_hmac
 *    # define EVP_PKEY_RSA      NID_rsaEncryption
 *    # define EVP_PKEY_EC       NID_X9_62_id_ecPublicKey
 *    # define EVP_PKEY_X25519   NID_X25519
 *    # define EVP_PKEY_X448     NID_X448
 *    # define EVP_PKEY_ED25519  NID_ED25519
 *    # define EVP_PKEY_ED448    NID_ED448
 *
 *    #define NID_hmac                   855
 *    #define NID_rsaEncryption          6
 *    #define NID_X9_62_id_ecPublicKey   408
 *    #define NID_X25519                 1034
 *    #define NID_X448                   1035
 *    #define NID_ED25519                1087
 *    #define NID_ED448                  1088
 *
 *    #define NID_X9_62_prime256v1       415
 *    #define NID_secp384r1              715
 *    #define NID_secp521r1              716
 *
 *    #define NID_ML_KEM_512            1454
 *    #define NID_ML_KEM_768            1455
 *    #define NID_ML_KEM_1024           1456
 */
HOTPLACE_CRYPTO_API return_t nidof_evp_pkey(const EVP_PKEY* key, uint32& nid);
/**
 * @brief kindof
 * @param[in] pkey - (const EVP_PKEY*)
 */
HOTPLACE_CRYPTO_API bool kindof_ecc(const EVP_PKEY* pkey);

/**
 * @brfief key type
 * @param[in] key - (const EVP_PKEY*)
 * @return crypto_kty_t
 */
HOTPLACE_CRYPTO_API crypto_kty_t ktyof_evp_pkey(const EVP_PKEY* key);
HOTPLACE_CRYPTO_API crypto_kty_t ktyof_nid(uint32 nid);

/**
 * @brief is private key
 * @param[in] pkey - (const EVP_PKEY*)
 * @param[out] result - (bool&)
 * @return error code (see error.hpp)
 */
HOTPLACE_CRYPTO_API return_t is_private_key(const EVP_PKEY* pkey, bool& result);

/**
 * @brief kindof
 * @param[in] type - (crypto_kty_t)
 * @return bool
 * @remarks kty_ec, kty_okp
 */
HOTPLACE_CRYPTO_API bool kindof_ecc(crypto_kty_t type);
/**
 * @brief kty from key
 * @param[in] type - (crypto_kty_t) Key type to convert to its OpenSSL name.
 * @return oct, RSA, EC, OKP
 */
HOTPLACE_CRYPTO_API const char* nameof_key_type(crypto_kty_t type);
/**
 * @brief compare
 * @param[in] pkey - (const EVP_PKEY*)
 * @param[in] type - (crypto_kty_t)
 */
HOTPLACE_CRYPTO_API bool is_kindof(const EVP_PKEY* pkey, crypto_kty_t type);

/**
 * @brief bn2bin
 * @param[in] bn - (const BIGNUM*)
 * @param[out] bin - (binary_t&)
 */
HOTPLACE_CRYPTO_API return_t bn2bin(const BIGNUM* bn, binary_t& bin);
/**
 * @brief bin2bn
 * @param[in] bin - (const binary_t&)
 * @param[out] bn - (BIGNUM**)
 */
HOTPLACE_CRYPTO_API return_t bin2bn(const binary_t& bin, BIGNUM** bn);

}  // namespace crypto
}  // namespace hotplace

#endif
