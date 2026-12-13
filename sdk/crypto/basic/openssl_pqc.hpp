/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_pqc.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLPQC__
#define __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLPQC__

#include <hotplace/sdk/crypto/basic/types.hpp>

namespace hotplace {
namespace crypto {

/**
 * @brief ML-KEM
 * @remarks
 *      ML-KEM - openssl-3.5 required
 *
 *      | name          | group | NID                         | encode | encaps |
 *      | "ML-KEM-512"  |   512 | 1454 (EVP_PKEY_ML_KEM_512)  |    800 |    768 |
 *      | "ML-KEM-768"  |   513 | 1455 (EVP_PKEY_ML_KEM_768)  |   1184 |   1088 |
 *      | "ML-KEM-1024" |   514 | 1456 (EVP_PKEY_ML_KEM_1024) |   1568 |   1568 |
 *
 *      hybrid ECDHE-MLKEM
 *
 *      | name               | group | encode    | encaps    |
 *      | SecP256r1MLKEM768  |  4587 | 1184 + 65 | 1088 + 65 |
 *      | X25519MLKEM768     |  4588 | 1184 + 32 | 1088 + 32 |
 *      | SecP384r1MLKEM1024 |  4589 | 1568 + 97 | 1568 + 97 |
 *
 *      oqs-provider - openssl-3.0 required
 */

class HOTPLACE_CRYPTO_API openssl_pqc {
   public:
    openssl_pqc();
    ~openssl_pqc();

    /**
     * @brief emcode
     * @param[in] libctx - (OSSL_LIB_CTX*)
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[out] keydata - (binary_t&)
     * @param[in] encoding - (key_encoding_t)
     * @param[in] passphrase - (const char* optional)
     */
    static return_t encode(OSSL_LIB_CTX* libctx, const EVP_PKEY* pkey, binary_t& keydata, key_encoding_t encoding, const char* passphrase = nullptr);
    /**
     * @param[in] libctx - (OSSL_LIB_CTX*)
     * @param[out] pkey - (EVP_PKEY**)
     * @param[in] keydata - (const binary_t&)
     * @param[in] encoding - (key_encoding_t)
     *          key_encoding_priv_pem
     *          key_encoding_encrypted_priv_pem
     *          key_encoding_pub_pem
     *          key_encoding_priv_der
     *          key_encoding_encrypted_priv_der
     *          key_encoding_pub_der
     * @param[in] passphrase - (const char* optional)
     */
    static return_t decode(OSSL_LIB_CTX* libctx, EVP_PKEY** pkey, const binary_t& keydata, key_encoding_t encoding, const char* passphrase = nullptr);
    static return_t decode(OSSL_LIB_CTX* libctx, EVP_PKEY** pkey, const byte_t* keystream, size_t keysize, key_encoding_t encoding, const char* passphrase = nullptr);
    /**
     * @param[in] libctx - (OSSL_LIB_CTX*)
     * @param[in] name - (const char*)
     * @param[out] pkey - (EVP_PKEY**)
     * @param[in] keydata - (const binary_t&)
     * @param[in] encoding - (key_encoding_t)
     *          key_encoding_priv_pem
     *          key_encoding_encrypted_priv_pem
     *          key_encoding_pub_pem
     *          key_encoding_priv_der
     *          key_encoding_encrypted_priv_der
     *          key_encoding_pub_der
     *          key_encoding_priv_raw
     *          key_encoding_pub_raw
     * @param[in] passphrase - (const char* optional)
     */
    static return_t decode(OSSL_LIB_CTX* libctx, const char* name, EVP_PKEY** pkey, const binary_t& keydata, key_encoding_t encoding, const char* passphrase = nullptr);
    static return_t decode(OSSL_LIB_CTX* libctx, const char* name, EVP_PKEY** pkey, const byte_t* keystream, size_t keysize, key_encoding_t encoding,
                           const char* passphrase = nullptr);
    /**
     * @brief encaps
     * @param[in] libctx - (OSSL_LIB_CTX*)
     * @param[in] pkey - (const EVP_PKEY*) public key
     * @param[out] keycapsule - (binary_t&)
     * @param[out] sharedsecret - (binary_t&)
     */
    static return_t encapsule(OSSL_LIB_CTX* libctx, const EVP_PKEY* pkey, binary_t& keycapsule, binary_t& sharedsecret);
    /**
     * @brief decaps
     * @param[in] libctx - (OSSL_LIB_CTX*)
     * @param[in] pkey - (const EVP_PKEY*) private key
     * @param[in] keycapsule - (const binary_t&) see encapsule
     * @param[out] sharedsecret - (binary_t&)
     */
    static return_t decapsule(OSSL_LIB_CTX* libctx, const EVP_PKEY* pkey, const binary_t& keycapsule, binary_t& sharedsecret);
    static return_t decapsule(OSSL_LIB_CTX* libctx, const EVP_PKEY* pkey, const byte_t* capsulekeystream, size_t capsulekeysize, binary_t& sharedsecret);
    /**
     * @brief sign
     * @param[in] libctx - (OSSL_LIB_CTX*)
     * @param[in] pkey - (EVP_PKEY*)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[out] signature - (binary_t&)
     */
    static return_t sign(OSSL_LIB_CTX* libctx, EVP_PKEY* pkey, const byte_t* stream, size_t size, binary_t& signature);
    /**
     * @brief verify
     * @param[in] libctx - (OSSL_LIB_CTX*)
     * @param[in] pkey - (EVP_PKEY*)
     * @param[in] stream - (const byte_t*)
     * @param[in] size - (size_t)
     * @param[in] signature - (const binary_t&)
     */
    static return_t verify(OSSL_LIB_CTX* libctx, EVP_PKEY* pkey, const byte_t* stream, size_t size, const binary_t& signature);
};

}  // namespace crypto
}  // namespace hotplace

#endif
