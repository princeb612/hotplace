/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   crypto_advisor.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_ADVISOR_CRYPTOADVISOR__
#define __HOTPLACE_SDK_CRYPTO_ADVISOR_CRYPTOADVISOR__

#include <algorithm>
#include <functional>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/crypto/basic/types.hpp>
#include <map>

namespace hotplace {
namespace crypto {

enum advisor_feature_t {
    advisor_feature_cipher = (1 << 0),
    advisor_feature_md = (1 << 1),
    advisor_feature_wrap = (1 << 2),
    advisor_feature_jwa = (1 << 3),
    advisor_feature_jwe = (1 << 4),
    advisor_feature_jws = (1 << 5),
    advisor_feature_cose = (1 << 6),
    advisor_feature_curve = (1 << 7),
    advisor_feature_version = (1 << 8),
    advisor_feature_unspecified = (1 << 9),
    advisor_feature_sigscheme = (1 << 10),
    advisor_feature_tlsgroup = (1 << 11),
};

/**
 * @brief   advisor
 */
class HOTPLACE_CRYPTO_API crypto_advisor {
   public:
    static crypto_advisor* get_instance();

    ~crypto_advisor();

    /**
     * @brief   hint
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[out] hint - (hint_advisor_t&)
     * @sa      ktyof_evp_pkey
     */
    return_t hintof_pkey(const EVP_PKEY* pkey, hint_advisor_t& hint) const;
    return_t hintof_name(const char* name, hint_advisor_t& hint) const;
    return_t hintof_ossl_nid(uint32 nid, hint_advisor_t& hint) const;

    ///////////////////////////////////////////////////////////////////////////
    // crypt
    ///////////////////////////////////////////////////////////////////////////

    /**
     * @brief find blockcipher hint
     * @param[in] alg - (crypt_algorithm_t)
     * @return Pointer to the matching block-cipher hint, or nullptr when alg has no registered hint.
     * @remarks EVP_CIPHER_CTX_block_size works wrong ?
     * @example
     *      crypto_advisor* advisor = crypto_advisor::get_instance ();
     *      const hint_blockcipher_t* blockcipher = advisor->hintof_blockcipher (crypt_algorithm_t::aes256);
     *      size_t keysize = sizeof_key(blockcipher);
     *      size_t ivsize = sizeof_iv(blockcipher);
     *      size_t blocksize = sizeof_block(blockcipher);
     */
    const hint_blockcipher_t* hintof_blockcipher(crypt_algorithm_t alg) const;
    const hint_blockcipher_t* hintof_blockcipher(const char* alg) const;
    const hint_blockcipher_t* hintof_blockcipher(const std::string& alg) const;
    const hint_blockcipher_t* hintof_blockcipher(crypto_scheme_t scheme) const;
    /**
     * @brief find blockcipher hint
     * @param[in] cipher - (const EVP_CIPHER*)
     */
    const hint_blockcipher_t* find_evp_cipher(const EVP_CIPHER* cipher) const;

    /**
     * @brief find cipher method
     * @param[in] algorithm - (crypt_algorithm_t) crypt_algorithm_t
     * @param[in] mode - (crypt_mode_t) crypt_mode_t
     * @return Pointer to the OpenSSL cipher implementation, or nullptr when the requested cipher is unavailable.
     * @remarks
     *          const EVP_CIPHER* aes_128_cbc = find_evp_cipher (crypt_algorithm_t::aes128, crypt_mode_t::cbc); // EVP_aes_128_cbc ()
     *
     *          can be nullptr
     *          for example, seed deprecated since openssl 3.0
     */
    const EVP_CIPHER* find_evp_cipher(crypt_algorithm_t algorithm, crypt_mode_t mode) const;
    const EVP_CIPHER* find_evp_cipher(const char* name) const;
    const EVP_CIPHER* find_evp_cipher(const std::string& name) const;
    /**
     * @brief hint
     * @param[in] name - (const char*) ex. "aes-128-cbc"
     */
    const hint_cipher_t* hintof_cipher(const char* name) const;
    const hint_cipher_t* hintof_cipher(const std::string& name) const;
    const hint_cipher_t* hintof_cipher(crypt_algorithm_t algorithm, crypt_mode_t mode) const;
    const hint_cipher_t* hintof_cipher(crypto_scheme_t scheme) const;
    /**
     * @brief hint
     * @param[in] cipher - (const EVP_CIPHER*)
     */
    const hint_cipher_t* hintof_cipher(const EVP_CIPHER* cipher) const;
    /**
     * @brief find cipher string
     * @param[in] algorithm - (crypt_algorithm_t) crypt_algorithm_t
     * @param[in] mode - (crypt_mode_t) crypt_mode_t
     * @return The registered cipher name, or nullptr when no name is available.
     * @remarks
     *          const char* cipher_string = advisor->nameof_cipher (crypt_algorithm_t::aes128, crypt_mode_t::cbc);
     *          // return "aes-128-cbc"
     *          EVP_CIPHER* evp_cipher = EVP_CIPHER_fetch ("aes-128-cbc", nullptr);
     *          // return EVP_aes_128_cbc ()
     *          EVP_CIPHER_free(evp_cipher);
     */
    const char* nameof_cipher(crypt_algorithm_t algorithm, crypt_mode_t mode) const;
    /**
     * @brief   for_each
     * @ example
     *          auto query_cipher = [&](const char* feature, uint32 spec) -> void {
     *              return_t ret = spec ? errorcode_t::success : errorcode_t::not_supported;
     *              _test_case.test(ret, __FUNCTION__, R"(check feature cipher "%s" [%08x])", feature, spec);
     *          };
     *          advisor->for_each_cipher(query_cipher);
     */
    return_t for_each_cipher(std::function<void(const char*, uint32)> f) const;
    return_t for_each_cipher(std::function<void(const hint_cipher_t*)> func) const;

    ///////////////////////////////////////////////////////////////////////////
    // digest
    ///////////////////////////////////////////////////////////////////////////

    /**
     * @brief find md method
     * @param[in] algorithm - (hash_algorithm_t) hash_algorithm_t
     * @return Pointer to the OpenSSL digest implementation, or nullptr when the requested digest is unavailable.
     * @remarks
     *          const EVP_MD* sha3_512 = (const EVP_MD*) find_evp_md (hash_algorithm_t::sha3_512); // EVP_sha3_512 ()
     */
    const EVP_MD* find_evp_md(hash_algorithm_t algorithm) const;
    const EVP_MD* find_evp_md(signature_t sig) const;
    const EVP_MD* find_evp_md(jws_t sig) const;
    const EVP_MD* find_evp_md(const char* name) const;
    const EVP_MD* find_evp_md(const std::string& name) const;
    const hint_digest_t* hintof_digest(hash_algorithm_t algorithm) const;
    const hint_digest_t* hintof_digest(const char* name) const;
    const hint_digest_t* hintof_digest(const std::string& name) const;

    /**
     * @brief find md string
     * @param[in] algorithm - (hash_algorithm_t) hash_algorithm_t
     * @return The registered digest name, or nullptr when no name is available.
     * @remarks
     *          const char* md_string = advisor->nameof_md (hash_algorithm_t::sha3_256);
     *          // return "sha3-256"
     *          EVP_MD* evp_md = EVP_MD_fetch (nullptr, "sha3-256", nullptr);
     *          // return EVP_sha3_256 ()
     */
    const char* nameof_md(hash_algorithm_t algorithm) const;
    /**
     * @example
     *          auto query_md = [&](const char* feature, uint32 spec) -> void {
     *              return_t ret = spec ? errorcode_t::success : errorcode_t::not_supported;
     *              _test_case.test(ret, __FUNCTION__, R"(check feature md "%s" [%08x])", feature, spec);
     *          };
     *          advisor->for_each_md(query_md);
     */
    return_t for_each_md(std::function<void(const char*, uint32)> f) const;
    return_t for_each_md(std::function<void(const hint_digest_t*)> f) const;

    ///////////////////////////////////////////////////////////////////////////
    // curve
    ///////////////////////////////////////////////////////////////////////////
    /**
     * @example
     *          auto query_curve = [&](const char* feature, uint32 spec) -> void {
     *              return_t ret = spec ? errorcode_t::success : errorcode_t::not_supported;
     *              _test_case.test(ret, __FUNCTION__, R"(check feature Elliptic Curve "%s" [%08x])", feature, spec);
     *          };
     *          advisor->for_each_curve(query_curve);
     */
    return_t for_each_curve(std::function<void(const char*, uint32)> f) const;
    return_t for_each_curve_hint(std::function<void(const hint_curve_t*)> f) const;
    /**
     * @brief hint
     * @param[in] nid - (uint32) see ec_curve_t
     *          NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1, NID_ED25519, NID_ED448, NID_X25519, NID_X448
     * @return Pointer to the matching elliptic-curve hint, or nullptr when nid is not registered.
     * @sa hintof_curve
     */
    const hint_curve_t* hintof_curve_nid(uint32 nid) const;

    /**
     * @brief hint (syn. hintof_curve)
     * @param[in] name - (const char*)
     * @remarks cover NIST, X9.62, X9.63, SEC
     */
    const hint_curve_t* hintof_curve_name(const char* name) const;
    const hint_curve_t* hintof_curve_name(const std::string& name) const;
    /**
     * @brief hint (syn. hintof_curve_name)
     * @param[in] curve - (const char*)
     *          "P-256" series, "Ed25519", "Ed448", "X25519", "X448"
     * @return Pointer to the matching elliptic-curve hint, or nullptr when curve is not registered.
     * @sa hintof_curve_nid
     * @remarks cover NIST, X9.62, X9.63, SEC
     */
    const hint_curve_t* hintof_curve(const char* curve) const;
    const hint_curve_t* hintof_curve(const std::string& curve) const;
    /*
     * @brief   hint
     * @return  return nullptr if pkey is not EC_KEY
     */
    const hint_curve_t* hintof_curve_eckey(const EVP_PKEY* pkey) const;
    /**
     * @brief nid
     * @param[in] curve - (const char*) P-256, P-384, P521, Ed25519, Ed448, X25519, X448
     * @param[out] nid - (uint32&)
     *    415 : NID_X9_62_prime256v1 (prime256v1)
     *    715 : NID_secp384r1 (secp384r1)
     *    716 : NID_secp521r1 (secp521r1)
     *    1034: NID_X25519
     *    1035: NID_X448
     *    1087: NID_ED25519
     *    1088: NID_ED448
     * @return error code (see error.hpp)
     * @remarks
     *      if following method needed, use nidof_evp_pkey
     *      >> return_t nidof_ec_curve (EVP_PKEY* pkey, uint32& nid);
     */
    return_t nidof_ec_curve(const char* curve, uint32& nid) const;

    /**
     * @brief kty
     * @param[in] curve - (const char*) P-256, P-384, P521, Ed25519, Ed448, X25519, X448
     * @param[out] kty - (uint32&)
     * @return error code (see error.hpp)
     * @remarks
     *          --------------------------------+----------------
     *          P-256, P-384, P521              | crypto_kty_t::kty_ec
     *          Ed25519, Ed448, X25519, X448    | crypto_kty_t::kty_okp
     *          --------------------------------+----------------
     */
    return_t ktyof_ec_curve(const char* curve, uint32& kty) const;
    /**
     * @brief kty
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[out] kty - (std::string&)
     *          oct
     *          RSA
     *          EC
     *          OKP
     * @return error code (see error.hpp)
     */
    return_t ktyof_ec_curve(const EVP_PKEY* pkey, std::string& kty) const;
    /**
     * @brief kty
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[out] kty - (crypto_kty_t&) crypto_kty_t::kty_oct, crypto_kty_t::kty_rsa, crypto_kty_t::kty_ec, crypto_kty_t::kty_okp
     * @return error code (see error.hpp)
     */
    // return_t ktyof_ec_curve(const EVP_PKEY* pkey, crypto_kty_t& kty) const;
    /**
     * @brief "alg" from key
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[out] curve_name - (std::string&)
     *          "P-256", "P384", "P-521", "Ed25519", "Ed448", "X25519", "X448"
     * @return error code (see error.hpp)
     * @example
     *          if (kindof_ecc (pkey)) {
     *              advisor->nameof_ec_curve (pkey, curve_name);
     *          }
     */
    return_t nameof_ec_curve(const EVP_PKEY* pkey, std::string& curve_name) const;
    // return_t nameof_ec_curve(uint32 nid, std::string& curve_name) const;

    ///////////////////////////////////////////////////////////////////////////
    // sign
    ///////////////////////////////////////////////////////////////////////////
    hash_algorithm_t get_algorithm(signature_t sig) const;
    hash_algorithm_t get_algorithm(jws_t sig) const;

    /**
     * @brief hint
     * @param[in] sig - (signature_t)
     *          signature_t::hs256 series, signature_t::rs256 series, signature_t::es256 series, signature_t::ps256 series, signature_t::eddsa
     * @return Pointer to the matching signature hint, or nullptr when sig is not registered.
     */
    const hint_signature_t* hintof_signature(signature_t sig) const;
    /**
     * @brief kind of
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] sig - (signature_t)
     * @return True when pkey is compatible with the specified signature scheme; false otherwise.
     */
    bool is_kindof(const EVP_PKEY* pkey, signature_t sig) const;

    /** @brief ECDSA R/S component width in bytes, derived from the EC group order. */
    uint16 unitsizeof_ecdsa(const EVP_PKEY* pkey) const;
    /** @brief Fixed-width ECDSA signature size (R || S) in bytes. */
    uint16 sizeof_ecdsa(const EVP_PKEY* pkey) const;
    uint16 sizeof_signature(signature_t sig) const;

    /**
     * @brief TLS signature scheme
     * @param[in] scheme - (uint16) tls_sigscheme_t
     */
    const hint_sigscheme_t* hintof_sigscheme(signature_t scheme) const;
    const hint_sigscheme_t* hintof_sigscheme(tls_sigscheme_t scheme) const;
    const hint_sigscheme_t* hintof_sig_nid(uint32 nid) const;
    const hint_sigscheme_t* hintof_sigscheme(const char* scheme) const;
    const hint_sigscheme_t* hintof_sigscheme(const std::string& scheme) const;

    return_t for_each_sigscheme(std::function<void(tls_sigscheme_t, uint32)> f) const;
    return_t for_each_sigscheme(std::function<void(const hint_sigscheme_t*)> f) const;

    ///////////////////////////////////////////////////////////////////////////
    // key
    ///////////////////////////////////////////////////////////////////////////

    /**
     * @brief   kty
     * @param[in] kty - (crypto_kty_t)
     * @param[out] name - (std::string&)
     */
    return_t nameof_kty(crypto_kty_t kty, std::string& name) const;
    const char* nameof_kty(crypto_kty_t kty) const;
    crypto_kty_t ktyof_nid(uint32 nid) const;
    crypto_kty_t ktyof_name(const std::string& name) const;
    return_t ktyof_evp_pkey(const EVP_PKEY* pkey, crypto_kty_t& kty, uint32& nid) const;
    uint32 nidof_name(const std::string& name) const;

    // "x" to crypt_item_t::x
    crypt_item_t itemof(const std::string& name) const;
    // crypt_item_t::x to "x"
    const char* nameof(crypt_item_t item) const;
    // description of item
    const char* valueof_crypt_item(crypto_kty_t kty, crypt_item_t item) const;

    ///////////////////////////////////////////////////////////////////////////
    // JOSE
    ///////////////////////////////////////////////////////////////////////////

    /**
     * @brief   iteration helper methods  - algoritm encrypton signature
     * @example
     *          crypto_advisor* advisor = crypto_advisor::get_instance ();
     *
     *          auto lambda_jwa = [] (const hint_jose_encryption_t* item) -> void { printf ("    %s\n", item->alg_name); };
     *          auto lambda_jwe = [] (const hint_jose_encryption_t* item) -> void { printf ("    %s\n", item->alg_name); };
     *          auto lambda_jws = [] (const hint_signature_t* item) -> void { printf ("    %s\n", item->jws_name); };
     *
     *          advisor->for_each_jwa (lambda_jwa);
     *          advisor->for_each_jwe (lambda_jwe);
     *          advisor->for_each_jws (lambda_jws);
     */
    return_t for_each_jwa(std::function<void(const hint_jose_encryption_t*)> f) const;
    return_t for_each_jwe(std::function<void(const hint_jose_encryption_t*)> f) const;
    return_t for_each_jws(std::function<void(const hint_signature_t*)> f) const;

    /**
     * @brief hint
     * @param[in] alg - (jwa_t)
     *          jwa_t::rsa_1_5, jwa_t::rsa_oaep, jwa_t::rsa_oaep_256,jwa_t::a128kw series,
     *          jwa_t::ecdh_es, jwa_t::ecdh_es_a128kw series,
     *          jwa_t::a128gcmkw series, jwa_t::pbes2_hs256_a128kw series
     * @return Pointer to the matching JOSE algorithm hint, or nullptr when alg is not registered.
     * @example
     *          const hint_jose_encryption_t* alg_info = advisor->hintof_jose_algorithm (alg);
     */
    const hint_jose_encryption_t* hintof_jose_algorithm(jwa_t alg) const;
    /**
     * @brief hint
     * @param[in] enc - (jwe_t)
     *          jwe_t::a128cbc_hs256 series, jwe_t::a128gcm series
     * @return Pointer to the matching JWE encryption hint, or nullptr when enc is not registered.
     * @example
     *          const hint_jose_encryption_t* enc_info = advisor->hintof_jose_encryption (enc);
     */
    const hint_jose_encryption_t* hintof_jose_encryption(jwe_t enc) const;
    /**
     * @brief hint
     * @param[in] sig - (jws_t)
     *          jws_t::hs256 series, jws_t::rs256 series, jws_t::es256 series, jws_t::ps256 series, jws_t::eddsa
     * @return Pointer to the matching JWS signature hint, or nullptr when sig is not registered.
     */
    const hint_signature_t* hintof_jose_signature(jws_t sig) const;
    /**
     * @brief hint
     * @param[in] alg - (const char*)
     *          "RSA1_5", "RSA-OAEP", "RSA-OAEP-256",
     *          "A128KW" series,
     *          "ECDH-ES", "ECDH-ES+A128KW" series,
     *          "A128GCMKW" series,
     *          "PBES2-HS256+A128KW" series
     * @return Pointer to the matching JOSE algorithm hint, or nullptr when alg is not registered.
     */
    const hint_jose_encryption_t* hintof_jose_algorithm(const char* alg) const;
    /**
     * @brief hint
     * @param[in] enc - (const char*)
     *          "A128CBC-HS256" series, "A128GCM" series
     * @return Pointer to the matching JWE encryption hint, or nullptr when enc is not registered.
     */
    const hint_jose_encryption_t* hintof_jose_encryption(const char* enc) const;
    /**
     * @brief hint
     * @param[in] sig - (const char*)
     *          "HS256" series, "RS256" series, "ES256" series, "PS256" series, "EdDSA"
     * @return Pointer to the matching JWS signature hint, or nullptr when sig is not registered.
     */
    const hint_signature_t* hintof_jose_signature(const char* sig) const;
    /**
     * @brief JWA
     * @param[in] alg - (jwa_t)
     * @return The JWA algorithm name for alg, or nullptr when no mapping exists.
     *          RSA1_5
     *          RSA-OAEP
     *          RSA-OAEP-256
     *          A128KW
     *          A192KW
     *          A256KW
     *          dir
     *          ECDH-ES
     *          ECDH-ES+A128KW
     *          ECDH-ES+A192KW
     *          ECDH-ES+A256KW
     *          A128GCMKW
     *          A192GCMKW
     *          A256GCMKW
     *          PBES2-HS256+A128KW
     *          PBES2-HS384+A192KW
     *          PBES2-HS512+A256KW
     */
    const char* nameof_jose_algorithm(jwa_t alg) const;
    /**
     * @brief JWE
     * @param[in] enc - (jwe_t)
     * @return The JWE content-encryption name for enc, or nullptr when no mapping exists.
     *          A128CBC-HS256
     *          A192CBC-HS384
     *          A256CBC-HS512
     *          A128GCM
     *          A192GCM
     *          A256GCM
     */
    const char* nameof_jose_encryption(jwe_t enc) const;
    /**
     * @brief JWS
     * @param[in] sig - (jws_t)
     * @return The JWS signature algorithm name for sig, or nullptr when no mapping exists.
     *          HS256
     *          HS384
     *          HS512
     *          RS256
     *          RS384
     *          RS512
     *          ES256
     *          ES384
     *          ES512
     *          PS256
     *          PS384
     *          PS512
     *          EdDSA
     */
    const char* nameof_jose_signature(jws_t sig) const;
    /**
     * @brief type
     * @param[in] alg - (const char*)
     * @param[out] type - (jwa_t&)
     * @remarks
     *          --------------------+-----------------------------
     *          "RSA1_5"            | jwa_t::rsa_1_5
     *          "RSA-OAEP"          | jwa_t::rsa_oaep
     *          "RSA-OAEP-256"      | jwa_t::rsa_oaep_256
     *          "A128KW"            | jwa_t::a128kw
     *          "A192KW"            | jwa_t::a192kw
     *          "A256KW"            | jwa_t::a256kw
     *          "dir"               | jwa_t::dir
     *          "ECDH-ES"           | jwa_t::ecdh_es
     *          "ECDH-ES+A128KW"    | jwa_t::ecdh_es_a128kw
     *          "ECDH-ES+A192KW"    | jwa_t::ecdh_es_a192kw
     *          "ECDH-ES+A256KW"    | jwa_t::ecdh_es_a256kw
     *          "A128GCMKW"         | jwa_t::a128gcmkw
     *          "A192GCMKW"         | jwa_t::a192gcmkw
     *          "A256GCMKW"         | jwa_t::a256gcmkw
     *          "PBES2-HS256+A128KW"| jwa_t::pbes2_hs256_a128kw
     *          "PBES2-HS384+A192KW"| jwa_t::pbes2_hs384_a192kw
     *          "PBES2-HS512+A256KW"| jwa_t::pbes2_hs512_a256kw
     *          --------------------+-----------------------------
     */
    return_t typeof_jose_algorithm(const char* alg, jwa_t& type) const;
    /**
     * @brief type
     * @param[in] enc - (const char*)
     * @param[out] type - (jwe_t&)
     * @remarks
     *          --------------------+------------------------
     *          "A128CBC-HS256"     | jwe_t::a128cbc_hs256
     *          "A192CBC-HS384"     | jwe_t::a192cbc_hs384
     *          "A256CBC-HS512"     | jwe_t::a256cbc_hs512
     *          "A128GCM"           | jwe_t::a128gcm
     *          "A192GCM"           | jwe_t::a192gcm
     *          "A256GCM"           | jwe_t::a256gcm
     *          --------------------+------------------------
     */
    return_t typeof_jose_encryption(const char* enc, jwe_t& type) const;
    /**
     * @brief type
     * @param[in] sig - (const char*)
     * @param[out] type - (jws_t&)
     * @remarks
     *          --------------------+-----------
     *          "HS256"             | jws_t::hs256
     *          "HS384"             | jws_t::hs384
     *          "HS512"             | jws_t::hs512
     *          "RS256"             | jws_t::rs256
     *          "RS384"             | jws_t::rs384
     *          "RS512"             | jws_t::rs512
     *          "ES256"             | jws_t::es256
     *          "ES384"             | jws_t::es384
     *          "ES512"             | jws_t::es512
     *          "PS256"             | jws_t::ps256
     *          "PS384"             | jws_t::ps384
     *          "PS512"             | jws_t::ps512
     *          "EdDSA"             | jws_t::eddsa
     *          --------------------+-----------
     */
    return_t typeof_jose_signature(const char* sig, jws_t& type) const;
    /**
     * @brief kind of
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] group - (tls_group_t)
     * @return True when pkey is compatible with the specified TLS group; false otherwise.
     */
    bool is_kindof(const EVP_PKEY* pkey, tls_group_t group) const;
    /**
     * @brief kind of
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] alg - (jwa_t)
     * @return True when pkey is compatible with the specified JWA algorithm; false otherwise.
     */
    bool is_kindof(const EVP_PKEY* pkey, jwa_t alg) const;
    /**
     * @brief kind of
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] sig - (jws_t)
     * @return True when pkey is compatible with the specified JWS signature algorithm; false otherwise.
     */
    bool is_kindof(const EVP_PKEY* pkey, jws_t sig) const;
    /**
     * @brief kind of
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] alg - (const char*) JOSE algorithm/signature
     * @return True when pkey is compatible with the named JOSE algorithm or signature; false otherwise.
     */
    bool is_kindof(const EVP_PKEY* pkey, const char* alg) const;

    jws_t sigof(signature_t sig) const;

    signature_t sigof(jws_t sig) const;

    ///////////////////////////////////////////////////////////////////////////
    // COSE
    ///////////////////////////////////////////////////////////////////////////
    /**
     * @example
     *          auto query_cose = [&](const char* feature, uint32 spec) -> void {
     *              return_t ret = spec ? errorcode_t::success : errorcode_t::not_supported;
     *              _test_case.test(ret, __FUNCTION__, R"(check feature COSE "%s" [%08x])", feature, spec);
     *          };
     *          advisor->for_each_cose(query_cose);
     */
    return_t for_each_cose(std::function<void(const char*, uint32)> f) const;
    return_t for_each_cose(std::function<void(const hint_cose_algorithm_t*)> f) const;
    /**
     * @brief hint
     * @param[in] alg - (cose_alg_t)
     * @return Pointer to the matching COSE algorithm hint, or nullptr when alg is not registered.
     */
    const hint_cose_algorithm_t* hintof_cose_algorithm(cose_alg_t alg) const;
    const hint_cose_algorithm_t* hintof_cose_algorithm(int32 alg) const;
    /**
     * @brief hint
     * @param[in] alg - (const char*)
     * @return Pointer to the matching COSE algorithm hint, or nullptr when alg is not registered.
     */
    const hint_cose_algorithm_t* hintof_cose_algorithm(const char* alg) const;
    const hint_cose_algorithm_t* hintof_cose_algorithm(const std::string& alg) const;

    const hint_curve_t* hintof_curve(cose_ec_curve_t curve) const;

    /**
     * @brief COSE (name decribed in RFC)
     */
    const char* nameof_cose_algorithm(cose_alg_t alg) const;
    /**
     * @brief kind of
     * @param[in] pkey - (const EVP_PKEY*)
     * @param[in] alg - (cose_alg_t)
     * @return True when pkey is compatible with the specified COSE algorithm; false otherwise.
     */
    bool is_kindof(const EVP_PKEY* pkey, cose_alg_t alg) const;

    cose_kty_t cose_ktyof(crypto_kty_t kty) const;
    crypto_kty_t ktyof(cose_kty_t kty) const;

    crypt_category_t categoryof(cose_alg_t alg) const;
    signature_t sigof(cose_alg_t sig) const;

    cose_ec_curve_t cose_curveof(uint32 nid) const;
    uint32 nidof(cose_ec_curve_t curve) const;

    ///////////////////////////////////////////////////////////////////////////
    // TLS
    ///////////////////////////////////////////////////////////////////////////
    /**
     * @brief hint
     * @param[in] group - (uint16) TLS supported group
     * @return Pointer to the matching TLS curve hint, or nullptr when group is not registered.
     */
    const hint_curve_t* hintof_curve_tls_group(tls_group_t group) const;
    const hint_group_t* hintof_tls_group(tls_group_t group) const;
    const hint_group_t* hintof_tls_group(const std::string& name) const;
    void enum_tls_group(std::function<void(const hint_group_t*)> func) const;
    const hint_group_t* hintof_tls_group_nid(uint32 nid) const;

    return_t for_each_tls_group(std::function<void(tls_group_t, uint32)> f) const;
    return_t for_each_tls_group(std::function<void(const hint_group_t*)> f) const;

    ///////////////////////////////////////////////////////////////////////////
    // etc
    ///////////////////////////////////////////////////////////////////////////

    /**
     * query_feature("scrypt")
     *  in openssl-1.1.1 return false
     *  in openssl-3.0.x return true
     * features
     *   cipher
     *     aes-128-cbc, ...
     *     aria-128-cbc, ...
     *     bf-cbc, ...
     *     camellia-128-cbc, ...
     *     cast5-cbc, ...
     *     idea-cbc, ...
     *     rc2-cbc, ...
     *     rc5-cbc, ...
     *     sm4-cbc, ...
     *     seed-cbc, ...
     *     chacha20, chacha20-poly1305, ...
     *   digest
     *     md4, md5,
     *     sha1,
     *     sha224, sha256, sha384, sha512, sha2-512/224, sha2-512/256
     *     sha3-224, sha3-256, sha3-384, sha3-512,
     *     shake128, shake256, blake2b512, blake2s256,
     *     ripemd160, whirlpool
     *   JWA
     *     RSA1_5, RSA-OAEP, RSA-OAEP-256,
     *     A128KW, A192KW, A256KW,
     *     dir,
     *     ECDH-ES,
     *     ECDH-ES+A128KW, ECDH-ES+A192KW, ECDH-ES+A256KW,
     *     A128GCMKW, A192GCMKW, A256GCMKW,
     *     PBES2-HS256+A128KW, PBES2-HS384+A192KW, PBES2-HS512+A256KW
     *   JWE
     *     A128CBC-HS256, A192CBC-HS384, A256CBC-HS512
     *     A128GCM, A192GCM, A256GCM
     *   JWS
     *     HS256, HS384, HS512,
     *     RS256, RS384, RS512, RS1
     *     ES256, ES384, ES512, ES256K
     *     PS256, PS384, PS512,
     *     EdDSA
     *   COSE
     *     A128KW, A192KW, A256KW,
     *     direct,
     *     ES256, ES384, ES512, ES256K,
     *     RS256, RS384, RS512, RS1
     *     HS256/256, HS384/384, HS512/512, HS256/64
     *     EdDSA,
     *     direct+HKDF-SHA-256, direct+HKDF-SHA-512,
     *     direct+HKDF-AES-128, direct+HKDF-AES-256,
     *     SHA-1,
     *     SHA-256/64, SHA-256, SHA-512/256, SHA-384, SHA-512, SHAKE128, SHAKE256,
     *     ECDH-ES + HKDF-256, ECDH-ES + HKDF-512,
     *     ECDH-SS + HKDF-256, ECDH-SS + HKDF-512,
     *     ECDH-ES + A128KW, ECDH-ES + A192KW, ECDH-ES + A256KW,
     *     ECDH-SS + A128KW, ECDH-SS + A192KW, ECDH-SS + A256KW,
     *     RSA-PSS-256, RSA-PSS-384, RSA-PSS-512,
     *     RSA-OAEP, RSA-OAEP-256, RSA-OAEP-512,
     *     A128GCM, A192GCM, A256GCM,
     *     AES-CCM-16-64-128, AES-CCM-16-64-256, AES-CCM-64-64-128,
     *     AES-CCM-64-64-256, AES-CCM-16-128-128, AES-CCM-16-128-256,
     *     AES-CCM-64-128-128, AES-CCM-64-128-256, AES-MAC-128/64,
     *     AES-MAC-256/64, AES-MAC-128/128, AES-MAC-256/128,
     *     // ChaCha20/Poly1305, IV-GENERATION
     *   CURVE
     *     secp112r1 wap-wsg-idm-ecid-wtls6
     *     secp112r2
     *     secp128r1
     *     secp128r2
     *     ansip160k1 secp160k1
     *     ansip160r1 secp160r1 wap-wsg-idm-ecid-wtls7
     *     ansip160r2 secp160r2
     *     ansip192k1 secp192k1
     *     P-192 prime192v1 secp192r1
     *     ansip224k1 secp224k1
     *     P-224 ansip224r1 secp224r1 wap-wsg-idm-ecid-wtls12
     *     ansip256k1 secp256k1
     *     P-256 prime256v1 secp256r1
     *     P-384 ansip384r1 secp384r1
     *     P-521 ansip521r1 secp521r1
     *     sect113r1 wap-wsg-idm-ecid-wtls4
     *     sect113r2
     *     sect131r1
     *     sect131r2
     *     K-163 ansit163k1 sect163k1 wap-wsg-idm-ecid-wtls3
     *     ansit163r1 sect163r1
     *     B-163 ansit163r2 sect163r2
     *     ansit193r1 sect193r1
     *     sect193r2
     *     K-233 ansit233k1 sect233k1 wap-wsg-idm-ecid-wtls10
     *     B-233 ansit233r1 sect233r1 wap-wsg-idm-ecid-wtls11
     *     ansit239k1 sect239k1
     *     K-283 ansit283k1 sect283k1
     *     B-283 ansit283r1 sect283r1
     *     K-409 ansit409k1 sect409k1
     *     B-409 ansit409r1 sect409r1
     *     K-571 ansit571k1 sect571k1
     *     B-571 ansit571r1 sect571r1
     *     X25519
     *     X448
     *     Ed25519
     *     Ed448
     *     brainpoolP160r1
     *     brainpoolP160t1
     *     brainpoolP192r1
     *     brainpoolP192t1
     *     brainpoolP224r1
     *     brainpoolP224t1
     *     brainpoolP256r1
     *     brainpoolP256t1
     *     brainpoolP320r1
     *     brainpoolP320t1
     *     brainpoolP384r1
     *     brainpoolP384t1
     *     brainpoolP512r1
     *     brainpoolP512t1
     *   KDF
     *     scrypt
     *     argon2d, argon2i, argon2id
     *   ML-KEM
     *     ML-KEM-512, ML-KEM-768, ML-KEM-1024
     */
    uint32 query_feature(const char* feature, uint32 spec = 0) const;
    uint32 query_feature(const std::string& feature, uint32 spec = 0) const;
    bool check_minimum_version(unsigned long osslver) const;
    /**
     * @sa  advisor_feature_t
     */
    void for_each_features(std::function<void(const char* name, uint32 spec)> fn) const;

    /**
     * @brief   cookie secret
     * @param[in] key - (uint8) 0 reserved (for DTLS cookie)
     * @param[in] secret_size - (size_t)
     * @param[out] secret - (binary_t&)
     * @example
     *          advisor->get_cookie_secret(1, 16, secret); // generate 16 bytes
     *          advisor->get_cookie_secret(1, 16, secret); // read generated secret, secret_size ignored
     */
    void get_cookie_secret(uint8 key, size_t secret_size, binary_t& secret);

    std::string nameof_authenticated_encryption(uint16 code) const;

    ///////////////////////////////////////////////////////////////////////////
    // openssl-3.0 ENCODER
    ///////////////////////////////////////////////////////////////////////////

    return_t get_encoding_params(key_encoding_t encoding, key_encoding_params_t& enc) const;
    std::string nameof_encoding(key_encoding_t encoding) const;

   protected:
    return_t load();
    return_t build();
    return_t cleanup();

   private:
    crypto_advisor();

    static crypto_advisor _instance;

    /* data structures for a binary search */

    ///////////////////////////////////////////////////////////////////////////
    // crypt
    ///////////////////////////////////////////////////////////////////////////
    typedef std::map<crypt_algorithm_t, const hint_blockcipher_t*> blockcipher_map_t; /* pair (alg, hint_blockcipher_t*) */
    struct cipher_fetch_block_t {
        EVP_CIPHER* cipher;
        const hint_cipher_t* hint;

        cipher_fetch_block_t() : cipher(nullptr), hint(nullptr) {}
        cipher_fetch_block_t(EVP_CIPHER* c, const hint_cipher_t* h) : cipher(c), hint(h) {}
    };
    typedef std::map<crypto_scheme_t, cipher_fetch_block_t> cipher_fetch_map_t; /* pair (alg+mode, cipher_fetch_block_t) */
    typedef std::map<const EVP_CIPHER*, const hint_cipher_t*> evp_cipher_map_t;
    typedef std::map<std::string, const hint_cipher_t*> cipher_byname_map_t; /* "aes-256-cbc" to hint_cipher_t* */
    typedef std::map<crypto_scheme_t, const hint_cipher_t*> cipher_scheme_map_t;
    blockcipher_map_t _blockcipher_map;
    cipher_fetch_map_t _cipher_fetch_map;
    evp_cipher_map_t _evp_cipher_map;
    cipher_byname_map_t _cipher_byname_map;
    cipher_scheme_map_t _cipher_scheme_map;
    ///////////////////////////////////////////////////////////////////////////
    // digest
    ///////////////////////////////////////////////////////////////////////////
    struct md_fetch_block_t {
        EVP_MD* md;
        const hint_digest_t* hint;

        md_fetch_block_t() : md(nullptr), hint(nullptr) {}
        md_fetch_block_t(EVP_MD* m, const hint_digest_t* h) : md(m), hint(h) {}
    };
    typedef std::map<hash_algorithm_t, md_fetch_block_t> md_fetch_map_t; /* pair (alg+mode, md_fetch_block_t) */
    typedef std::map<std::string, const hint_digest_t*> md_byname_map_t; /* "sha256" to hint_digest_t* */
    md_fetch_map_t _md_fetch_map;
    md_byname_map_t _md_byname_map;
    ///////////////////////////////////////////////////////////////////////////
    // curve
    ///////////////////////////////////////////////////////////////////////////
    typedef std::map<std::string, const hint_curve_t*> curve_name_map_t;
    typedef std::map<uint32, const hint_curve_t*> nid2curve_map_t;
    curve_name_map_t _curve_name_map;
    nid2curve_map_t _nid2curve_map;
    ///////////////////////////////////////////////////////////////////////////
    // sign
    ///////////////////////////////////////////////////////////////////////////
    typedef std::map<signature_t, const hint_signature_t*> signature_map_t;
    typedef std::map<std::string, const hint_signature_t*> signature_byname_map_t;
    signature_map_t _crypt_sig_map;
    signature_byname_map_t _sig_byname_map;
    typedef std::map<signature_t, const hint_sigscheme_t*> hint_signature_map_t;
    typedef std::map<tls_sigscheme_t, const hint_sigscheme_t*> hint_sigscheme_map_t;
    hint_signature_map_t _hint_signature_map;
    hint_sigscheme_map_t _hint_sigscheme_map;
    typedef std::map<uint32, const hint_sigscheme_t*> hint_sigscheme_nid_map_t;
    typedef std::map<std::string, const hint_sigscheme_t*> hint_sigscheme_name_map_t;
    hint_sigscheme_nid_map_t _hint_sigscheme_nid_map;
    hint_sigscheme_name_map_t _hint_sigscheme_name_map;
    ///////////////////////////////////////////////////////////////////////////
    // key
    ///////////////////////////////////////////////////////////////////////////
    typedef std::map<crypto_kty_t, const hint_kty_name_t*> kty_name_t;
    kty_name_t _kty_names;

    // except CRYPT_ITEM_XGROUP_ALIAS_xxx
    typedef std::map<crypt_item_t, std::string> crypt_item_name_map_t;
    typedef std::map<std::string, crypt_item_t> crypt_item_name_rev_map_t;
    crypt_item_name_map_t _crypt_item_name_map;
    crypt_item_name_rev_map_t _crypt_item_name_rev_map;
    // CRYPT_ITEM_XGROUP_ALIAS_xxx by kty
    typedef std::map<crypto_kty_t, std::map<crypt_item_t, std::string>> crypt_item_dict_map_t;
    crypt_item_dict_map_t _crypt_item_dict;
    ///////////////////////////////////////////////////////////////////////////
    // JOSE
    ///////////////////////////////////////////////////////////////////////////
    typedef std::map<jwa_t, const hint_jose_encryption_t*> jwa_map_t;
    typedef std::map<jwe_t, const hint_jose_encryption_t*> jwe_map_t;
    typedef std::multimap<uint32, const hint_signature_t*> jose_signature_bynid_map_t;
    typedef std::map<std::string, const hint_jose_encryption_t*> jose_encryption_byname_map_t;
    typedef std::map<std::string, const hint_curve_t*> jose_nid_bycurve_map_t;
    typedef std::map<uint32, const hint_curve_t*> jose_curve_bynid_map_t;
    typedef std::map<signature_t, jws_t> sig2jws_map_t;
    typedef std::map<jws_t, signature_t> jws2sig_map_t;
    jwa_map_t _alg_map;
    jwe_map_t _enc_map;
    typedef std::map<jws_t, const hint_signature_t*> jose_signature_map_t;
    jose_signature_map_t _jose_sig_map;
    jose_signature_bynid_map_t _sig_bynid_map;
    jose_encryption_byname_map_t _alg_byname_map;
    jose_encryption_byname_map_t _enc_byname_map;
    jose_nid_bycurve_map_t _nid_bycurve_map;
    jose_curve_bynid_map_t _curve_bynid_map;
    sig2jws_map_t _sig2jws_map;
    jws2sig_map_t _jws2sig_map;
    ///////////////////////////////////////////////////////////////////////////
    // COSE
    ///////////////////////////////////////////////////////////////////////////
    typedef std::map<int32, const hint_cose_algorithm_t*> cose_algorithm_map_t;
    typedef std::map<cose_ec_curve_t, const hint_curve_t*> cose_curve_map_t;
    typedef std::map<std::string, const hint_cose_algorithm_t*> cose_algorithm_byname_map_t;
    typedef std::map<crypto_kty_t, cose_kty_t> kty2cose_map_t;
    typedef std::map<cose_kty_t, crypto_kty_t> cose2kty_map_t;
    typedef std::map<signature_t, cose_alg_t> sig2cose_map_t;
    typedef std::map<cose_alg_t, signature_t> cose2sig_map_t;
    cose_algorithm_map_t _cose_alg_map;
    cose_curve_map_t _cose_curve_map;
    cose_algorithm_byname_map_t _cose_algorithm_byname_map;
    kty2cose_map_t _kty2cose_map;
    cose2kty_map_t _cose2kty_map;
    sig2cose_map_t _sig2cose_map;
    cose2sig_map_t _cose2sig_map;
    ///////////////////////////////////////////////////////////////////////////
    // TLS
    ///////////////////////////////////////////////////////////////////////////
    typedef std::map<tls_group_t, const hint_group_t*> tls_group_map_t;
    typedef std::map<std::string, const hint_group_t*> tls_group_name_map_t;
    typedef std::map<tls_group_t, const hint_curve_t*> tls_group_curve_map_t;
    typedef std::map<uint32, const hint_group_t*> tls_group_nid_map_t;
    tls_group_map_t _tls_group_map;
    tls_group_nid_map_t _tls_group_nid_map;
    tls_group_name_map_t _tls_group_name_map;
    tls_group_curve_map_t _tls_group_curve_map;
    ///////////////////////////////////////////////////////////////////////////
    // etc
    ///////////////////////////////////////////////////////////////////////////
    std::map<std::string, uint32> _features;
    std::map<std::string, uint32> _versions;
    std::map<uint8, binary_t> _cookie_secret;
    std::map<uint16, std::string> _ae_names;  // authenticated_encryption_flag_t
    ///////////////////////////////////////////////////////////////////////////
    int _flag;

    critical_section _lock;
};

typedef struct _openssl_evp_cipher_method_older_t {
    const EVP_CIPHER* _cipher;
    hint_cipher_t hint;
} evp_cipher_ossl1_methods;

///////////////////////////////////////////////////////////////////////////
extern const hint_cipher_t evp_cipher_methods[];
extern const evp_cipher_ossl1_methods ossl1_aes_wrap_methods[];
extern const hint_blockcipher_t hint_blockciphers[];
extern const size_t sizeof_evp_cipher_methods;
extern const size_t sizeof_ossl1_aes_wrap_methods;
extern const size_t sizeof_hint_blockciphers;
///////////////////////////////////////////////////////////////////////////
extern const hint_digest_t evp_md_methods[];
extern const size_t sizeof_evp_md_methods;
///////////////////////////////////////////////////////////////////////////
extern const hint_curve_t hint_curves[];
extern const size_t sizeof_hint_curves;
///////////////////////////////////////////////////////////////////////////
extern const hint_signature_t hint_signatures[];
extern const size_t sizeof_hint_signatures;
///////////////////////////////////////////////////////////////////////////
extern const hint_sigscheme_t hint_sigschemes[];
extern const size_t sizeof_hint_sigschemes;
///////////////////////////////////////////////////////////////////////////
extern const hint_kty_name_t hint_kty_names[];
extern const size_t sizeof_hint_kty_names;
///////////////////////////////////////////////////////////////////////////
extern const hint_jose_encryption_t hint_jose_algorithms[];
extern const hint_jose_encryption_t hint_jose_encryptions[];
extern const size_t sizeof_hint_jose_algorithms;
extern const size_t sizeof_hint_jose_encryptions;
///////////////////////////////////////////////////////////////////////////
extern const hint_cose_group_t hint_cose_groups[];
extern const hint_cose_algorithm_t hint_cose_algorithms[];
extern const size_t sizeof_hint_cose_groups;
extern const size_t sizeof_hint_cose_algorithms;
///////////////////////////////////////////////////////////////////////////
extern const hint_group_t hint_groups[];
extern const size_t sizeof_hint_groups;
///////////////////////////////////////////////////////////////////////////

}  // namespace crypto
}  // namespace hotplace

#endif
