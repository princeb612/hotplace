/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   json_object_encryption.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 7516 JSON Web Encryption (JWE)
 *  RFC 7518 JSON Web Algorithms (JWA)
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_JOSE_JSONOBJECTENCRYPTION__
#define __HOTPLACE_SDK_CRYPTO_JOSE_JSONOBJECTENCRYPTION__

#include <hotplace/sdk/crypto/jose/types.hpp>

namespace hotplace {
namespace crypto {

class HOTPLACE_CRYPTO_API json_object_encryption {
   public:
    json_object_encryption();
    ~json_object_encryption();

    /**
     * @brief encrypt
     * @param[in] context - (jose_context_t*)
     * @param[in] enc - (jwe_t)
     * @param[in] alg - (jwa_t) support all algorithms including jwa_t::dir, jwa_t::ecdh_es
     * @param[in] input - (const binary_t&)
     * @param[out] output - (std::string&)
     * @param[in] type - (jose_serialization_t optional)
     * @return error code (see error.hpp)
     * @example
     *          json_web_key jwk;
     *          crypto_key crypto_pubkey;
     *          crypto_key crypto_privkey;
     *          jwk.load_file (&crypto_pubkey, "rfc7520_pub.jwk", 0);
     *          jwk.load_file (&crypto_privkey, "rfc7520_priv.jwk", 0);
     *
     *          json_object_signing_encryption jose;
     *          jose_context_t* handle_encrypt = nullptr;
     *          jose_context_t* handle_decrypt = nullptr;
     *          jose.open (&handle_encrypt, &crypto_pubkey);
     *          jose.open (&handle_decrypt, &crypto_privkey);
     *          ret = jose.encrypt (handle_encrypt, jwe_t::a128cbc_hs256, jwa_t::ecdh_es, to_string (input), encrypted, jose_serialization_t::jose_json);
     *          ret = jose.decrypt (handle_decrypt, encrypted, output, result);
     *          jose.close (handle_encrypt);
     *          jose.close (handle_decrypt);
     */
    static return_t encrypt(jose_context_t* context, jwe_t enc, jwa_t alg, const binary_t& input, std::string& output,
                            jose_serialization_t type = jose_serialization_t::jose_compact);
    static return_t encrypt(jose_context_t* context, jwe_t enc, jwa_t alg, const std::string& input, std::string& output,
                            jose_serialization_t type = jose_serialization_t::jose_compact);
    /**
     * @brief encrypt
     * @param[in] context - (jose_context_t*)
     * @param[in] enc - (jwe_t)
     * @param[in] algs - (const std::list<jwa_t>&)
     *  do not support jwa_t::dir, jwa_t::ecdh_es
     *  case "dir"
     *      read cek from HMAC key and then make it the only one cek
     *      protected, iv, ciphertext, tag, recipients:[ header {alg:dir}, encrypted_key(empty) ]
     *
     *  case "ECDH-ES"
     *      read cek using ECDH-ES
     *      protected, iv, ciphertext, tag, recipients:[ header {alg:ECDH-ES, epk}, encrypted_key ]
     * @param[in] input - (const binary_t&)
     * @param[out] output - (std::string&)
     * @param[in] type - (jose_serialization_t optional)
     * @return error code (see error.hpp)
     * @example
     *          json_web_key jwk;
     *          crypto_key crypto_pubkey;
     *          jwk.load_file (&crypto_pubkey, "rfc7520_pub.jwk", 0);
     *
     *          json_object_signing_encryption jose;
     *          jose_context_t* handle_encrypt = nullptr;
     *          jose.open (&handle_encrypt, &crypto_pubkey);
     *          std::list<jwa_t> algs;
     *          algs.push_back (jwa_t::rsa_1_5);
     *          algs.push_back (jwa_t::rsa_oaep);
     *          algs.push_back (jwa_t::rsa_oaep_256);
     *          algs.push_back (jwa_t::a128kw);
     *          algs.push_back (jwa_t::a192kw);
     *          algs.push_back (jwa_t::a256kw);
     *          algs.push_back (jwa_t::ecdh_es_a128kw);
     *          algs.push_back (jwa_t::ecdh_es_a192kw);
     *          algs.push_back (jwa_t::ecdh_es_a256kw);
     *          algs.push_back (jwa_t::a128gcmkw);
     *          algs.push_back (jwa_t::a192gcmkw);
     *          algs.push_back (jwa_t::a256gcmkw);
     *          algs.push_back (jwa_t::pbes2_hs256_a128kw);
     *          algs.push_back (jwa_t::pbes2_hs384_a192kw);
     *          algs.push_back (jwa_t::pbes2_hs512_a256kw);
     *          ret = jose.encrypt (handle_encrypt, jwe_t::a128cbc_hs256, algs, to_string (input), encrypted, jose_serialization_t::jose_json);
     *          jose.close (handle_encrypt);
     */
    static return_t encrypt(jose_context_t* context, jwe_t enc, const std::list<jwa_t>& algs, const binary_t& input, std::string& output,
                            jose_serialization_t type = jose_serialization_t::jose_compact);
    static return_t encrypt(jose_context_t* context, jwe_t enc, const std::list<jwa_t>& algs, const std::string& input, std::string& output,
                            jose_serialization_t type = jose_serialization_t::jose_compact);
    /**
     * @brief decrypt
     * @param[in] context - (jose_context_t*)
     * @param[in] input - (const std::string&)
     * @param[out] output - (binary_t&)
     * @param[out] result - (bool&)
     * @return error code (see error.hpp)
     * @example
     *          json_web_key jwk;
     *          crypto_key crypto_privkey;
     *          jwk.load_file (&crypto_privkey, "rfc7520_priv.jwk", 0);
     *
     *          json_object_signing_encryption jose;
     *          jose_context_t* handle_decrypt = nullptr;
     *          jose.open (&handle_decrypt, &crypto_privkey);
     *          ret = jose.decrypt (handle_decrypt, encrypted, output, result);
     *          jose.close (handle_decrypt);
     */
    static return_t decrypt(jose_context_t* context, const std::string& input, binary_t& output, bool& result);

   protected:
    /**
     * @brief encrypt
     * @param[in] handle - (jose_context_t*) see json_object_signing_encryption::open and close
     * @param[in] enc - (jwe_t)
     * @param[in] alg - (jwa_t)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @return error code (see error.hpp)
     * @remarks see json_object_signing_encryption::encrypt
     */
    static return_t doencrypt(jose_context_t* handle, jwe_t enc, jwa_t alg, const binary_t& input, binary_t& output);
    /**
     * @brief decrypt
     * @param[in] handle - (jose_context_t*) Open JOSE context.
     * @param[in] enc - (jwe_t)
     * @param[in] alg - (jwa_t)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @return error code (see error.hpp)
     * @remarks see json_object_signing_encryption::decrypt
     */
    static return_t dodecrypt(jose_context_t* handle, jwe_t enc, jwa_t alg, const binary_t& input, binary_t& output);
    /**
     * @brief decrypt
     * @param[in] handle - (jose_context_t*) Open JOSE context.
     * @param[in] enc - (jwe_t)
     * @param[in] alg - (jwa_t)
     * @param[in] kid - (const char*)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @return error code (see error.hpp)
     * @remarks see json_object_signing_encryption::decrypt
     */
    static return_t dodecrypt(jose_context_t* handle, jwe_t enc, jwa_t alg, const char* kid, const binary_t& input, binary_t& output);

    /**
     * @brief constraints
     * @param[in] alg - (jwa_t)
     * @param[in] pkey - (const EVP_PKEY*)
     */
    static return_t check_constraints(jwa_t alg, const EVP_PKEY* pkey);

    class composer {
       public:
        composer();
        /**
         * @brief write
         * @param[in] context - (jose_context_t*)
         * @param[out] output - (std::string&)
         * @param[in] type - (jose_serialization_t optional)
         */
        static return_t compose_encryption(jose_context_t* context, std::string& output, jose_serialization_t type = jose_serialization_t::jose_compact);
        /**
         * @brief update tag after AESGCMKW
         * @param[in] source_encoded - (const std::string&)
         * @param[in] tag - (const binary_t&)
         * @param[out] aad - (binary_t&)
         * @param[out] output_encoded - (std::string&)
         */
        static return_t compose_encryption_aead_header(const std::string& source_encoded, const binary_t& tag, binary_t& aad, std::string& output_encoded);
        /**
         * @brief encryption
         * @param[in] enc - (jwe_t)
         * @param[in] algs - (std::list<jwa_t> const&)
         * @remarks
         *          compose recipient and header
         *          see also docompose_protected_header, docompose_encryption_recipient_random
         */
        static return_t compose_encryption_dorandom(jose_context_t* context, jwe_t enc, std::list<jwa_t> const& algs);
        /**
         * @brief parse
         * @param[in] context - (jose_context_t*)
         * @param[in] input - (const char*) compact, flattened, serialization
         */
        static return_t parse_decryption(jose_context_t* context, const char* input);

       protected:
        /**
         * @brief header
         * @param[out] header - (binary_t&)
         * @param[in] enc - (jwe_t)
         * @param[in] alg - (jwa_t)
         * @param[in] flag - (jose_compose_t)
         * @param[in] kid - (const std::string&)
         * @param[in] flags - (uint32 optional) see setoption
         * @remarks
         *      docompose_protected_header (header, jwe_t::a128cbc_hs256, jwa_t::unknown, jose_compose_t::jose_enc_alg, "");
         */
        static return_t docompose_protected_header(binary_t& header, jwe_t enc, jwa_t alg, jose_compose_t flag, const std::string& kid, uint32 flags = 0);
        /**
         * @brief header
         * @param[out] header - (binary_t&)
         * @param[in] enc - (jwe_t)
         * @param[in] alg - (jwa_t)
         * @param[in] flag - (jose_compose_t)
         * @param[in] kid - (const std::string&)
         * @param[in] datamap - (crypt_datamap_t&)
         * @param[in] variantmap - (crypt_variantmap_t&)
         * @param[in] flags - (uint32 optional) see setoption
         */
        static return_t docompose_encryption_header_parameter(binary_t& header, jwe_t enc, jwa_t alg, jose_compose_t flag, const std::string& kid,
                                                              crypt_datamap_t& datamap, crypt_variantmap_t& variantmap, uint32 flags = 0);
        /**
         * @brief recipient
         * @param[in] alg - (jwa_t)
         * @param[in] pkey - (const EVP_PKEY*)
         * @param[out] recipient - (jose_recipient_t&)
         * @param[out] datamap - (crypt_datamap_t&)
         * @param[out] variantmap - (crypt_variantmap_t&)
         * @remarks
         *      read from key or generate random value
         *
         *      jwa_group_t::ecdh, jwa_group_t::ecdh_aeskw : epk
         *      jwa_group_t::aesgcmkw : iv, tag
         *      jwa_group_t::pbes_hs_aeskw : p2s, p2c
         */
        static return_t docompose_encryption_recipient_random(jwa_t alg, const EVP_PKEY* pkey, jose_recipient_t& recipient, crypt_datamap_t& datamap,
                                                              crypt_variantmap_t& variantmap);
        /**
         * @brief decrypt
         * @param[in] context - (jose_context_t*)
         * @param[in] protected_header - (const char*)
         * @param[in] encrypted_key - (const char*)
         * @param[in] iv - (const char*)
         * @param[in] ciphertext - (const char*)
         * @param[in] tag - (const char*)
         * @param[in] json_root - (void*)
         * @param[out] type - (jwe_t&)
         * @param[out] item - (jose_encryption_t&)
         */
        static return_t doparse_decryption(jose_context_t* context, const char* protected_header, const char* encrypted_key, const char* iv, const char* ciphertext,
                                           const char* tag, void* json_root, jwe_t& type, jose_encryption_t& item);
        /**
         * @brief decrypt
         * @param[in] context - (jose_context_t*)
         * @param[in] protected_header - (const char*)
         * @param[in] encrypted_key - (const char*)
         * @param[in] json_root - (void*)
         * @param[in] json_recipient_header - (void*)
         * @param[out] type - (jwa_t&)
         * @param[out] recipient - (jose_recipient_t&)
         */
        static return_t doparse_decryption_recipient(jose_context_t* context, const char* protected_header, const char* encrypted_key, void* json_root,
                                                     void* json_recipient_header, jwa_t& type, jose_recipient_t& recipient);
    };
};

}  // namespace crypto
}  // namespace hotplace

#endif
