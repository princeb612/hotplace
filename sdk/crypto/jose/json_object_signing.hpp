/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   json_object_signing.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 7515 JSON Web Signature (JWS)
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_JOSE_JSONOBJECTSIGNING__
#define __HOTPLACE_SDK_CRYPTO_JOSE_JSONOBJECTSIGNING__

#include <hotplace/sdk/crypto/jose/types.hpp>

namespace hotplace {
namespace crypto {

class HOTPLACE_CRYPTO_API json_object_signing {
   public:
    json_object_signing();
    ~json_object_signing();

    /**
     * @brief sign
     * @param[in] context - (jose_context_t*)
     * @param[in] method - (jws_t)
     * @param[in] input - (const std::string&)
     * @param[out] output - (std::string&)
     * @param[in] type - (jose_serialization_t optional)
     * @return error code (see error.hpp)
     * @example
     *          json_web_key jwk;
     *          crypto_key crypto_key;
     *          jwk.load_file (&crypto_key, "rfc7515.jwk", 0);
     *          json_object_signing_encryption jose;
     *          bool result = false;
     *          std::string jws_result;
     *
     *          jose_context_t* jose_context = nullptr;
     *          jose.open (&jose_context, &crypto_key);
     *          jose.sign (jose_context, jws_t::hs256, claim, jws_result);
     *          jose.verify (jose_context, jws_result, result);
     *          jose.close (jose_context);
     */
    static return_t sign(jose_context_t* context, jws_t method, const std::string& input, std::string& output,
                         jose_serialization_t type = jose_serialization_t::jose_compact);
    /**
     * @brief sign
     * @param[in] context - (jose_context_t*)
     * @param[in] methods - (std::list <jws_t> const&)
     * @param[in] input - (const std::string&)
     * @param[out] output - (std::string&)
     * @param[in] type - (jose_serialization_t optional)
     * @return error code (see error.hpp)
     * @example
     *          json_web_key jwk;
     *          crypto_key crypto_key;
     *          jwk.load_file (&crypto_key, "rfc7515.jwk", 0);
     *          json_object_signing_encryption jose;
     *          bool result = false;
     *          std::string jws_result;
     *          std::list <jws_t> methods;
     *          methods.push_back (jws_t::hs256);
     *          methods.push_back (jws_t::rs256);
     *          methods.push_back (jws_t::es256);
     *
     *          jose_context_t* jose_context = nullptr;
     *          jose.open (&jose_context, &crypto_key);
     *          jose.sign (jose_context, methods, claim, jws_result);
     *          jose.verify (jose_context, jws_result, result);
     *          jose.close (jose_context);
     */
    static return_t sign(jose_context_t* context, std::list<jws_t> const& methods, const std::string& input, std::string& output,
                         jose_serialization_t type = jose_serialization_t::jose_compact);
    /**
     * @brief sign
     * @param[in] context - (jose_context_t*)
     * @param[in] protected_header - (const std::string&)
     * @param[in] input - (const std::string&)
     * @param[out] output - (std::string&)
     * @param[in] type - (jose_serialization_t optional)
     * @return error code (see error.hpp)
     * @example
     *          json_web_key jwk;
     *          crypto_key crypto_key;
     *          jwk.load_file (&crypto_key, "rfc7515.jwk", 0);
     *          json_object_signing_encryption jose;
     *          bool result = false;
     *          std::string jws_result;
     *
     *          jose_context_t* jose_context = nullptr;
     *          jose.open (&jose_context, &crypto_key);
     *          jose.sign (jose_context, (char*) hs256_header, claim, jws_result);
     *          jose.verify (jose_context, jws_result, result);
     *          jose.close (jose_context);
     */
    static return_t sign(jose_context_t* context, const std::string& protected_header, const std::string& input, std::string& output,
                         jose_serialization_t type = jose_serialization_t::jose_compact);
    /**
     * @brief sign
     * @param[in] context - (jose_context_t*)
     * @param[in] headers - (std::list<std::string> const&)
     * @param[in] input - (const std::string&)
     * @param[out] output - (std::string&)
     * @param[in] type - (jose_serialization_t optional)
     * @return error code (see error.hpp)
     */
    static return_t sign(jose_context_t* context, std::list<std::string> const& headers, const std::string& input, std::string& output,
                         jose_serialization_t type = jose_serialization_t::jose_compact);
    /**
     * @brief verify
     * @param[in] context - (jose_context_t*)
     * @param[in] input - (const std::string&)
     * @param[out] result - (bool&)
     * @return error code (see error.hpp)
     */
    static return_t verify(jose_context_t* context, const std::string& input, bool& result);

   protected:
    /**
     * @brief sign
     * @param[in] key - (crypto_key*)
     * @param[in] method - (jws_t)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @remarks see json_object_signing_encryption::sign
     */
    static return_t dosign(crypto_key* key, jws_t method, const binary_t& input, binary_t& output);
    /**
     * @brief sign and return signature and kid
     * @param[in] key - (crypto_key*)
     * @param[in] method - (jws_t)
     * @param[in] input - (const binary_t&)
     * @param[out] output - (binary_t&)
     * @param[out] kid - (std::string&)
     * @remarks see json_object_signing_encryption::sign
     */
    static return_t dosign(crypto_key* key, jws_t method, const binary_t& input, binary_t& output, std::string& kid);
    /**
     * @brief verify
     * @param[in] key - (crypto_key*)
     * @param[in] method - (jws_t)
     * @param[in] input - (const binary_t&)
     * @param[in] output - (const binary_t&)
     * @param[out] result - (bool&)
     * @remarks see json_object_signing_encryption::verify
     */
    static return_t doverify(crypto_key* key, jws_t method, const binary_t& input, const binary_t& output, bool& result);
    /**
     * @brief verify with kid
     * @param[in] key - (crypto_key*)
     * @param[in] kid - (const char*)
     * @param[in] method - (jws_t)
     * @param[in] input - (const binary_t&)
     * @param[in] output - (const binary_t&)
     * @param[out] result - (bool&)
     * @remarks see json_object_signing_encryption::verify
     */
    static return_t doverify(crypto_key* key, const char* kid, jws_t method, const binary_t& input, const binary_t& output, bool& result);

    /**
     * @brief constraints
     * @param[in] sig - (jws_t)
     * @param[in] pkey - (const EVP_PKEY*)
     */
    static return_t check_constraints(jws_t sig, const EVP_PKEY* pkey);

    class composer {
       public:
        composer();
        /**
         * @brief parse
         * @param[in] context - (jose_context_t*)
         * @param[in] signature - (const char*)
         */
        static return_t parse_signature(jose_context_t* context, const char* signature);
        /**
         * @brief parse
         * @param[in] context - (jose_context_t*)
         * @param[in] protected_header - (const char*)
         * @param[out] method - (jws_t&)
         * @param[out] keyid - (std::string&)
         */
        static return_t parse_signature_protected_header(jose_context_t* context, const char* protected_header, jws_t& method, std::string& keyid);
        /**
         * @brief write
         * @param[in] context - (jose_context_t*)
         * @param[out] signature - (std::string&)
         * @param[in] type - (jose_serialization_t optional)
         */
        static return_t compose_signature(jose_context_t* context, std::string& signature, jose_serialization_t type = jose_serialization_t::jose_compact);
    };
};

}  // namespace crypto
}  // namespace hotplace

#endif
