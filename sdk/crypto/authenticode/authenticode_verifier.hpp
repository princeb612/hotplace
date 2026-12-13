/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   authenticode_verifier.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *      verification
 *        PKCS7 format verification
 *        contents hash verification
 *        CRL revocation verification (temporary disabled, file download)
 *        PE checksum
 *        signer
 *      msi, cabinet plugin excluded
 *
 * Revision History
 * Date         Name                Description
 * 2005.07.07   Soo Han, Kim        implemented using windows sdk
 * 2012.03.08   Soo Han, Kim        refactor (codename.merlin)
 * 2017.07.06   Soo Han, Kim        implemented using openssl (codename.grape)
 * 2023.02.06   Soo Han, Kim        refactor plugin_pe, plugin_msi, plugin_cabinet (codename.unicorn)
 * 2023.08.27   Soo Han, Kim        refactor (codename.hotplace)
 */

#ifndef __HOTPLACE_SDK_CRYPTO_AUTHENTICODE_AUTHENTICODEVERIFIER__
#define __HOTPLACE_SDK_CRYPTO_AUTHENTICODE_AUTHENTICODEVERIFIER__

#include <hotplace/sdk/crypto/authenticode/types.hpp>

namespace hotplace {
namespace crypto {

enum authenticode_ctrl_t {
    set_proxy = 1,          // "http://127.0.0.1:3128/"
    set_proxy_user = 2,     // "user:password"
    set_gen_der = 3,        // generate DER (for test) int
    set_crl = 4,            // crl download (for test) int
    set_digicert_path = 5,  // path
    reset_digicert_path = 6,
    set_crl_path = 7,  // crl download path
};
enum authenticode_flag_t {
    flag_separated = 1,
};

/**
 * @brief verifier
 * @example
 *        openssl_startup(); // begin of application
 *        authenticode_verifier verifier;
 *        verifier.open(&handle, filepath);
 *        verifier.add_trusted_rootcert(handle, "trust.crt", nullptr);
 *        verifier.verify_file(handle, filepathname, result);
 *        verifier.close(handle);
 *        openssl_cleanup(); // end of application
 */
class HOTPLACE_CRYPTO_API authenticode_verifier {
   public:
    authenticode_verifier();
    ~authenticode_verifier();

    /**
     * @brief open
     * @param[out] handle - (authenticode_context_t**)
     * @return error code (see error.hpp)
     * @remarks
     *      // check
     *      openssl_startup();
     *      // ...
     *      openssl_cleanup();
     */
    return_t open(authenticode_context_t** handle);
    /**
     * @brief set
     * @param[in] handle - (authenticode_context_t*)
     * @param[in] option - (int)
     * @param[in] data - (void*)
     * @param[in] size - (size_t)
     */
    return_t set(authenticode_context_t* handle, int option, void* data, size_t size);
    /**
     * @brief verify
     * @param[in] handle - (authenticode_context_t*)
     * @param[in] file_name - (const char*) Path of the file to verify.
     * @param[in] flags - (uint32) reserved
     * @param[out] result - (uint32&) Verification result.
     * @param[out] engine_id - (uint32*) Optional identifier of the engine that performed verification.
     * @return error code (see error.hpp)
     */
    return_t verify(authenticode_context_t* handle, const char* file_name, uint32 flags, uint32& result, uint32* engine_id = nullptr);
    /**
     * @brief close
     * @param[in] handle - (authenticode_context_t*)
     * @return error code (see error.hpp)
     */
    return_t close(authenticode_context_t* handle);
    /**
     * @brief add a trusted signer
     * @param[in] handle - (authenticode_context_t*)
     * @param[in] signer - (const char*) Signer name to add or remove.
     * @return error code (see error.hpp)
     * @remarks
     *        if signer not added, verify fails X509_V_ERR_CERT_UNTRUSTED (27)
     */
    return_t add_trusted_signer(authenticode_context_t* handle, const char* signer);
    /**
     * @brief remove a trusted signer
     * @param[in] handle - (authenticode_context_t*)
     * @parm const char* signer [in]
     * @return error code (see error.hpp)
     */
    return_t remove_trusted_signer(authenticode_context_t* handle, const char* signer);
    /**
     * @brief remove all trusted signer
     * @param[in] handle - (authenticode_context_t*)
     * @return error code (see error.hpp)
     */
    return_t remove_all_trusted_signer(authenticode_context_t* handle);
    /**
     * @brief add trusted root certificate
     * @param[in] handle - (authenticode_context_t*)
     * @param[in] file - (const char* optional)
     * @param[in] path - (const char* optional)
     * @return error code (see error.hpp)
     */
    return_t add_trusted_rootcert(authenticode_context_t* handle, const char* file, const char* path);
    /**
     * @brief add engine
     * @param[in] handle - (authenticode_context_t*)
     * @param[in] engine - (authenticode_plugin*) Verification engine used for the file format.
     * @return error code (see error.hpp)
     * @example
     *      engine = new AuthenticodeEngineImpl;
     *      ret = add_engine(handle, engine);
     *      if (errorcode_t::success != ret) {
     *          engine->release ();
     *      }
     */
    return_t add_engine(authenticode_context_t* handle, authenticode_plugin* engine);

   protected:
    /**
     * @brief verify pkcs7 der
     * @param[in] handle - (authenticode_context_t*)
     * @param[in] pkcs7 - (void*)
     * @param[in] flags - (uint32)
     * @param[out] result - (uint32&)
     * @return error code (see error.hpp)
     */
    return_t verify_pkcs7(authenticode_context_t* handle, void* pkcs7, uint32 flags, uint32& result);

    return_t verify_separated(authenticode_context_t* handle, const char* file_name, uint32 flags, uint32& result);
    /**
     * @brief hash
     * @param[in] filename - (const char*)
     * @param[in] algorithm - (HASH_ALGORITHM)
     * @param[out] hash - (std::string&)
     * @return error code (see error.hpp)
     */
    return_t hash(const char* filename, hash_algorithm_t algorithm, std::string& hash);

    /**
     * @brief load engines
     * @param[in] handle - (authenticode_context_t*)
     */
    return_t load_engines(authenticode_context_t* handle);
    /**
     * @brief free engines
     * @param[in] handle - (authenticode_context_t*)
     */
    return_t free_engines(authenticode_context_t* handle);
};

}  // namespace crypto
}  // namespace hotplace

#endif
