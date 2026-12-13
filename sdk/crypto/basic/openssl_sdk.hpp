/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_sdk.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLSDK__
#define __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLSDK__

#include <hotplace/sdk/crypto/basic/types.hpp>

namespace hotplace {
namespace crypto {

/**
 * @brief strings, algorithms
 * @remarks call in main function
 */
HOTPLACE_CRYPTO_API void openssl_startup();
HOTPLACE_CRYPTO_API void openssl_cleanup();
/**
 * @brief openssl thread safe
 * @remarks call in main function
 */
HOTPLACE_CRYPTO_API void openssl_thread_setup(void);
HOTPLACE_CRYPTO_API void openssl_thread_cleanup(void);
HOTPLACE_CRYPTO_API void openssl_thread_end(void);

HOTPLACE_CRYPTO_API return_t get_opensslerror(int rc);
HOTPLACE_CRYPTO_API return_t trace_openssl(return_t errorcode);
HOTPLACE_CRYPTO_API return_t debug_trace_openssl(stream_t* stream);

/**
 *  DEBUG only
 *  leave_trace_dbg_openssl_print(__FILE__, __LINE__, ret);
 */
HOTPLACE_CRYPTO_API void leave_trace_dbg_openssl_print(const char* file, unsigned int line, return_t ret);
/* function_pipeline<int, osslerror_category> tracer */
HOTPLACE_CRYPTO_API void pipeline_trace_dbg_openssl_print(const char* file, unsigned int line, int rc);
#ifdef DEBUG
#define __leave2_trace_openssl(x)                             \
    {                                                         \
        leave_trace_dbg_openssl_print(__FILE__, __LINE__, x); \
        break;                                                \
    }
#else
#define __leave2_trace_openssl(x) break
#endif

/* openssl-1.1.1 no older-version compatibility
 * OPENSSL_VERSION_NUMBER MNNFFPPS (major minor fix patch status)
 */
#if OPENSSL_VERSION_NUMBER < 0x10100000L

/* openssl-1.1.1 style api */

#define ASN1_STRING_get0_data(x) ((x)->data)
#define EVP_PKEY_get0_RSA(x) ((x)->pkey.rsa)
#define EVP_PKEY_get0_EC_KEY(x) ((x)->pkey.ec)
#define HMAC_CTX_new() (HMAC_CTX*)calloc(sizeof(HMAC_CTX), 1)
#define HMAC_CTX_free(x) free(x)
#define RSA_get0_d(rsa) ((rsa)->d)

#define RSA_get0_key(rsa, bn_n, bn_e, bn_d) \
    *(bn_n) = (rsa)->n;                     \
    *(bn_e) = (rsa)->e;                     \
    *(bn_d) = (rsa)->d;

#define RSA_get0_factors(rsa, bn_p, bn_q) \
    *(bn_p) = (rsa)->p;                   \
    *(bn_q) = (rsa)->q;

#define RSA_get0_crt_params(rsa, bn_dmp1, bn_dmq1, bn_iqmp) \
    *(bn_dmp1) = (rsa)->dmp1;                               \
    *(bn_dmq1) = (rsa)->dmq1;                               \
    *(bn_iqmp) = (rsa)->iqmp;

#define RSA_set0_key(rsa, bn_n, bn_e, bn_d) \
    if ((rsa)->n) {                         \
        BN_free((rsa)->n);                  \
    }                                       \
    (rsa)->n = bn_n;                        \
    if ((rsa)->e) {                         \
        BN_free((rsa)->e);                  \
    }                                       \
    (rsa)->e = bn_e;                        \
    if ((rsa)->d) {                         \
        BN_free((rsa)->d);                  \
    }                                       \
    (rsa)->d = bn_d;

#define RSA_set0_factors(rsa, bn_p, bn_q) \
    if ((rsa)->p) {                       \
        BN_free((rsa)->p);                \
    }                                     \
    (rsa)->p = bn_p;                      \
    if ((rsa)->q) {                       \
        BN_free((rsa)->q);                \
    }                                     \
    (rsa)->q = bn_q;

#define RSA_set0_crt_params(rsa, bn_dmp1, bn_dmq1, bn_iqmp) \
    if ((rsa)->dmp1) {                                      \
        BN_free((rsa)->dmp1);                               \
    }                                                       \
    (rsa)->dmp1 = bn_dmp1;                                  \
    if ((rsa)->dmq1) {                                      \
        BN_free((rsa)->dmq1);                               \
    }                                                       \
    (rsa)->dmq1 = bn_dmq1;                                  \
    if ((rsa)->iqmp) {                                      \
        BN_free((rsa)->iqmp);                               \
    }                                                       \
    (rsa)->iqmp = bn_iqmp;

#define SSL_CTX_get_default_passwd_cb(ctx) ((ctx)->default_passwd_callback)
#define SSL_CTX_get_default_passwd_cb_userdata(ctx) ((ctx)->default_passwd_callback_userdata)
#define X509_STORE_CTX_get_current_cert(ctx) ((ctx)->current_cert)

#define ECDSA_SIG_get0(x, bn_r, bn_s) \
    *bn_r = x->r;                     \
    *bn_s = x->s;
#define ECDSA_SIG_set0(x, bn_r, bn_s) \
    x->r = bn_r;                      \
    x->s = bn_s;

#define X509_LOOKUP_get_store(ctx) ((ctx)->store_ctx)
#else

// #define EVP_CIPHER_CTX_init(x) EVP_CIPHER_CTX_reset(x)
// #define EVP_CIPHER_CTX_cleanup(x) EVP_CIPHER_CTX_reset(x)

#endif

/**
 * @brief set a cooltime to sleep while encryt and decrypt
 * @param[in] ms - (uint32) milliseconds, it can't be greater than ossl_cooltime_max.
 * @return errorcode_t::success when the delay is accepted; errorcode_t::out_of_range when ms exceeds ossl_cooltime_max.
 * @remarks
 *      by default, ossl_cooltime_max is 1000ms (1second)
 */
HOTPLACE_CRYPTO_API return_t ossl_set_cooltime(uint32 ms);
/**
 * @brief set a max cooltime to sleep while encryt and decrypt
 * @param[in] ms - (uint32) milliseconds, cannot be zero
 * @return errorcode_t::invalid_parameter when ms is zero or less than the current cooltime.
 */
HOTPLACE_CRYPTO_API return_t ossl_set_cooltime_max(uint32 ms);
/**
 * @brief return a cooltime
 * @return Configured delay in milliseconds used between cryptographic processing units.
 */
HOTPLACE_CRYPTO_API uint32 ossl_get_cooltime();
/**
 * @brief take a break after processing
 * @param[in] bytes - (uint32) Number of bytes processed per unit.
 * @return errorcode_t::invalid_parameter when bytes is zero.
 */
HOTPLACE_CRYPTO_API return_t ossl_set_unitsize(uint32 bytes);
/**
 * @brief return ossl_cooltime_unitsize
 *        default 4096 bytes
 * @return Number of processed bytes per cooltime unit.
 */
HOTPLACE_CRYPTO_API uint32 ossl_get_unitsize();

/**
 * @brief BIO to stream
 * @param[out] stream - (stream_t*)
 * @param[in] bio - (BIO*)
 * @return Error code (see error.hpp) indicating whether BIO contents were read into the stream.
 */
HOTPLACE_CRYPTO_API return_t read_bio(stream_t* stream, BIO* bio);

}  // namespace crypto
}  // namespace hotplace

#endif
