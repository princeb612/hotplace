/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   openssl_prng.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLPRNG__
#define __HOTPLACE_SDK_CRYPTO_BASIC_OPENSSLPRNG__

#include <hotplace/sdk/crypto/basic/types.hpp>

namespace hotplace {
namespace crypto {

/**
 * @brief pseudo random number generator
 */
class HOTPLACE_CRYPTO_API openssl_prng {
   public:
    openssl_prng();
    ~openssl_prng();

    /**
     * @brief rand32
     * @return random-generated int32 value
     */
    static int32 rand32();
    /**
     * @brief rand64
     * @return random-generated int32 value
     */
    static int64 rand64();
    /**
     * @brief fill buffer with random-generated n-bytes data
     * @param[out] buf - (unsigned char*) not nullptr
     * @param[in] size - (size_t) size > 0
     * @return error code (see error.hpp)
     */
    static return_t random(unsigned char* buf, size_t size);
    static return_t random(binary_t& buffer, size_t size);
    static return_t random(uint32& i, uint32 mask = (uint32)~1);

    /**
     * @brief   nonce, token
     * @param[in] size - (size_t) size of byte stream
     * @param[in] expr - (encoding_t)
     * @param[in] usetime - (bool optional) default false. if true, prefix time
     */
    static std::string rand(size_t size, encoding_t expr, bool usetime = false);

    /**
     * @brief   nonce
     * @remarks minimum size is 8
     * @example
     *          auto nc = std::move(prng.nonce(20, encoding_t::encoding_base16));
     */
    static std::string nonce(size_t size, encoding_t expr);
    /**
     * @brief   token
     * @remarks minimum size is 8
     * @example
     *          auto token = std::move(prng.token(20, encoding_t::encoding_base64url));
     */
    static std::string token(size_t size, encoding_t expr);
};

}  // namespace crypto
}  // namespace hotplace

#endif
