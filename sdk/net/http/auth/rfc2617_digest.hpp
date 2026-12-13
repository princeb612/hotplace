/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   rfc2617_digest.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Incremental RFC 2617 digest-input builder that collects ordered values
 *         and computes the requested digest over the assembled sequence.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_HTTP_AUTH_RFC2617DIGEST__
#define __HOTPLACE_SDK_NET_HTTP_AUTH_RFC2617DIGEST__

#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/net/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Builder for HTTP Digest authentication hash inputs.
 * @details Append the fields in the order required by the selected RFC 2617 formula,
 *          call digest(algorithm), then retrieve the hexadecimal digest with get().
 *          get_sequence() exposes the assembled input sequence for diagnostics.
 * @example
 *          rfc2617_digest hash;
 *          hash << username << ":" << realm << ":" << password;
 *          std::string ha1 = hash.digest("MD5").get();
 */
class HOTPLACE_NET_API rfc2617_digest {
   public:
    rfc2617_digest();

    /** @brief Return the computed digest string. */
    std::string get();
    /** @brief Return the assembled input sequence before digest conversion. */
    std::string get_sequence();
    /** @brief Clear both the accumulated sequence and digest input. */
    rfc2617_digest& clear();

    /**
     * delegation
     */
    template <typename T>
    rfc2617_digest& add(T&& value) {
        return *this << std::forward<T>(value);
    }
    template <typename T>
    rfc2617_digest& operator+=(T&& value) {
        return *this << std::forward<T>(value);
    }
    /**
     * stream implementation
     */
    rfc2617_digest& operator<<(const char* data);
    rfc2617_digest& operator<<(const std::string& data);
    rfc2617_digest& operator<<(const basic_stream& data);
    /** @brief Compute the digest using the named cryptographic hash algorithm. */
    rfc2617_digest& digest(const std::string& algorithm);

   private:
    basic_stream _sequence;
    basic_stream _stream;
};

}  // namespace net
}  // namespace hotplace

#endif
