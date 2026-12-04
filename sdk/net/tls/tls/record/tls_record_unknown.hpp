/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record_unknown.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          Fallback record implementation for content types without a dedicated handler.
 *          It preserves the common record framing while rejecting unsupported body output
 *          and disallowed DTLS 1.3 content-type encodings.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDUNKNOWN__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDUNKNOWN__

#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Fallback handler for an unrecognized or unsupported record content type.
 * @details The base record layer still parses the outer header and body length. The
 *          fallback rejects DTLS 1.3 unified-header-reserved values and unsupported
 *          DTLS 1.3 plaintext content types; serialization is not implemented.
 */
class HOTPLACE_NET_API tls_record_unknown : public tls_record {
   public:
    /** Construct a fallback record retaining the original content type. */
    tls_record_unknown(tls_content_type_t type, tls_session* session);
    virtual ~tls_record_unknown();

   protected:
    /** Apply protocol-specific rejection checks to the unknown record body. */
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Unknown record bodies cannot be serialized by this fallback implementation. */
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
