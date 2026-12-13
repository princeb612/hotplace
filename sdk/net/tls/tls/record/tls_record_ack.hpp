/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_record_ack.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          DTLS 1.3 ACK record body (RFC 9147). ACK records carry the record numbers
 *          acknowledged by the peer and use the dedicated ACK content type.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDACK__
#define __HOTPLACE_SDK_NET_TLS_TLS_RECORD_TLSRECORDACK__

#include <hotplace/sdk/net/tls/tls/record/tls_record.hpp>

namespace hotplace {
namespace net {

/**
 * @brief DTLS 1.3 ACK record.
 * @details Parses the length-prefixed RecordNumber vector carried by the ACK content type.
 *          The current writer emits an empty vector, and this class does not expose parsed
 *          record numbers as application state. ACK records are carried inside the DTLS 1.3
 *          unified-header protection format.
 */
class HOTPLACE_NET_API tls_record_ack : public tls_record {
    friend class dtls13_ciphertext;

   public:
    /** Construct an ACK record associated with `session`.
     * @example
     *          tls_record_ack ack(session);
     *          ack.write(from_server, wire);
     */
    tls_record_ack(tls_session* session);
    virtual ~tls_record_ack();

   protected:
    /** Parse the ACK body from the supplied record fragment. */
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** Serialize the ACK body into `bin`. */
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
};

}  // namespace net
}  // namespace hotplace

#endif
