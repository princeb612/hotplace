/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_new_session_ticket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKENEWSESSIONTICKET__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKENEWSESSIONTICKET__

#include <hotplace/sdk/net/tls/tls/extension/tls_extensions.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief NewSessionTicket message for TLS session resumption.
 *
 * Handles the TLS 1.2 ticket format and the TLS 1.3 ticket, nonce, lifetime,
 * age_add, and extension fields. Ticket state is staged during processing and
 * becomes reusable only at the corresponding authenticated handshake
 * milestone; TLS 1.3 tickets are post-handshake messages.
 */
class HOTPLACE_NET_API tls_handshake_new_session_ticket : public tls_handshake {
   public:
    tls_handshake_new_session_ticket(tls_session* session);
    virtual ~tls_handshake_new_session_ticket();

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
};

}  // namespace net
}  // namespace hotplace

#endif
