/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_session_ticket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   RFC 5077 TLS 1.2 SessionTicket extension codec for ticket offers and
 *         server acknowledgments.
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSESSIONTICKET__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSESSIONTICKET__

#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief RFC 5077 TLS 1.2 SessionTicket extension.
 *
 * In a client ClientHello, the body is the opaque ticket identity or empty to
 * request a new ticket. In a server ServerHello, the extension is an empty
 * acknowledgment. This is distinct from the TLS 1.3 NewSessionTicket
 * handshake message and PSK identity extension.
 * @example
 *          tls_extension_session_ticket ticket(client_hello);
 *          ticket.set_ticket(ticket_identity);
 */
class HOTPLACE_NET_API tls_extension_session_ticket : public tls_extension {
   public:
    explicit tls_extension_session_ticket(tls_handshake* handshake);
    virtual ~tls_extension_session_ticket();

    /** @brief Return the opaque ticket identity carried by the ClientHello. */
    const binary_t& get_ticket() const;
    /** @brief Set the opaque ticket identity to offer in ClientHello. */
    void set_ticket(const binary_t& ticket);

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    binary_t _ticket;
};

}  // namespace net
}  // namespace hotplace

#endif
