/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   dtls_handshake_fragmented.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Specialized handshake writer for one DTLS handshake fragment produced
 *         by the DTLS record publisher.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_DTLSHANDSHAKEFRAGMENTED__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_DTLSHANDSHAKEFRAGMENTED__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief DTLS handshake fragment writer.
 *
 * Holds an already selected fragment body and emits it with the DTLS
 * handshake header metadata prepared by the DTLS record publisher. Fragment
 * assembly and sequence handling remain coordinated by the base handshake
 * state and publisher; this type does not parse a complete handshake body.
 */
class HOTPLACE_NET_API dtls_handshake_fragmented : public tls_handshake {
    friend class dtls_record_publisher;

   public:
    virtual ~dtls_handshake_fragmented();

    virtual return_t write(tls_direction_t dir, binary_t& bin);

    /** @brief Set the serialized bytes for this handshake fragment. */
    void set_fragment(const binary_t& frag);
    /** @brief Move serialized bytes into this handshake fragment. */
    void set_fragment(binary_t&& frag);

    /** @brief Prepare fragment metadata and payload from a received DTLS handshake fragment. */
    return_t prepare_fragment(const byte_t* stream, uint32 size, uint16 seq, uint32 fragment_offset, uint32 fragment_length);

   protected:
    dtls_handshake_fragmented(tls_handshake_type_t type, tls_session* session);

   private:
    binary_t _fragmented;
};

}  // namespace net
}  // namespace hotplace

#endif
