/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshakes.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Ordered collection and wire codec for the handshake messages associated
 *         with one TLS/DTLS session and direction.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKES__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKES__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls_container.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Ordered collection and stream codec for handshake messages.
 *
 * Reads consecutive handshake messages from a TLS/DTLS handshake stream,
 * constructs the matching concrete type, and retains successfully parsed
 * messages. It also serializes the collection in order and exposes lookup,
 * iteration, ownership, and DTLS message-sequence helpers. A failed insertion or
 * initializer is retained until clear() releases the collection and resets its status.
 * @example
 *          tls_handshakes messages;
 *          messages.add(tls_handshake_type_t::client_hello, session);
 *          messages.write(session, from_client, handshake_bytes);
 */
class HOTPLACE_NET_API tls_handshakes {
   public:
    tls_handshakes();
    virtual ~tls_handshakes();

    /** @brief Parse consecutive handshake messages from the input stream. */
    return_t read(tls_session* session, tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    /** @brief Parse handshake messages from a complete binary buffer. */
    return_t read(tls_session* session, tls_direction_t dir, const binary_t& bin);
    /** @brief Serialize the stored handshake messages in insertion order. */
    return_t write(tls_session* session, tls_direction_t dir, binary_t& bin);

    /** @brief Add an existing message; upref controls whether an additional reference is acquired. */
    return_t add(tls_handshake* handshake, bool upref = false);
    tls_handshakes& add(tls_handshake_type_t type, tls_session* session, std::function<return_t(tls_handshake*)> func = nullptr, bool upref = false);
    tls_handshakes& operator<<(tls_handshake* handshake);
    return_t for_each(std::function<return_t(tls_handshake*)> func);
    /** @brief Find a message by type; optionally acquire an additional reference. */
    tls_handshake* get(tls_handshake_type_t type, bool upref = false);
    tls_handshake* getat(size_t index, bool upref = false);
    tls_handshake* operator[](size_t index);
    bool empty() const;
    size_t size() const;
    void clear();
    return_t get_returncode() const;

    void set_dtls_seq(uint16 seq);
    uint16 get_dtls_seq();

    t_tls_distinct_container<tls_handshake*, tls_handshake_type_t>& get_container();

   protected:
   private:
    uint16 _dtls_seq;
    t_tls_distinct_container<tls_handshake*, tls_handshake_type_t> _handshakes;
};

}  // namespace net
}  // namespace hotplace

#endif
