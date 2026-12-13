/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_handshake_finished.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS/DTLS Finished message codec for handshake transcript authentication
 *         and version-specific key-schedule state transitions.
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEFINISHED__
#define __HOTPLACE_SDK_NET_TLS_TLS_HANDSHAKE_TLSHANDSHAKEFINISHED__

#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Finished handshake message and handshake-key confirmation.
 *
 * Verifies or generates the Finished MAC using the version-specific key
 * schedule, advances the transcript and negotiated secrets, and records the
 * endpoint's Finished state. TLS 1.3 also changes the traffic-key epoch;
 * post-handshake-authentication Finished is handled without restarting the
 * connection's application-data epoch.
 * @remarks
 *          RFC 5246 7.4.9.  Finished
 * @example
 *          tls_record_application_data record(session);  // TLS 1.3 protected Finished
 *          auto handshake = new tls_handshake_finished(session);
 *
 *          binary_t bin;
 *          record.get_handshakes().add(handshake);
 *          record.write(from_server, bin);  // S -> C Finished
 */
class HOTPLACE_NET_API tls_handshake_finished : public tls_handshake {
   public:
    tls_handshake_finished(tls_session* session);
    virtual ~tls_handshake_finished();

    virtual void run_scheduled(tls_direction_t dir);

   protected:
    virtual return_t do_preprocess(tls_direction_t dir, tls_io_operation_t opdir);
    virtual return_t do_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    binary_t _verify_data;
    bool _pha_finished = false;
};

}  // namespace net
}  // namespace hotplace

#endif
