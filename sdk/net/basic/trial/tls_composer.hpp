/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_composer.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TLSCOMPOSER__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TLSCOMPOSER__

#include <hotplace/sdk/net/basic/trial/client_socket_prosumer.hpp>
#include <hotplace/sdk/net/basic/trial/types.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>
#include <type_traits>
#include <utility>

namespace hotplace {
namespace net {

class tls_handshake_certificate_request;

/**
 * @brief Builds and sends TLS, DTLS, and QUIC handshake flights.
 *
 * Uses the associated session to construct handshake messages and records,
 * waits for session-state transitions, and hands serialized wire data to the
 * supplied transport callback. It also exposes TLS 1.3 post-handshake
 * authentication and KeyUpdate response operations.
 */
class HOTPLACE_NET_API tls_composer {
   public:
    tls_composer(tls_session* session);
    virtual ~tls_composer();

    // from_client
    return_t handshake(tls_direction_t dir, unsigned wto, std::function<void(tls_session*, binary_t&)> func);
    return_t handshake(tls_direction_t dir, unsigned wto, std::function<return_t(tls_session*, binary_t&)> func);
    template <typename F>
    auto handshake(tls_direction_t dir, unsigned wto, F&& func) ->
        typename std::enable_if<std::is_same<decltype(func(std::declval<tls_session*>(), std::declval<binary_t&>())), return_t>::value, return_t>::type {
        return handshake(dir, wto, std::function<return_t(tls_session*, binary_t&)>(std::forward<F>(func)));
    }
    // TLS 1.3 post-handshake authentication (server -> client)
    // The caller supplies a unique, unpredictable request_context and configures the CertificateRequest extensions.
    return_t request_post_handshake_auth(const binary_t& request_context, std::function<return_t(tls_handshake_certificate_request*)> configure,
                                         std::function<return_t(tls_session*, binary_t&)> send);
    // Client-side empty Certificate + Finished response (authentication decline).
    // The session must not have a configured client certificate.
    return_t decline_post_handshake_auth(const binary_t& request_context, std::function<return_t(tls_session*, binary_t&)> send);
    // Client-side non-empty Certificate + CertificateVerify + Finished PHA response.
    // The session must have a configured client certificate/private key and a matching pending request.
    return_t authenticate_post_handshake_auth(const binary_t& request_context, std::function<return_t(tls_session*, binary_t&)> send);
    // Send the mandatory request_update=0 response to a received TLS 1.3 KeyUpdate request.
    return_t send_key_update_response(tls_direction_t dir, std::function<return_t(tls_session*, binary_t&)> send);

    // from_server
    return_t session_status_changed(uint32 session_status, tls_direction_t dir, uint32 wto, std::function<return_t(tls_session*, binary_t&)> func);

    tls_session* get_session();
    void set_minver(tls_version_t version);
    void set_maxver(tls_version_t version);
    uint16 get_minver() const;
    uint16 get_maxver() const;

    static return_t construct_client_hello(tls_handshake** handshake, tls_session* session, std::function<return_t(tls_handshake*, tls_direction_t)> hook,
                                           tls_version_t minspec = tls_version_t::tls1_2, tls_version_t maxspec = tls_version_t::tls1_3);
    static return_t construct_server_hello(tls_handshake** handshake, tls_session* session, std::function<return_t(tls_handshake*, tls_direction_t)> hook,
                                           tls_version_t minspec = tls_version_t::tls1_2, tls_version_t maxspec = tls_version_t::tls1_3);

   protected:
    /**
     * TLS handshake
     */
    return_t do_tls_client_handshake(unsigned wto, std::function<return_t(tls_session*, binary_t&)> func);
    return_t do_tls_server_handshake(unsigned wto, std::function<return_t(tls_session*, binary_t&)> func);
    return_t do_tls_client_hello(std::function<return_t(tls_session*, binary_t&)> func);
    return_t do_tls_server_handshake_phase1(std::function<return_t(tls_session*, binary_t&)> func);
    return_t do_tls_server_handshake_phase2(std::function<return_t(tls_session*, binary_t&)> func);

    /**
     * TLS
     *  generate TLS record(s) and then call func (something like send)
     * DTLS
     *  generate fragmented DTLS record(s) and then call func (something like sendto)
     */
    return_t do_tls_compose(tls_record* record, tls_direction_t dir, std::function<void(tls_session*, binary_t&)> func);
    return_t do_tls_compose(tls_record* record, tls_direction_t dir, std::function<return_t(tls_session*, binary_t&)> func);
    return_t do_tls_compose(tls_records* records, tls_direction_t dir, std::function<void(tls_session*, binary_t&)> func);
    return_t do_tls_compose(tls_records* records, tls_direction_t dir, std::function<return_t(tls_session*, binary_t&)> func);
    template <typename F>
    auto do_tls_compose(tls_record* record, tls_direction_t dir, F&& func) ->
        typename std::enable_if<std::is_same<decltype(func(std::declval<tls_session*>(), std::declval<binary_t&>())), return_t>::value, return_t>::type {
        return do_tls_compose(record, dir, std::function<return_t(tls_session*, binary_t&)>(std::forward<F>(func)));
    }
    template <typename F>
    auto do_tls_compose(tls_records* records, tls_direction_t dir, F&& func) ->
        typename std::enable_if<std::is_same<decltype(func(std::declval<tls_session*>(), std::declval<binary_t&>())), return_t>::value, return_t>::type {
        return do_tls_compose(records, dir, std::function<return_t(tls_session*, binary_t&)>(std::forward<F>(func)));
    }
    /**
     * QUIC handshake
     */
    return_t do_quic_client_handshake(unsigned wto, std::function<void(tls_session*, binary_t&)> func);
    return_t do_quic_server_handshake(std::function<void(tls_session*, binary_t&)> func);

    tls_session* _session;
    tls_version_t _minspec;
    tls_version_t _maxspec;
};

}  // namespace net
}  // namespace hotplace

#endif
