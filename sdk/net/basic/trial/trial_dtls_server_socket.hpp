/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_dtls_server_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Trial UDP server that creates and drives per-peer DTLS sessions using
 *         the shared handshake composer and secure record pipeline.
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALDTLSSERVERSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALDTLSSERVERSOCKET__

#include <hotplace/sdk/net/basic/naive/naive_udp_server_socket.hpp>
#include <hotplace/sdk/net/tls/tls/types.hpp>

namespace hotplace {
namespace net {

/**
 * @brief UDP server endpoint that creates and drives per-peer DTLS sessions.
 *
 * dtls_open() creates a DTLS session context for an accepted peer, while
 * dtls_handshake() installs the composer status hook used to send server
 * handshake flights. recvfrom() separates incoming handshake/alert bytes
 * from application records; sendto() serializes application data as DTLS.
 */
class HOTPLACE_NET_API trial_dtls_server_socket : public naive_udp_server_socket {
   public:
    trial_dtls_server_socket(tls_version_t minspec = tls1_2, tls_version_t maxspec = tls1_2);
    virtual ~trial_dtls_server_socket();

    /** Select whether accepted sessions discard key-schedule intermediates after Finished. */
    /** @brief Enable or disable release of key-schedule intermediates after Finished. */
    void set_lightweight_session(bool enabled);

    /**
     * @brief   Create a per-peer DTLS session context on the listening datagram socket.
     * @param[out] handle - (socket_context_t**)
     * @param[in] listen_sock - (socket_t)
     */
    virtual return_t dtls_open(socket_context_t** handle, socket_t listen_sock);
    /**
     * @brief   Drive the DTLS handshake for the supplied network session.
     * @param[in] sess - (netsession_t*)
     */
    virtual return_t dtls_handshake(netsession_t* sess);

    /**
     * @brief   Receive a datagram and route DTLS records or application data for its peer.
     * @param[in] handle - (socket_context_t*)
     * @param[in] mode - (int)
     *                  mode read_socket_recv - obtain the peer address
     * @param[out] ptr_data - (char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbread - (size_t*)
     * @param[out] addr - (struct sockaddr*) receives the datagram peer address
     * @param[in,out] addrlen - (socklen_t*)
     */
    virtual return_t recvfrom(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread, struct sockaddr* addr, socklen_t* addrlen);
    /**
     * @brief   Protect and send an application datagram through the peer's DTLS session.
     * @param[in] handle - (socket_context_t*)
     * @param[in] ptr_data - (const char*)
     * @param[in] size_data - (size_t)
     * @param[out] cbsent - (size_t*)
     * @param[in] addr - (const struct sockaddr*)
     * @param[in] addrlen - (socklen_t)
     */
    virtual return_t sendto(socket_context_t* handle, const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen);

    /**
     * @override
     * @return True; this server socket supports DTLS.
     */
    virtual bool support_tls() const;

    virtual uint32 get_scheme() const;

   protected:
   private:
    tls_version_t _minspec;
    tls_version_t _maxspec;
    bool _lightweight_session;
};

}  // namespace net
}  // namespace hotplace

#endif
