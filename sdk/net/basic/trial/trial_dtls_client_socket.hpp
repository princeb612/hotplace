/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_dtls_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Trial DTLS client built on the secure client prosumer and the shared
 *         TLS/DTLS session and record-processing machinery.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALDTLSCLIENTSOCKET__
#define __HOTPLACE_SDK_NET_BASIC_TRIAL_TRIALDTLSCLIENTSOCKET__

#include <hotplace/sdk/net/basic/trial/secure_client_socket.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Datagram client socket using the trial DTLS record pipeline.
 *
 * Selects DTLS session semantics and wraps application datagrams in the
 * version-appropriate DTLS record representation before sending them to the
 * supplied peer address. The default protocol version is DTLS 1.2.
 * @example
 *          trial_dtls_client_socket client;
 *          sockaddr_storage_t peer = {};
 *          char buffer[2048] = {};
 *          size_t sent = 0, received = 0;
 *          socklen_t peer_size = sizeof(peer);
 *          return_t ret = client.open(&peer, host, port);
 *          if (errorcode_t::success == ret) {
 *              ret = client.sendto(message, message_size, &sent,
 *                                  reinterpret_cast<const sockaddr*>(&peer), peer_size);
 *              if (errorcode_t::success == ret) {
 *                  ret = client.recvfrom(buffer, sizeof(buffer), &received,
 *                                        reinterpret_cast<sockaddr*>(&peer), &peer_size);
 *              }
 *              client.close();
 *          }
 */
class HOTPLACE_NET_API trial_dtls_client_socket : public secure_client_socket {
   public:
    trial_dtls_client_socket(tls_version_t spec = dtls1_2);
    virtual ~trial_dtls_client_socket();

    /** @brief Protect and send one application datagram to the peer address. */
    virtual return_t sendto(const char* ptr_data, size_t size_data, size_t* cbsent, const struct sockaddr* addr, socklen_t addrlen);

    virtual int socket_type() const;

    virtual uint32 get_scheme() const;

   protected:
    virtual return_t do_send(binary_t& bin);

   private:
};

}  // namespace net
}  // namespace hotplace

#endif
