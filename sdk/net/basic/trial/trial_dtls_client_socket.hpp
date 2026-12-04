/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   trial_dtls_client_socket.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *      insecure simple implementation to understand TLS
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
 * @sample
 *          trial_dtls_client_socket cli;
 *          ret = cli.open(&addr, addr, port)
 *          if (errorcode_t::success == ret) {
 *              ret = cli.sendto(msg.c_str(), msg.size(), &cbsent, , (sockaddr*)&addr, sizeof(addr));
 *              if (errorcode_t::success == ret) {
 *                  cli.recvfrom(buf, bufsize, &cbread, (sockaddr*)&addr, &addrlen);
 *              }
 *          }
 */
class HOTPLACE_NET_API trial_dtls_client_socket : public secure_client_socket {
   public:
    trial_dtls_client_socket(tls_version_t spec = dtls1_2);
    virtual ~trial_dtls_client_socket();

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
