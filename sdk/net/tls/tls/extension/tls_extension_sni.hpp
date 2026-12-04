/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_sni.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSNI__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSNI__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Server Name Indication extension for the host_name name type.
 *
 * Stores the hostname bytes from the ServerNameList. A client offer carries
 * the name; the TLS 1.3 server acknowledgment in EncryptedExtensions is
 * represented by an empty extension body and is accepted by this parser.
 */
class HOTPLACE_NET_API tls_extension_sni : public tls_extension {
   public:
    tls_extension_sni(tls_handshake* handshake);
    virtual ~tls_extension_sni();

    uint8 get_nametype() const;
    binary_t& get_hostname();
    void set_hostname(const std::string server);

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    uint8 _nametype;
    binary_t _hostname;
};

}  // namespace net
}  // namespace hotplace

#endif
