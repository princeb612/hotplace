/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_supported_versions.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Role-specific TLS supported_versions extension codecs for the client's
 *         version vector and the server's selected protocol version.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSUPPORTEDVERSIONS__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONSUPPORTEDVERSIONS__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Shared base for the role-specific supported_versions formats.
 *
 * The client form is a length-prefixed vector of offered versions; the server
 * form is a single selected version. The extension builder chooses the
 * concrete form from the message direction.
 */
class HOTPLACE_NET_API tls_extension_supported_versions : public tls_extension {
   protected:
    tls_extension_supported_versions(tls_handshake* handshake);
    virtual ~tls_extension_supported_versions();
};

/**
 * @brief ClientHello supported_versions offer.
 *
 * Maintains the ordered list of protocol versions, parses the client's
 * one-byte-length-prefixed vector, and publishes the received offer to the
 * session protection context for version negotiation.
 * @example
 *          tls_extension_client_supported_versions versions(client_hello);
 *          versions.add(tls1_3).add(tls1_2);
 */
class HOTPLACE_NET_API tls_extension_client_supported_versions : public tls_extension_supported_versions {
   public:
    tls_extension_client_supported_versions(tls_handshake* handshake);
    virtual ~tls_extension_client_supported_versions();

    /** @brief Append a protocol version to the ClientHello offer. */
    tls_extension_client_supported_versions& add(tls_version_t code);
    /** @brief Return the ordered protocol-version offer. */
    const std::list<tls_version_t>& get_versions() const;

   protected:
    virtual return_t do_postprocess(tls_direction_t dir);
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    std::list<tls_version_t> _versions;
};

/**
 * @brief ServerHello selected supported version.
 *
 * Reads or writes the single two-byte negotiated version and updates the
 * session's TLS protection version when parsing the server response. set()
 * applies only versions recognized as supported by the TLS advisor.
 */
class HOTPLACE_NET_API tls_extension_server_supported_versions : public tls_extension_supported_versions {
   public:
    tls_extension_server_supported_versions(tls_handshake* handshake);
    virtual ~tls_extension_server_supported_versions();

    /** @brief Return the version selected by the server. */
    tls_version_t get_version();
    /** @brief Set the selected server protocol version. */
    tls_extension_server_supported_versions& set(tls_version_t code);

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
};

}  // namespace net
}  // namespace hotplace

#endif
