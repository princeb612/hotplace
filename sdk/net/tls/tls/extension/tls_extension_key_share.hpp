/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_key_share.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS 1.3 key_share extension codecs for client offers, server selections,
 *         and HelloRetryRequest selected-group processing.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONKEYSHARE__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONKEYSHARE__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Shared key-share entry and key-material helpers.
 *
 * Provides group-based key generation, peer public-key import, and the
 * KeyShareEntry wire codec used by the client and server variants. Key
 * material is stored in the session protection key container under
 * direction-specific key identifiers.
 */
class HOTPLACE_NET_API tls_extension_key_share : public tls_extension {
   public:
    virtual ~tls_extension_key_share();

    virtual return_t add(tls_group_t group);
    virtual return_t add(const std::string& group);
    virtual void clear();

   protected:
    tls_extension_key_share(tls_handshake* handshake);
    virtual std::string get_kid() const;

    return_t add(tls_group_t group, tls_direction_t dir);
    return_t add(const std::string& group, tls_direction_t dir);
    return_t add_pubkey(tls_group_t group, const binary_t& pubkey, const keydesc& desc, tls_direction_t dir);
    return_t read_keyshare_entry(const byte_t* stream, size_t limit, size_t& pos, uint16& group, binary_t& pubkey, bool allow_group_only, bool& group_only);
    return_t write_keyshare_entry(uint16 group, const binary_t& pubkey, bool include_key_exchange, binary_t& bin);
};

/**
 * @brief ClientHello key_share vector.
 *
 * Reads and imports the client's KeyShareEntry list, preserving the offered
 * groups in the protection context. After HelloRetryRequest, serialization
 * clears the previous client share and emits the requested retry group.
 * @example
 *          tls_extension_client_key_share key_share(client_hello);
 *          key_share.add("X25519");
 *          key_share.add("secp256r1");
 */
class HOTPLACE_NET_API tls_extension_client_key_share : public tls_extension_key_share {
   public:
    tls_extension_client_key_share(tls_handshake* handshake);
    virtual ~tls_extension_client_key_share();

    virtual return_t add(tls_group_t group);
    virtual return_t add(const std::string& group);
    virtual void clear();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
    virtual std::string get_kid() const;

   private:
};

/**
 * @brief ServerHello key_share selection or HelloRetryRequest selected_group.
 *
 * Generates the server share for a group compatible with the client's offer,
 * or parses the selected group and peer share from ServerHello. The
 * add_keyshare() helper prepares the server-side ephemeral key material.
 * @example
 *          tls_extension_server_key_share server_share(server_hello);
 *          server_share.add_keyshare();
 */
class HOTPLACE_NET_API tls_extension_server_key_share : public tls_extension_key_share {
   public:
    tls_extension_server_key_share(tls_handshake* handshake);
    virtual ~tls_extension_server_key_share();

    /**
     * RFC 8446 2.  Protocol Overview
     * If (EC)DHE key establishment is in use, then the ServerHello contains a "key_share" extension with the server's ephemeral Diffie-Hellman share;
     * the server's share MUST be in the same group as one of the client's shares.
     */
    /** @brief Generate the server key share for the negotiated compatible group. */
    return_t add_keyshare();
    virtual void clear();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);
    virtual std::string get_kid() const;

    virtual return_t add(tls_group_t group);
    virtual return_t add(const std::string& group);

   private:
};

}  // namespace net
}  // namespace hotplace

#endif
