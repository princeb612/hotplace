/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_pre_shared_key.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Role-specific TLS pre_shared_key extension codecs for ClientHello PSK
 *         identities/binders and ServerHello selected_identity.
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONPRESHAREDKEY__
#define __HOTPLACE_SDK_NET_TLS_TLS_EXTENSION_TLSEXTENSIONPRESHAREDKEY__

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>

namespace hotplace {
namespace net {

/**
 * @brief Common base for the client and server pre_shared_key forms.
 *
 * The builder selects a role-specific codec because ClientHello carries PSK
 * identities and binders while ServerHello carries only selected_identity.
 */
class HOTPLACE_NET_API tls_extension_psk : public tls_extension {
   protected:
    tls_extension_psk(tls_handshake* handshake);
    virtual ~tls_extension_psk();
};

/**
 * @brief ClientHello PSK identities, obfuscated ages, and binder vector.
 *
 * Exposes the binder-list offset used by the ClientHello transcript/binder
 * calculation, plus the offered identities and associated PSK material.
 * It also tracks expired ticket identities and can suppress the PSK extension
 * after a retry path has made the configured offer ineligible.
 * @example
 *          size_t binder_offset = client_psk.get_binder_list_offset();
 *          // The binder calculation uses the ClientHello transcript truncated at this offset.
 */
class HOTPLACE_NET_API tls_extension_client_psk : public tls_extension_psk {
   public:
    tls_extension_client_psk(tls_handshake* handshake);
    virtual ~tls_extension_client_psk();

    /** @brief Return the byte offset at which the binder list begins in ClientHello. */
    size_t get_binder_list_offset() const;
    /** @brief Suppress serialization of this PSK offer when the offer is no longer eligible. */
    void set_suppressed(bool suppressed);
    /** @brief Return whether the PSK extension is currently suppressed. */
    bool is_suppressed() const;
    uint16 get_identity_count() const;
    const std::vector<binary_t>& get_binder_psks() const;
    const std::vector<uint16>& get_binder_cipher_suites() const;
    const std::vector<uint8>& get_binder_legacy_singleton_flags() const;
    const std::vector<uint8>& get_binder_external_psk_flags() const;
    const std::vector<uint8>& get_binder_imported_psk_flags() const;
    const std::vector<binary_t>& get_identities() const;
    void retire_expired_tickets();

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    uint16 _psk_identities_len;
    binary_t _psk_identity;
    uint32 _obfuscated_ticket_age;
    uint16 _psk_binders_len;
    binary_t _psk_binder;
    size_t _binder_list_offset;
    uint16 _identity_count;
    std::vector<binary_t> _identities;
    std::vector<binary_t> _binder_psks;
    std::vector<uint16> _binder_cipher_suites;
    std::vector<uint8> _binder_legacy_singleton_flags;
    std::vector<uint8> _binder_external_psk_flags;
    std::vector<uint8> _binder_imported_psk_flags;
    std::vector<binary_t> _expired_ticket_identities;
    binary_t _expired_legacy_ticket_identity;
    bool _suppressed;
};

/**
 * @brief ServerHello PSK selection containing selected_identity.
 *
 * Reads or writes the two-byte index into the client's offered PSK identity
 * vector. The extension codec validates its message direction; the enclosing
 * handshake negotiation is responsible for checking the index against the
 * offered identity count.
 */
class HOTPLACE_NET_API tls_extension_server_psk : public tls_extension_psk {
   public:
    tls_extension_server_psk(tls_handshake* handshake);
    virtual ~tls_extension_server_psk();
    /** @brief Return the server-selected index into the ClientHello identity list. */
    uint16 get_selected_identity() const;
    /** @brief Set the selected ClientHello PSK identity index for ServerHello. */
    void set_selected_identity(uint16 selected_identity);

   protected:
    virtual return_t do_read_body(tls_direction_t dir, const byte_t* stream, size_t size, size_t& pos);
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin);

   private:
    uint16 _selected_identity;
};

}  // namespace net
}  // namespace hotplace

#endif
