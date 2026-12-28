/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_extension_builder.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          RFC 8446 The Transport Layer Security (TLS) Protocol Version 1.3
 *          RFC 6066 Transport Layer Security (TLS) Extensions: Extension Definitions
 *          RFC 5246 The Transport Layer Security (TLS) Protocol Version 1.2
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/tls/tls/extension/tls_extension.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_alpn.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_alps.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_builder.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_compress_certificate.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_cookie.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_early_data.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_ec_point_formats.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_encrypted_client_hello.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_key_share.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_pre_shared_key.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_psk_key_exchange_modes.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_quic_transport_parameters.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_record_size_limit.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_renegotiation_info.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_session_ticket.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_signature_algorithms.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_signature_algorithms_cert.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_sni.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_status_request.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_supported_groups.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_supported_versions.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_unknown.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>

namespace hotplace {
namespace net {

tls_extension_builder::tls_extension_builder() : _hs(nullptr), _type(tls_extension_type_t::unknown), _dir(from_any) {}

tls_extension_builder& tls_extension_builder::set(tls_handshake* hs) {
    _hs = hs;
    return *this;
}

tls_extension_builder& tls_extension_builder::set(tls_extension_type_t type) {
    _type = type;
    return *this;
}

tls_extension_builder& tls_extension_builder::set(tls_direction_t dir) {
    _dir = dir;
    return *this;
}

tls_handshake* tls_extension_builder::get_handshake() const { return _hs; }

tls_extension_type_t tls_extension_builder::get_type() const { return _type; }

tls_direction_t tls_extension_builder::get_direction() const { return _dir; }

tls_extension* tls_extension_builder::build() {
    tls_extension* extension = nullptr;
    __try2 {
        auto handshake = get_handshake();
        if (nullptr == handshake) {
            __leave2;
        }
        switch (get_type()) {
            case tls_extension_type_t::server_name: /* 0x0000 */ {
                extension = new tls_extension_sni(handshake);
            } break;
            case tls_extension_type_t::status_request: /* 0x0005 */ {
                extension = new tls_extension_status_request(handshake);
            } break;
            case tls_extension_type_t::supported_groups: /* 0x000a */ {
                extension = new tls_extension_supported_groups(handshake);
            } break;
            case tls_extension_type_t::ec_point_formats: /* 0x000b */ {
                extension = new tls_extension_ec_point_formats(handshake);
            } break;
            case tls_extension_type_t::signature_algorithms: /* 0x000d */ {
                extension = new tls_extension_signature_algorithms(handshake);
            } break;
            case tls_extension_type_t::signature_algorithms_cert: /* 0x0032 */ {
                extension = new tls_extension_signature_algorithms_cert(handshake);
            } break;
            case tls_extension_type_t::application_layer_protocol_negotiation: /* 0x0010 */ {
                extension = new tls_extension_alpn(handshake);
            } break;
            case tls_extension_type_t::compress_certificate: /* 0x001b */ {
                extension = new tls_extension_compress_certificate(handshake);
            } break;
            case tls_extension_type_t::pre_shared_key: /* 0x0029 */ {
                auto dir = get_direction();
                if (from_client == dir) {
                    extension = new tls_extension_client_psk(handshake);
                } else if (from_server == dir) {
                    extension = new tls_extension_server_psk(handshake);
                }
            } break;
            case tls_extension_type_t::supported_versions: /* 0x002b */ {
                auto dir = get_direction();
                if (from_client == dir) {
                    extension = new tls_extension_client_supported_versions(handshake);
                } else if (from_server == dir) {
                    extension = new tls_extension_server_supported_versions(handshake);
                }
            } break;
            case tls_extension_type_t::psk_key_exchange_modes: /* 0x002d */ {
                extension = new tls_extension_psk_key_exchange_modes(handshake);
            } break;
            case tls_extension_type_t::key_share: /* 0x0033 */ {
                auto dir = get_direction();
                if (from_client == dir) {
                    extension = new tls_extension_client_key_share(handshake);
                } else if (from_server == dir) {
                    extension = new tls_extension_server_key_share(handshake);
                }
            } break;
            case tls_extension_type_t::record_size_limit: /* 0x001c */ {
                extension = new tls_extension_record_size_limit(handshake);
            } break;
            case tls_extension_type_t::quic_transport_parameters: /* 0x0039 */ {
                extension = new tls_extension_quic_transport_parameters(handshake);
            } break;
            case tls_extension_type_t::application_layer_protocol_settings: /* 0x4469 */ {
                extension = new tls_extension_alps(handshake);
            } break;
            case tls_extension_type_t::encrypted_client_hello: /* 0xfe0d */ {
                extension = new tls_extension_encrypted_client_hello(handshake);
            } break;
            case tls_extension_type_t::renegotiation_info: /* 0xff01 */ {
                extension = new tls_extension_renegotiation_info(handshake);
            } break;
            case tls_extension_type_t::early_data: /* 0x002a */ {
                extension = new tls_extension_early_data(handshake);
            } break;
            case tls_extension_type_t::session_ticket: /* 0x0023 */ {
                extension = new tls_extension_session_ticket(handshake);
            } break;
            case tls_extension_type_t::cert_with_extern_psk: /* 0x0021, RFC 9973 */ {
                // The extension has no payload; the unknown-extension codec
                // applies its type-specific empty-body and CH/SH context checks.
                extension = new tls_extension_unknown(get_type(), handshake);
            } break;

            case tls_extension_type_t::cookie: /* 0x002c */ {
                extension = new tls_extension_cookie(handshake);
            } break;

            case tls_extension_type_t::certificate_authorities:      /* 0x002f */
            case tls_extension_type_t::client_certificate_type:      /* 0x0013 */
            case tls_extension_type_t::client_certificate_url:       /* 0x0002 */
            case tls_extension_type_t::encrypt_then_mac:             /* 0x0016 */
            case tls_extension_type_t::extended_master_secret:       /* 0x0017 */
            case tls_extension_type_t::heartbeat:                    /* 0x000f */
            case tls_extension_type_t::max_fragment_length:          /* 0x0001 */
            case tls_extension_type_t::next_protocol_negotiation:    /* 0x3374 */
            case tls_extension_type_t::oid_filters:                  /* 0x0030 */
            case tls_extension_type_t::padding:                      /* 0x0015 */
            case tls_extension_type_t::post_handshake_auth:          /* 0x0031 */
            case tls_extension_type_t::server_certificate_type:      /* 0x0014 */
            case tls_extension_type_t::signed_certificate_timestamp: /* 0x0012 */
            case tls_extension_type_t::tlmsp:                        /* 0x0024 */
            case tls_extension_type_t::use_srtp:                     /* 0x000e */
            default: {
                extension = new tls_extension_unknown(get_type(), handshake);
            } break;
        }
    }
    __finally2 {}
    return extension;
}

}  // namespace net
}  // namespace hotplace
