/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sample.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */
#ifndef __HOTPLACE_TEST_APPLET_NETCLIENT__
#define __HOTPLACE_TEST_APPLET_NETCLIENT__

#include <hotplace/test/test.hpp>

enum {
    option_flag_debug_tls_inside = 1 << 0,
    option_flag_http = 1 << 1,
    option_flag_allow_tls1_2 = 1 << 2,
    option_flag_allow_tls1_3 = 1 << 3,
    option_flag_keylog = 1 << 5,
};

enum netclient_scheme {
    netclient_scheme_tcp = 1,
    netclient_scheme_udp = 2,
    netclient_scheme_tls = 3,
    netclient_scheme_dtls = 4,
    netclient_scheme_quic = 5,
};

inline return_t parse_external_psk_hex(const std::string& hex, binary_t& key) {
    if (hex.empty() || (0 != (hex.size() % 2))) {
        return errorcode_t::invalid_parameter;
    }
    auto nibble = [](char value) -> int {
        if ((value >= '0') && (value <= '9')) return value - '0';
        if ((value >= 'a') && (value <= 'f')) return value - 'a' + 10;
        if ((value >= 'A') && (value <= 'F')) return value - 'A' + 10;
        return -1;
    };
    binary_t parsed;
    parsed.reserve(hex.size() / 2);
    bool valid = true;
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int high = nibble(hex[i]);
        const int low = nibble(hex[i + 1]);
        if ((0 > high) || (0 > low)) {
            valid = false;
            break;
        }
        parsed.push_back((byte_t)((high << 4) | low));
    }
    if (false == valid) {
        return errorcode_t::invalid_parameter;
    }
    key.swap(parsed);
    return errorcode_t::success;
}

inline return_t resolve_external_psk_hash(const std::string& ciphersuites, crypto::hash_algorithm_t& hash) {
    hash = crypto::hash_algorithm_t::sha2_256;
    if (ciphersuites.empty()) {
        return errorcode_t::success;
    }

    auto advisor = tls_advisor::get_instance();
    size_t offset = 0;
    bool selected = false;
    while (offset < ciphersuites.size()) {
        size_t end = ciphersuites.find(':', offset);
        std::string name = ciphersuites.substr(offset, (std::string::npos == end) ? std::string::npos : end - offset);
        const auto* suite = advisor->hintof_cipher_suite(name);
        if (nullptr == suite) {
            return errorcode_t::invalid_parameter;
        }
        if (tls1_3 == suite->spec) {
            if (selected && (hash != suite->mac)) {
                return errorcode_t::invalid_parameter;
            }
            hash = suite->mac;
            selected = true;
        }
        if (std::string::npos == end) {
            break;
        }
        offset = end + 1;
    }
    return selected ? errorcode_t::success : errorcode_t::invalid_parameter;
}

struct OPTION : public CMDLINEOPTION {
    int bufsize;
    std::string address;
    uint16 port;
    uint16 prot;
    uint16 count;
    uint16 wto;
    uint16 flags;
    std::string message;
    std::string psk_identity;
    std::string psk_hex;
    std::string cs;
    bool psk_identity_set;

    OPTION() : CMDLINEOPTION(), bufsize(1500), port(9000), prot(0), count(1), wto(1000), flags(0), psk_identity_set(false) {
        address = "127.0.0.1";
        message = "hello";
        psk_identity = "Client_identity";
    }
};

extern t_shared_instance<t_cmdline_t<OPTION> > _cmdline;

void tcp_client();
void udp_client();
void tls_client();
void dtls_client();

// insecure simple implementation to understand TLS
void tls_client2();
void dtls_client2();

void quic_client();

#endif
