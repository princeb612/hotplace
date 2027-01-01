/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_advisor.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <cstring>
#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/string/split.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/evp_pkey.hpp>
#include <hotplace/sdk/net/tls/quic/types.hpp>
#include <hotplace/sdk/net/tls/tls/extension/tls_extension_alpn.hpp>
#include <hotplace/sdk/net/tls/tls/handshake/tls_handshake.hpp>
#include <hotplace/sdk/net/tls/tls/tls.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

hash_algorithm_t algof_mac(const tls_cipher_suite_t* info) {
    hash_algorithm_t alg = hash_algorithm_t{};
    if (info) {
        alg = info->mac;
        switch (alg) {
            case hash_algorithm_t::md5:
            case hash_algorithm_t::sha1:
                // insecure algorithm promotion
                alg = hash_algorithm_t::sha2_256;
                break;
            default:
                break;
        }
    }
    return alg;
}

tls_advisor tls_advisor::_instance;

tls_advisor* tls_advisor::get_instance() {
    if (false == _instance._load) {
        critical_section_guard guard(_instance._lock);
        if (false == _instance._load) {
            _instance.load_resource();
            _instance._load = true;
        }
    }
    return &_instance;
}

tls_advisor::tls_advisor() : _load(false) {}

tls_advisor::~tls_advisor() {}

void tls_advisor::load_resource() {
    load_tls_parameters();
    load_tls_extensiontype_values();
    load_tls_quic();
    load_tls_aead_parameters();

    load_tls_version();
    load_etc();

    set_default_ciphersuites();
    set_default_tls_groups();
}

void tls_advisor::load_tls_parameters() {
    // code, name
    size_t i = 0;
    for (i = 0; i < sizeof_tls_alert_level_codes; i++) {
        auto item = tls_alert_level_codes + i;
        _alert_level_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_alert_codes; i++) {
        auto item = tls_alert_codes + i;
        _alert_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_cipher_suites; i++) {
        auto item = tls_cipher_suites + i;
        _cipher_suite_codes.emplace(item->code, item);
        if (item->name_iana) {
            _cipher_suite_names.emplace(item->name_iana, item);
        }
        if (item->name_ossl) {
            _cipher_suite_names.emplace(item->name_ossl, item);
        }
    }
    for (i = 0; i < sizeof_tls_content_type_codes; i++) {
        auto item = tls_content_type_codes + i;
        _content_type_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_ec_curve_type_codes; i++) {
        auto item = tls_ec_curve_type_codes + i;
        _ec_curve_type_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_ec_point_format_codes; i++) {
        auto item = tls_ec_point_format_codes + i;
        _ec_point_format_codes.emplace(item->code, item);
        _ec_point_format_names.emplace(item->desc, item);
    }
    for (i = 0; i < sizeof_tls_handshake_type_codes; i++) {
        auto item = tls_handshake_type_codes + i;
        _handshake_type_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_kdf_id_codes; i++) {
        auto item = tls_kdf_id_codes + i;
        _kdf_id_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_psk_keyexchange_codes; i++) {
        auto item = tls_psk_keyexchange_codes + i;
        _psk_keyexchange_codes.emplace(item->code, item);
        _psk_keyexchange_names.emplace(item->desc, item);
    }
}

void tls_advisor::load_tls_extensiontype_values() {
    // valueof_compression_alg
    size_t i = 0;
    for (i = 0; i < sizeof_tls_compression_alg_codes; i++) {
        auto item = tls_compression_alg_codes + i;
        _compression_alg_codes.emplace(item->code, item);
        _compression_alg_names.emplace(item->desc, item);
    }
    for (i = 0; i < sizeof_tls_extension_type_codes; i++) {
        auto item = tls_extension_type_codes + i;
        _extension_type_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_cert_status_type_codes; i++) {
        auto item = tls_cert_status_type_codes + i;
        _cert_status_type_codes.emplace(item->code, item);
    }
}

void tls_advisor::load_tls_quic() {
    size_t i = 0;
    for (i = 0; i < sizeof_tls_quic_trans_param_codes; i++) {
        auto item = tls_quic_trans_param_codes + i;
        _quic_trans_param_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_quic_frame_type_codes; i++) {
        auto item = tls_quic_frame_type_codes + i;
        _quic_frame_type_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_quic_trans_error_codes; i++) {
        auto item = tls_quic_trans_error_codes + i;
        _quic_trans_error_codes.emplace(item->code, item);
    }
    for (i = 0; i < sizeof_tls_quic_packet_type_codes; i++) {
        auto item = tls_quic_packet_type_codes + i;
        _quic_packet_type_codes.emplace(item->code, item);
    }
}

void tls_advisor::load_tls_aead_parameters() {
    size_t i = 0;
    for (i = 0; i < sizeof_tls_aead_alg_codes; i++) {
        auto item = tls_aead_alg_codes + i;
        _aead_alg_codes.emplace(item->code, item);
    }
}

void tls_advisor::load_tls_version() {
    // 0x0304
    //  RFC 8446
    //   4.1.2.  Client Hello - see legacy_version
    //   4.2.1.  Supported Versions
    //   5.1.  Record Layer
    //   9.2.  Mandatory-to-Implement Extensions
    size_t i = 0;
    for (i = 0; i < sizeof_tls_version_hint; i++) {
        auto item = tls_version_hint + i;
        _tls_version.emplace(item->code, item);
    }
}

void tls_advisor::load_etc() {
    size_t i = 0;
    for (i = 0; i < sizeof_tls_session_status_codes; i++) {
        auto item = tls_session_status_codes + i;
        _session_status_codes.emplace(item->code, item);
    }

    for (i = 0; i < sizeof_tls_secret_codes; i++) {
        auto item = tls_secret_codes + i;
        _secret_codes.emplace(item->code, item);
    }

    for (i = 0; i < sizeof_tls_quic_stream_id_codes; i++) {
        auto item = tls_quic_stream_id_codes + i;
        _quic_stream_id_codes.emplace(item->code, item);
    }

    for (i = 0; i < sizeof_tls_protection_space_codes; i++) {
        auto item = tls_protection_space_codes + i;
        _protection_space_codes.emplace(item->code, item);
    }
}

const tls_cipher_suite_t* tls_advisor::hintof_cipher_suite(uint16 code) {
    const tls_cipher_suite_t* ret_value = nullptr;
    auto iter = _cipher_suite_codes.find(code);
    if (_cipher_suite_codes.end() != iter) {
        ret_value = iter->second;
    }
    return ret_value;
}

bool tls_advisor::is_rfc10015_rsa_cipher_suite(uint16 ciphersuite) {
    const tls_cipher_suite_t* hint = hintof_cipher_suite(ciphersuite);
    return (nullptr != hint) && (nullptr != hint->name_iana) && (0 == std::strncmp(hint->name_iana, "TLS_RSA_", sizeof("TLS_RSA_") - 1));
}

bool tls_advisor::is_rfc10015_static_ecdh_cipher_suite(uint16 ciphersuite) {
    const tls_cipher_suite_t* hint = hintof_cipher_suite(ciphersuite);
    return (nullptr != hint) && (nullptr != hint->name_iana) && (0 == std::strncmp(hint->name_iana, "TLS_ECDH_", sizeof("TLS_ECDH_") - 1));
}

const tls_cipher_suite_t* tls_advisor::hintof_cipher_suite(const std::string& name) {
    const tls_cipher_suite_t* ret_value = nullptr;
    auto iter = _cipher_suite_names.find(name);
    if (_cipher_suite_names.end() != iter) {
        ret_value = iter->second;
    }
    return ret_value;
}

const hint_cipher_t* tls_advisor::hintof_cipher(uint16 code) {
    const hint_cipher_t* ret_value = nullptr;
    auto iter = _cipher_suite_codes.find(code);
    if (_cipher_suite_codes.end() != iter) {
        crypto_advisor* advisor = crypto_advisor::get_instance();
        auto hint_cs = iter->second;
        ret_value = advisor->hintof_cipher(hint_cs->scheme);
    }
    return ret_value;
}

const hint_blockcipher_t* tls_advisor::hintof_blockcipher(uint16 code) {
    const hint_blockcipher_t* ret_value = nullptr;
    auto iter = _cipher_suite_codes.find(code);
    if (_cipher_suite_codes.end() != iter) {
        crypto_advisor* advisor = crypto_advisor::get_instance();
        auto hint_cs = iter->second;
        ret_value = advisor->hintof_blockcipher(hint_cs->scheme);
    }
    return ret_value;
}

void tls_advisor::enum_cipher_suites(std::function<void(const tls_cipher_suite_t*)> fn) {
    size_t i = 0;
    for (i = 0; i < sizeof_tls_cipher_suites; i++) {
        auto item = tls_cipher_suites + i;
        if (item->flags & tls_flag_support) {
            fn(item);
        }
    }
}

bool tls_advisor::is_kindof_cbc(uint16 code) {
    bool ret = false;
    auto iter = _cipher_suite_codes.find(code);
    if (_cipher_suite_codes.end() != iter) {
        auto item = iter->second;
        crypto_advisor* advisor = crypto_advisor::get_instance();
        auto hint_cipher = advisor->hintof_cipher(item->scheme);
        ret = (crypt_mode_t::cbc == typeof_mode(hint_cipher));
    }
    return ret;
}

const hint_digest_t* tls_advisor::hintof_digest(uint16 code) {
    const hint_digest_t* ret_value = nullptr;
    auto hint_alg = hintof_cipher_suite(code);
    if (hint_alg) {
        crypto_advisor* advisor = crypto_advisor::get_instance();
        ret_value = advisor->hintof_digest(hint_alg->mac);
    }
    return ret_value;
}

hash_algorithm_t tls_advisor::algof_hash(uint16 code) {
    hash_algorithm_t alg = hash_algorithm_t{};
    const tls_cipher_suite_t* hint_tls_alg = hintof_cipher_suite(code);
    if (hint_tls_alg) {
        alg = hint_tls_alg->mac;
    }
    return alg;
}

// etc

const tls_version_hint_t* tls_advisor::hintof_tls_version(tls_version_t code) {
    const tls_version_hint_t* ret_value = nullptr;
    auto iter = _tls_version.find(code);
    if (_tls_version.end() != iter) {
        ret_value = iter->second;
    }
    return ret_value;
}

std::string tls_advisor::nameof_tls_version(tls_version_t code) {
    std::string value;
    auto iter = _tls_version.find(code);
    if (_tls_version.end() != iter) {
        auto item = iter->second;
        value = item->name;
    }
    return value;
}

std::string tls_advisor::nameof_compression_method(uint8 code) {
    std::string value;
    if (0 == code) {
        value = "null";
    } else if (1 == code) {
        value = "deflate";  // TLS 1.3 deprecated
        /**
         * RFC 3749 2.1.  DEFLATE Compression
         * RFC 5246 6.2.2.  Record Compression and Decompression
         *
         * RFC 8446 4.1.2.  Client Hello
         *   legacy_compression_methods
         *     ...
         *     For every TLS 1.3 ClientHello, this vector MUST contain exactly one byte, set to zero, which corresponds to
         *     the "null" compression method in prior versions of TLS.
         *     ...
         *     If a TLS 1.3 ClientHello is received with any other value in this field, the server MUST abort the handshake with an "illegal_parameter" alert.
         *     ...
         *
         * cf. CRIME attack (Compression Ratio Info-leak Made Easy)
         *     client-side attack
         *     server refuse 0x01 (deflate)
         */
    }
    return value;
}

std::string tls_advisor::nameof_sni_nametype(uint16 code) {
    std::string value;
    if (0 == code) {
        value = "hostname";
    }
    return value;
}

std::string tls_advisor::nameof_quic_packet(uint8 code) {
    std::string value;
    auto iter = _quic_packet_type_codes.find(code);
    if (_quic_packet_type_codes.end() != iter) {
        auto item = iter->second;
        value = item->desc;
    }
    return value;
}

std::string tls_advisor::nameof_secret(tls_secret_t secret) {
    std::string value;
    auto iter = _secret_codes.find(secret);
    if (_secret_codes.end() != iter) {
        auto item = iter->second;
        value = item->desc;
    }
    return value;
}

std::string tls_advisor::nameof_quic_streamid_type(uint64 streamid) {
    std::string value;
    uint8 mask = streamid & 0x3;
    auto iter = _quic_stream_id_codes.find(mask);
    if (_quic_stream_id_codes.end() != iter) {
        auto item = iter->second;
        value = item->desc;
    }
    return value;
}

std::string tls_advisor::nameof_protection_space(protection_space_t code) {
    std::string value;
    auto iter = _protection_space_codes.find(code);
    if (_protection_space_codes.end() != iter) {
        auto item = iter->second;
        value = item->desc;
    }
    return value;
}

bool tls_advisor::is_kindof_tls1_3(tls_version_t ver) {
    bool ret = false;
    auto hint = hintof_tls_version(ver);
    ret = (hint && hint->spec == tls1_3);
    return ret;
}

bool tls_advisor::is_kindof_tls1_2(tls_version_t ver) {
    bool ret = false;
    auto hint = hintof_tls_version(ver);
    ret = (hint && hint->spec == tls1_2);
    return ret;
}

bool tls_advisor::is_kindof_tls(tls_version_t ver) {
    bool ret = false;
    auto hint = hintof_tls_version(ver);
    ret = (hint && (hint->flags & flag_kindof_tls));
    return ret;
}

bool tls_advisor::is_kindof_dtls(tls_version_t ver) {
    bool ret = false;
    auto hint = hintof_tls_version(ver);
    ret = (hint && (0 == (hint->flags & flag_kindof_tls)));
    return ret;
}

bool tls_advisor::is_kindof(tls_version_t lhs, tls_version_t rhs) {
    bool ret = false;
    auto lhint = hintof_tls_version(lhs);
    auto rhint = hintof_tls_version(rhs);
    if (lhint && rhint) {
        if (lhs == rhs || lhint->spec == rhs || rhint->spec == lhs) {
            ret = true;
        }
    }
    return ret;
}

bool tls_advisor::is_specof_tls1_3_or_later(tls_version_t ver) {
    bool ret = false;
    auto hint = hintof_tls_version(ver);
    ret = (hint && hint->spec >= tls1_3);
    return ret;
}

bool tls_advisor::is_specof_tls1_2_or_later(tls_version_t ver) {
    bool ret = false;
    auto hint = hintof_tls_version(ver);
    ret = (hint && hint->spec >= tls1_2);
    return ret;
}

std::string tls_advisor::nameof_tls_flow(tls_flow_t flow) {
    std::string value;
    switch (flow) {
        case tls_flow_t::one_rtt: {
            value = "1-RTT";
        } break;
        case tls_flow_t::zero_rtt: {
            value = "0-RTT";
        } break;
        case tls_flow_t::hello_retry_request: {
            value = "HelloRetryRequest";
        } break;
        case tls_flow_t::renegotiation: {
            value = "renegotiation";
        } break;
    }
    return value;
}

std::string tls_advisor::nameof_session_status(uint32 status) {
    std::string value;
    auto iter = _session_status_codes.find(status);
    if (_session_status_codes.end() != iter) {
        auto item = iter->second;
        value = item->desc;
    }
    return value;
}

void tls_advisor::enum_session_status_string(uint32 status, std::function<void(const char*)> func) {
    if (func) {
        for (const auto& item : _session_status_codes) {
            if (status & item.first) {
                func(item.second->desc);
            }
        }
    }
}

std::string tls_advisor::nameof_direction(tls_direction_t dir, uint32 flag) {
    std::string value;
    switch (dir) {
        case from_client: {
            if (0 == flag) {
                value = "client";
            } else if (1 == flag) {
                value = "client->server";
            } else {
                value = "client-initiated (uni-directional)";
            }
        } break;
        case from_server: {
            if (0 == flag) {
                value = "server";
            } else if (1 == flag) {
                value = "server->client";
            } else {
                value = "server-initiated (uni-directional)";
            }
        } break;
        case client_initiated_bidi: {
            if (0 == flag) {
                value = "client<->server";
            } else if (1 == flag) {
                value = "client<->server";
            } else {
                value = "client-initiated (bi-directional)";
            }
        } break;
        case server_initiated_bidi: {
            if (0 == flag) {
                value = "server<->client";
            } else if (1 == flag) {
                value = "server<->client";
            } else {
                value = "server-initiated (bi-directional)";
            }
        } break;
        case from_any: {
            value = "any";
        } break;
    }
    return value;
}

crypto_key& tls_advisor::get_certs() { return _certs; }

static bool tls_certificate_matches_private_key(const EVP_PKEY* private_key, const X509* certificate) {
    if ((nullptr == private_key) || (nullptr == certificate)) {
        return false;
    }

    crypto::EVP_PKEY_ptr certificate_key(X509_get_pubkey(const_cast<X509*>(certificate)));
    if (nullptr == certificate_key) {
        return false;
    }

    binary_t private_public_key;
    binary_t certificate_public_key;
    if (errorcode_t::success != crypto_key::get_asn1public_key(private_key, private_public_key)) {
        return false;
    }
    if (errorcode_t::success != crypto_key::get_asn1public_key(certificate_key.get(), certificate_public_key)) {
        return false;
    }
    return private_public_key == certificate_public_key;
}

static bool tls_server_authentication_key_size_is_acceptable(const EVP_PKEY* key, crypto_kty_t key_type) {
    if (nullptr == key) {
        return false;
    }
    if ((kty_rsa != key_type) && (kty_rsapss != key_type)) {
        return true;
    }
    return EVP_PKEY_get_bits(key) >= 2048;
}

static const X509* find_tls_certificate(tls_session* session, const char* kid, const EVP_PKEY* private_key, crypto_use_t use) {
    if ((nullptr == session) || (nullptr == kid) || (nullptr == private_key)) {
        return nullptr;
    }

    const X509* certificate = nullptr;
    auto find_certificate = [&](crypto_key& keys) -> void {
        keys.for_each([&](const crypto_key_object* item, void*) -> void {
            if (nullptr != certificate) {
                return;
            }
            if ((nullptr == item) || (item->get_desc().get_kid_str() != kid) || (0 == (item->get_desc().get_use() & use))) {
                return;
            }

            auto candidate = item->get_x509();
            if (tls_certificate_matches_private_key(private_key, candidate)) {
                certificate = candidate;
            }
        });
    };

    auto& local_keys = session->get_tls_protection().get_key();
    find_certificate(local_keys);
    if (nullptr == certificate) {
        find_certificate(tls_advisor::get_instance()->get_certs());
    }
    return certificate;
}

struct tls13_candidate_key_t {
    tls_sigscheme_t scheme = tls_sigscheme_t::unknown;
    std::shared_ptr<const EVP_PKEY> key;
    crypto_kty_t key_type = kty_unknown;
    uint32 key_nid = 0;
};

static void collect_tls13_private_keys(crypto_key& keys, tls_session* session, tls_sigscheme_t scheme, std::vector<tls13_candidate_key_t>& candidates) {
    if (nullptr == session) {
        return;
    }

    auto& context = session->get_tls_protection().get_protection_context();
    auto advisor = crypto_advisor::get_instance();
    keys.for_each([&](const crypto_key_object* item, void*) -> void {
        if (nullptr == item) {
            return;
        }
        const auto& desc = item->get_desc();
        if ((desc.get_kid_str() != KID_TLS_SERVER_CERTIFICATE_PRIVATE) || (0 == (desc.get_use() & crypto_use_t::use_sig))) {
            return;
        }

        auto pkey = item->get_pkey();
        if (nullptr == pkey) {
            return;
        }

        hint_advisor_t hint;
        advisor->hintof_pkey(pkey, hint);
        if ((false == tls_server_authentication_key_size_is_acceptable(pkey, hint.kty)) ||
            (false == context.is_signature_algorithm_compatible(scheme, hint.kty, hint.nid, true))) {
            return;
        }
        if (1 != EVP_PKEY_up_ref(const_cast<EVP_PKEY*>(pkey))) {
            return;
        }

        tls13_candidate_key_t candidate;
        candidate.scheme = scheme;
        candidate.key = std::shared_ptr<const EVP_PKEY>(pkey, [](const EVP_PKEY* value) -> void { EVP_PKEY_free(const_cast<EVP_PKEY*>(value)); });
        candidate.key_type = hint.kty;
        candidate.key_nid = hint.nid;
        candidates.emplace_back(std::move(candidate));
    });
}

static void collect_tls13_client_private_keys(crypto_key& keys, protection_context& context, std::vector<tls13_candidate_key_t>& candidates) {
    auto advisor = crypto_advisor::get_instance();
    keys.for_each([&](const crypto_key_object* item, void*) -> void {
        if (nullptr == item) {
            return;
        }
        const auto& desc = item->get_desc();
        if ((desc.get_kid_str() != KID_TLS_CLIENT_CERTIFICATE_PRIVATE) || (0 == (desc.get_use() & crypto_use_t::use_sig))) {
            return;
        }

        auto pkey = item->get_pkey();
        if (nullptr == pkey) {
            return;
        }

        hint_advisor_t hint;
        advisor->hintof_pkey(pkey, hint);
        tls_sigscheme_t scheme = context.select_certificate_request_signature_algorithm(hint.kty, hint.nid, true);
        if (tls_sigscheme_t::unknown == scheme) {
            return;
        }
        if (1 != EVP_PKEY_up_ref(const_cast<EVP_PKEY*>(pkey))) {
            return;
        }

        tls13_candidate_key_t candidate;
        candidate.scheme = scheme;
        candidate.key = std::shared_ptr<const EVP_PKEY>(pkey, [](const EVP_PKEY* value) -> void { EVP_PKEY_free(const_cast<EVP_PKEY*>(value)); });
        candidate.key_type = hint.kty;
        candidate.key_nid = hint.nid;
        candidates.emplace_back(std::move(candidate));
    });
}

static bool tls_certificate_is_self_signed(const X509* certificate) {
    if (nullptr == certificate) {
        return false;
    }

    const X509_NAME* issuer_name = X509_get_issuer_name(const_cast<X509*>(certificate));
    const X509_NAME* subject_name = X509_get_subject_name(const_cast<X509*>(certificate));
    if ((nullptr == issuer_name) || (nullptr == subject_name) || (0 != X509_NAME_cmp(issuer_name, subject_name))) {
        return false;
    }

    crypto::EVP_PKEY_ptr public_key(X509_get_pubkey(const_cast<X509*>(certificate)));
    return (nullptr != public_key.get()) && (1 == X509_verify(const_cast<X509*>(certificate), public_key.get()));
}

static bool tls_certificate_signature_scheme(const X509* certificate, const X509* issuer, tls_sigscheme_t& scheme, crypto_kty_t& issuer_kty, uint32& issuer_nid) {
    if ((nullptr == certificate) || (nullptr == issuer)) {
        return false;
    }

    crypto::EVP_PKEY_ptr issuer_key(X509_get_pubkey(const_cast<X509*>(issuer)));
    if (nullptr == issuer_key.get()) {
        return false;
    }

    int mdnid = NID_undef;
    int pknid = NID_undef;
    int security_bits = 0;
    if ((1 != X509_get_signature_info(const_cast<X509*>(certificate), &mdnid, &pknid, &security_bits, nullptr)) || (security_bits <= 0)) {
        return false;
    }

    issuer_kty = crypto::ktyof_evp_pkey(issuer_key.get());
    if (errorcode_t::success != crypto::nidof_evp_pkey(issuer_key.get(), issuer_nid)) {
        return false;
    }

    hash_algorithm_t digest = hash_algorithm_t{};
    switch (mdnid) {
        case NID_sha1:
            digest = hash_algorithm_t::sha1;
            break;
        case NID_sha224:
            digest = hash_algorithm_t::sha2_224;
            break;
        case NID_sha256:
            digest = hash_algorithm_t::sha2_256;
            break;
        case NID_sha384:
            digest = hash_algorithm_t::sha2_384;
            break;
        case NID_sha512:
            digest = hash_algorithm_t::sha2_512;
            break;
        default:
            break;
    }

    sig_category_t category = sig_category_t::unknown;
    if (NID_rsaEncryption == pknid) {
        category = sig_category_t::rsassa_pkcs15;
    } else if (NID_rsassaPss == pknid) {
        category = sig_category_t::rsassa_pss;
    } else if (NID_X9_62_id_ecPublicKey == pknid) {
        // X509_get_signature_info() reports the signature's public-key algorithm;
        // the issuer public key supplies the curve/NID.
        category = sig_category_t::ecdsa;
    } else if ((kty_eddsa == issuer_kty) || (NID_ED25519 == pknid) || (NID_ED448 == pknid)) {
        category = sig_category_t::eddsa;
    } else if (kty_mldsa == issuer_kty) {
        category = sig_category_t::mldsa;
    } else if (kty_slhdsa == issuer_kty) {
        category = sig_category_t::slhdsa;
    } else {
        return false;
    }

    tls_sigscheme_t matched = tls_sigscheme_t::unknown;
    size_t matches = 0;
    auto advisor = crypto_advisor::get_instance();
    advisor->for_each_sigscheme([&](const hint_sigscheme_t* hint) -> void {
        if ((nullptr != hint) && (hint->category == category) && (hint->dgst == digest) && (hint->kty == issuer_kty) && (hint->nid == issuer_nid)) {
            matched = hint->scheme;
            ++matches;
        }
    });
    if (1 != matches) {
        return false;
    }

    scheme = matched;
    return true;
}

static void collect_tls13_certificates(crypto_key& keys, std::vector<std::shared_ptr<const X509>>& certificates, const char* leaf_kid = nullptr) {
    keys.for_each([&](const crypto_key_object* item, void*) -> void {
        if (nullptr == item) {
            return;
        }
        const auto& desc = item->get_desc();
        const X509* certificate = item->get_x509();
        if ((0 == (desc.get_use() & crypto_use_t::use_sig)) || (nullptr == certificate) || (nullptr != leaf_kid && (desc.get_kid_str() != leaf_kid))) {
            return;
        }

        bool duplicate = false;
        for (const auto& existing : certificates) {
            if (0 == X509_cmp(const_cast<X509*>(existing.get()), const_cast<X509*>(certificate))) {
                duplicate = true;
                break;
            }
        }
        if ((false == duplicate) && (1 == X509_up_ref(const_cast<X509*>(certificate)))) {
            certificates.emplace_back(std::shared_ptr<const X509>(certificate, [](const X509* value) -> void { X509_free(const_cast<X509*>(value)); }));
        }
    });
}

static bool build_tls13_certificate_chain(const std::vector<std::shared_ptr<const X509>>& leaves, const std::vector<std::shared_ptr<const X509>>& candidates,
                                          const EVP_PKEY* private_key, const protection_context& context, bool client_request,
                                          std::vector<std::shared_ptr<const X509>>& certificate_chain) {
    certificate_chain.clear();
    if (nullptr == private_key) {
        return false;
    }

    for (const auto& leaf : leaves) {
        if ((nullptr == leaf) || (false == tls_certificate_matches_private_key(private_key, leaf.get()))) {
            continue;
        }

        std::vector<std::shared_ptr<const X509>> ordered;
        ordered.emplace_back(leaf);
        bool chain_valid = true;
        bool chain_complete = false;
        while (true) {
            const X509* current = ordered.back().get();
            if (tls_certificate_is_self_signed(current)) {
                chain_complete = true;
                break;
            }

            const X509_NAME* issuer_name = X509_get_issuer_name(const_cast<X509*>(current));
            if (nullptr == issuer_name) {
                chain_valid = false;
                break;
            }

            std::shared_ptr<const X509> issuer;
            for (const auto& candidate : candidates) {
                if ((nullptr == candidate) || (0 == X509_cmp(const_cast<X509*>(candidate.get()), const_cast<X509*>(current)))) {
                    continue;
                }

                const X509_NAME* candidate_subject = X509_get_subject_name(const_cast<X509*>(candidate.get()));
                if ((nullptr == candidate_subject) || (0 != X509_NAME_cmp(issuer_name, candidate_subject))) {
                    continue;
                }
                if (X509_check_ca(const_cast<X509*>(candidate.get())) <= 0) {
                    continue;
                }
                if (X509_check_issued(const_cast<X509*>(candidate.get()), const_cast<X509*>(current)) != X509_V_OK) {
                    continue;
                }

                crypto::EVP_PKEY_ptr issuer_key(X509_get_pubkey(const_cast<X509*>(candidate.get())));
                if ((nullptr == issuer_key.get()) || (1 != X509_verify(const_cast<X509*>(current), issuer_key.get()))) {
                    continue;
                }
                if (issuer) {
                    chain_valid = false;
                    break;
                }
                issuer = candidate;
            }
            if ((false == chain_valid) || (nullptr == issuer)) {
                chain_valid = false;
                break;
            }

            bool already_visited = false;
            for (const auto& visited : ordered) {
                if (0 == X509_cmp(const_cast<X509*>(visited.get()), const_cast<X509*>(issuer.get()))) {
                    already_visited = true;
                    break;
                }
            }
            if (already_visited) {
                chain_valid = false;
                break;
            }
            ordered.emplace_back(std::move(issuer));
        }
        if ((false == chain_valid) || (false == chain_complete)) {
            continue;
        }

        // A multi-certificate path ends at a trust anchor, which is not sent.
        // A self-signed certificate is not validated as a chain signature, so
        // its signature algorithm is not constrained by signature_algorithms_cert.
        const size_t send_count = (ordered.size() > 1) ? ordered.size() - 1 : 1;
        const size_t policy_check_count = (ordered.size() > 1) ? send_count : 0;
        bool policy_allowed = true;
        for (size_t i = 0; i < policy_check_count; ++i) {
            const X509* issuer = (i + 1 < ordered.size()) ? ordered[i + 1].get() : ordered[i].get();
            tls_sigscheme_t scheme = tls_sigscheme_t::unknown;
            crypto_kty_t issuer_kty = kty_unknown;
            uint32 issuer_nid = 0;
            if ((false == tls_certificate_signature_scheme(ordered[i].get(), issuer, scheme, issuer_kty, issuer_nid)) ||
                (false == (client_request ? context.is_certificate_request_certificate_signature_algorithm_allowed(scheme, issuer_kty, issuer_nid, true)
                                          : context.is_certificate_signature_algorithm_allowed(scheme, issuer_kty, issuer_nid, true)))) {
                policy_allowed = false;
                break;
            }
        }
        if (false == policy_allowed) {
            continue;
        }

        for (size_t i = 0; i < send_count; ++i) {
            certificate_chain.emplace_back(ordered[i]);
        }
        if (false == certificate_chain.empty()) {
            return true;
        }
    }
    return false;
}

static bool find_tls13_certificate_chain(tls_session* session, const EVP_PKEY* private_key, const char* leaf_kid, bool client_request, const protection_context& context,
                                         std::vector<std::shared_ptr<const X509>>& certificate_chain) {
    if ((nullptr == session) || (nullptr == private_key)) {
        return false;
    }

    std::vector<std::shared_ptr<const X509>> candidates;
    std::vector<std::shared_ptr<const X509>> leaves;
    auto& local_keys = session->get_tls_protection().get_key();
    collect_tls13_certificates(local_keys, candidates);
    collect_tls13_certificates(tls_advisor::get_instance()->get_certs(), candidates);
    collect_tls13_certificates(local_keys, leaves, leaf_kid);
    collect_tls13_certificates(tls_advisor::get_instance()->get_certs(), leaves, leaf_kid);
    return build_tls13_certificate_chain(leaves, candidates, private_key, context, client_request, certificate_chain);
}

const EVP_PKEY* tls_advisor::get_key(tls_session* session, const char* kid) {
    const EVP_PKEY* ret_value = nullptr;
    __try2 {
        if ((nullptr == session) || (nullptr == kid)) {
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        auto hint = hintof_cipher_suite(protection.get_cipher_suite());
        if (nullptr == hint) {
            __leave2;
        }

        auto& local_keys = protection.get_key();
        auto& global_keys = get_certs();
        auto kty = kty_unknown;
        switch (hint->auth) {
            case auth_t::rsa:
                kty = kty_rsa;
                break;
            case auth_t::ecdsa:
                kty = kty_ec;
                break;
            default:
                break;
        }

        if (auth_t::rsa == hint->auth) {
            // Preserve the original session-local-before-global precedence across both RSA key types.
            ret_value = local_keys.find(kid, kty_rsa);
            if (nullptr == ret_value) {
                ret_value = local_keys.find(kid, kty_rsapss);
            }
            if (nullptr == ret_value) {
                ret_value = global_keys.find(kid, kty_rsa);
            }
            if (nullptr == ret_value) {
                ret_value = global_keys.find(kid, kty_rsapss);
            }
        } else {
            ret_value = local_keys.find(kid, kty);
            if (nullptr == ret_value) {
                ret_value = global_keys.find(kid, kty);
            }
        }
    }
    __finally2 {}
    return ret_value;
}

const X509* tls_advisor::get_cert(tls_session* session, const char* kid) {
    const X509* ret_value = nullptr;
    __try2 {
        if ((nullptr == session) || (nullptr == kid)) {
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        auto hint = hintof_cipher_suite(protection.get_cipher_suite());
        if (nullptr == hint) {
            __leave2;
        }

        auto& local_keys = protection.get_key();
        auto& global_keys = get_certs();
        auto kty = kty_unknown;
        switch (hint->auth) {
            case auth_t::rsa:
                kty = kty_rsa;
                break;
            case auth_t::ecdsa:
                kty = kty_ec;
                break;
            default:
                break;
        }

        if (auth_t::rsa == hint->auth) {
            // Preserve the original session-local-before-global precedence across both RSA key types.
            ret_value = local_keys.find_x509(kid, kty_rsa);
            if (nullptr == ret_value) {
                ret_value = local_keys.find_x509(kid, kty_rsapss);
            }
            if (nullptr == ret_value) {
                ret_value = global_keys.find_x509(kid, kty_rsa);
            }
            if (nullptr == ret_value) {
                ret_value = global_keys.find_x509(kid, kty_rsapss);
            }
        } else {
            ret_value = local_keys.find_x509(kid, kty);
            if (nullptr == ret_value) {
                ret_value = global_keys.find_x509(kid, kty);
            }
        }
    }
    __finally2 {}
    return ret_value;
}
bool tls_advisor::is_deprecated_tls12_signature_scheme(tls_sigscheme_t scheme) {
    uint16 code = static_cast<uint16>(scheme);
    uint8 hash_algorithm = static_cast<uint8>(code >> 8);
    return (0x01 == hash_algorithm) || (0x02 == hash_algorithm);  // MD5 or SHA-1 in TLS 1.2 SignatureAndHashAlgorithm
}

tls_sigscheme_t tls_advisor::get_default_tls12_signature_scheme(uint16 cipher_suite) {
    auto suite = hintof_cipher_suite(cipher_suite);
    if (nullptr == suite) {
        return tls_sigscheme_t::unknown;
    }

    switch (suite->auth) {
        case auth_t::rsa:
            return tls_sigscheme_t::rsa_pkcs1_sha1;
        case auth_t::dss:
            return static_cast<tls_sigscheme_t>(0x0202);  // dsa_sha1
        case auth_t::ecdsa:
            return tls_sigscheme_t::ecdsa_sha1;
        default:
            return tls_sigscheme_t::unknown;
    }
}

static bool tls12_server_auth_allows_key(auth_t auth, crypto_kty_t kty) {
    switch (auth) {
        case auth_t::rsa:
            return (kty_rsa == kty) || (kty_rsapss == kty);
        case auth_t::dss:
            return kty_dsa == kty;
        case auth_t::ecdsa:
            return kty_ec == kty;
        default:
            return false;
    }
}

return_t tls_advisor::select_tls12_server_signature_identity(tls_session* session, tls_signature_identity_t& identity) {
    return_t ret = errorcode_t::success;
    identity = tls_signature_identity_t{};

    __try2 {
        if (nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        auto suite = hintof_cipher_suite(protection.get_cipher_suite());
        if (nullptr == suite) {
            ret = errorcode_t::handshake_failure;
            __leave2;
        }

        auto& context = protection.get_protection_context();
        auto advisor = crypto_advisor::get_instance();

        auto select_scheme = [&](tls_sigscheme_t scheme, bool* stop, bool offered) -> void {
            auto scheme_hint = advisor->hintof_sigscheme(scheme);
            if ((nullptr == scheme_hint) || is_deprecated_tls12_signature_scheme(scheme) || (false == tls12_server_auth_allows_key(suite->auth, scheme_hint->kty))) {
                return;
            }

            const EVP_PKEY* candidate = nullptr;
            auto find_compatible_key = [&](crypto_key& keys) -> void {
                keys.for_each([&](const crypto_key_object* item, void*) -> void {
                    if ((nullptr != candidate) || (nullptr == item)) {
                        return;
                    }

                    const auto& desc = item->get_desc();
                    if ((desc.get_kid_str() != KID_TLS_SERVER_CERTIFICATE_PRIVATE) || (0 == (desc.get_use() & crypto_use_t::use_sig))) {
                        return;
                    }

                    auto key = item->get_pkey();
                    if (nullptr == key) {
                        return;
                    }

                    hint_advisor_t candidate_hint;
                    advisor->hintof_pkey(key, candidate_hint);
                    if ((candidate_hint.kty != scheme_hint->kty) || (false == tls_server_authentication_key_size_is_acceptable(key, candidate_hint.kty))) {
                        return;
                    }

                    bool compatible = false;
                    if (offered) {
                        bool allow_unsupported = (static_cast<uint16>(scheme) == session->get_keyvalue().get(session_debug_unsupported_signature_scheme));
                        compatible = context.is_signature_algorithm_compatible(scheme, candidate_hint.kty, candidate_hint.nid, false, allow_unsupported);
                    } else {
                        compatible = (candidate_hint.kty == scheme_hint->kty);
                    }
                    if (compatible) {
                        candidate = key;
                    }
                });
            };

            auto& local_keys = protection.get_key();
            find_compatible_key(local_keys);
            if (nullptr == candidate) {
                find_compatible_key(get_certs());
            }
            if (nullptr != candidate) {
                identity.scheme = scheme;
                identity.key_type = scheme_hint->kty;
                identity.private_key = candidate;
                identity.certificate = find_tls_certificate(session, KID_TLS_SERVER_CERTIFICATE_PUBLIC, candidate, crypto_use_t::use_sig);
                *stop = true;
            }
        };

        if (context.has_signature_algorithms()) {
            auto select_offered_scheme = [&](tls_sigscheme_t scheme, bool* stop) -> void { select_scheme(scheme, stop, true); };
            context.for_each_signature_algorithms(select_offered_scheme);
        } else {
            bool stop = false;
            select_scheme(get_default_tls12_signature_scheme(protection.get_cipher_suite()), &stop, false);
        }
        if (nullptr == identity.private_key) {
            ret = errorcode_t::handshake_failure;
            __leave2;
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_advisor::select_tls13_server_signature_identity(tls_session* session, std::shared_ptr<const tls13_server_signature_identity_t>& identity) {
    return_t ret = errorcode_t::handshake_failure;
    identity.reset();

    __try2 {
        if (nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        if (false == protection.is_kindof_tls1_3()) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto& context = protection.get_protection_context();
        if (false == context.has_signature_algorithms()) {
            __leave2;
        }

        auto& local_keys = protection.get_key();
        auto& global_keys = get_certs();
        std::shared_ptr<const tls13_server_signature_identity_t> selected;

        context.for_each_signature_algorithms([&](tls_sigscheme_t scheme, bool* stop) -> void {
            std::vector<tls13_candidate_key_t> candidates;
            collect_tls13_private_keys(local_keys, session, scheme, candidates);
            // A Session-local credential set is authoritative when it contains a
            // compatible private key. Do not silently replace an incomplete or
            // invalid local identity with an unrelated process-wide identity.
            if (candidates.empty()) {
                collect_tls13_private_keys(global_keys, session, scheme, candidates);
            }

            for (const auto& candidate : candidates) {
                std::vector<std::shared_ptr<const X509>> certificate_chain;
                if (false == find_tls13_certificate_chain(session, candidate.key.get(), KID_TLS_SERVER_CERTIFICATE_PUBLIC, false, context, certificate_chain)) {
                    continue;
                }

                auto result = std::make_shared<tls13_server_signature_identity_t>();
                result->scheme = scheme;
                result->key_type = candidate.key_type;
                result->key_nid = candidate.key_nid;
                result->private_key = candidate.key;
                result->certificate = certificate_chain.front();
                result->certificate_chain = std::move(certificate_chain);
                selected = std::move(result);
                *stop = true;
                break;
            }
        });

        if (selected) {
            identity = std::move(selected);
            ret = errorcode_t::success;
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_advisor::select_tls13_client_signature_identity(tls_session* session, std::shared_ptr<const tls13_client_signature_identity_t>& identity) {
    if (nullptr == session) {
        identity.reset();
        return errorcode_t::invalid_parameter;
    }
    return select_tls13_client_signature_identity(session, session->get_tls_protection().get_protection_context(), identity);
}

return_t tls_advisor::select_tls13_client_signature_identity(tls_session* session, protection_context& context,
                                                             std::shared_ptr<const tls13_client_signature_identity_t>& identity) {
    return_t ret = errorcode_t::handshake_failure;
    identity.reset();

    __try2 {
        if (nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto& protection = session->get_tls_protection();
        if (false == protection.is_kindof_tls1_3()) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (false == context.has_certificate_request_signature_algorithms()) {
            __leave2;
        }

        auto& local_keys = protection.get_key();
        auto& global_keys = get_certs();
        std::vector<tls13_candidate_key_t> candidates;
        collect_tls13_client_private_keys(local_keys, context, candidates);
        // A Session-local credential set is authoritative when it contains a
        // CertificateRequest-compatible private key.
        if (candidates.empty()) {
            collect_tls13_client_private_keys(global_keys, context, candidates);
        }

        std::shared_ptr<const tls13_client_signature_identity_t> selected;
        for (const auto& candidate : candidates) {
            std::vector<std::shared_ptr<const X509>> certificate_chain;
            if (false == find_tls13_certificate_chain(session, candidate.key.get(), KID_TLS_CLIENT_CERTIFICATE_PUBLIC, true, context, certificate_chain)) {
                continue;
            }

            auto result = std::make_shared<tls13_client_signature_identity_t>();
            result->scheme = candidate.scheme;
            result->key_type = candidate.key_type;
            result->key_nid = candidate.key_nid;
            result->private_key = candidate.key;
            result->certificate = certificate_chain.front();
            result->certificate_chain = std::move(certificate_chain);
            selected = std::move(result);
            break;
        }

        if (selected) {
            identity = std::move(selected);
            ret = errorcode_t::success;
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_advisor::set_ciphersuites(const char* ciphersuites) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == ciphersuites) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        _ciphersuites.clear();

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection,
                              [&](basic_stream& dbs) -> void { dbs.println("# set ciphersuite(s)"); });
        }
#endif

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        auto lambda = [this, &tlsadvisor](const std::string& item) -> void {
            auto hint = tlsadvisor->hintof_cipher_suite(item);
            if (hint && (tls_flag_support & hint->flags)) {
                auto code = hint->code;
                _ciphersuites.insert(code);
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_net)) {
                    trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection,
                                      [&](basic_stream& dbs) -> void { dbs.println(" > 0x%02x %s", hint->code, hint->name_iana); });
                }
#endif
            }
        };

        split_context_t* context = nullptr;
        split_begin(&context, ciphersuites, ":");
        split_foreach(context, lambda);
        split_end(context);
    }
    __finally2 {}

    return ret;
}

return_t tls_advisor::set_default_ciphersuites() {
    return_t ret = errorcode_t::success;
    _ciphersuites.clear();
    return ret;
}

bool tls_advisor::test_ciphersuite(uint16 cs) {
    bool ret = false;
    if (_ciphersuites.empty()) {
        ret = true;
    } else {
        auto iter = _ciphersuites.find(cs);
        if (_ciphersuites.end() != iter) {
            ret = true;
        }
    }
    return ret;
}

return_t tls_advisor::set_tls_groups(const char* groups) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == groups) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        std::set<tls_group_t> selected_groups;
        bool invalid_group = false;
        auto advisor = crypto_advisor::get_instance();
        auto lambda = [&](const std::string& item) -> void {
            auto hint = advisor->hintof_tls_group(item);
            if ((nullptr == hint) || (0 == (tls_flag_support & hint->flags))) {
                invalid_group = true;
                return;
            }

            selected_groups.insert(hint->group);
            if (tls_flag_hybrid & hint->flags) {
                if (hint->first.group != tls_group_t::unknown) {
                    selected_groups.insert(hint->first.group);
                }
                if (hint->second.group != tls_group_t::unknown) {
                    selected_groups.insert(hint->second.group);
                }
            }
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection,
                                  [&](basic_stream& dbs) -> void { dbs.println(" > 0x%02x %s", hint->group, hint->name); });
            }
#endif
        };

        if ('\0' != groups[0]) {
            split_context_t* context = nullptr;
            split_begin(&context, groups, ":");
            split_foreach(context, lambda);
            split_end(context);
        }

        if (invalid_group) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_lock);
        if (selected_groups.empty() && (tls_group_policy_t::restricted == _group_policy)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        _groups.swap(selected_groups);
    }
    __finally2 {}
    return ret;
}

return_t tls_advisor::set_tls_group_policy(tls_group_policy_t policy) {
    return_t ret = errorcode_t::success;
    critical_section_guard guard(_lock);
    switch (policy) {
        case tls_group_policy_t::unrestricted:
        case tls_group_policy_t::deny_all: {
            _groups.clear();
            _group_policy = policy;
        } break;
        case tls_group_policy_t::restricted: {
            if (_groups.empty()) {
                ret = errorcode_t::invalid_parameter;
            } else {
                _group_policy = policy;
            }
        } break;
        default: {
            ret = errorcode_t::invalid_parameter;
        } break;
    }
    return ret;
}

return_t tls_advisor::set_default_tls_groups() { return set_tls_group_policy(tls_group_policy_t::unrestricted); }

bool tls_advisor::test_tls_group(tls_group_t group) {
    critical_section_guard guard(_lock);
    if (tls_group_t::unknown == group) {
        return false;
    }

    switch (_group_policy) {
        case tls_group_policy_t::unrestricted:
            return true;
        case tls_group_policy_t::restricted:
            return _groups.end() != _groups.find(group);
        case tls_group_policy_t::deny_all:
            return false;
    }
    return false;
}

return_t tls_advisor::enable_alpn(const char* prot) {
    return_t ret = errorcode_t::success;
    __try2 {
        size_t size = 0;
        if (prot) {
            size = std::strlen(prot);
            if ((0 == size) || (0xff < size)) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
        }

        _prot.clear();
        if (prot) {
            binary_append(_prot, uint8(size));
            binary_append(_prot, prot, size);
        }
    }
    __finally2 {}
    return ret;
}

return_t tls_advisor::negotiate_alpn(tls_handshake* handshake, const byte_t* alpn, size_t size, bool require_match) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == handshake || (nullptr == alpn && 0 != size)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (2 > size) {
            ret = errorcode_t::bad_format;
            __leave2;
        }

        /*
         * RFC 7301 encodes each ProtocolName as an independent length-prefixed
         * opaque byte string. Compare complete entries; a substring match in
         * the serialized ProtocolNameList is not a protocol offer.
         */
        bool selected = false;
        size_t offset = 0;
        while (offset < size) {
            const size_t protocol_size = alpn[offset++];
            if ((0 == protocol_size) || (size - offset < protocol_size)) {
                ret = errorcode_t::bad_format;
                break;
            }

            if ((false == _prot.empty()) && (protocol_size == _prot[0]) && (0 == std::memcmp(alpn + offset, _prot.data() + 1, protocol_size))) {
                selected = true;
            }
            offset += protocol_size;
        }
        if (errorcode_t::success != ret) {
            __leave2;
        }

        if (selected) {
            auto ext = new tls_extension_alpn(handshake);
            ext->set_protocols(_prot);
            handshake->get_session()->schedule_extension(ext);
            ext->release();
        } else if (require_match) {
            ret = errorcode_t::handshake_failure;
            __leave2;
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_net, loglevel_t::loglevel_debug)) {
            trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                dbs.println("> protocols");
                dump_memory(alpn, size, &dbs, 16, 3, 0, dump_notrunc);
                dbs.println("> pattern");
                dump_memory(_prot, &dbs, 16, 3, 0, dump_notrunc);
            });
        }
#endif
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
