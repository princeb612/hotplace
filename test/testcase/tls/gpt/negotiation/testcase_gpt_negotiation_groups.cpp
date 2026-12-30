/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_groups.cpp
 * @author GPT
 * @desc   TLS 1.2/1.3 supported-group eligibility, PQC preference, and HRR key-share tests.
 */

#include <hotplace/sdk/net/basic/openssl/openssl_tls_context.hpp>
#include <list>

#include "testcase_gpt_common.hpp"

static void test_tls_openssl_group_list_rejects_undersized_ecdh() {
    // Scenario under test: the OpenSSL socket adapter has an independent SSL_CTX group-list path.
    // Action: request weak ECDH groups, then configure a backend-supported stronger EC group and FFDHE.
    // Expected: reject weak groups before OpenSSL applies the list; keep backend capability separate from policy eligibility.
    _test_case.begin("OpenSSL TLS group-list configuration enforces the ECDH floor without requiring unsupported curves");

    openssl_tls_context context(tlscontext_flag_tls);
    return_t ret = context.set_group_list_checked("?secp192r1");
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject a weak ECDH group even when marked optional");

    ret = context.set_group_list_checked("?PRIME192V1");
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject a weak ECDH curve through its case-insensitive X9.62 alias");

    // The RFC floor permits 224-bit ECDH, but OpenSSL builds need not implement every permitted group.
    // P-256 verifies that a supported, non-weak EC group passes the adapter policy and backend configuration.
    ret = context.set_group_list_checked("P-256");
    _test_case.test(ret, __FUNCTION__, "allow a supported ECDH group above the 224-bit floor");

    ret = context.set_group_list_checked("ffdhe2048");
    _test_case.test(ret, __FUNCTION__, "keep finite-field FFDHE groups outside the ECDH curve-size floor");
}

static void test_tls_ecdh_group_minimum_strength() {
    // Scenario under test: RFC 9325 excludes ECDH groups below 224 bits.
    // Action: inspect the default ClientHello, explicit group configuration, and server capability selection.
    // Expected: reject every sub-224-bit ECDH group while retaining the exact 224-bit boundary.
    _test_case.begin("TLS excludes ECDH groups below 224 bits and retains the 224-bit boundary");

    const tls_group_t undersized_groups[] = {tls_group_t::sect163k1, tls_group_t::sect163r1, tls_group_t::sect163r2, tls_group_t::sect193r1, tls_group_t::sect193r2,
                                             tls_group_t::secp160k1, tls_group_t::secp160r1, tls_group_t::secp160r2, tls_group_t::secp192k1, tls_group_t::secp192r1};
    auto cryptoadvisor = crypto_advisor::get_instance();
    for (const auto group : undersized_groups) {
        const hint_group_t* hint = cryptoadvisor->hintof_tls_group(group);
        _test_case.assert((nullptr != hint) && (0 == (tls_flag_support & hint->flags)), __FUNCTION__, "disable the registered sub-224-bit ECDH group");
    }

    test_tls_group_policy_guard group_policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = group_policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "start with the unrestricted default group policy");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session default_client;
    default_client.set_type(session_type_t::tls);
    binary_t default_wire;
    ret = test_client_supportedversion_clienthello(&default_client, tls1_3, tls1_3, default_wire);
    _test_case.test(ret, __FUNCTION__, "compose a default TLS 1.3 ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session default_server;
    default_server.set_type(session_type_t::tls);
    tls_records default_records;
    ret = default_records.read(&default_server, from_client, default_wire);
    _test_case.test(ret, __FUNCTION__, "decode the default TLS 1.3 ClientHello through the production record parser");
    if (errorcode_t::success != ret) {
        return;
    }

    std::list<tls_group_t> offered_groups;
    default_server.get_tls_protection().get_protection_context().for_each_supported_groups([&](tls_group_t group, bool*) { offered_groups.push_back(group); });
    _test_case.assert(false == offered_groups.empty(), __FUNCTION__, "decode the supported_groups extension");
    if (offered_groups.empty()) {
        return;
    }
    bool offered_undersized_group = false;
    bool offered_secp224k1 = false;
    bool offered_secp224r1 = false;
    for (const auto group : offered_groups) {
        for (const auto undersized : undersized_groups) {
            offered_undersized_group = offered_undersized_group || (group == undersized);
        }
        offered_secp224k1 = offered_secp224k1 || (tls_group_t::secp224k1 == group);
        offered_secp224r1 = offered_secp224r1 || (tls_group_t::secp224r1 == group);
    }
    _test_case.assert(false == offered_undersized_group, __FUNCTION__, "omit every ECDH group below 224 bits from the default TLS offer");
    _test_case.assert(offered_secp224k1 && offered_secp224r1, __FUNCTION__, "retain both exactly 224-bit prime curves");

    tls_session dtls_client;
    dtls_client.set_type(session_type_t::dtls);
    binary_t dtls_wire;
    ret = test_client_supportedversion_clienthello(&dtls_client, dtls1_3, dtls1_3, dtls_wire);
    _test_case.test(ret, __FUNCTION__, "compose a default DTLS 1.3 ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session dtls_server;
    dtls_server.set_type(session_type_t::dtls);
    tls_records dtls_records;
    ret = dtls_records.read(&dtls_server, from_client, dtls_wire);
    _test_case.test(ret, __FUNCTION__, "decode the default DTLS 1.3 ClientHello through the production record parser");
    if (errorcode_t::success != ret) {
        return;
    }

    std::list<tls_group_t> offered_dtls_groups;
    dtls_server.get_tls_protection().get_protection_context().for_each_supported_groups([&](tls_group_t group, bool*) { offered_dtls_groups.push_back(group); });
    _test_case.assert(false == offered_dtls_groups.empty(), __FUNCTION__, "decode the DTLS supported_groups extension");
    if (offered_dtls_groups.empty()) {
        return;
    }
    bool dtls_offers_undersized = false;
    bool dtls_offers_224 = false;
    for (const auto group : offered_dtls_groups) {
        for (const auto undersized : undersized_groups) {
            dtls_offers_undersized = dtls_offers_undersized || (group == undersized);
        }
        dtls_offers_224 = dtls_offers_224 || (tls_group_t::secp224r1 == group);
    }
    _test_case.assert(false == dtls_offers_undersized, __FUNCTION__, "omit every ECDH group below 224 bits from the default DTLS offer");
    _test_case.assert(dtls_offers_224, __FUNCTION__, "retain the exactly 224-bit group in the default DTLS offer");

    ret = tlsadvisor->set_tls_groups("secp192r1");
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject explicit local enablement of a sub-224-bit ECDH group");
    ret = tlsadvisor->set_tls_groups("secp224r1");
    _test_case.test(ret, __FUNCTION__, "allow explicit local enablement of the exactly 224-bit secp224r1 group");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    _test_case.test(ret, __FUNCTION__, "activate the exact-boundary group allow-list");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session peer;
    peer.set_type(session_type_t::tls);
    auto& peer_context = peer.get_tls_protection().get_protection_context();
    peer_context.add_cipher_suite(0x1301).add_supported_version(tls1_3);
    for (const auto group : undersized_groups) {
        peer_context.add_supported_group(group).add_keyshare_group(group);
    }
    peer_context.add_supported_group(tls_group_t::secp224r1).add_keyshare_group(tls_group_t::secp224r1);

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_context = server.get_tls_protection().get_protection_context();
    ret = server_context.select_from(peer_context, &server, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "select TLS 1.3 capabilities from a peer offering weak and boundary groups");
    if (errorcode_t::success == ret) {
        std::list<tls_group_t> selected_groups;
        std::list<tls_group_t> selected_keyshares;
        server_context.for_each_supported_groups([&](tls_group_t group, bool*) { selected_groups.push_back(group); });
        server_context.for_each_keyshare_groups([&](tls_group_t group, bool*) { selected_keyshares.push_back(group); });
        const std::list<tls_group_t> expected_groups = {tls_group_t::secp224r1};
        _test_case.assert(expected_groups == selected_groups, __FUNCTION__, "exclude all sub-224-bit groups from server supported-group selection");
        _test_case.assert(expected_groups == selected_keyshares, __FUNCTION__, "exclude all sub-224-bit groups from server key-share selection");
    }

    tls_session dtls_peer;
    dtls_peer.set_type(session_type_t::dtls);
    auto& dtls_peer_context = dtls_peer.get_tls_protection().get_protection_context();
    dtls_peer_context.add_cipher_suite(0x1301).add_supported_version(dtls1_3);
    for (const auto group : undersized_groups) {
        dtls_peer_context.add_supported_group(group).add_keyshare_group(group);
    }
    dtls_peer_context.add_supported_group(tls_group_t::secp224r1).add_keyshare_group(tls_group_t::secp224r1);

    tls_session dtls_selection_server;
    dtls_selection_server.set_type(session_type_t::dtls);
    auto& dtls_server_context = dtls_selection_server.get_tls_protection().get_protection_context();
    ret = dtls_server_context.select_from(dtls_peer_context, &dtls_selection_server, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "select DTLS 1.3 capabilities from a peer offering weak and boundary groups");
    if (errorcode_t::success == ret) {
        std::list<tls_group_t> selected_dtls_groups;
        std::list<tls_group_t> selected_dtls_keyshares;
        dtls_server_context.for_each_supported_groups([&](tls_group_t group, bool*) { selected_dtls_groups.push_back(group); });
        dtls_server_context.for_each_keyshare_groups([&](tls_group_t group, bool*) { selected_dtls_keyshares.push_back(group); });
        const std::list<tls_group_t> expected_dtls_groups = {tls_group_t::secp224r1};
        _test_case.assert(expected_dtls_groups == selected_dtls_groups, __FUNCTION__, "exclude all sub-224-bit groups from DTLS server supported-group selection");
        _test_case.assert(expected_dtls_groups == selected_dtls_keyshares, __FUNCTION__, "exclude all sub-224-bit groups from DTLS server key-share selection");
    }

    return_t reset_ret = group_policy_guard.reset();
    _test_case.test(reset_ret, __FUNCTION__, "restore the unrestricted default group policy");
}

static void test_tls13_legacy_brainpool_group_version_boundary() {
    // Scenario under test: legacy Brainpool identifiers are limited to TLS 1.2 and earlier.
    // Action: offer legacy Brainpool in TLS 1.2-fallback and TLS 1.3 handshakes, then select from a legacy-first peer list.
    // Expected: the legacy identifier is available to TLS 1.2 but filtered from TLS 1.3 supported_groups and key_share.
    // RFC 7027 Brainpool identifiers are for TLS 1.2 and earlier; RFC 8734 defines separate TLS 1.3 identifiers.
    _test_case.begin("TLS 1.3 excludes legacy Brainpool groups from key exchange");

    auto tlsadvisor = tls_advisor::get_instance();
    test_tls_group_policy_guard group_policy_guard;
    return_t ret = group_policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "start with the default TLS group policy");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = tlsadvisor->set_tls_groups("brainpoolP256r1");
    if (errorcode_t::success == ret) {
        ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    }
    _test_case.test(ret, __FUNCTION__, "enable only the legacy Brainpool group");
    if (errorcode_t::success == ret) {
        tls_session mixed_client;
        mixed_client.set_type(session_type_t::tls);
        binary_t mixed_wire;
        ret = test_client_supportedversion_clienthello(&mixed_client, tls1_2, tls1_3, mixed_wire);
        _test_case.test(ret, __FUNCTION__, "compose a TLS 1.3 ClientHello with TLS 1.2 fallback");
        if (errorcode_t::success == ret) {
            size_t supported_groups_pos = 0;
            size_t supported_groups_size = 0;
            bool has_supported_groups =
                test_find_client_hello_extension(mixed_wire, static_cast<uint16>(tls_extension_type_t::supported_groups), supported_groups_pos, supported_groups_size);
            _test_case.assert(has_supported_groups, __FUNCTION__, "emit supported_groups for the TLS 1.2 fallback");

            bool supported_groups_valid = has_supported_groups && (supported_groups_size >= sizeof(uint16));
            bool legacy_group_offered = false;
            if (supported_groups_valid) {
                uint16 vector_length = test_read_u16(mixed_wire, supported_groups_pos);
                supported_groups_valid = (vector_length == supported_groups_size - sizeof(uint16)) && (0 == (vector_length & 1));
                for (size_t offset = 0; supported_groups_valid && (offset < vector_length); offset += sizeof(uint16)) {
                    auto group = static_cast<tls_group_t>(test_read_u16(mixed_wire, supported_groups_pos + sizeof(uint16) + offset));
                    if (tls_group_t::brainpoolP256r1 == group) {
                        legacy_group_offered = true;
                    }
                }
            }
            _test_case.assert(supported_groups_valid && legacy_group_offered, __FUNCTION__, "retain the legacy Brainpool group in supported_groups for TLS 1.2 fallback");

            size_t key_share_pos = 0;
            size_t key_share_size = 0;
            bool has_key_share = test_find_client_hello_extension(mixed_wire, static_cast<uint16>(tls_extension_type_t::key_share), key_share_pos, key_share_size);
            bool empty_key_share = has_key_share && (sizeof(uint16) == key_share_size) && (0 == test_read_u16(mixed_wire, key_share_pos));
            _test_case.assert(empty_key_share, __FUNCTION__, "send an empty TLS 1.3 key_share vector instead of a legacy Brainpool share");
        }

        tls_session tls12_only_client;
        tls12_only_client.set_type(session_type_t::tls);
        binary_t tls12_only_wire;
        ret = test_client_supportedversion_clienthello(&tls12_only_client, tls1_2, tls1_2, tls12_only_wire);
        _test_case.test(ret, __FUNCTION__, "compose a TLS 1.2-only ClientHello with the legacy Brainpool group enabled");
        if (errorcode_t::success == ret) {
            size_t supported_groups_pos = 0;
            size_t supported_groups_size = 0;
            bool has_supported_groups = test_find_client_hello_extension(tls12_only_wire, static_cast<uint16>(tls_extension_type_t::supported_groups),
                                                                         supported_groups_pos, supported_groups_size);
            bool supported_groups_valid = has_supported_groups && (supported_groups_size >= sizeof(uint16));
            bool legacy_group_offered = false;
            if (supported_groups_valid) {
                uint16 vector_length = test_read_u16(tls12_only_wire, supported_groups_pos);
                supported_groups_valid = (vector_length == supported_groups_size - sizeof(uint16)) && (0 == (vector_length & 1));
                for (size_t offset = 0; supported_groups_valid && (offset < vector_length); offset += sizeof(uint16)) {
                    auto group = static_cast<tls_group_t>(test_read_u16(tls12_only_wire, supported_groups_pos + sizeof(uint16) + offset));
                    if (tls_group_t::brainpoolP256r1 == group) {
                        legacy_group_offered = true;
                    }
                }
            }
            _test_case.assert(supported_groups_valid && legacy_group_offered, __FUNCTION__, "retain the legacy Brainpool group in a TLS 1.2-only supported_groups offer");

            size_t extension_pos = 0;
            size_t extension_size = 0;
            bool has_supported_versions =
                test_find_client_hello_extension(tls12_only_wire, static_cast<uint16>(tls_extension_type_t::supported_versions), extension_pos, extension_size);
            _test_case.assert(false == has_supported_versions, __FUNCTION__, "omit the TLS 1.3 supported_versions extension from a TLS 1.2-only offer");
            bool has_key_share = test_find_client_hello_extension(tls12_only_wire, static_cast<uint16>(tls_extension_type_t::key_share), extension_pos, extension_size);
            _test_case.assert(false == has_key_share, __FUNCTION__, "omit the TLS 1.3 key_share extension from a TLS 1.2-only offer");
        }

        tls_session tls13_only_client;
        tls13_only_client.set_type(session_type_t::tls);
        binary_t tls13_only_wire;
        ret = test_client_supportedversion_clienthello(&tls13_only_client, tls1_3, tls1_3, tls13_only_wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                          "reject a TLS 1.3-only offer when the only enabled group is a legacy Brainpool identifier");
    }

    return_t reset_ret = group_policy_guard.reset();
    _test_case.test(reset_ret, __FUNCTION__, "restore the default TLS group configuration");
    if (errorcode_t::success != reset_ret) {
        return;
    }

    tls_session peer;
    peer.set_type(session_type_t::tls);
    auto& peer_context = peer.get_tls_protection().get_protection_context();
    peer_context.add_cipher_suite(0x1301).add_supported_version(tls1_3);
    peer_context.add_supported_group(tls_group_t::brainpoolP256r1).add_supported_group(tls_group_t::x25519);
    peer_context.add_keyshare_group(tls_group_t::brainpoolP256r1).add_keyshare_group(tls_group_t::x25519);

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_context = server.get_tls_protection().get_protection_context();
    ret = server_context.select_from(peer_context, &server, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "select TLS 1.3 capabilities from a legacy-Brainpool-first peer offer");
    if (errorcode_t::success != ret) {
        return;
    }

    const std::list<tls_group_t> expected_groups = {tls_group_t::x25519};
    std::list<tls_group_t> selected_groups;
    server_context.for_each_supported_groups([&](tls_group_t group, bool*) { selected_groups.push_back(group); });
    _test_case.assert(selected_groups == expected_groups, __FUNCTION__, "exclude legacy Brainpool identifiers from TLS 1.3 server selection");

    std::list<tls_group_t> selected_keyshares;
    server_context.for_each_keyshare_groups([&](tls_group_t group, bool*) { selected_keyshares.push_back(group); });
    _test_case.assert(selected_keyshares == expected_groups, __FUNCTION__, "exclude legacy Brainpool identifiers from TLS 1.3 key-share selection");
}

static void test_tls12_server_selection_excludes_ineligible_groups() {
    // Scenario under test: a TLS 1.2 peer advertises sub-224-bit ECDH groups, a TLS 1.3-only Brainpool identifier, and an eligible TLS 1.2 group.
    // Action: construct a peer capability context and run TLS 1.2 server group selection.
    // Expected: server selection excludes every ineligible group and retains the eligible TLS 1.2 group.
    _test_case.begin("TLS 1.2 server selection excludes sub-224-bit and TLS 1.3-only groups");

    auto tlsadvisor = tls_advisor::get_instance();
    test_tls_group_policy_guard group_policy_guard;
    return_t reset_ret = group_policy_guard.reset();
    _test_case.test(reset_ret, __FUNCTION__, "start with the default TLS group policy");
    if (errorcode_t::success != reset_ret) {
        return;
    }

    EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    EVP_PKEY_ptr pkey;
    EVP_PKEY* generated_key = nullptr;
    bool key_generated = (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen.get())) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) &&
                         (1 == EVP_PKEY_keygen(keygen.get(), &generated_key));
    pkey.reset(generated_key);
    _test_case.assert(key_generated, __FUNCTION__, "generate an RSA signing key for TLS 1.2 suite selection");
    if (false == key_generated) {
        return;
    }

    auto& certs = tlsadvisor->get_certs();
    test_tls_certificate_key_scope cert_store_scope(certs, KID_TLS_SERVER_CERTIFICATE_PRIVATE);

    return_t ret = certs.add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(ret, __FUNCTION__, "install the RSA signing key required by the TLS 1.2 cipher suite");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session peer;
    peer.set_type(session_type_t::tls);
    auto& peer_context = peer.get_tls_protection().get_protection_context();
    peer_context.add_cipher_suite(0xc02f).add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    peer_context.add_supported_group(tls_group_t::secp192r1)
        .add_supported_group(tls_group_t::sect163k1)
        .add_supported_group(tls_group_t::brainpoolP256r1tls13)
        .add_supported_group(tls_group_t::secp256r1);

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_context = server.get_tls_protection().get_protection_context();
    ret = server_context.select_from(peer_context, &server, tls1_2, tls1_2);
    _test_case.test(ret, __FUNCTION__, "select TLS 1.2 capabilities from the peer group offer");
    if (errorcode_t::success != ret) {
        return;
    }

    const std::list<tls_group_t> expected_groups = {tls_group_t::secp256r1};
    std::list<tls_group_t> selected_groups;
    server_context.for_each_supported_groups([&](tls_group_t group, bool*) { selected_groups.push_back(group); });
    _test_case.assert(selected_groups == expected_groups, __FUNCTION__, "exclude the TLS 1.3-only Brainpool identifier from TLS 1.2 server selection");
}

static void test_tls12_clienthello_rejects_tls13_only_brainpool_group() {
    // Scenario under test: the only locally enabled group is defined for TLS 1.3.
    // Action: enable only the TLS 1.3 Brainpool identifier and compose a TLS 1.2-only ClientHello.
    // Expected: composition fails and emits no ClientHello containing an unusable group.
    _test_case.begin("TLS 1.2 ClientHello rejects TLS 1.3-only Brainpool groups");

    auto tlsadvisor = tls_advisor::get_instance();
    test_tls_group_policy_guard group_policy_guard;
    return_t ret = group_policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "start with the default TLS group policy");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = tlsadvisor->set_tls_groups("brainpoolP256r1tls13");
    if (errorcode_t::success == ret) {
        ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    }
    _test_case.test(ret, __FUNCTION__, "enable only the TLS 1.3 Brainpool group");
    if (errorcode_t::success == ret) {
        tls_session client;
        client.set_type(session_type_t::tls);
        binary_t wire;
        ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a TLS 1.2-only ClientHello when the only enabled group is TLS 1.3-specific");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no ClientHello bytes when no TLS 1.2 group is eligible");
    }

    return_t reset_ret = group_policy_guard.reset();
    _test_case.test(reset_ret, __FUNCTION__, "restore the default TLS group configuration");
}

static void test_tls_group_policy_is_explicit() {
    // Scenario under test: group-list configuration and policy selection are independent operations.
    // Action: reject an invalid group name, explicitly select deny-all/restricted/unrestricted, and use the Trial builder.
    // Expected: invalid names do not mutate policy; each policy has an explicit and observable meaning.
    _test_case.begin("TLS group policy is explicit and independent from its group list");

    test_tls_group_policy_guard policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "start from unrestricted policy");
    if (errorcode_t::success != ret) {
        return;
    }

    auto crypto_advisor = crypto_advisor::get_instance();
    tls_group_t unsupported_group = tls_group_t::unknown;
    crypto_advisor->enum_tls_group([&](const hint_group_t* hint) {
        if ((tls_group_t::unknown == unsupported_group) && (nullptr != hint) && (0 == (tls_flag_support & hint->flags))) {
            unsupported_group = hint->group;
        }
    });
    _test_case.assert((tls_group_t::unknown != unsupported_group) && tlsadvisor->test_tls_group(unsupported_group), __FUNCTION__,
                      "unrestricted policy permits registered groups without local implementation support");
    {
        test_tls_group_policy_guard nested_policy_guard;
        return_t nested_ret = tlsadvisor->set_tls_groups("x25519");
        if (errorcode_t::success == nested_ret) {
            nested_ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
        }
        _test_case.test(nested_ret, __FUNCTION__, "temporarily restrict the process-wide policy inside a nested scope");
    }
    _test_case.assert((tls_group_t::unknown != unsupported_group) && tlsadvisor->test_tls_group(unsupported_group), __FUNCTION__,
                      "restore the unrestricted policy for registered groups without local implementation support");

    ret = tlsadvisor->set_tls_groups("not-a-real-tls-group");
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject an unsupported group name");
    ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject restricted policy without a configured group list");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "leave unrestricted policy unchanged after invalid group-list input");

    ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::deny_all);
    _test_case.test(ret, __FUNCTION__, "explicitly select deny-all policy");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "deny every group under deny-all policy");

    tls_session denied_client;
    denied_client.set_type(session_type_t::tls);
    tls_handshake* denied_hello = nullptr;
    ret = tls_composer::construct_client_hello(&denied_hello, &denied_client, nullptr, tls1_3, tls1_3);
    _test_case.assert((errorcode_t::handshake_failure == ret) && (nullptr == denied_hello), __FUNCTION__, "fail ClientHello construction under explicit deny-all policy");
    if (nullptr != denied_hello) {
        denied_hello->release();
    }

    ret = tlsadvisor->set_tls_groups("x25519");
    _test_case.test(ret, __FUNCTION__, "configure the X25519 allow-list without changing policy");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "keep deny-all active while staging a group list");
    ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    _test_case.test(ret, __FUNCTION__, "explicitly activate the configured group list");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "allow the configured X25519 group");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::secp384r1), __FUNCTION__, "deny groups outside the explicit restriction");

    ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::unrestricted);
    _test_case.test(ret, __FUNCTION__, "explicitly restore unrestricted policy");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "allow X25519 under unrestricted policy");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::secp384r1), __FUNCTION__, "allow other supported groups under unrestricted policy");

    tls_session default_client;
    default_client.set_type(session_type_t::tls);
    tls_handshake* default_hello = nullptr;
    ret = tls_composer::construct_client_hello(&default_hello, &default_client, nullptr, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello under unrestricted policy");
    _test_case.assert(nullptr != default_hello, __FUNCTION__, "allow ClientHello construction with unrestricted policy");
    if (nullptr != default_hello) {
        default_hello->release();
    }

    server_socket_builder restricted_builder;
    server_socket* restricted_server = restricted_builder.set(socket_scheme_tls | socket_scheme_trial | socket_scheme_tls1)
                                           .set_groups("x25519")
                                           .set_group_policy(tls_group_policy_t::restricted)
                                           .build();
    _test_case.assert(nullptr != restricted_server, __FUNCTION__, "build a Trial TLS server with an explicit group allow-list");
    if (nullptr != restricted_server) {
        restricted_server->release();
    }
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "apply the restricted group policy through the Trial builder");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::secp384r1), __FUNCTION__, "exclude unconfigured groups through the Trial builder");

    server_socket_builder deny_all_builder;
    server_socket* deny_all_server =
        deny_all_builder.set(socket_scheme_tls | socket_scheme_trial | socket_scheme_tls1).set_group_policy(tls_group_policy_t::deny_all).build();
    _test_case.assert(nullptr != deny_all_server, __FUNCTION__, "build a Trial TLS server with explicit deny-all policy");
    if (nullptr != deny_all_server) {
        deny_all_server->release();
    }
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "apply explicit deny-all through the Trial builder");

    openssl_tls_context openssl_context(tlscontext_flag_tls);
    ret = openssl_context.set_group_list_checked("not-a-real-tls-group");
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject an invalid OpenSSL group list through the OpenSSL-specific context API");
    ret = openssl_context.set_group_list_checked("X25519");
    _test_case.test(ret, __FUNCTION__, "accept a valid OpenSSL group list through the OpenSSL-specific context API");

    server_socket_builder default_builder;
    server_socket* default_server = default_builder.set(socket_scheme_tls | socket_scheme_trial | socket_scheme_tls1).build();
    _test_case.assert(nullptr != default_server, __FUNCTION__, "build a default Trial TLS server");
    if (nullptr != default_server) {
        default_server->release();
    }
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "restore unrestricted policy through default Trial builder construction");

    ret = tlsadvisor->set_default_tls_groups();
    _test_case.test(ret, __FUNCTION__, "restore unrestricted policy after the testcase");
}

static void test_tls12_clienthello_excludes_tls13_only_groups() {
    // Scenario under test: a TLS 1.2-only ClientHello must not advertise RFC 8734 TLS 1.3-only groups.
    // Action: construct and inspect the serialized supported_groups extension.
    // Expected: retain TLS 1.2-capable groups while omitting all three TLS 1.3-only Brainpool identifiers.
    _test_case.begin("TLS 1.2 ClientHello excludes TLS 1.3-only Brainpool groups");

    tls_session client;
    client.set_type(session_type_t::tls);
    binary_t wire;
    return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
    _test_case.test(ret, __FUNCTION__, "construct a TLS 1.2-only ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    size_t supported_groups_pos = 0;
    size_t supported_groups_size = 0;
    bool has_supported_groups =
        test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::supported_groups), supported_groups_pos, supported_groups_size);
    _test_case.assert(has_supported_groups, __FUNCTION__, "emit the supported_groups extension");
    if (false == has_supported_groups || (supported_groups_size < sizeof(uint16))) {
        return;
    }

    uint16 vector_length = test_read_u16(wire, supported_groups_pos);
    bool vector_valid = (0 == (vector_length & 1)) && (vector_length == supported_groups_size - sizeof(uint16));
    bool has_tls12_group = false;
    bool has_tls13_only_group = false;
    if (vector_valid) {
        for (size_t offset = 0; offset < vector_length; offset += sizeof(uint16)) {
            auto group = static_cast<tls_group_t>(test_read_u16(wire, supported_groups_pos + sizeof(uint16) + offset));
            has_tls12_group = has_tls12_group || (tls_group_t::x25519 == group);
            has_tls13_only_group = has_tls13_only_group || (tls_group_t::brainpoolP256r1tls13 == group) || (tls_group_t::brainpoolP384r1tls13 == group) ||
                                   (tls_group_t::brainpoolP512r1tls13 == group);
        }
    }
    _test_case.assert(vector_valid, __FUNCTION__, "encode a complete supported_groups vector");
    if (vector_valid) {
        _test_case.assert(has_tls12_group, __FUNCTION__, "retain a TLS 1.2-capable group");
        _test_case.assert(false == has_tls13_only_group, __FUNCTION__, "omit all TLS 1.3-only Brainpool groups");
    }
}

static void test_tls12_clienthello_fails_without_a_version_eligible_group() {
    // Scenario under test: the only locally enabled group is TLS 1.3-only, but the client requests TLS 1.2.
    // Action: construct a TLS 1.2 ClientHello under that local group policy.
    // Expected: fail locally instead of serializing an invalid empty supported_groups vector.
    _test_case.begin("TLS 1.2 ClientHello fails when no locally enabled group is version-eligible");

    test_tls_group_policy_guard policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = tlsadvisor->set_tls_groups("brainpoolP256r1tls13");
    if (errorcode_t::success == ret) {
        ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    }
    _test_case.test(ret, __FUNCTION__, "enable only the TLS 1.3 Brainpool group");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session client;
    client.set_type(session_type_t::tls);
    tls_handshake* hello = nullptr;
    ret = tls_composer::construct_client_hello(&hello, &client, nullptr, tls1_2, tls1_2);
    _test_case.assert((errorcode_t::handshake_failure == ret) && (nullptr == hello), __FUNCTION__,
                      "stop ClientHello construction when the version-filtered local group list is empty");
    if (nullptr != hello) {
        hello->release();
    }
}

static void test_tls12_server_excludes_tls13_only_groups() {
    // Scenario under test: the peer advertises a TLS 1.3-only Brainpool group in a TLS 1.2 offer.
    // Action: select TLS 1.2 capabilities with that group before a TLS 1.2-compatible classical group.
    // Expected: discard the version-ineligible group and retain the mutually supported X25519 group.
    _test_case.begin("TLS 1.2 server excludes TLS 1.3-only Brainpool groups");

    EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    EVP_PKEY_ptr pkey;
    EVP_PKEY* generated_key = nullptr;
    bool key_generated = (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen.get())) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) &&
                         (1 == EVP_PKEY_keygen(keygen.get(), &generated_key));
    pkey.reset(generated_key);
    _test_case.assert(key_generated, __FUNCTION__, "generate an RSA signing key for TLS 1.2 cipher-suite selection");
    if (false == key_generated) {
        return;
    }

    auto tlsadvisor = tls_advisor::get_instance();
    auto& certs = tlsadvisor->get_certs();
    test_tls_certificate_key_scope cert_store_scope(certs, KID_TLS_SERVER_CERTIFICATE_PRIVATE);
    return_t ret = certs.add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(ret, __FUNCTION__, "install an isolated RSA signing key for TLS 1.2 capability selection");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session peer;
    peer.set_type(session_type_t::tls);
    auto& peer_context = peer.get_tls_protection().get_protection_context();
    peer_context.add_cipher_suite(0xc02f).add_supported_version(tls1_2);
    peer_context.add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    peer_context.add_supported_group(tls_group_t::brainpoolP256r1tls13);
    peer_context.add_supported_group(tls_group_t::x25519);

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_context = server.get_tls_protection().get_protection_context();
    ret = server_context.select_from(peer_context, &server, tls1_2, tls1_2);
    _test_case.test(ret, __FUNCTION__, "select TLS 1.2 capabilities from a peer offer containing a TLS 1.3-only group");
    if (errorcode_t::success != ret) {
        return;
    }

    std::list<tls_group_t> selected_groups;
    server_context.for_each_supported_groups([&](tls_group_t group, bool*) { selected_groups.push_back(group); });
    _test_case.assert((1 == selected_groups.size()) && (tls_group_t::x25519 == selected_groups.front()), __FUNCTION__,
                      "exclude the TLS 1.3-only Brainpool group and retain the TLS 1.2-compatible group");
    _test_case.assert(tls_group_t::x25519 == server_context.get0_supported_group(), __FUNCTION__,
                      "do not expose a TLS 1.3-only group as the first TLS 1.2 key-exchange candidate");
}

static bool test_gpt_clienthello_offers_supported_group(const binary_t& wire, tls_group_t expected_group) {
    size_t extension_pos = 0;
    size_t extension_size = 0;
    if (false == test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::supported_groups), extension_pos, extension_size) ||
        (extension_size < sizeof(uint16))) {
        return false;
    }

    uint16 vector_length = test_read_u16(wire, extension_pos);
    if ((0 != (vector_length & 1)) || (vector_length != extension_size - sizeof(uint16))) {
        return false;
    }

    for (size_t offset = 0; offset < vector_length; offset += sizeof(uint16)) {
        if (expected_group == static_cast<tls_group_t>(test_read_u16(wire, extension_pos + sizeof(uint16) + offset))) {
            return true;
        }
    }
    return false;
}

static bool test_gpt_clienthello_supported_groups_order(const binary_t& wire, std::list<tls_group_t>& groups) {
    groups.clear();

    size_t extension_pos = 0;
    size_t extension_size = 0;
    if (false == test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::supported_groups), extension_pos, extension_size) ||
        (extension_size < sizeof(uint16))) {
        return false;
    }

    const uint16 vector_length = test_read_u16(wire, extension_pos);
    if ((0 != (vector_length & 1)) || (vector_length != extension_size - sizeof(uint16))) {
        return false;
    }

    for (size_t offset = 0; offset < vector_length; offset += sizeof(uint16)) {
        groups.push_back(static_cast<tls_group_t>(test_read_u16(wire, extension_pos + sizeof(uint16) + offset)));
    }
    return true;
}

static bool test_gpt_is_rfc10015_ffdh_cipher_suite(const tls_cipher_suite_t* hint) {
    if ((nullptr == hint) || (nullptr == hint->name_iana)) {
        return false;
    }

    const std::string name(hint->name_iana);
    const bool ephemeral_ffdhe = (0 == name.find("TLS_DHE_")) || (0 == name.find("TLS_PSK_DHE_"));
    const bool static_ffdh = (0 == name.find("TLS_DH_")) && (0 != name.find("TLS_DHE_"));
    return static_ffdh || ephemeral_ffdhe;
}

static bool test_gpt_clienthello_offers_ffdh_cipher_suite(const binary_t& wire, bool& vector_valid) {
    vector_valid = false;
    test_tls_client_hello_view view{};
    if ((false == test_parse_client_hello_view(wire, view)) || (view.record_end != wire.size()) || (view.handshake_end != view.record_end)) {
        return false;
    }

    size_t pos = 9 + sizeof(uint16) + 32;
    if (pos >= wire.size()) {
        return false;
    }
    const uint8 session_id_length = wire[pos++];
    if ((session_id_length > wire.size() - pos) || (wire.size() - pos - session_id_length < sizeof(uint16))) {
        return false;
    }
    pos += session_id_length;

    const uint16 cipher_suites_length = test_read_u16(wire, pos);
    pos += sizeof(uint16);
    if ((cipher_suites_length < sizeof(uint16)) || (0 != (cipher_suites_length & 1)) || (cipher_suites_length > wire.size() - pos)) {
        return false;
    }

    vector_valid = true;
    auto tlsadvisor = tls_advisor::get_instance();
    for (size_t offset = 0; offset < cipher_suites_length; offset += sizeof(uint16)) {
        const uint16 code = test_read_u16(wire, pos + offset);
        if (test_gpt_is_rfc10015_ffdh_cipher_suite(tlsadvisor->hintof_cipher_suite(code))) {
            return true;
        }
    }
    return false;
}

static bool test_gpt_session_offers_ffdh_cipher_suite(tls_session& session) {
    bool found = false;
    auto tlsadvisor = tls_advisor::get_instance();
    session.get_tls_protection().get_protection_context().for_each_cipher_suites([&](uint16 code, bool*) {
        if (test_gpt_is_rfc10015_ffdh_cipher_suite(tlsadvisor->hintof_cipher_suite(code))) {
            found = true;
        }
    });
    return found;
}

class testable_rfc10015_server_hello : public tls_handshake_server_hello {
   public:
    using tls_handshake_server_hello::do_write_body;
    using tls_handshake_server_hello::tls_handshake_server_hello;
};

static void test_tls12_server_rejects_rfc10015_ffdh_cipher_suites() {
    // Scenario under test: a peer offers an RFC 10015 Table 1 static FFDH or Table 3 ephemeral FFDHE suite.
    // Action: try every registered TLS_DH_* (excluding TLS_DHE_*) and TLS_DHE_*/TLS_PSK_DHE_* suite on TLS/DTLS 1.2 servers.
    // Expected: the local suite policy rejects each suite before negotiated state is changed.
    _test_case.begin("TLS and DTLS 1.2 servers reject RFC 10015 static and ephemeral FFDH cipher suites");

    size_t matched_static_ffdh_suites = 0;
    size_t matched_ephemeral_ffdhe_suites = 0;
    auto assert_rejected = [&](const tls_cipher_suite_t& suite, session_type_t type, tls_version_t version) -> void {
        tls_session session;
        session.set_type(type);
        session.get_tls_protection().set_tls_version(version);

        _test_case.assert(0 == (tls_flag_support & suite.flags), __FUNCTION__, "keep RFC 10015 FFDH/FFDHE suite %s disabled", suite.name_iana);
        auto& context = session.get_tls_protection().get_protection_context();
        context.add_cipher_suite(suite.code);

        testable_rfc10015_server_hello server_hello(&session);
        return_t ret = server_hello.set_cipher_suite(suite.code);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject numeric server selection of %s", suite.name_iana);
        _test_case.assert(0 == server_hello.get_cipher_suite(), __FUNCTION__, "leave negotiated cipher-suite state unchanged after numeric selection rejection");

        session.get_keyvalue().set(session_debug_deprecated_ciphersuite, 1);
        ret = server_hello.set_cipher_suite(suite.code);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "do not let the debug override select %s by code", suite.name_iana);
        ret = server_hello.set_cipher_suite(suite.name_iana);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "do not let the debug override select %s by name", suite.name_iana);

        session.get_tls_protection().set_cipher_suite(suite.code);
        binary_t wire;
        ret = server_hello.do_write_body(from_server, wire);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse to serialize %s even when protection state was set directly", suite.name_iana);
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no ServerHello body for prohibited suite %s", suite.name_iana);
    };

    for (size_t i = 0; i < sizeof_tls_cipher_suites; ++i) {
        const auto& suite = tls_cipher_suites[i];
        if (nullptr == suite.name_iana) {
            continue;
        }

        const std::string name(suite.name_iana);
        bool static_ffdh = (0 == name.find("TLS_DH_")) && (0 != name.find("TLS_DHE_"));
        bool ephemeral_ffdhe = (0 == name.find("TLS_DHE_")) || (0 == name.find("TLS_PSK_DHE_"));
        if ((false == static_ffdh) && (false == ephemeral_ffdhe)) {
            continue;
        }

        if (static_ffdh) {
            ++matched_static_ffdh_suites;
        }
        if (ephemeral_ffdhe) {
            ++matched_ephemeral_ffdhe_suites;
        }
        assert_rejected(suite, session_type_t::tls, tls1_2);
        assert_rejected(suite, session_type_t::dtls, dtls1_2);
    }

    _test_case.assert(0 < matched_static_ffdh_suites, __FUNCTION__, "find the RFC 10015 Table 1 static FFDH cipher-suite registry entries");
    _test_case.assert(0 < matched_ephemeral_ffdhe_suites, __FUNCTION__, "find the RFC 10015 Table 3 ephemeral FFDHE cipher-suite registry entries");
}

static void test_tls13_keyshare_material_cleanup() {
    tls_session session;
    auto& protection = session.get_tls_protection();
    auto& keyshare = protection.get_key();
    crypto_keyexchange keyexchange;

    auto ret = keyexchange.keygen(tls_group_t::ffdhe2048, &keyshare, KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE);
    _test_case.test(ret, __FUNCTION__, "generate a client FFDHE key share");
    if (errorcode_t::success != ret) {
        return;
    }

    const EVP_PKEY* pkey = keyshare.find(KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE);
    _test_case.assert(nullptr != pkey, __FUNCTION__, "retain the generated private key before cleanup");
    if (nullptr == pkey) {
        return;
    }

    const char* aliases[] = {
        KID_TLS_CLIENTHELLO_KEYSHARE_PUBLIC,
        KID_TLS_SERVERHELLO_KEYSHARE_PRIVATE,
        KID_TLS_SERVERHELLO_KEYSHARE_PUBLIC,
        "unrelated-key",
    };
    for (const auto alias : aliases) {
        ret = keyshare.add((EVP_PKEY*)pkey, alias, true);
        _test_case.test(ret, __FUNCTION__, "add a key-share alias for cleanup coverage");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    binary_t shared_secret(32, 0x5a);
    protection.get_secrets().assign(tls_secret_t::shared_secret, shared_secret);
    protection.get_protection_context().add_keyshare_group(tls_group_t::ffdhe2048);

    protection.clear_keyshare_material();

    _test_case.assert(nullptr == keyshare.find(KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE), __FUNCTION__, "erase the client private key share");
    _test_case.assert(nullptr == keyshare.find(KID_TLS_CLIENTHELLO_KEYSHARE_PUBLIC), __FUNCTION__, "erase the client public key share");
    _test_case.assert(nullptr == keyshare.find(KID_TLS_SERVERHELLO_KEYSHARE_PRIVATE), __FUNCTION__, "erase the server private key share");
    _test_case.assert(nullptr == keyshare.find(KID_TLS_SERVERHELLO_KEYSHARE_PUBLIC), __FUNCTION__, "erase the server public key share");
    _test_case.assert(nullptr != keyshare.find("unrelated-key"), __FUNCTION__, "preserve unrelated session keys");
    _test_case.assert(protection.get_secrets().get(tls_secret_t::shared_secret).empty(), __FUNCTION__, "securely erase the shared secret");
    size_t remaining_keyshare_groups = 0;
    protection.get_protection_context().for_each_keyshare_groups([&](tls_group_t, bool*) { ++remaining_keyshare_groups; });
    _test_case.assert(0 == remaining_keyshare_groups, __FUNCTION__, "clear the key-share group tracking state");
}

static void test_tls12_clienthello_ffdhe_group_boundary() {
    // Scenario under test: TLS 1.2 cannot negotiate FFDHE suites under RFC 10015, while TLS 1.3 can use FFDHE groups.
    // Action: compose TLS 1.2-only, mixed TLS 1.2/1.3, and TLS 1.3-only ClientHello messages with all five FFDHE groups and X25519 enabled.
    // Expected: omit every FFDHE group from TLS 1.2-only supported_groups and retain them whenever TLS 1.3 is in range.
    _test_case.begin("TLS 1.2 ClientHello omits FFDHE groups unless TLS 1.3 is offered");

    test_tls_group_policy_guard group_policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = tlsadvisor->set_tls_groups("ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192:x25519");
    if (errorcode_t::success == ret) {
        ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    }
    _test_case.test(ret, __FUNCTION__, "enable all five FFDHE groups and X25519 for isolated ClientHello composition");
    if (errorcode_t::success != ret) {
        return;
    }

    const tls_group_t ffdhe_groups[] = {tls_group_t::ffdhe2048, tls_group_t::ffdhe3072, tls_group_t::ffdhe4096, tls_group_t::ffdhe6144, tls_group_t::ffdhe8192};
    const uint16 ffdhe_wire_ids[] = {0x0100, 0x0101, 0x0102, 0x0103, 0x0104};
    for (size_t i = 0; i < sizeof(ffdhe_groups) / sizeof(ffdhe_groups[0]); ++i) {
        _test_case.assert(ffdhe_wire_ids[i] == static_cast<uint16>(ffdhe_groups[i]), __FUNCTION__, "map %s to its RFC 7919 Supported Groups wire ID 0x%04x",
                          tlsadvisor->nameof_group(ffdhe_groups[i]).c_str(), static_cast<unsigned int>(ffdhe_wire_ids[i]));
    }
    auto assert_no_ffdh_cipher_suites = [&](const binary_t& wire, const char* message) -> void {
        bool vector_valid = false;
        bool has_ffdh_suite = test_gpt_clienthello_offers_ffdh_cipher_suite(wire, vector_valid);
        _test_case.assert(vector_valid, __FUNCTION__, "parse the complete ClientHello cipher-suite vector");
        _test_case.assert(vector_valid && (false == has_ffdh_suite), __FUNCTION__, message);
    };
    auto has_any_ffdhe_group = [&](const binary_t& wire) -> bool {
        for (const auto group : ffdhe_groups) {
            if (test_gpt_clienthello_offers_supported_group(wire, group)) {
                return true;
            }
        }
        return false;
    };
    auto assert_all_ffdhe_groups = [&](const binary_t& wire, const char* message) -> void {
        for (const auto group : ffdhe_groups) {
            _test_case.assert(test_gpt_clienthello_offers_supported_group(wire, group), __FUNCTION__, message);
        }
    };

    {
        tls_session client;
        client.set_type(session_type_t::tls);
        binary_t wire;
        ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
        _test_case.test(ret, __FUNCTION__, "compose a TLS 1.2-only ClientHello");
        if (errorcode_t::success == ret) {
            _test_case.assert(test_gpt_clienthello_offers_supported_group(wire, tls_group_t::x25519), __FUNCTION__, "retain the TLS 1.2-capable X25519 group");
            _test_case.assert(false == has_any_ffdhe_group(wire), __FUNCTION__, "omit all five FFDHE groups when the ClientHello is restricted to TLS 1.2");
            assert_no_ffdh_cipher_suites(wire, "do not offer any static FFDH or ephemeral FFDHE suite in TLS 1.2-only ClientHello");
        }
    }

    {
        tls_session client;
        client.set_type(session_type_t::tls);
        binary_t wire;
        ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "compose a mixed TLS 1.2/1.3 ClientHello");
        if (errorcode_t::success == ret) {
            _test_case.assert(test_gpt_clienthello_offers_supported_group(wire, tls_group_t::x25519), __FUNCTION__, "retain X25519 in a mixed-version offer");
            assert_no_ffdh_cipher_suites(wire, "do not offer any TLS 1.2 static FFDH or ephemeral FFDHE suite in a mixed TLS 1.2/1.3 ClientHello");
            assert_all_ffdhe_groups(wire, "retain each FFDHE group for the TLS 1.3 option in a mixed-version offer");
        }
    }

    {
        tls_session client;
        client.set_type(session_type_t::tls);
        binary_t wire;
        ret = test_client_supportedversion_clienthello(&client, tls1_3, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "compose a TLS 1.3-only ClientHello");
        if (errorcode_t::success == ret) {
            assert_all_ffdhe_groups(wire, "retain each FFDHE group in a TLS 1.3-only offer");
            assert_no_ffdh_cipher_suites(wire, "do not offer legacy TLS 1.2 FFDH/FFDHE cipher suites in a TLS 1.3-only ClientHello");

            std::list<tls_group_t> ordered_groups;
            bool vector_valid = test_gpt_clienthello_supported_groups_order(wire, ordered_groups);
            _test_case.assert(vector_valid, __FUNCTION__, "parse the complete TLS 1.3 Supported Groups vector");
            const std::list<tls_group_t> expected_groups = {tls_group_t::x25519,    tls_group_t::ffdhe2048, tls_group_t::ffdhe3072,
                                                            tls_group_t::ffdhe4096, tls_group_t::ffdhe6144, tls_group_t::ffdhe8192};
            _test_case.assert(vector_valid && (expected_groups == ordered_groups), __FUNCTION__,
                              "preserve the SDK's explicit classical-before-FFDHE client preference order");
        }
    }

    auto dtls_has_group = [](tls_session& session, tls_group_t expected) -> bool {
        bool found = false;
        session.get_tls_protection().get_protection_context().for_each_supported_groups([&](tls_group_t group, bool*) {
            if (expected == group) {
                found = true;
            }
        });
        return found;
    };

    {
        tls_session client;
        client.set_type(session_type_t::dtls);
        binary_t wire;
        ret = test_client_supportedversion_clienthello(&client, dtls1_2, dtls1_2, wire);
        _test_case.test(ret, __FUNCTION__, "compose a DTLS 1.2-only ClientHello");
        if (errorcode_t::success == ret) {
            _test_case.assert(dtls_has_group(client, tls_group_t::x25519), __FUNCTION__, "retain X25519 in DTLS 1.2-only supported_groups");
            bool has_no_ffdhe_groups = true;
            for (const auto group : ffdhe_groups) {
                if (dtls_has_group(client, group)) {
                    has_no_ffdhe_groups = false;
                }
            }
            _test_case.assert(has_no_ffdhe_groups, __FUNCTION__, "omit all five FFDHE groups from DTLS 1.2-only supported_groups");
            _test_case.assert(false == test_gpt_session_offers_ffdh_cipher_suite(client), __FUNCTION__,
                              "do not include any static FFDH or ephemeral FFDHE suite in the composed DTLS 1.2-only offer");
        }
    }

    {
        tls_session client;
        client.set_type(session_type_t::dtls);
        binary_t wire;
        ret = test_client_supportedversion_clienthello(&client, dtls1_2, dtls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "compose a mixed DTLS 1.2/1.3 ClientHello");
        if (errorcode_t::success == ret) {
            for (const auto group : ffdhe_groups) {
                _test_case.assert(dtls_has_group(client, group), __FUNCTION__, "retain each FFDHE group when DTLS 1.3 is in range");
            }
            _test_case.assert(false == test_gpt_session_offers_ffdh_cipher_suite(client), __FUNCTION__,
                              "do not include any TLS 1.2 static FFDH or ephemeral FFDHE suite in the composed mixed DTLS 1.2/1.3 offer");
        }
    }

    {
        tls_session client;
        client.set_type(session_type_t::dtls);
        binary_t wire;
        ret = test_client_supportedversion_clienthello(&client, dtls1_3, dtls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "compose a DTLS 1.3-only ClientHello");
        if (errorcode_t::success == ret) {
            for (const auto group : ffdhe_groups) {
                _test_case.assert(dtls_has_group(client, group), __FUNCTION__, "retain each FFDHE group in DTLS 1.3-only supported_groups");
            }
            _test_case.assert(false == test_gpt_session_offers_ffdh_cipher_suite(client), __FUNCTION__,
                              "do not include legacy TLS 1.2 FFDH/FFDHE suites in the composed DTLS 1.3-only offer");
        }
    }
}

void testcase_gpt_negotiation_groups_pqc();

void testcase_gpt_negotiation_groups() {
    // Start with the RFC 9325 ECDH strength floor, then protocol-version eligibility and local-policy boundaries.
    test_tls_ecdh_group_minimum_strength();
    test_tls_openssl_group_list_rejects_undersized_ecdh();
    test_tls12_clienthello_rejects_tls13_only_brainpool_group();
    test_tls12_server_selection_excludes_ineligible_groups();
    test_tls13_legacy_brainpool_group_version_boundary();
    test_tls12_clienthello_excludes_tls13_only_groups();
    test_tls12_clienthello_ffdhe_group_boundary();
    test_tls12_server_rejects_rfc10015_ffdh_cipher_suites();
    test_tls13_keyshare_material_cleanup();
    test_tls12_clienthello_fails_without_a_version_eligible_group();
    test_tls12_server_excludes_tls13_only_groups();
    test_tls_group_policy_is_explicit();
    // Continue with PQC exclusion, client fallback/preference, and server HRR/key-share selection.
    testcase_gpt_negotiation_groups_pqc();
}
