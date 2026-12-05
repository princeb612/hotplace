/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_groups.cpp
 * @author GPT
 * @desc   TLS 1.2/1.3 supported-group eligibility, PQC preference, and HRR key-share tests.
 */

#include <list>

#include "testcase_gpt_common.hpp"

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

static void test_tls12_server_selection_excludes_tls13_brainpool_groups() {
    // Scenario under test: a TLS 1.2 peer advertises both a TLS 1.3-only Brainpool identifier and a TLS 1.2 group.
    // Action: construct a peer capability context and run TLS 1.2 server group selection.
    // Expected: server selection excludes the TLS 1.3-only identifier and retains the TLS 1.2 group.
    _test_case.begin("TLS 1.2 server selection excludes TLS 1.3-only Brainpool groups");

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
    peer_context.add_supported_group(tls_group_t::brainpoolP256r1tls13).add_supported_group(tls_group_t::secp256r1);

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

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
static void test_tls12_clienthello_excludes_pqc_groups() {
    // Scenario under test: a TLS 1.2-only ClientHello must not advertise post-TLS 1.2 PQC groups.
    // Action: compose the offer and inspect its serialized supported_groups vector.
    // Expected: supported classical groups remain available, and no advertised group is marked PQC.
    _test_case.begin("TLS 1.2 ClientHello excludes PQC supported groups");

    test_tls_group_policy_guard group_policy_guard;
    return_t ret = group_policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "start with the default TLS group policy");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session client;
    client.set_type(session_type_t::tls);
    binary_t wire;
    ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
    _test_case.test(ret, __FUNCTION__, "compose a TLS 1.2-only ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    size_t supported_groups_pos = 0;
    size_t supported_groups_size = 0;
    bool has_supported_groups =
        test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::supported_groups), supported_groups_pos, supported_groups_size);
    _test_case.assert(has_supported_groups, __FUNCTION__, "emit the supported_groups extension");
    if (false == has_supported_groups) {
        return;
    }

    bool supported_groups_valid = (supported_groups_size >= sizeof(uint16));
    bool pqc_group_advertised = false;
    bool classical_group_advertised = false;
    if (supported_groups_valid) {
        uint16 vector_length = test_read_u16(wire, supported_groups_pos);
        supported_groups_valid = (vector_length >= sizeof(uint16)) && (0 == (vector_length & 1)) && (vector_length == supported_groups_size - sizeof(uint16));
        if (supported_groups_valid) {
            auto advisor = crypto_advisor::get_instance();
            for (size_t offset = 0; offset < vector_length; offset += sizeof(uint16)) {
                auto group = static_cast<tls_group_t>(test_read_u16(wire, supported_groups_pos + sizeof(uint16) + offset));
                auto hint = advisor->hintof_tls_group(group);
                if (nullptr != hint) {
                    if (0 != (tls_flag_pqc & hint->flags)) {
                        pqc_group_advertised = true;
                    } else {
                        classical_group_advertised = true;
                    }
                }
            }
        }
    }

    _test_case.assert(supported_groups_valid, __FUNCTION__, "encode a complete supported_groups vector");
    if (supported_groups_valid) {
        _test_case.assert(false == pqc_group_advertised, __FUNCTION__, "exclude every PQC group from the TLS 1.2 offer");
        _test_case.assert(classical_group_advertised, __FUNCTION__, "retain at least one supported classical group");
    }
}

static void test_tls13_clienthello_uses_fallback_group() {
    // Scenario under test: a locally enabled group outside the preferred PQC/classical lists remains a usable fallback.
    // Action: enable only the TLS 1.3 Brainpool group and compose a TLS 1.3 ClientHello.
    // Expected: the enabled group remains available as the fallback supported_group and key_share.
    _test_case.begin("TLS 1.3 ClientHello retains an unlisted enabled key-exchange group");

    auto tlsadvisor = tls_advisor::get_instance();
    test_tls_group_policy_guard group_policy_guard;
    return_t ret = group_policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "start with the default TLS group policy");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = tlsadvisor->set_tls_groups("brainpoolP256r1tls13");
    _test_case.test(ret, __FUNCTION__, "enable only the Brainpool TLS 1.3 group");
    if (errorcode_t::success == ret) {
        tls_session client;
        client.set_type(session_type_t::tls);
        binary_t wire;
        ret = test_client_supportedversion_clienthello(&client, tls1_3, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "compose a ClientHello with the configured fallback group");
        if (errorcode_t::success == ret) {
            size_t key_share_pos = 0;
            size_t key_share_size = 0;
            bool has_key_share = test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::key_share), key_share_pos, key_share_size);
            _test_case.assert(has_key_share, __FUNCTION__, "emit a key_share for the enabled fallback group");
            if (has_key_share && (key_share_size >= 2 * sizeof(uint16))) {
                uint16 vector_length = test_read_u16(wire, key_share_pos);
                uint16 group = test_read_u16(wire, key_share_pos + sizeof(uint16));
                uint16 key_length = test_read_u16(wire, key_share_pos + 2 * sizeof(uint16));
                _test_case.assert((vector_length == key_share_size - sizeof(uint16)) && (vector_length == 2 * sizeof(uint16) + key_length) &&
                                      (group == static_cast<uint16>(tls_group_t::brainpoolP256r1tls13)) && (0 != key_length),
                                  __FUNCTION__, "serialize exactly the enabled Brainpool fallback share");
            } else if (has_key_share) {
                _test_case.assert(false, __FUNCTION__, "encode a complete fallback key_share entry");
            }
        }
    }
    return_t reset_ret = group_policy_guard.reset();
    _test_case.test(reset_ret, __FUNCTION__, "restore the default TLS group configuration");
}

static void test_tls13_server_selection_preserves_pqc_preference_order() {
    // Scenario under test: the peer lists a classical group before multiple PQC groups.
    // Action: select server capabilities from a classical-first peer supported_groups/key_share context.
    // Expected: server selection promotes PQC as a stable tier and preserves peer order within each tier.
    _test_case.begin("TLS 1.3 server selection prefers PQC groups with stable peer order");

    test_tls_group_policy_guard group_policy_guard;
    return_t ret = group_policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "start with the default locally enabled TLS group set");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session peer;
    peer.set_type(session_type_t::tls);
    auto& peer_context = peer.get_tls_protection().get_protection_context();
    const tls_group_t peer_groups[] = {tls_group_t::x25519, tls_group_t::secp256r1mlkem768, tls_group_t::x25519mlkem768};
    peer_context.add_cipher_suite(0x1301).add_supported_version(tls1_3);
    for (const auto group : peer_groups) {
        peer_context.add_supported_group(group);
        peer_context.add_keyshare_group(group);
    }

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_context = server.get_tls_protection().get_protection_context();
    ret = server_context.select_from(peer_context, &server, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "select negotiated TLS 1.3 capabilities from a classical-first peer offer");
    if (errorcode_t::success != ret) {
        return;
    }

    const std::list<tls_group_t> expected_supported_groups = {
        tls_group_t::secp256r1mlkem768,
        tls_group_t::x25519mlkem768,
        tls_group_t::x25519,
    };
    std::list<tls_group_t> selected_supported_groups;
    server_context.for_each_supported_groups([&](tls_group_t group, bool*) { selected_supported_groups.push_back(group); });
    _test_case.assert(selected_supported_groups == expected_supported_groups, __FUNCTION__,
                      "place PQC groups first while preserving their peer-relative order and the classical fallback order");
    _test_case.assert(server_context.get0_supported_group() == tls_group_t::secp256r1mlkem768, __FUNCTION__,
                      "select the first mutually supported PQC group despite the peer's classical-first order");

    std::list<tls_group_t> selected_keyshare_groups;
    server_context.for_each_keyshare_groups([&](tls_group_t group, bool*) { selected_keyshare_groups.push_back(group); });
    const std::list<tls_group_t> expected_keyshare_groups = {
        tls_group_t::x25519,
        tls_group_t::secp256r1mlkem768,
        tls_group_t::x25519mlkem768,
    };
    _test_case.assert(selected_keyshare_groups == expected_keyshare_groups, __FUNCTION__,
                      "preserve the peer's key_share order independently of supported-group preference selection");
}

static void test_tls13_server_key_share_uses_selected_pqc_group() {
    // Scenario under test: a TLS 1.3 server prefers a PQC group when the peer's first key_share is classical.
    // Action: exercise a present PQC share and an HRR retry when the preferred PQC share is absent.
    // Expected: select the preferred PQC group and, when HRR is needed, retain exactly that group in ClientHello2.
    test_tls_group_policy_guard group_policy_guard;
    return_t ret = group_policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "start with the default locally enabled TLS group set");
    if (errorcode_t::success != ret) {
        return;
    }

    auto run_case = [&](bool omit_pqc_share, const char* scenario) -> void {
        _test_case.begin(scenario);

        tls_session client;
        client.set_type(session_type_t::tls);
        tls_group_t selected_group = tls_group_t::unknown;
        tls_group_t classical_group = tls_group_t::unknown;
        tls_handshake* client_hello = nullptr;
        auto offer_hook = [&](tls_handshake* handshake, tls_direction_t) -> return_t {
            auto& client_context = client.get_tls_protection().get_protection_context();
            selected_group = client_context.get0_supported_group();
            auto advisor = crypto_advisor::get_instance();
            client_context.for_each_supported_groups([&](tls_group_t candidate, bool*) -> void {
                auto hint = advisor->hintof_tls_group(candidate);
                if ((tls_group_t::unknown == classical_group) && hint && (0 == (tls_flag_pqc & hint->flags))) {
                    classical_group = candidate;
                }
            });
            if ((tls_group_t::unknown == selected_group) || (tls_group_t::unknown == classical_group)) {
                return errorcode_t::invalid_context;
            }

            auto extension = handshake->get_extensions().get(tls_extension_type_t::key_share);
            if (nullptr == extension) {
                return errorcode_t::invalid_context;
            }
            auto keyshare = static_cast<tls_extension_client_key_share*>(extension);
            keyshare->clear();
            ret = keyshare->add(classical_group);
            if ((errorcode_t::success == ret) && (false == omit_pqc_share)) {
                ret = keyshare->add(selected_group);
            }
            return ret;
        };
        ret = tls_composer::construct_client_hello(&client_hello, &client, offer_hook, tls1_3, tls1_3);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello with a classical-first key_share order");
        if (errorcode_t::success != ret) {
            if (nullptr != client_hello) {
                client_hello->release();
            }
            return;
        }

        binary_t client_hello_wire;
        tls_record_handshake client_record(&client);
        client_record << client_hello;
        ret = client_record.write(from_client, client_hello_wire);
        _test_case.test(ret, __FUNCTION__, "serialize the classical-first ClientHello");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_session server;
        server.set_type(session_type_t::tls);
        tls_records incoming;
        ret = incoming.read(&server, from_client, client_hello_wire);
        _test_case.test(ret, __FUNCTION__, "parse the peer's TLS 1.3 ClientHello");
        if (errorcode_t::success != ret) {
            return;
        }

        auto& protection = server.get_tls_protection();
        auto& context = protection.get_protection_context();
        auto selected_hint = crypto_advisor::get_instance()->hintof_tls_group(selected_group);
        bool selected_group_is_pqc = (nullptr != selected_hint) && (0 != (tls_flag_pqc & selected_hint->flags));
        _test_case.assert(selected_group_is_pqc && (context.get0_supported_group() == selected_group), __FUNCTION__,
                          "retain the first mutually supported PQC group as the server's preferred selection");
        if (false == selected_group_is_pqc) {
            return;
        }

        std::list<tls_group_t> received_keyshares;
        context.for_each_keyshare_groups([&](tls_group_t group, bool*) { received_keyshares.push_back(group); });
        _test_case.assert((false == received_keyshares.empty()) && (received_keyshares.front() == classical_group), __FUNCTION__,
                          "preserve the peer's classical-first key_share order");
        _test_case.assert(omit_pqc_share ? (1 == received_keyshares.size()) : (2 == received_keyshares.size()), __FUNCTION__,
                          "reflect whether the peer included the selected PQC group in its initial key_share");

        tls_handshake* hello = nullptr;
        ret = tls_composer::construct_server_hello(&hello, &server, nullptr, tls1_3, tls1_3);
        _test_case.test(ret, __FUNCTION__, "construct the TLS 1.3 ServerHello using the selected group");
        if (errorcode_t::success != ret) {
            if (nullptr != hello) {
                hello->release();
            }
            return;
        }

        tls_record_handshake record(&server);
        record << hello;
        binary_t wire;
        ret = record.write(from_server, wire);
        _test_case.test(ret, __FUNCTION__, "serialize the ServerHello or HelloRetryRequest");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_flow_t expected_flow = omit_pqc_share ? tls_flow_t::hello_retry_request : tls_flow_t::one_rtt;
        _test_case.assert(
            protection.get_flow() == expected_flow, __FUNCTION__,
            omit_pqc_share ? "transition to HelloRetryRequest for the selected PQC group" : "avoid an unnecessary retry when the selected PQC share is present");

        size_t extension_offset = 0;
        bool extension_field_present = false;
        bool parsed = test_get_hello_extensions_offset(wire, 0x02, extension_offset, extension_field_present);
        _test_case.assert(parsed && extension_field_present, __FUNCTION__, "locate the ServerHello extension vector");
        if (false == parsed || false == extension_field_present) {
            return;
        }

        uint16 extension_length = test_read_u16(wire, extension_offset);
        size_t pos = extension_offset + sizeof(uint16);
        size_t end = pos + extension_length;
        bool key_share_present = false;
        uint16 wire_selected_group = 0;
        uint16 key_share_length = 0;
        while (pos + 2 * sizeof(uint16) <= end) {
            uint16 extension_type = test_read_u16(wire, pos);
            uint16 length = test_read_u16(wire, pos + sizeof(uint16));
            pos += 2 * sizeof(uint16);
            if (length > end - pos) {
                break;
            }
            if (static_cast<uint16>(tls_extension_type_t::key_share) == extension_type) {
                key_share_present = true;
                key_share_length = length;
                if (length >= sizeof(uint16)) {
                    wire_selected_group = test_read_u16(wire, pos);
                }
            }
            pos += length;
        }

        _test_case.assert(key_share_present, __FUNCTION__, "emit the TLS 1.3 key_share extension");
        _test_case.assert(wire_selected_group == static_cast<uint16>(selected_group), __FUNCTION__,
                          "serialize the preferred PQC group rather than the peer's first classical key_share");
        _test_case.assert(
            omit_pqc_share ? (sizeof(uint16) == key_share_length) : (key_share_length > sizeof(uint16)), __FUNCTION__,
            omit_pqc_share ? "encode only selected_group in the HRR key_share extension" : "encode a complete server key exchange for the selected PQC group");
        _test_case.assert(server.get_session_info(from_server).get_keyvalue().get(session_key_share_group) == static_cast<unsigned long long>(selected_group),
                          __FUNCTION__, "retain the selected group for subsequent key-schedule and ClientHello2 processing");

        if (omit_pqc_share) {
            static const byte_t expected_hrr_random[32] = {
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
            };
            constexpr size_t hrr_random_offset = 5 + 4 + 2;
            bool hrr_random_matches = wire.size() >= hrr_random_offset + sizeof(expected_hrr_random);
            for (size_t i = 0; hrr_random_matches && (i < sizeof(expected_hrr_random)); ++i) {
                hrr_random_matches = (wire[hrr_random_offset + i] == expected_hrr_random[i]);
            }
            _test_case.assert(hrr_random_matches, __FUNCTION__, "serialize the fixed RFC 8446 HelloRetryRequest random");

            tls_records hrr_incoming;
            ret = hrr_incoming.read(&client, from_server, wire);
            _test_case.assert((errorcode_t::warn_retry == ret) || (errorcode_t::success == ret), __FUNCTION__, "accept the server's HelloRetryRequest");
            _test_case.assert(client.get_tls_protection().get_flow() == tls_flow_t::hello_retry_request, __FUNCTION__, "enter the retry flow on the client");

            binary_t client_hello2_wire;
            ret = test_client_supportedversion_clienthello(&client, tls1_3, tls1_3, client_hello2_wire);
            _test_case.test(ret, __FUNCTION__, "compose ClientHello2 for the selected PQC group");
            if (errorcode_t::success != ret) {
                return;
            }

            tls_records client_hello2_incoming;
            ret = client_hello2_incoming.read(&server, from_client, client_hello2_wire);
            _test_case.test(ret, __FUNCTION__, "parse ClientHello2 with the HRR-selected PQC key share");
            if (errorcode_t::success != ret) {
                return;
            }

            std::list<tls_group_t> retry_keyshares;
            context.for_each_keyshare_groups([&](tls_group_t group, bool*) { retry_keyshares.push_back(group); });
            _test_case.assert((1 == retry_keyshares.size()) && (retry_keyshares.front() == selected_group), __FUNCTION__,
                              "retain exactly the HRR-selected PQC group in ClientHello2");
        }
    };

    run_case(false, "TLS 1.3 server uses the preferred PQC share even when a classical share is first");
    run_case(true, "TLS 1.3 server requests HRR and retains the preferred PQC group through ClientHello2");

    ret = group_policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "restore the default TLS group configuration");
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
static void test_tls12_server_excludes_pqc_groups() {
    // Scenario under test: a TLS 1.2 peer advertises hybrid and pure PQC groups before X25519.
    // Action: select TLS 1.2 server capabilities from a peer context containing those groups.
    // Expected: the server excludes both PQC groups from TLS 1.2 key-exchange selection.
    _test_case.begin("TLS 1.2 server selection excludes hybrid and pure PQC groups");

    auto tlsadvisor = tls_advisor::get_instance();
    test_tls_group_policy_guard group_policy_guard;
    return_t ret = group_policy_guard.reset();
    _test_case.test(ret, __FUNCTION__, "start with the default locally enabled TLS group set");
    if (errorcode_t::success != ret) {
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

    ret = certs.add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(ret, __FUNCTION__, "install the RSA signing key required by the TLS 1.2 cipher suite");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session peer;
    peer.set_type(session_type_t::tls);
    auto& peer_context = peer.get_tls_protection().get_protection_context();
    peer_context.add_cipher_suite(0xc02f).add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
    peer_context.add_supported_group(tls_group_t::x25519mlkem768);
    peer_context.add_supported_group(tls_group_t::mlkem768);
    peer_context.add_supported_group(tls_group_t::x25519);

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_context = server.get_tls_protection().get_protection_context();
    ret = server_context.select_from(peer_context, &server, tls1_2, tls1_2);
    _test_case.test(ret, __FUNCTION__, "select TLS 1.2 capabilities from a peer offer containing PQC groups");
    if (errorcode_t::success != ret) {
        return;
    }

    const std::list<tls_group_t> expected_groups = {tls_group_t::x25519};
    std::list<tls_group_t> selected_groups;
    server_context.for_each_supported_groups([&](tls_group_t group, bool*) { selected_groups.push_back(group); });
    _test_case.assert(selected_groups == expected_groups, __FUNCTION__, "exclude hybrid and pure PQC groups and retain the TLS 1.2-compatible X25519 group");
    _test_case.assert(tls_group_t::x25519 == server_context.get0_supported_group(), __FUNCTION__, "do not select a PQC group for TLS 1.2 key exchange");
}
#endif

static void test_tls13_clienthello_pqc_group_preference() {
    // Scenario under test: the default TLS 1.3 ClientHello must preserve one PQC-first preference order.
    // Action: derive expected local PQC groups and compare the serialized supported_groups and key_share vectors.
    // Expected: both vectors preserve the same PQC-first order, and key_share begins with the highest-priority available PQC group.
    _test_case.begin("TLS 1.3 ClientHello prefers PQC groups consistently");

    auto tlsadvisor = tls_advisor::get_instance();
    test_tls_group_policy_guard group_policy_guard;
    return_t reset_ret = group_policy_guard.reset();
    _test_case.test(reset_ret, __FUNCTION__, "start with the default locally enabled TLS group set");
    if (errorcode_t::success != reset_ret) {
        return;
    }

    tls_session client;
    client.set_type(session_type_t::tls);
    binary_t wire;
    return_t ret = test_client_supportedversion_clienthello(&client, tls1_3, tls1_3, wire);
    _test_case.test(ret, __FUNCTION__, "compose a default TLS 1.3 ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    const tls_group_t preferred_pqc_groups[] = {tls_group_t::x25519mlkem768, tls_group_t::secp256r1mlkem768, tls_group_t::secp384r1mlkem1024,
                                                tls_group_t::mlkem768,       tls_group_t::mlkem512,          tls_group_t::mlkem1024};
    auto advisor = crypto_advisor::get_instance();
    std::list<tls_group_t> expected_pqc_groups;
    for (const auto group : preferred_pqc_groups) {
        auto hint = advisor->hintof_tls_group(group);
        if (hint && tlsadvisor->test_tls_group(group) && (tls_flag_support & hint->flags)) {
            expected_pqc_groups.push_back(group);
        }
    }
    tls_group_t expected_first_pqc = expected_pqc_groups.empty() ? tls_group_t::unknown : expected_pqc_groups.front();

    size_t supported_groups_pos = 0;
    size_t supported_groups_size = 0;
    bool has_supported_groups =
        test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::supported_groups), supported_groups_pos, supported_groups_size);
    _test_case.assert(has_supported_groups, __FUNCTION__, "emit the supported_groups extension");
    if (false == has_supported_groups) {
        return;
    }

    bool supported_groups_valid = (supported_groups_size >= sizeof(uint16));
    std::list<tls_group_t> supported_groups;
    if (supported_groups_valid) {
        uint16 vector_length = test_read_u16(wire, supported_groups_pos);
        supported_groups_valid = (vector_length >= sizeof(uint16)) && (0 == (vector_length & 1)) && (vector_length == supported_groups_size - sizeof(uint16));
        if (supported_groups_valid) {
            for (size_t offset = 0; offset < vector_length; offset += sizeof(uint16)) {
                supported_groups.push_back(static_cast<tls_group_t>(test_read_u16(wire, supported_groups_pos + sizeof(uint16) + offset)));
            }
        }
    }
    _test_case.assert(supported_groups_valid && (false == supported_groups.empty()), __FUNCTION__, "encode a complete, non-empty supported_groups vector");
    if (false == supported_groups_valid || supported_groups.empty()) {
        return;
    }

    _test_case.assert(expected_first_pqc != tls_group_t::unknown, __FUNCTION__, "find at least one locally usable PQC group");
    _test_case.assert(supported_groups.front() == expected_first_pqc, __FUNCTION__, "place the highest-priority available PQC group first");

    bool saw_classical_group = false;
    bool pqc_preference_valid = true;
    std::list<tls_group_t> actual_pqc_groups;
    for (const auto group : supported_groups) {
        auto hint = advisor->hintof_tls_group(group);
        bool is_pqc = (nullptr != hint) && (0 != (tls_flag_pqc & hint->flags));
        if (is_pqc) {
            actual_pqc_groups.push_back(group);
            if (saw_classical_group) {
                pqc_preference_valid = false;
                break;
            }
        } else {
            saw_classical_group = true;
        }
    }
    _test_case.assert(pqc_preference_valid, __FUNCTION__, "list every supported PQC group before classical groups");

    _test_case.assert(actual_pqc_groups == expected_pqc_groups, __FUNCTION__, "advertise every locally usable PQC group in the configured preference order");

    size_t key_share_pos = 0;
    size_t key_share_size = 0;
    bool has_key_share = test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::key_share), key_share_pos, key_share_size);
    _test_case.assert(has_key_share, __FUNCTION__, "emit the key_share extension");
    if (false == has_key_share) {
        return;
    }

    bool key_share_valid = (key_share_size >= sizeof(uint16));
    std::list<tls_group_t> key_share_groups;
    if (key_share_valid) {
        uint16 vector_length = test_read_u16(wire, key_share_pos);
        size_t pos = key_share_pos + sizeof(uint16);
        size_t end = pos + vector_length;
        key_share_valid = (vector_length == key_share_size - sizeof(uint16));
        while (key_share_valid && (pos < end)) {
            if (end - pos < 2 * sizeof(uint16)) {
                key_share_valid = false;
                break;
            }
            auto group = static_cast<tls_group_t>(test_read_u16(wire, pos));
            uint16 key_length = test_read_u16(wire, pos + sizeof(uint16));
            pos += 2 * sizeof(uint16);
            if ((0 == key_length) || (key_length > end - pos)) {
                key_share_valid = false;
                break;
            }
            key_share_groups.push_back(group);
            pos += key_length;
        }
        key_share_valid = key_share_valid && (pos == end) && (false == key_share_groups.empty());
    }
    _test_case.assert(key_share_valid, __FUNCTION__, "encode a complete, non-empty key_share vector");
    if (false == key_share_valid) {
        return;
    }

    auto first_key_share_hint = advisor->hintof_tls_group(key_share_groups.front());
    _test_case.assert((nullptr != first_key_share_hint) && (0 != (tls_flag_pqc & first_key_share_hint->flags)), __FUNCTION__,
                      "place a PQC or hybrid share before classical shares");
    _test_case.assert(key_share_groups.front() == expected_first_pqc, __FUNCTION__, "make the first key_share match the highest-priority supported PQC group");

    bool key_share_order_valid = true;
    size_t previous_index = 0;
    bool first_key_share = true;
    for (const auto group : key_share_groups) {
        size_t current_index = 0;
        bool found = false;
        for (const auto supported_group : supported_groups) {
            if (supported_group == group) {
                found = true;
                break;
            }
            ++current_index;
        }
        if (false == found || (false == first_key_share && current_index <= previous_index)) {
            key_share_order_valid = false;
            break;
        }
        previous_index = current_index;
        first_key_share = false;
    }
    _test_case.assert(key_share_order_valid, __FUNCTION__, "keep key_share entries in supported_groups preference order");

    tls_session server;
    server.set_type(session_type_t::tls);
    tls_records incoming;
    ret = incoming.read(&server, from_client, wire);
    _test_case.test(ret, __FUNCTION__, "parse the ClientHello and its ordered group offers at the server");
    if (errorcode_t::success == ret) {
        auto& server_context = server.get_tls_protection().get_protection_context();
        _test_case.assert(server_context.get0_supported_group() == expected_first_pqc, __FUNCTION__, "retain the client's first supported PQC group at the server");
        _test_case.assert(server_context.get0_keyshare_group() == key_share_groups.front(), __FUNCTION__,
                          "retain the first PQC key share as the server's default selection candidate");

        std::list<tls_group_t> server_supported_groups;
        server_context.for_each_supported_groups([&](tls_group_t group, bool*) { server_supported_groups.push_back(group); });
        _test_case.assert(server_supported_groups == supported_groups, __FUNCTION__, "preserve the peer's relative order within PQC and classical supported-group tiers");

        std::list<tls_group_t> server_keyshare_groups;
        server_context.for_each_keyshare_groups([&](tls_group_t group, bool*) { server_keyshare_groups.push_back(group); });
        _test_case.assert(server_keyshare_groups == key_share_groups, __FUNCTION__, "preserve the peer's relative order within PQC and classical key-share tiers");
    }
}
#endif

static void test_tls_group_policy_does_not_default_after_empty_parse() {
    // Scenario under test: an explicit local group policy contains no supported group names.
    // Action: apply an unrecognized-only and an empty group list, then construct a ClientHello.
    // Expected: neither configuration silently restores the unrestricted default group set.
    _test_case.begin("TLS group policy remains restrictive when no configured group is recognized");

    test_tls_group_policy_guard policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = tlsadvisor->set_tls_groups("not-a-real-tls-group");
    _test_case.test(ret, __FUNCTION__, "apply a non-null group policy with no recognized names");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "do not interpret an unrecognized-only policy as unrestricted defaults");

    tls_session client;
    client.set_type(session_type_t::tls);
    tls_handshake* hello = nullptr;
    ret = tls_composer::construct_client_hello(&hello, &client, nullptr, tls1_3, tls1_3);
    _test_case.assert((errorcode_t::handshake_failure == ret) && (nullptr == hello), __FUNCTION__,
                      "fail ClientHello construction when the explicit local policy enables no usable group");
    if (nullptr != hello) {
        hello->release();
    }

    ret = tlsadvisor->set_tls_groups("");
    _test_case.test(ret, __FUNCTION__, "apply an explicitly empty group policy");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "keep an explicitly empty policy distinct from the unrestricted default");

    ret = tlsadvisor->set_default_tls_groups();
    _test_case.test(ret, __FUNCTION__, "restore the default supported-group policy");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "restore unrestricted defaults only through set_default_tls_groups");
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

void testcase_gpt_negotiation_groups() {
    // Start with TLS 1.2/TLS 1.3 group-version eligibility and local-policy boundaries.
    test_tls12_clienthello_rejects_tls13_only_brainpool_group();
    test_tls12_server_selection_excludes_tls13_brainpool_groups();
    test_tls13_legacy_brainpool_group_version_boundary();
    test_tls12_clienthello_excludes_tls13_only_groups();
    test_tls12_clienthello_fails_without_a_version_eligible_group();
    test_tls12_server_excludes_tls13_only_groups();
    test_tls_group_policy_does_not_default_after_empty_parse();
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    // Then verify TLS 1.2 PQC exclusion and TLS 1.3 client fallback/preference.
    test_tls12_clienthello_excludes_pqc_groups();
    test_tls12_server_excludes_pqc_groups();
    test_tls13_clienthello_uses_fallback_group();
    test_tls13_clienthello_pqc_group_preference();

    // Finish with server preference ordering and the integrated HRR / ClientHello2 retry.
    test_tls13_server_selection_preserves_pqc_preference_order();
    test_tls13_server_key_share_uses_selected_pqc_group();
#endif
}
