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

void testcase_gpt_negotiation_groups_pqc();

void testcase_gpt_negotiation_groups() {
    // Start with TLS 1.2/TLS 1.3 group-version eligibility and local-policy boundaries.
    test_tls12_clienthello_rejects_tls13_only_brainpool_group();
    test_tls12_server_selection_excludes_tls13_brainpool_groups();
    test_tls13_legacy_brainpool_group_version_boundary();
    test_tls12_clienthello_excludes_tls13_only_groups();
    test_tls12_clienthello_fails_without_a_version_eligible_group();
    test_tls12_server_excludes_tls13_only_groups();
    test_tls_group_policy_is_explicit();
    // Continue with PQC exclusion, client fallback/preference, and server HRR/key-share selection.
    testcase_gpt_negotiation_groups_pqc();
}
