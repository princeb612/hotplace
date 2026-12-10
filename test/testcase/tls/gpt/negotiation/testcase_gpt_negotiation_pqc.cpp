/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_pqc.cpp
 * @author GPT
 * @desc   TLS 1.3 PQC-preferred negotiation fallback tests.
 */

#include <algorithm>
#include <list>
#include <string>
#include <vector>

#include "testcase_gpt_common.hpp"

static bool test_read_clienthello_supported_groups(const binary_t& wire, std::vector<tls_group_t>& groups) {
    size_t body_pos = 0;
    size_t body_size = 0;
    if (false == test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::supported_groups), body_pos, body_size) ||
        (body_size < sizeof(uint16))) {
        return false;
    }

    uint16 vector_length = test_read_u16(wire, body_pos);
    if ((0 != (vector_length & 1)) || (vector_length != body_size - sizeof(uint16))) {
        return false;
    }

    groups.clear();
    for (size_t offset = 0; offset < vector_length; offset += sizeof(uint16)) {
        groups.push_back(static_cast<tls_group_t>(test_read_u16(wire, body_pos + sizeof(uint16) + offset)));
    }
    return true;
}

static bool test_read_clienthello_keyshare_groups(const binary_t& wire, std::vector<tls_group_t>& groups) {
    size_t body_pos = 0;
    size_t body_size = 0;
    if (false == test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::key_share), body_pos, body_size) || (body_size < sizeof(uint16))) {
        return false;
    }

    uint16 vector_length = test_read_u16(wire, body_pos);
    if (vector_length != body_size - sizeof(uint16)) {
        return false;
    }

    groups.clear();
    size_t pos = body_pos + sizeof(uint16);
    const size_t end = pos + vector_length;
    bool valid = true;
    while (pos < end) {
        if (end - pos < 2 * sizeof(uint16)) {
            valid = false;
            break;
        }
        auto group = static_cast<tls_group_t>(test_read_u16(wire, pos));
        uint16 key_exchange_length = test_read_u16(wire, pos + sizeof(uint16));
        pos += 2 * sizeof(uint16);
        if ((0 == key_exchange_length) || (key_exchange_length > end - pos)) {
            valid = false;
            break;
        }
        groups.push_back(group);
        pos += key_exchange_length;
    }
    return valid && (pos == end);
}

static void test_tls_group_policy_empty_and_invalid_configuration() {
    // Scenario under test: group-list configuration and policy selection are independent.
    // Action: configure an empty/list value, select each policy explicitly, and reject invalid names.
    // Expected: only set_tls_group_policy() changes the policy; invalid list updates leave the prior state intact.
    _test_case.begin("TLS group policy is independent from empty and invalid group lists");

    test_tls_group_policy_guard policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = tlsadvisor->set_default_tls_groups();
    _test_case.test(ret, __FUNCTION__, "restore the unrestricted default policy");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "allow X25519 under unrestricted policy");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::secp256r1), __FUNCTION__, "allow secp256r1 under unrestricted policy");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::unknown), __FUNCTION__, "never treat the unknown group as enabled");

    ret = tlsadvisor->set_tls_groups("");
    _test_case.test(ret, __FUNCTION__, "clear the group allow-list without changing policy");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "keep X25519 enabled because policy remains unrestricted");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::secp256r1), __FUNCTION__, "keep secp256r1 enabled because policy remains unrestricted");

    ret = tlsadvisor->set_tls_groups("x25519");
    _test_case.test(ret, __FUNCTION__, "configure the X25519 allow-list");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::secp256r1), __FUNCTION__, "staging a list does not change unrestricted policy");
    ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    _test_case.test(ret, __FUNCTION__, "explicitly select restricted policy");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "allow the explicitly configured group");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::secp256r1), __FUNCTION__, "reject a group outside the explicit list");

    ret = tlsadvisor->set_tls_groups("not-a-supported-tls-group");
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject a list containing no supported group");
    _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "preserve the previous valid allow-list after invalid input");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::secp256r1), __FUNCTION__, "keep the previous restricted policy after invalid input");

    ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::deny_all);
    _test_case.test(ret, __FUNCTION__, "explicitly select deny-all policy");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "deny X25519 under deny-all policy");
    _test_case.assert(false == tlsadvisor->test_tls_group(tls_group_t::secp256r1), __FUNCTION__, "deny secp256r1 under deny-all policy");

    ret = tlsadvisor->set_default_tls_groups();
    _test_case.test(ret, __FUNCTION__, "restore unrestricted policy after the deny-all case");
    if (errorcode_t::success == ret) {
        _test_case.assert(tlsadvisor->test_tls_group(tls_group_t::x25519), __FUNCTION__, "restore unrestricted group acceptance");
    }
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
static void test_tls13_clienthello_prefers_pqc_in_both_vectors() {
    // Scenario under test: a locally enabled hybrid-PQC group and X25519 are both available.
    // Action: serialize a TLS 1.3 ClientHello under that local group policy.
    // Expected: the hybrid group precedes X25519 in supported_groups and is the first key share.
    _test_case.begin("TLS 1.3 ClientHello prefers a mutually enabled PQC group in both vectors");

    test_tls_group_policy_guard policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = tlsadvisor->set_tls_groups("x25519mlkem768:x25519");
    if (errorcode_t::success == ret) {
        ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    }
    _test_case.test(ret, __FUNCTION__, "enable the hybrid-PQC group and X25519");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session client;
    client.set_type(session_type_t::tls);
    binary_t wire;
    ret = test_client_supportedversion_clienthello(&client, tls1_3, tls1_3, wire);
    _test_case.test(ret, __FUNCTION__, "construct a TLS 1.3 ClientHello with a hybrid-PQC offer");
    if (errorcode_t::success != ret) {
        return;
    }

    std::vector<tls_group_t> supported_groups;
    std::vector<tls_group_t> keyshare_groups;
    bool supported_groups_valid = test_read_clienthello_supported_groups(wire, supported_groups);
    bool keyshare_valid = test_read_clienthello_keyshare_groups(wire, keyshare_groups);
    _test_case.assert(supported_groups_valid, __FUNCTION__, "encode a complete supported_groups vector");
    _test_case.assert(keyshare_valid, __FUNCTION__, "encode a complete key_share vector");
    if (false == supported_groups_valid || false == keyshare_valid) {
        return;
    }

    auto pqc_group = std::find(supported_groups.begin(), supported_groups.end(), tls_group_t::x25519mlkem768);
    auto classical_group = std::find(supported_groups.begin(), supported_groups.end(), tls_group_t::x25519);
    _test_case.assert((supported_groups.end() != pqc_group) && (supported_groups.end() != classical_group) && (pqc_group < classical_group), __FUNCTION__,
                      "advertise the hybrid-PQC group before the classical fallback");
    _test_case.assert((keyshare_groups.size() >= 2) && (tls_group_t::x25519mlkem768 == keyshare_groups[0]) && (tls_group_t::x25519 == keyshare_groups[1]), __FUNCTION__,
                      "emit the hybrid-PQC key share before the classical fallback share");
}
#endif

static void test_tls13_clienthello_respects_classical_only_local_policy() {
    // Scenario under test: local policy enables only X25519.
    // Action: serialize a TLS 1.3 ClientHello under that restricted policy.
    // Expected: neither vector advertises or generates a disabled PQC group.
    _test_case.begin("TLS 1.3 ClientHello respects a classical-only local group policy");

    test_tls_group_policy_guard policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = tlsadvisor->set_tls_groups("x25519");
    if (errorcode_t::success == ret) {
        ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    }
    _test_case.test(ret, __FUNCTION__, "restrict the local group policy to X25519");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session client;
    client.set_type(session_type_t::tls);
    binary_t wire;
    ret = test_client_supportedversion_clienthello(&client, tls1_3, tls1_3, wire);
    _test_case.test(ret, __FUNCTION__, "construct a TLS 1.3 ClientHello under the classical-only policy");
    if (errorcode_t::success != ret) {
        return;
    }

    std::vector<tls_group_t> supported_groups;
    std::vector<tls_group_t> keyshare_groups;
    bool supported_groups_valid = test_read_clienthello_supported_groups(wire, supported_groups);
    bool keyshare_valid = test_read_clienthello_keyshare_groups(wire, keyshare_groups);
    _test_case.assert(supported_groups_valid, __FUNCTION__, "encode a complete supported_groups vector");
    _test_case.assert(keyshare_valid, __FUNCTION__, "encode a complete key_share vector");
    if (false == supported_groups_valid || false == keyshare_valid) {
        return;
    }

    _test_case.assert((1 == supported_groups.size()) && (tls_group_t::x25519 == supported_groups.front()), __FUNCTION__,
                      "advertise only the locally enabled X25519 group");
    _test_case.assert((1 == keyshare_groups.size()) && (tls_group_t::x25519 == keyshare_groups.front()), __FUNCTION__,
                      "generate a key share only for the locally enabled X25519 group");
}

static void test_tls13_server_uses_classical_when_peer_offers_no_pqc() {
    // Scenario under test: the client supports only a classical TLS 1.3 group.
    // Action: select from a peer offer containing no PQC group.
    // Expected: the server selects the mutually supported classical group without requiring PQC.
    _test_case.begin("TLS 1.3 server selects a classical group when the peer offers no PQC group");

    tls_session peer;
    peer.set_type(session_type_t::tls);
    auto& peer_context = peer.get_tls_protection().get_protection_context();
    peer_context.add_cipher_suite(0x1301).add_supported_version(tls1_3);
    peer_context.add_supported_group(tls_group_t::x25519).add_keyshare_group(tls_group_t::x25519);

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_context = server.get_tls_protection().get_protection_context();
    return_t ret = server_context.select_from(peer_context, &server, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "select TLS 1.3 capabilities from a classical-only peer offer");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(server_context.get0_supported_group() == tls_group_t::x25519, __FUNCTION__,
                      "select the peer's mutually supported classical group when no PQC group is offered");
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
static void test_tls13_server_uses_classical_when_pqc_is_locally_disabled() {
    // Scenario under test: the peer offers a PQC hybrid group and a classical fallback.
    // Action: locally enable only X25519 before processing the peer's offer.
    // Expected: exclude the disabled PQC group and select the enabled classical fallback.
    _test_case.begin("TLS 1.3 server falls back to classical when PQC is locally disabled");

    test_tls_group_policy_guard policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = tlsadvisor->set_tls_groups("x25519");
    if (errorcode_t::success == ret) {
        ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    }
    _test_case.test(ret, __FUNCTION__, "restrict the local TLS group policy to X25519");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session peer;
    peer.set_type(session_type_t::tls);
    auto& peer_context = peer.get_tls_protection().get_protection_context();
    peer_context.add_cipher_suite(0x1301).add_supported_version(tls1_3);
    peer_context.add_supported_group(tls_group_t::secp256r1mlkem768).add_keyshare_group(tls_group_t::secp256r1mlkem768);
    peer_context.add_supported_group(tls_group_t::x25519).add_keyshare_group(tls_group_t::x25519);

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_context = server.get_tls_protection().get_protection_context();
    ret = server_context.select_from(peer_context, &server, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "select TLS 1.3 capabilities after applying the local group restriction");
    if (errorcode_t::success != ret) {
        return;
    }

    std::list<tls_group_t> selected_groups;
    server_context.for_each_supported_groups([&](tls_group_t group, bool*) { selected_groups.push_back(group); });
    _test_case.assert((1 == selected_groups.size()) && (selected_groups.front() == tls_group_t::x25519), __FUNCTION__,
                      "exclude the locally disabled PQC group and retain only X25519");
    _test_case.assert(server_context.get0_supported_group() == tls_group_t::x25519, __FUNCTION__,
                      "select the enabled classical fallback instead of the locally disabled PQC group");
}
#endif

static void test_tls13_full_handshake_fails_without_a_common_group() {
    // Scenario under test: the peer offers only a group disabled by local policy.
    // Action: run the server's first handshake phase without a mutually enabled group.
    // Expected: send a fatal handshake_failure alert and do not emit ServerHello.
    _test_case.begin("TLS 1.3 full handshake fails when no key-exchange group is mutually enabled");

    test_tls_group_policy_guard policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = tlsadvisor->set_tls_groups("x25519");
    if (errorcode_t::success == ret) {
        ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    }
    _test_case.test(ret, __FUNCTION__, "restrict the server's locally enabled groups to X25519");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_context = server.get_tls_protection().get_protection_context();
    server_context.add_cipher_suite(0x1301).add_supported_version(tls1_3);
    server_context.add_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256)
        .add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256)
        .add_signature_algorithm(tls_sigscheme_t::rsa_pss_pss_sha256)
        .add_signature_algorithm(tls_sigscheme_t::ed25519);
    server_context.add_supported_group(tls_group_t::secp256r1).add_keyshare_group(tls_group_t::secp256r1);

    // A parsed ClientHello is not yet a negotiated protection context. Apply
    // the server's local policy before entering the post-HRR server flight.
    auto client_hello_context = server_context;
    ret = server_context.select_from(client_hello_context, &server, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "apply the server's local group policy to the ClientHello offer");
    if (errorcode_t::success != ret) {
        return;
    }

    std::list<tls_group_t> selected_groups;
    server_context.for_each_supported_groups([&](tls_group_t group, bool*) { selected_groups.push_back(group); });
    _test_case.assert(selected_groups.empty(), __FUNCTION__, "reject the peer's group because no mutually enabled group remains");
    _test_case.assert(false == server_context.select_keyshare(tls_group_t::secp256r1), __FUNCTION__, "exclude the peer's key share when its group is locally disabled");

    // Mirror the state established by a successfully parsed ClientHello before
    // notifying the server handshake composer.
    server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    ret = server.update_session_status(session_status_client_hello);
    _test_case.test(ret, __FUNCTION__, "establish the parsed ClientHello session state");
    if (errorcode_t::success != ret) {
        return;
    }

    // Model CH1 -> HRR(ServerHello) -> CH2 before entering the server phase.
    // The HRR-selected cipher suite initializes the TLS 1.3 transcript hash.
    server.get_tls_protection().set_cipher_suite(0x1301);
    server.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
    ret = server.update_session_status(session_status_server_hello);
    _test_case.test(ret, __FUNCTION__, "establish the ServerHello state after HRR");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_stream server_output;
    ret = server.get_tls_composer()->session_status_changed(session_status_client_hello, from_server, 3000, [&](tls_session*, binary_t& output) -> return_t {
        server_output.append(output);
        return errorcode_t::success;
    });
    const auto& server_output_wire = server_output.get();
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                      "report handshake_failure when the peer and server have no mutually enabled key-exchange group");
    _test_case.assert((7 == server_output_wire.size()) && (0x15 == server_output_wire[0]) && (static_cast<uint8>(tls_alertlevel_t::fatal) == server_output_wire[5]) &&
                          (static_cast<uint8>(tls_alertdesc_t::handshake_failure) == server_output_wire[6]),
                      __FUNCTION__, "send exactly one fatal handshake_failure alert without a ServerHello");
}

static void test_tls13_psk_ke_fallback_when_only_disabled_dhe_share_is_offered() {
    // Scenario under test: the peer offers both PSK modes but its only key share
    // belongs to a group disabled by the server's local policy.
    // Action: construct ServerHello after recording the verified PSK selection state.
    // Expected: select psk_ke because no mutually enabled DHE group is available.
    _test_case.begin("TLS 1.3 selects psk_ke when the only offered DHE share uses a locally disabled group");

    test_tls_group_policy_guard policy_guard;
    auto tlsadvisor = tls_advisor::get_instance();
    return_t ret = tlsadvisor->set_tls_groups("x25519");
    if (errorcode_t::success == ret) {
        ret = tlsadvisor->set_tls_group_policy(tls_group_policy_t::restricted);
    }
    _test_case.test(ret, __FUNCTION__, "restrict the server's locally enabled groups to X25519");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session server;
    server.set_type(session_type_t::tls);
    server.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    auto& server_context = server.get_tls_protection().get_protection_context();
    server_context.add_cipher_suite(0x1301).add_supported_version(tls1_3);
    server_context.add_supported_group(tls_group_t::secp256r1).add_keyshare_group(tls_group_t::secp256r1);

    auto& keyvalue = server.get_keyvalue();
    keyvalue.set(session_client_psk_identity_count, 1);
    keyvalue.set(session_client_psk_modes_present, 1);
    keyvalue.set(session_client_psk_modes, 0x03);  // psk_ke and psk_dhe_ke
    keyvalue.set(session_server_psk_selected_identity, 0);
    keyvalue.set(session_server_psk_ticket_cipher_suite, 0x1301);

    tls_handshake* server_hello = nullptr;
    ret = tls_composer::construct_server_hello(&server_hello, &server, nullptr);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "construct ServerHello using the available PSK mode");
    if ((errorcode_t::success != ret) || (nullptr == server_hello)) {
        if (nullptr != server_hello) {
            server_hello->release();
        }
        return;
    }

    _test_case.assert(nullptr != server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), __FUNCTION__, "acknowledge the validated PSK identity");
    _test_case.assert(nullptr == server_hello->get_extensions().get(tls_extension_type_t::key_share), __FUNCTION__,
                      "omit ServerHello key_share when falling back to psk_ke");
    _test_case.assert(0 == keyvalue.get(session_server_psk_key_exchange_mode), __FUNCTION__,
                      "record psk_ke rather than psk_dhe_ke when no mutually enabled DHE group exists");
    server_hello->release();
}

void testcase_gpt_negotiation_pqc() {
    test_tls_group_policy_empty_and_invalid_configuration();
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    test_tls13_clienthello_prefers_pqc_in_both_vectors();
#endif
    test_tls13_clienthello_respects_classical_only_local_policy();
    test_tls13_server_uses_classical_when_peer_offers_no_pqc();
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    test_tls13_server_uses_classical_when_pqc_is_locally_disabled();
#endif
    test_tls13_full_handshake_fails_without_a_common_group();
    test_tls13_psk_ke_fallback_when_only_disabled_dhe_share_is_offered();
}
