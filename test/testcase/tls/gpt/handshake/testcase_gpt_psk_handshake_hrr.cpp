/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_handshake_hrr.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK-selected and PSK-declined HelloRetryRequest CertificateRequest gates.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"
static void test_tls13_psk_hrr_certificate_request_gate_case(bool select_psk) {
    // Scenario under test: an HRR retry where the final ServerHello either selects or declines a binder-validated PSK.
    // Action: ClientHello1, HRR, ClientHello2 with a recomputed PSK binder, final ServerHello, and CertificateRequest.
    // Expected: prohibit the request only when the final ServerHello selects the PSK.
    _test_case.begin(select_psk ? "TLS 1.3 HRR PSK selection prohibits main-handshake CertificateRequest"
                                : "TLS 1.3 HRR PSK decline permits main-handshake CertificateRequest");

    tls13_resumption_ticket ticket;
    ticket.identity = {0xa1, 0xb2, 0xc3};
    ticket.psk = binary_t(32, 0x5a);
    ticket.cipher_suite = 0x1301;
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.lifetime = 3600;
    ticket.age_add = 0x10203040;
    ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count()) - 25;

    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    return_t ret = digest.digest("sha256", empty, empty_hash);
    _test_case.test(ret, __FUNCTION__, "prepare the empty transcript hash for the initial PSK binder");
    if (errorcode_t::success != ret) {
        return;
    }

    auto configure_resumption = [&](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.store_resumption_ticket(ticket);
    };

    tls_session client;
    tls_session server;
    configure_resumption(client);
    configure_resumption(server);
    client.get_tls_protection().set_flow(tls_flow_t::zero_rtt);

    // RFC 8446 requires ClientHello2 to retain ClientHello1's random.
    const binary_t client_random(32, 0x42);
    auto client_hello1 = new tls_handshake_client_hello(&client);
    client_hello1->set_random(client_random);
    client_hello1->add_ciphersuite(0x1301);
    client_hello1->add_ciphersuite(0x1302);
    auto client_versions1 = new tls_extension_client_supported_versions(client_hello1);
    client_versions1->add(tls1_3);
    client_hello1->get_extensions().add(client_versions1);
    auto client_groups1 = new tls_extension_supported_groups(client_hello1);
    client_groups1->add("x25519");
    client_hello1->get_extensions().add(client_groups1);
    auto client_modes1 = new tls_extension_psk_key_exchange_modes(client_hello1);
    client_modes1->add(1);  // psk_dhe_ke
    client_hello1->get_extensions().add(client_modes1);
    client_hello1->get_extensions().add(new tls_extension_client_psk(client_hello1));

    tls_record_handshake client_hello1_record(&client);
    client_hello1_record << client_hello1;
    binary_t client_hello1_wire;
    ret = client_hello1_record.write(from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello1 with PSK and psk_dhe_ke but without key_share");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records server_client_hello1_records;
    ret = server_client_hello1_records.read(&server, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "validate the ClientHello1 PSK binder on the server");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "retain the binder-validated PSK candidate before HRR");

    const tls_group_t retry_group = static_cast<tls_group_t>(tls_advisor::get_instance()->valueof_group("x25519"));
    server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(retry_group));

    auto hello_retry_request = new tls_handshake_server_hello(&server);
    const binary_t hrr_random = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    hello_retry_request->set_random(hrr_random);
    ret = hello_retry_request->set_cipher_suite(0x1301);
    _test_case.test(ret, __FUNCTION__, "select the TLS_AES_128_GCM_SHA256 suite for HRR");
    if (errorcode_t::success != ret) {
        return;
    }
    auto hrr_versions = new tls_extension_server_supported_versions(hello_retry_request);
    hrr_versions->set(tls1_3);
    hello_retry_request->get_extensions().add(hrr_versions);
    auto hrr_key_share = new tls_extension_server_key_share(hello_retry_request);
    ret = hrr_key_share->add_keyshare();
    _test_case.test(ret, __FUNCTION__, "request the x25519 key share in HRR");
    if (errorcode_t::success != ret) {
        return;
    }
    hello_retry_request->get_extensions().add(hrr_key_share);

    tls_record_handshake hrr_record(&server);
    hrr_record << hello_retry_request;
    binary_t hrr_wire;
    ret = hrr_record.write(from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "write the real HelloRetryRequest");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::hello_retry_request == server.get_tls_protection().get_flow(), __FUNCTION__,
                      "move the server into HRR flow after requesting the missing key share");

    tls_records client_hrr_records;
    ret = client_hrr_records.read(&client, from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "process HRR and retain its transcript on the client");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::hello_retry_request == client.get_tls_protection().get_flow(), __FUNCTION__, "move the client into HRR flow");

    // Seed an unrelated stale entry to prove ClientHello2 replaces, rather
    // than appends to, the offer retained from ClientHello1.
    client.get_tls_protection().get_protection_context().add_cipher_suite(0x1303);
    server.get_tls_protection().get_protection_context().add_cipher_suite(0x1303);

    auto client_hello2 = new tls_handshake_client_hello(&client);
    client_hello2->set_random(client_random);
    client_hello2->add_ciphersuite(0x1301);
    client_hello2->add_ciphersuite(0x1302);
    auto client_versions2 = new tls_extension_client_supported_versions(client_hello2);
    client_versions2->add(tls1_3);
    client_hello2->get_extensions().add(client_versions2);
    auto client_groups2 = new tls_extension_supported_groups(client_hello2);
    client_groups2->add("x25519");
    client_hello2->get_extensions().add(client_groups2);
    auto client_key_share2 = new tls_extension_client_key_share(client_hello2);
    ret = client_key_share2->add(retry_group);
    _test_case.test(ret, __FUNCTION__, "create the HRR-requested x25519 key share in ClientHello2");
    if (errorcode_t::success != ret) {
        return;
    }
    client_hello2->get_extensions().add(client_key_share2);
    auto client_modes2 = new tls_extension_psk_key_exchange_modes(client_hello2);
    client_modes2->add(1);  // psk_dhe_ke
    client_hello2->get_extensions().add(client_modes2);
    client_hello2->get_extensions().add(new tls_extension_client_psk(client_hello2));

    tls_record_handshake client_hello2_record(&client);
    client_hello2_record << client_hello2;
    binary_t client_hello2_wire;
    ret = client_hello2_record.write(from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "write ClientHello2 with the HRR-requested share and recomputed PSK binder");
    if (errorcode_t::success != ret) {
        return;
    }
    auto read_offered_suites = [](tls_session& session) -> std::vector<uint16> {
        std::vector<uint16> suites;
        session.get_tls_protection().get_protection_context().for_each_cipher_suites([&](uint16 suite, bool*) -> void { suites.push_back(suite); });
        return suites;
    };
    _test_case.assert(std::vector<uint16>{0x1301, 0x1302} == read_offered_suites(client), __FUNCTION__,
                      "replace the client's stale cipher-suite offer with the exact ClientHello2 offer");

    tls_records server_client_hello2_records;
    ret = server_client_hello2_records.read(&server, from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "validate the ClientHello2 PSK binder against the HRR transcript");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(std::vector<uint16>{0x1301, 0x1302} == read_offered_suites(server), __FUNCTION__,
                      "replace the server's stale cipher-suite offer with the exact ClientHello2 offer");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "retain the validated identity from ClientHello2");
    _test_case.assert(1 == server.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "retain the ClientHello2 offered identity count");

    auto server_hello = new tls_handshake_server_hello(&server);
    ret = server_hello->set_cipher_suite(0x1302);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse a final ServerHello suite that differs from HRR even when ClientHello2 offered it");
    _test_case.assert(0x1301 == server.get_tls_protection().get_cipher_suite(), __FUNCTION__, "keep the HRR-selected suite after refusing a different final selection");
    ret = server_hello->set_cipher_suite(0x1301);
    _test_case.test(ret, __FUNCTION__, "select the HRR cipher suite in the final ServerHello");
    if (errorcode_t::success != ret) {
        return;
    }
    auto server_versions = new tls_extension_server_supported_versions(server_hello);
    server_versions->set(tls1_3);
    server_hello->get_extensions().add(server_versions);
    auto server_key_share = new tls_extension_server_key_share(server_hello);
    // The HRR-only server share has no peer key yet. Retire that temporary
    // key pair and generate the final ServerHello share for ClientHello2.
    server_key_share->clear();
    ret = server_key_share->add_keyshare();
    _test_case.test(ret, __FUNCTION__, "create the final ServerHello x25519 key share");
    if (errorcode_t::success != ret) {
        return;
    }
    server_hello->get_extensions().add(server_key_share);
    if (select_psk) {
        auto selected_psk = new tls_extension_server_psk(server_hello);
        selected_psk->set_selected_identity(0);
        server_hello->get_extensions().add(selected_psk);
    }

    tls_record_handshake server_hello_record(&server);
    server_hello_record << server_hello;
    binary_t server_hello_wire;
    ret = server_hello_record.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "write the final ServerHello with the selected or declined PSK outcome");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(
        select_psk ? (0 == server.get_keyvalue().get(session_server_psk_selected_identity)) : (0xffff == server.get_keyvalue().get(session_server_psk_selected_identity)),
        __FUNCTION__,
        select_psk ? "commit the selected PSK identity on the server after final ServerHello" : "clear the provisional PSK identity when final ServerHello declines PSK");
    _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), __FUNCTION__, "leave HRR flow after the final ServerHello");

    tls_records client_server_hello_records;
    ret = client_server_hello_records.read(&client, from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "process the final ServerHello outcome on the client");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(
        select_psk ? (0 == client.get_keyvalue().get(session_server_psk_selected_identity)) : (0xffff == client.get_keyvalue().get(session_server_psk_selected_identity)),
        __FUNCTION__,
        select_psk ? "commit the selected PSK identity on the client" : "clear the provisional PSK identity on the client when final ServerHello declines PSK");
    _test_case.assert(tls_flow_t::one_rtt == client.get_tls_protection().get_flow(), __FUNCTION__, "leave HRR flow on the client after final ServerHello");

    auto encrypted_extensions = new tls_handshake_encrypted_extensions(&server);
    tls_record_application_data encrypted_extensions_record(&server);
    encrypted_extensions_record.get_handshakes() << encrypted_extensions;
    binary_t encrypted_extensions_wire;
    ret = encrypted_extensions_record.write(from_server, encrypted_extensions_wire);
    _test_case.test(ret, __FUNCTION__, "write EncryptedExtensions after the final ServerHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records client_encrypted_extensions_records;
    ret = client_encrypted_extensions_records.read(&client, from_server, encrypted_extensions_wire);
    _test_case.test(ret, __FUNCTION__, "process EncryptedExtensions after the HRR retry");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake_certificate_request server_request(&server);
    auto server_request_algorithms = new tls_extension_signature_algorithms(&server_request);
    server_request_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
    server_request.get_extensions().add(server_request_algorithms);
    binary_t server_request_wire;
    return_t request_ret = server_request.write(from_server, server_request_wire);
    if (select_psk) {
        _test_case.assert(errorcode_t::invalid_parameter == request_ret, __FUNCTION__, "refuse CertificateRequest after the real HRR PSK selection");
        _test_case.assert(server_request_wire.empty(), __FUNCTION__, "emit no CertificateRequest bytes after the real HRR PSK selection");

        tls_session request_fixture;
        request_fixture.set_type(session_type_t::tls);
        request_fixture.get_tls_protection().set_tls_version(tls1_3);
        request_fixture.get_tls_protection().set_cipher_suite(0x1301);
        request_fixture.update_session_status(session_status_client_hello);
        request_fixture.update_session_status(session_status_server_hello);
        request_fixture.update_session_status(session_status_encrypted_extensions);
        tls_handshake_certificate_request valid_request(&request_fixture);
        auto valid_request_algorithms = new tls_extension_signature_algorithms(&valid_request);
        valid_request_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        valid_request.get_extensions().add(valid_request_algorithms);
        binary_t valid_request_wire;
        request_ret = valid_request.write(from_server, valid_request_wire);
        _test_case.test(request_ret, __FUNCTION__, "construct a valid CertificateRequest for the selected-PSK client reader");
        if (errorcode_t::success != request_ret) {
            return;
        }

        size_t request_pos = 0;
        auto parsed_request = tls_handshake::read(&client, from_server, valid_request_wire.data(), valid_request_wire.size(), request_pos);
        _test_case.assert(nullptr == parsed_request, __FUNCTION__, "reject CertificateRequest after ClientHello2 and final ServerHello committed PSK selection");
        if (nullptr != parsed_request) {
            parsed_request->release();
        }
        size_t unexpected_message_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::unexpected_message);
        _test_case.assert(1 == unexpected_message_count, __FUNCTION__, "queue exactly one fatal unexpected_message for the HRR PSK CertificateRequest violation");
        _test_case.assert(0 != client.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        // This direct parser test has no socket layer; model its post-flush cleanup explicitly.
        client.reset_session_status();
        _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    } else {
        _test_case.test(request_ret, __FUNCTION__, "allow CertificateRequest after HRR when the final ServerHello declines PSK");
        _test_case.assert(false == server_request_wire.empty(), __FUNCTION__, "serialize CertificateRequest after the provisional PSK candidate is declined");
        size_t request_pos = 0;
        auto parsed_request = tls_handshake::read(&client, from_server, server_request_wire.data(), server_request_wire.size(), request_pos);
        _test_case.assert(nullptr != parsed_request, __FUNCTION__, "accept CertificateRequest after the client observes the final ServerHello declining PSK");
        if (nullptr != parsed_request) {
            parsed_request->release();
        }
        size_t unexpected_message_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::unexpected_message);
        _test_case.assert(0 == unexpected_message_count, __FUNCTION__, "do not reject CertificateRequest when the final ServerHello declined PSK");
    }
}

static void test_tls13_psk_hrr_certificate_request_gate() {
    // Scenario under test: the final ServerHello after HRR determines whether main-handshake CertificateRequest is permitted.
    // Action: run both binder-validated PSK selection and PSK-decline paths through CertificateRequest parsing.
    // Expected: reject CertificateRequest only when the final ServerHello selects PSK.
    test_tls13_psk_hrr_certificate_request_gate_case(true);
    test_tls13_psk_hrr_certificate_request_gate_case(false);
}

void testcase_gpt_psk_handshake_hrr() { test_tls13_psk_hrr_certificate_request_gate(); }
