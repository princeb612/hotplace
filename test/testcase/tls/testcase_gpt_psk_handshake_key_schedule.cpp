/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_handshake.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK handshake selection, key schedule, and HRR CertificateRequest gate.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"
static void test_tls13_psk_ke_key_schedule_roundtrip() {
    // Scenario under test: TLS 1.3 psk_ke selection derives the PSK-only handshake schedule.
    // Action: restore the client-side TLS 1.3 resumption ticket.
    // Expected: retain the identity whose binder was validated.
    _test_case.begin("TLS 1.3 psk_ke selection derives the PSK-only handshake schedule");

    tls_resumption_ticket ticket;
    ticket.identity = {0xa1, 0xb2, 0xc3};
    ticket.psk = binary_t(32, 0x5a);
    ticket.cipher_suite = 0x1303;  // Same SHA-256 hash as the initial suite.
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.lifetime = 3600;
    ticket.age_add = 0x10203040;
    ticket.max_early_data_size = 4096;
    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    ticket.timestamp = now_ms - 25;

    auto configure_resumption = [&](tls_session& session) -> return_t {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        openssl_digest digest;
        binary_t empty;
        binary_t empty_hash;
        return_t ret = digest.digest("sha256", empty, empty_hash);
        if (errorcode_t::success == ret) {
            protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);
            session.store_resumption_ticket(ticket);
            _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "begin PSK resumption with a fresh session status");
        }
        return ret;
    };

    tls_session client;
    return_t ret = configure_resumption(client);
    _test_case.test(ret, __FUNCTION__, "restore the client-side TLS 1.3 resumption ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session server;
    ret = configure_resumption(server);
    _test_case.test(ret, __FUNCTION__, "restore the server-side TLS 1.3 resumption ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    client.get_tls_protection().set_flow(tls_flow_t::zero_rtt);
    client.get_session_info(from_server).get_keyvalue().set(session_early_data_limit, 1024);
    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0x1301);
    client_hello->add_ciphersuite(0x1303);  // Same SHA-256 PSK hash, different AEAD suite.
    auto versions = new tls_extension_client_supported_versions(client_hello);
    versions->add(tls1_3);
    client_hello->get_extensions().add(versions);
    auto modes = new tls_extension_psk_key_exchange_modes(client_hello);
    modes->add(0);  // psk_ke: no key_share is sent in ServerHello.
    client_hello->get_extensions().add(modes);
    client_hello->get_extensions().add(new tls_extension_early_data(client_hello));
    client_hello->get_extensions().add(new tls_extension_client_psk(client_hello));

    tls_record_handshake client_hello_record(&client);
    client_hello_record << client_hello;
    binary_t client_hello_wire;
    ret = client_hello_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a PSK ClientHello that offers only psk_ke and no key_share");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records server_client_hello_records;
    ret = server_client_hello_records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "validate the psk_ke-only ClientHello binder on the server");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "retain the identity whose binder was validated");
    _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__,
                      "record ticket provenance on the server after validating the ClientHello binder");
    _test_case.assert(1 == server.get_keyvalue().get(session_client_psk_modes), __FUNCTION__, "record the client's psk_ke-only mode offer");
    _test_case.assert(0 != server.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                      "record the early_data offer independently of the PSK binder");
    _test_case.assert(0 != server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit), __FUNCTION__,
                      "retain the ticket's early-data allowance before the server decides whether to accept it");

    auto server_hello = new tls_handshake_server_hello(&server);
    ret = server_hello->set_cipher_suite(0x1303);
    _test_case.test(ret, __FUNCTION__, "select the ticket's offered SHA-256 suite after a different provisional suite");
    if (errorcode_t::success != ret) {
        return;
    }
    auto server_versions = new tls_extension_server_supported_versions(server_hello);
    server_versions->set(tls1_3);
    server_hello->get_extensions().add(server_versions);
    auto selected_psk = new tls_extension_server_psk(server_hello);
    selected_psk->set_selected_identity(0);
    server_hello->get_extensions().add(selected_psk);
    _test_case.assert(nullptr == server_hello->get_extensions().get(tls_extension_type_t::key_share), __FUNCTION__, "omit key_share when selecting psk_ke");

    tls_record_handshake server_hello_record(&server);
    server_hello_record << server_hello;
    binary_t server_hello_wire;
    ret = server_hello_record.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the psk_ke ServerHello and derive the server handshake keys");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_key_exchange_mode), __FUNCTION__,
                      "record psk_ke on the server before calculating the key schedule");
    _test_case.assert(binary_t(32, 0) == server.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret), __FUNCTION__,
                      "use Hash.length zero bytes instead of an (EC)DHE shared secret");
    _test_case.assert(tls_flow_t::zero_rtt == server.get_tls_protection().get_flow(), __FUNCTION__,
                      "keep the server in the early-data decision phase after selecting the eligible PSK");

    tls_records client_server_hello_records;
    ret = client_server_hello_records.read(&client, from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "accept the psk_ke ServerHello and derive the client handshake keys");
    if (errorcode_t::success == ret) {
        auto& client_protection = client.get_tls_protection();
        auto& server_protection = server.get_tls_protection();
        _test_case.assert(0x1303 == client_protection.get_cipher_suite(), __FUNCTION__,
                          "accept the offered ServerHello suite rather than requiring the ticket's original suite");
        _test_case.assert(0x1303 == server_protection.get_cipher_suite(), __FUNCTION__, "use the negotiated ServerHello suite for the server key schedule");
        _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_key_exchange_mode), __FUNCTION__, "record psk_ke on the client");
        _test_case.assert(1 == client.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__,
                          "record ticket provenance on the client after validating the selected ServerHello identity");
        _test_case.assert(server_protection.get_secrets().get(tls_secret_t::early_secret) == client_protection.get_secrets().get(tls_secret_t::early_secret),
                          __FUNCTION__, "derive the same PSK Early Secret on both endpoints");
        _test_case.assert(server_protection.get_secrets().get(tls_secret_t::shared_secret) == client_protection.get_secrets().get(tls_secret_t::shared_secret),
                          __FUNCTION__, "derive the same zero DHE input on both endpoints");
        _test_case.assert(server_protection.get_secrets().get(tls_secret_t::handshake) == client_protection.get_secrets().get(tls_secret_t::handshake), __FUNCTION__,
                          "derive the same handshake secret on both endpoints");
        _test_case.assert(server_protection.get_secrets().get(tls_secret_t::c_hs_traffic) == client_protection.get_secrets().get(tls_secret_t::c_hs_traffic),
                          __FUNCTION__, "derive matching client handshake traffic secrets");
        _test_case.assert(server_protection.get_secrets().get(tls_secret_t::s_hs_traffic) == client_protection.get_secrets().get(tls_secret_t::s_hs_traffic),
                          __FUNCTION__, "derive matching server handshake traffic secrets");

        // The server may select the PSK while declining the separate 0-RTT
        // offer. Omitting early_data from EncryptedExtensions must switch the
        // record flow to 1-RTT without discarding the selected PSK schedule.
        const binary_t client_early_secret = client_protection.get_secrets().get(tls_secret_t::early_secret);
        const binary_t server_early_secret = server_protection.get_secrets().get(tls_secret_t::early_secret);
        const binary_t client_handshake_secret = client_protection.get_secrets().get(tls_secret_t::handshake);
        const binary_t server_handshake_secret = server_protection.get_secrets().get(tls_secret_t::handshake);
        _test_case.assert(0 != client.get_session_info(from_server).get_keyvalue().get(session_early_data_offered), __FUNCTION__,
                          "record the client's early_data offer independently of PSK selection");

        auto encrypted_extensions = new tls_handshake_encrypted_extensions(&server);
        // TLS 1.3 carries EncryptedExtensions in a protected
        // TLSCiphertext record (outer application_data, inner handshake).
        tls_record_application_data encrypted_extensions_record(&server);
        encrypted_extensions_record.get_handshakes() << encrypted_extensions;
        binary_t encrypted_extensions_wire;
        ret = encrypted_extensions_record.write(from_server, encrypted_extensions_wire);
        _test_case.test(ret, __FUNCTION__, "serialize EncryptedExtensions without early_data to decline 0-RTT");
        if (errorcode_t::success == ret) {
            _test_case.assert(tls_flow_t::one_rtt == server_protection.get_flow(), __FUNCTION__, "switch the server to 1-RTT after declining early data");
            _test_case.assert(0 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                              "leave server early_data acceptance unset when the extension is omitted");

            tls_records client_encrypted_extensions_records;
            ret = client_encrypted_extensions_records.read(&client, from_server, encrypted_extensions_wire);
            _test_case.test(ret, __FUNCTION__, "process the server's EncryptedExtensions rejection of 0-RTT");
            if (errorcode_t::success == ret) {
                _test_case.assert(tls_flow_t::one_rtt == client_protection.get_flow(), __FUNCTION__, "switch the client to 1-RTT after declining early data");
                _test_case.assert(0 == client.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                                  "do not mark early_data accepted when EncryptedExtensions omits it");
                _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                  "retain the selected PSK identity after rejecting only early data");
                _test_case.assert(client_early_secret == client_protection.get_secrets().get(tls_secret_t::early_secret), __FUNCTION__,
                                  "retain the client's PSK Early Secret after rejecting early data");
                _test_case.assert(server_early_secret == server_protection.get_secrets().get(tls_secret_t::early_secret), __FUNCTION__,
                                  "retain the server's PSK Early Secret after rejecting early data");
                _test_case.assert(client_handshake_secret == client_protection.get_secrets().get(tls_secret_t::handshake), __FUNCTION__,
                                  "retain the client's PSK handshake secret after rejecting early data");
                _test_case.assert(server_handshake_secret == server_protection.get_secrets().get(tls_secret_t::handshake), __FUNCTION__,
                                  "retain the server's PSK handshake secret after rejecting early data");
                _test_case.assert(client_protection.get_secrets().get(tls_secret_t::handshake) == server_protection.get_secrets().get(tls_secret_t::handshake),
                                  __FUNCTION__, "keep the PSK-derived handshake schedule synchronized after early_data rejection");

                // Exercise the CertificateRequest prohibition using the
                // selected_identity committed by the real ClientHello /
                // ServerHello exchange above, not a manually seeded test state.
                _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                  "retain the server's committed PSK identity after EncryptedExtensions");
                _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                  "retain the client's committed PSK identity after EncryptedExtensions");

                tls_handshake_certificate_request server_request(&server);
                auto server_request_algorithms = new tls_extension_signature_algorithms(&server_request);
                server_request_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                server_request.get_extensions().add(server_request_algorithms);
                binary_t prohibited_server_request;
                return_t request_ret = server_request.write(from_server, prohibited_server_request);
                _test_case.assert(errorcode_t::invalid_parameter == request_ret, __FUNCTION__, "refuse CertificateRequest after the actual PSK ServerHello selection");
                _test_case.assert(prohibited_server_request.empty(), __FUNCTION__, "emit no CertificateRequest bytes after the actual PSK ServerHello selection");

                // Construct a syntactically valid main-handshake request on
                // a neutral fixture so the selected-PSK client reader sees
                // the peer's prohibited message.
                tls_session request_fixture;
                request_fixture.set_type(session_type_t::tls);
                request_fixture.get_tls_protection().set_tls_version(tls1_3);
                request_fixture.get_tls_protection().set_cipher_suite(0x1303);
                request_fixture.update_session_status(session_status_client_hello);
                request_fixture.update_session_status(session_status_server_hello);
                request_fixture.update_session_status(session_status_encrypted_extensions);
                tls_handshake_certificate_request valid_request(&request_fixture);
                auto valid_request_algorithms = new tls_extension_signature_algorithms(&valid_request);
                valid_request_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                valid_request.get_extensions().add(valid_request_algorithms);
                binary_t valid_request_wire;
                request_ret = valid_request.write(from_server, valid_request_wire);
                _test_case.test(request_ret, __FUNCTION__, "construct a valid main-handshake CertificateRequest for the client reader");
                if (errorcode_t::success == request_ret) {
                    size_t request_pos = 0;
                    auto parsed_request = tls_handshake::read(&client, from_server, valid_request_wire.data(), valid_request_wire.size(), request_pos);
                    _test_case.assert(nullptr == parsed_request, __FUNCTION__,
                                      "reject CertificateRequest after the client committed the actual PSK ServerHello selection");
                    if (nullptr != parsed_request) {
                        parsed_request->release();
                    }
                    size_t unexpected_message_count = test_count_fatal_alert(client, from_server, tls_alertdesc_t::unexpected_message);
                    _test_case.assert(1 == unexpected_message_count, __FUNCTION__, "queue exactly one fatal unexpected_message for the actual PSK selection");
                    _test_case.assert(0 != client.get_session_status(), __FUNCTION__,
                                      "retain handshake/record-protection state until the socket flushes the protected fatal alert");
                    // This direct parser test has no socket layer; model its post-flush cleanup explicitly.
                    client.reset_session_status();
                    _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
                }
            }
        }
    }
}

void testcase_gpt_psk_handshake_key_schedule() { test_tls13_psk_ke_key_schedule_roundtrip(); }
