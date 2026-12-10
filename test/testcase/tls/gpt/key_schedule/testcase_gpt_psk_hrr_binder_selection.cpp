/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_binder_selection.cpp
 * @author GPT
 * @desc   TLS 1.3 HRR selected-identity mapping and ClientHello2 PSK identity filtering.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"

static void test_tls13_hrr_mixed_hash_selected_identity_mapping() {
    // Scenario: filter mixed-hash cached tickets after HRR and select a later compatible identity.
    // Action: offer SHA-256 and SHA-384 tickets, then process ClientHello2 under the HRR-selected SHA-256 suite.
    // Expected: selected_identity uses ClientHello2 wire indexing and both peers restore the same ticket.
    _test_case.begin("TLS 1.3 HRR mixed-hash filtering preserves selected_identity wire index");

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls13_resumption_ticket sha256_first;
    sha256_first.identity = {0xa1};
    sha256_first.psk = binary_t(32, 0x31);
    sha256_first.version = static_cast<uint16>(tls1_3);
    sha256_first.cipher_suite = 0x1301;
    sha256_first.lifetime = 3600;
    sha256_first.timestamp = now_ms - 100;

    tls13_resumption_ticket sha384_middle;
    sha384_middle.identity = {0xb2};
    sha384_middle.psk = binary_t(48, 0x42);
    sha384_middle.version = static_cast<uint16>(tls1_3);
    sha384_middle.cipher_suite = 0x1302;
    sha384_middle.lifetime = 3600;
    sha384_middle.timestamp = now_ms - 100;

    tls13_resumption_ticket sha256_last = sha256_first;
    sha256_last.identity = {0xc3};
    sha256_last.psk = binary_t(32, 0x53);
    sha256_last.cipher_suite = 0x1303;

    auto configure_resumption = [&](tls_session& session) {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_keyvalue().set(session_handshake_finished, 1);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    };

    tls_session client;
    configure_resumption(client);
    client.store_resumption_ticket(sha256_first);
    client.store_resumption_ticket(sha384_middle);
    client.store_resumption_ticket(sha256_last);

    tls_session server;
    configure_resumption(server);
    // The server knows only the last SHA-256 ticket. The middle SHA-384
    // identity is unknown to it and cannot be classified from its cache.
    server.store_resumption_ticket(sha256_last);
    auto tlsadvisor = tls_advisor::get_instance();
    uint16 retry_group = static_cast<uint16>(tlsadvisor->valueof_group("x25519"));
    server.get_keyvalue().set(session_conf_enforce_key_share_group, retry_group);

    auto client_hello1 = new tls_handshake_client_hello(&client);
    client_hello1->add_ciphersuite(0x1301);
    client_hello1->add_ciphersuite(0x1302);
    client_hello1->add_ciphersuite(0x1303);
    auto versions1 = new tls_extension_client_supported_versions(client_hello1);
    versions1->add(tls1_3);
    client_hello1->get_extensions().add(versions1);
    auto groups1 = new tls_extension_supported_groups(client_hello1);
    groups1->add("x25519");
    client_hello1->get_extensions().add(groups1);
    auto modes1 = new tls_extension_psk_key_exchange_modes(client_hello1);
    modes1->add(1);  // psk_dhe_ke
    client_hello1->get_extensions().add(modes1);
    auto psk1 = new tls_extension_client_psk(client_hello1);
    client_hello1->get_extensions().add(psk1);

    tls_record_handshake client_hello1_record(&client);
    client_hello1_record << client_hello1;
    binary_t client_hello1_wire;
    return_t ret = client_hello1_record.write(from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello1 with SHA-256, SHA-384, and SHA-256 PSK identities");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(3 == client.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "record all three ClientHello1 PSK identities");

    tls_records server_clienthello1_records;
    ret = server_clienthello1_records.read(&server, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "server verifies the binder for the third ClientHello1 identity");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(2 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "select the third wire identity when it is the only cached PSK");

    const binary_t hrr_random = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    auto hrr = new tls_handshake_server_hello(&server);
    hrr->set_random(hrr_random);
    ret = hrr->set_cipher_suite(0x1303);
    _test_case.test(ret, __FUNCTION__, "select the SHA-256 HRR cipher suite");
    if (errorcode_t::success != ret) {
        hrr->release();
        return;
    }
    auto hrr_versions = new tls_extension_server_supported_versions(hrr);
    hrr_versions->set(tls1_3);
    hrr->get_extensions().add(hrr_versions);
    auto hrr_key_share = new tls_extension_server_key_share(hrr);
    ret = hrr_key_share->add_keyshare();
    _test_case.test(ret, __FUNCTION__, "select x25519 for the HRR key share");
    if (errorcode_t::success != ret) {
        hrr->release();
        return;
    }
    hrr->get_extensions().add(hrr_key_share);

    tls_record_handshake hrr_record(&server);
    hrr_record << hrr;
    binary_t hrr_wire;
    ret = hrr_record.write(from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the HRR with the selected SHA-256 suite");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records client_hrr_records;
    ret = client_hrr_records.read(&client, from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "client processes the SHA-256 HRR");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::hello_retry_request == client.get_tls_protection().get_flow(), __FUNCTION__, "enter HRR flow before constructing ClientHello2");

    auto client_hello2 = new tls_handshake_client_hello(&client);
    client_hello2->add_ciphersuite(0x1301);
    client_hello2->add_ciphersuite(0x1302);
    client_hello2->add_ciphersuite(0x1303);
    auto versions2 = new tls_extension_client_supported_versions(client_hello2);
    versions2->add(tls1_3);
    client_hello2->get_extensions().add(versions2);
    auto groups2 = new tls_extension_supported_groups(client_hello2);
    groups2->add("x25519");
    client_hello2->get_extensions().add(groups2);
    auto key_share2 = new tls_extension_client_key_share(client_hello2);
    client_hello2->get_extensions().add(key_share2);
    auto modes2 = new tls_extension_psk_key_exchange_modes(client_hello2);
    modes2->add(1);  // psk_dhe_ke
    client_hello2->get_extensions().add(modes2);
    auto psk2 = new tls_extension_client_psk(client_hello2);
    client_hello2->get_extensions().add(psk2);

    ret = key_share2->add(static_cast<tls_group_t>(retry_group));
    _test_case.test(ret, __FUNCTION__, "generate the ClientHello2 key share requested by HRR");
    if (errorcode_t::success != ret) {
        return;
    }
    key_share2->clear();

    tls_record_handshake client_hello2_record(&client);
    client_hello2_record << client_hello2;
    binary_t client_hello2_wire;
    ret = client_hello2_record.write(from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 after filtering the incompatible SHA-384 identity");
    if (errorcode_t::success != ret) {
        return;
    }
    const auto& clienthello2_identities = psk2->get_identities();
    _test_case.assert(2 == clienthello2_identities.size(), __FUNCTION__, "retain exactly two SHA-256 identities in ClientHello2");
    if (2 == clienthello2_identities.size()) {
        _test_case.assert(sha256_first.identity == clienthello2_identities[0], __FUNCTION__, "retain the first SHA-256 identity at wire index zero");
        _test_case.assert(sha256_last.identity == clienthello2_identities[1], __FUNCTION__, "move the later SHA-256 identity to wire index one after filtering");
    }
    _test_case.assert(2 == client.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "record the filtered ClientHello2 identity count on the client");
    const auto offered_tickets = client.get_offered_resumption_tickets();
    _test_case.assert(2 == offered_tickets.size(), __FUNCTION__, "retain the matching ClientHello2 ticket snapshot for ServerHello validation");
    if (2 == offered_tickets.size()) {
        _test_case.assert(sha256_first.identity == offered_tickets[0].identity, __FUNCTION__, "map ClientHello2 identity zero to its original ticket");
        _test_case.assert(sha256_last.identity == offered_tickets[1].identity, __FUNCTION__, "map ClientHello2 identity one to the later original ticket");
    }

    // The server-side SHA-384 ticket is now expired, while the client still
    // retains its valid copy and omits it from ClientHello2 because HRR fixed
    // the SHA-256 suite. Expiration cleanup must not depend on that identity
    // appearing in the filtered ClientHello2 offer.
    tls13_resumption_ticket expired_hash_incompatible_ticket = sha384_middle;
    expired_hash_incompatible_ticket.timestamp = now_ms - (static_cast<uint64>(expired_hash_incompatible_ticket.lifetime) * 1000 + 1);
    server.store_resumption_ticket(expired_hash_incompatible_ticket);

    tls_records server_clienthello2_records;
    ret = server_clienthello2_records.read(&server, from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "server accepts filtered ClientHello2 and verifies the binder for the remaining second identity");
    if (errorcode_t::success == ret) {
        _test_case.assert(2 == server.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "record the two identities actually present in ClientHello2");
        _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                          "report selected_identity one using ClientHello2 wire indexing, not the ClientHello1 index");
        _test_case.assert(0x1303 == server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                          "retain the selected ticket's cipher suite after the HRR");
        binary_t expected_early_secret;
        return_t secret_ret = server.get_tls_protection().calc_resumption_early_secret(sha256_last.psk, expected_early_secret);
        _test_case.test(secret_ret, __FUNCTION__, "derive the expected Early Secret from the selected third ticket");
        if (errorcode_t::success == secret_ret) {
            _test_case.assert(expected_early_secret == server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                              "derive the Early Secret from the ticket at ClientHello2 wire index one");
        }
        const auto remaining_server_tickets = server.get_resumption_tickets();
        _test_case.assert(1 == remaining_server_tickets.size(), __FUNCTION__, "retire the expired SHA-384 ticket even though ClientHello2 omitted its identity");
        if (1 == remaining_server_tickets.size()) {
            _test_case.assert(sha256_last.identity == remaining_server_tickets.front().identity, __FUNCTION__,
                              "retain the valid SHA-256 ticket selected by ClientHello2");
        }

        // Complete the mixed-cache case through the final ServerHello. The
        // selected_identity must address ClientHello2's filtered offer on both
        // peers, so the client restores the same original ticket as the server.
        auto final_server_hello = new tls_handshake_server_hello(&server);
        return_t final_ret = final_server_hello->set_cipher_suite(0x1303);
        _test_case.test(final_ret, __FUNCTION__, "select the SHA-256 suite fixed by HRR in the final ServerHello");
        if (errorcode_t::success == final_ret) {
            auto final_versions = new tls_extension_server_supported_versions(final_server_hello);
            final_versions->set(tls1_3);
            final_server_hello->get_extensions().add(final_versions);

            auto final_key_share = new tls_extension_server_key_share(final_server_hello);
            final_ret = final_key_share->add_keyshare();
            _test_case.test(final_ret, __FUNCTION__, "create the final ServerHello key share for the HRR-selected group");
            if (errorcode_t::success == final_ret) {
                final_server_hello->get_extensions().add(final_key_share);
                auto final_psk = new tls_extension_server_psk(final_server_hello);
                final_psk->set_selected_identity(1);
                final_server_hello->get_extensions().add(final_psk);

                tls_record_handshake final_server_hello_record(&server);
                final_server_hello_record << final_server_hello;
                binary_t final_server_hello_wire;
                final_ret = final_server_hello_record.write(from_server, final_server_hello_wire);
                _test_case.test(final_ret, __FUNCTION__, "serialize the final ServerHello selecting ClientHello2 identity one");
                if (errorcode_t::success == final_ret) {
                    tls_records client_server_hello_records;
                    final_ret = client_server_hello_records.read(&client, from_server, final_server_hello_wire);
                    _test_case.test(final_ret, __FUNCTION__, "client accepts the final ServerHello selecting the filtered second ticket");
                    if (errorcode_t::success == final_ret) {
                        _test_case.assert(1 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                          "retain selected_identity one from the ClientHello2 wire vector");
                        _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                          "server and client agree on ClientHello2 selected_identity one");
                        _test_case.assert(server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early) ==
                                              client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early),
                                          __FUNCTION__, "derive the same resumption Early Secret from the filtered second identity");
                        _test_case.assert(client.get_offered_resumption_tickets().empty(), __FUNCTION__,
                                          "consume the ClientHello2 ticket snapshot after final ServerHello selection");
                    }
                }
            }
        }
    }
}

static void test_tls13_hrr_mixed_ticket_external_psk_snapshot_continuity() {
    // Scenario: ClientHello1 mixes ticket and external PSKs before HRR.
    // Action: mutate both client stores after HRR, then construct ClientHello2.
    // Expected: ClientHello2 reuses the original ordered snapshot, filters only
    //            hash-incompatible entries, and validates the retained external PSK.
    _test_case.begin("TLS 1.3 HRR preserves the original mixed ticket/external PSK offer snapshot");

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());

    tls13_resumption_ticket sha384_ticket;
    sha384_ticket.identity = {0xb2};
    sha384_ticket.psk = binary_t(48, 0x42);
    sha384_ticket.version = static_cast<uint16>(tls1_3);
    sha384_ticket.cipher_suite = 0x1302;
    sha384_ticket.lifetime = 3600;
    sha384_ticket.timestamp = now_ms - 100;

    tls_external_psk sha256_external;
    sha256_external.identity = {0xd4};
    sha256_external.psk = binary_t(32, 0x54);
    sha256_external.hash = crypto::hash_algorithm_t::sha2_256;

    tls_external_psk sha384_external;
    sha384_external.identity = {0xe5};
    sha384_external.psk = binary_t(48, 0x65);
    sha384_external.hash = crypto::hash_algorithm_t::sha2_384;

    tls_session client;
    tls_session server;
    auto configure_session = [](tls_session& session) {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        session.get_keyvalue().set(session_tls_version, tls1_3);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_keyvalue().set(session_handshake_finished, 1);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    };
    configure_session(client);
    configure_session(server);

    client.store_resumption_ticket(sha384_ticket);
    return_t ret = client.store_external_psk(sha256_external);
    _test_case.test(ret, __FUNCTION__, "provision the original SHA-256 external PSK on the client");
    ret = client.store_external_psk(sha384_external);
    _test_case.test(ret, __FUNCTION__, "provision the original SHA-384 external PSK on the client");
    ret = server.store_external_psk(sha256_external);
    _test_case.test(ret, __FUNCTION__, "provision only the SHA-256 external PSK selected by the server");

    auto tlsadvisor = tls_advisor::get_instance();
    uint16 retry_group = static_cast<uint16>(tlsadvisor->valueof_group("x25519"));
    server.get_keyvalue().set(session_conf_enforce_key_share_group, retry_group);

    auto client_hello1 = new tls_handshake_client_hello(&client);
    client_hello1->add_ciphersuite(0x1301);
    client_hello1->add_ciphersuite(0x1302);
    auto versions1 = new tls_extension_client_supported_versions(client_hello1);
    versions1->add(tls1_3);
    client_hello1->get_extensions().add(versions1);
    auto groups1 = new tls_extension_supported_groups(client_hello1);
    groups1->add("x25519");
    client_hello1->get_extensions().add(groups1);
    auto modes1 = new tls_extension_psk_key_exchange_modes(client_hello1);
    modes1->add(1);  // psk_dhe_ke
    client_hello1->get_extensions().add(modes1);
    auto psk1 = new tls_extension_client_psk(client_hello1);
    client_hello1->get_extensions().add(psk1);

    tls_record_handshake client_hello1_record(&client);
    client_hello1_record << client_hello1;
    binary_t client_hello1_wire;
    ret = client_hello1_record.write(from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello1 with one ticket and two external PSKs");
    if (errorcode_t::success != ret) {
        return;
    }
    const auto initial_offered_psks = client.get_offered_psks();
    _test_case.assert(3 == initial_offered_psks.size(), __FUNCTION__, "snapshot all three ClientHello1 PSKs in wire order");
    if (3 == initial_offered_psks.size()) {
        _test_case.assert((false == initial_offered_psks[0].external) && (sha384_ticket.identity == initial_offered_psks[0].ticket.identity), __FUNCTION__,
                          "retain the SHA-384 ticket at ClientHello1 identity zero");
        _test_case.assert(initial_offered_psks[1].external && (sha256_external.identity == initial_offered_psks[1].external_psk.identity), __FUNCTION__,
                          "retain the compatible external PSK at ClientHello1 identity one");
        _test_case.assert(initial_offered_psks[2].external && (sha384_external.identity == initial_offered_psks[2].external_psk.identity), __FUNCTION__,
                          "retain the incompatible external PSK at ClientHello1 identity two");
    }

    tls_records server_clienthello1_records;
    ret = server_clienthello1_records.read(&server, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "server verifies the ClientHello1 binder for the external PSK");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "select the SHA-256 external PSK at ClientHello1 identity one");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "retain external-PSK provenance before HRR");

    const binary_t hrr_random = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    auto hrr = new tls_handshake_server_hello(&server);
    hrr->set_random(hrr_random);
    ret = hrr->set_cipher_suite(0x1301);
    _test_case.test(ret, __FUNCTION__, "select the SHA-256 cipher suite in HRR");
    if (errorcode_t::success != ret) {
        hrr->release();
        return;
    }
    auto hrr_versions = new tls_extension_server_supported_versions(hrr);
    hrr_versions->set(tls1_3);
    hrr->get_extensions().add(hrr_versions);
    auto hrr_key_share = new tls_extension_server_key_share(hrr);
    ret = hrr_key_share->add_keyshare();
    _test_case.test(ret, __FUNCTION__, "request the x25519 key share in HRR");
    if (errorcode_t::success != ret) {
        hrr->release();
        return;
    }
    hrr->get_extensions().add(hrr_key_share);

    tls_record_handshake hrr_record(&server);
    hrr_record << hrr;
    binary_t hrr_wire;
    ret = hrr_record.write(from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "serialize HRR after selecting the external PSK");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records client_hrr_records;
    ret = client_hrr_records.read(&client, from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "client processes HRR and retains its ClientHello1 PSK snapshot");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::hello_retry_request == client.get_tls_protection().get_flow(), __FUNCTION__, "enter HRR flow before constructing ClientHello2");
    _test_case.assert(3 == client.get_offered_psks().size(), __FUNCTION__, "preserve the complete original mixed PSK snapshot across HRR");

    // Simulate application changes while the retry is pending. The original
    // selected PSK is removed and new SHA-256 credentials are added. ClientHello2
    // must still use the exact ClientHello1 snapshot rather than these new stores.
    client.remove_resumption_ticket(sha384_ticket.identity);
    client.remove_external_psk(sha256_external.identity);
    client.remove_external_psk(sha384_external.identity);

    tls13_resumption_ticket late_ticket;
    late_ticket.identity = {0xf6};
    late_ticket.psk = binary_t(32, 0x76);
    late_ticket.version = static_cast<uint16>(tls1_3);
    late_ticket.cipher_suite = 0x1301;
    late_ticket.lifetime = 3600;
    late_ticket.timestamp = now_ms - 100;
    client.store_resumption_ticket(late_ticket);

    tls_external_psk late_external = sha256_external;
    late_external.identity = {0xf7};
    late_external.psk = binary_t(32, 0x77);
    ret = client.store_external_psk(late_external);
    _test_case.test(ret, __FUNCTION__, "add a new SHA-256 external PSK after HRR");

    auto client_hello2 = new tls_handshake_client_hello(&client);
    client_hello2->add_ciphersuite(0x1301);
    client_hello2->add_ciphersuite(0x1302);
    auto versions2 = new tls_extension_client_supported_versions(client_hello2);
    versions2->add(tls1_3);
    client_hello2->get_extensions().add(versions2);
    auto groups2 = new tls_extension_supported_groups(client_hello2);
    groups2->add("x25519");
    client_hello2->get_extensions().add(groups2);
    auto key_share2 = new tls_extension_client_key_share(client_hello2);
    client_hello2->get_extensions().add(key_share2);
    auto modes2 = new tls_extension_psk_key_exchange_modes(client_hello2);
    modes2->add(1);  // psk_dhe_ke
    client_hello2->get_extensions().add(modes2);
    auto psk2 = new tls_extension_client_psk(client_hello2);
    client_hello2->get_extensions().add(psk2);

    ret = key_share2->add(static_cast<tls_group_t>(retry_group));
    _test_case.test(ret, __FUNCTION__, "generate the ClientHello2 key share requested by HRR");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_handshake client_hello2_record(&client);
    client_hello2_record << client_hello2;
    binary_t client_hello2_wire;
    ret = client_hello2_record.write(from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 from the original mixed PSK snapshot");
    if (errorcode_t::success != ret) {
        return;
    }

    const auto& clienthello2_identities = psk2->get_identities();
    _test_case.assert(1 == clienthello2_identities.size(), __FUNCTION__, "retain only the original SHA-256 external identity after HRR hash filtering");
    if (1 == clienthello2_identities.size()) {
        _test_case.assert(sha256_external.identity == clienthello2_identities[0], __FUNCTION__,
                          "retain the original external identity and exclude newly provisioned identities");
    }
    const auto clienthello2_snapshot = client.get_offered_psks();
    _test_case.assert(
        1 == clienthello2_snapshot.size() && clienthello2_snapshot[0].external && (sha256_external.identity == clienthello2_snapshot[0].external_psk.identity),
        __FUNCTION__, "map ClientHello2 identity zero to the original external PSK metadata");

    tls_records server_clienthello2_records;
    ret = server_clienthello2_records.read(&server, from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "server accepts the original identity as an ordered subset and verifies its binder");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "select the retained external PSK at ClientHello2 identity zero");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "preserve external provenance after the retry");

    auto final_server_hello = new tls_handshake_server_hello(&server);
    ret = final_server_hello->set_cipher_suite(0x1301);
    _test_case.test(ret, __FUNCTION__, "keep the HRR-selected SHA-256 suite in the final ServerHello");
    if (errorcode_t::success != ret) {
        final_server_hello->release();
        return;
    }
    auto final_versions = new tls_extension_server_supported_versions(final_server_hello);
    final_versions->set(tls1_3);
    final_server_hello->get_extensions().add(final_versions);
    auto final_key_share = new tls_extension_server_key_share(final_server_hello);
    ret = final_key_share->add_keyshare();
    _test_case.test(ret, __FUNCTION__, "create the final ServerHello key share for the HRR-selected group");
    if (errorcode_t::success != ret) {
        final_server_hello->release();
        return;
    }
    final_server_hello->get_extensions().add(final_key_share);
    auto final_psk = new tls_extension_server_psk(final_server_hello);
    final_psk->set_selected_identity(0);
    final_server_hello->get_extensions().add(final_psk);

    tls_record_handshake final_server_hello_record(&server);
    final_server_hello_record << final_server_hello;
    binary_t final_server_hello_wire;
    ret = final_server_hello_record.write(from_server, final_server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ServerHello selecting ClientHello2 identity zero");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records client_server_hello_records;
    ret = client_server_hello_records.read(&client, from_server, final_server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "client validates the retained external selected_identity");
    if (errorcode_t::success == ret) {
        _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                          "commit selected_identity zero after the final ServerHello");
        _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "retain external PSK provenance on the client");
        _test_case.assert(server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early) ==
                              client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early),
                          __FUNCTION__, "derive matching Early Secrets from the original external PSK");
        _test_case.assert(client.get_offered_psks().empty(), __FUNCTION__, "retire the ClientHello2 PSK snapshot after final ServerHello");
    }
}

static void test_tls13_client_suppresses_incompatible_psks_after_hrr() {
    // Scenario: no cached PSK matches the cipher-suite hash selected by HRR.
    // Action: serialize ClientHello2 and process it on a server that received the original PSK offer.
    // Expected: omit pre_shared_key entirely and accept the reduced ClientHello2 as an ordered subset.
    _test_case.begin("TLS 1.3 ClientHello2 suppresses PSK when every cached ticket has an incompatible hash");

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());

    tls13_resumption_ticket sha384_ticket;
    sha384_ticket.identity = {0xb2};
    sha384_ticket.psk = binary_t(48, 0x42);
    sha384_ticket.version = static_cast<uint16>(tls1_3);
    sha384_ticket.cipher_suite = 0x1302;
    sha384_ticket.lifetime = 3600;
    sha384_ticket.timestamp = now_ms - 100;

    tls_session client;
    client.set_type(session_type_t::tls);
    auto& protection = client.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::hello_retry_request);
    client.get_keyvalue().set(session_tls_version, tls1_3);
    client.store_resumption_ticket(sha384_ticket);

    auto tlsadvisor = tls_advisor::get_instance();
    uint16 retry_group = static_cast<uint16>(tlsadvisor->valueof_group("x25519"));
    client.get_session_info(from_server).get_keyvalue().set(session_key_share_group, retry_group);

    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(hello);
    versions->add(tls1_3);
    hello->get_extensions().add(versions);
    auto groups = new tls_extension_supported_groups(hello);
    groups->add("x25519");
    hello->get_extensions().add(groups);
    auto key_share = new tls_extension_client_key_share(hello);
    hello->get_extensions().add(key_share);
    auto modes = new tls_extension_psk_key_exchange_modes(hello);
    modes->add(1);  // psk_dhe_ke
    hello->get_extensions().add(modes);
    auto psk = new tls_extension_client_psk(hello);
    hello->get_extensions().add(psk);

    // This focused test starts directly in HRR flow rather than serializing
    // ClientHello1 and receiving an HRR. Seed the two ClientHello1 snapshots
    // that the real exchange would have retained, so ClientHello2 validation
    // compares its unchanged psk_key_exchange_modes and its (now empty) PSK
    // identity list against a valid original offer.
    binary_t original_psk_modes_wire;
    return_t snapshot_ret = modes->write(from_client, original_psk_modes_wire);
    _test_case.test(snapshot_ret, __FUNCTION__, "encode the original ClientHello1 PSK key-exchange modes");
    if (errorcode_t::success != snapshot_ret) {
        return;
    }
    protection.get_secrets().assign(tls_secret_t::client_hello_psk_modes, std::move(original_psk_modes_wire));
    protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, binary_t{0x00, 0x01, 0xb2});

    tls_record_handshake record(&client);
    record << hello;
    binary_t wire;
    return_t ret = record.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 after the HRR-selected SHA-256 suite");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(psk->is_suppressed(), __FUNCTION__, "suppress PSK when every cached ticket uses a different hash from the HRR suite");
    _test_case.assert(tls_flow_t::hello_retry_request == protection.get_flow(), __FUNCTION__, "retain the HRR transcript flow when falling back to a full handshake");
    _test_case.assert(0 == client.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__,
                      "record no ClientHello2 PSK identities after suppressing the extension");
    _test_case.assert(client.get_offered_resumption_tickets().empty(), __FUNCTION__, "retain no offered-ticket snapshot when ClientHello2 omits PSK");

    // Parse the serialized ClientHello extension vector and ensure pre_shared_key
    // was omitted rather than emitted with an empty identities vector.
    size_t pos = 5 + sizeof(tls_handshake_t) + 2 + 32;
    if (pos >= wire.size()) {
        _test_case.assert(false, __FUNCTION__, "locate the ClientHello session ID");
        return;
    }
    uint8 session_id_length = wire[pos++];
    if (session_id_length > wire.size() - pos) {
        _test_case.assert(false, __FUNCTION__, "bound the ClientHello session ID");
        return;
    }
    pos += session_id_length;
    if (pos + 2 > wire.size()) {
        _test_case.assert(false, __FUNCTION__, "locate the ClientHello cipher-suite vector");
        return;
    }
    uint16 cipher_suites_length = test_read_u16(wire, pos);
    pos += 2;
    if (cipher_suites_length > wire.size() - pos) {
        _test_case.assert(false, __FUNCTION__, "bound the ClientHello cipher-suite vector");
        return;
    }
    pos += cipher_suites_length;
    if (pos >= wire.size()) {
        _test_case.assert(false, __FUNCTION__, "locate the ClientHello compression-method vector");
        return;
    }
    uint8 compression_methods_length = wire[pos++];
    if (compression_methods_length > wire.size() - pos) {
        _test_case.assert(false, __FUNCTION__, "bound the ClientHello compression-method vector");
        return;
    }
    pos += compression_methods_length;
    if (pos + 2 > wire.size()) {
        _test_case.assert(false, __FUNCTION__, "locate the ClientHello extension vector");
        return;
    }
    uint16 extensions_length = test_read_u16(wire, pos);
    pos += 2;
    if (extensions_length != wire.size() - pos) {
        _test_case.assert(false, __FUNCTION__, "validate the ClientHello extension-vector boundary");
        return;
    }

    bool psk_extension_present = false;
    const size_t extensions_end = pos + extensions_length;
    while (pos < extensions_end) {
        if (extensions_end - pos < 4) {
            _test_case.assert(false, __FUNCTION__, "parse a complete ClientHello extension header");
            return;
        }
        uint16 extension_type = test_read_u16(wire, pos);
        uint16 extension_length = test_read_u16(wire, pos + 2);
        pos += 4;
        if (extension_length > extensions_end - pos) {
            _test_case.assert(false, __FUNCTION__, "bound a ClientHello extension body");
            return;
        }
        psk_extension_present = psk_extension_present || (static_cast<uint16>(tls_extension_type_t::pre_shared_key) == extension_type);
        pos += extension_length;
    }
    _test_case.assert(false == psk_extension_present, __FUNCTION__, "omit pre_shared_key entirely when no HRR-compatible ticket remains");

    // Exercise the peer's receive path as well. ClientHello2 may legally omit
    // pre_shared_key after HRR when none of the cached identities matches the
    // HRR-selected cipher-suite hash; the server must accept the reduced offer
    // as an ordered subset of ClientHello1.
    tls_session server;
    server.set_type(session_type_t::tls);
    auto& server_protection = server.get_tls_protection();
    server_protection.set_tls_version(tls1_3);
    server_protection.set_cipher_suite(0x1301);
    server_protection.set_flow(tls_flow_t::hello_retry_request);
    server.update_session_status(session_status_hello_retry_request);
    server.get_session_info(from_server).get_keyvalue().set(session_key_share_group, retry_group);
    server.get_keyvalue().set(session_client_post_handshake_auth, 0);
    server.get_keyvalue().set(session_server_psk_selected_identity, 0);
    server.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1302);
    server_protection.get_secrets().assign(tls_secret_t::client_hello_psk_modes, protection.get_secrets().get(tls_secret_t::client_hello_psk_modes));
    server_protection.get_secrets().assign(tls_secret_t::client_hello_psk_identities, binary_t{0x00, 0x01, 0xb2});

    tls_records server_records;
    ret = server_records.read(&server, from_client, wire);
    _test_case.test(ret, __FUNCTION__, "server accepts ClientHello2 without pre_shared_key after HRR");
    if (errorcode_t::success == ret) {
        _test_case.assert(tls_flow_t::hello_retry_request == server_protection.get_flow(), __FUNCTION__, "preserve HRR transcript flow when ClientHello2 omits PSK");
        _test_case.assert(0 == server.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "record zero PSK identities from the received ClientHello2");
        _test_case.assert(0xffff == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                          "clear the provisional PSK identity when ClientHello2 omits the extension");
        _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__,
                          "clear the provisional ticket cipher-suite metadata when ClientHello2 omits PSK");
    }
}

static void test_tls13_clienthello2_can_remove_unknown_psk_identity() {
    // Scenario: ClientHello2 removes an unknown PSK identity after HRR.
    // Action: retain the compatible known identities and validate the resulting ordered subset.
    // Expected: accept ClientHello2 and record only the identities actually present on the wire.
    _test_case.begin("TLS 1.3 ClientHello2 may remove an unknown PSK identity after HRR");

    class client_hello_postprocess_probe : public tls_handshake_client_hello {
       public:
        explicit client_hello_postprocess_probe(tls_session* session) : tls_handshake_client_hello(session) {}
        return_t run_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) { return do_postprocess(dir, opdir, stream, size); }
    };

    tls_session server;
    server.set_type(session_type_t::tls);
    auto& protection = server.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1303);
    protection.set_flow(tls_flow_t::hello_retry_request);
    server.update_session_status(session_status_hello_retry_request);
    server.get_session_info(from_server).get_keyvalue().set(session_key_share_group, t_underlying(tls_group_t::unknown));
    server.get_keyvalue().set(session_client_post_handshake_auth, 0);

    // ClientHello1 offered A, B, C. The server has A and C, but B is an
    // unknown SHA-384 PSK which the client removes after a SHA-256 HRR.
    binary_t original_identities = {0x00, 0x01, 0xa1, 0x00, 0x01, 0xb2, 0x00, 0x01, 0xc3};
    binary_t original_modes_wire = {0x00, 0x2d, 0x00, 0x02, 0x01, 0x01};
    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::client_hello_psk_identities, original_identities);
    secrets.assign(tls_secret_t::client_hello_psk_modes, original_modes_wire);

    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls13_resumption_ticket first_ticket;
    first_ticket.identity = {0xa1};
    first_ticket.psk = binary_t(32, 0x31);
    first_ticket.version = static_cast<uint16>(tls1_3);
    first_ticket.cipher_suite = 0x1301;
    first_ticket.lifetime = 3600;
    first_ticket.timestamp = now_ms - 100;
    server.store_resumption_ticket(first_ticket);

    tls13_resumption_ticket last_ticket = first_ticket;
    last_ticket.identity = {0xc3};
    last_ticket.psk = binary_t(32, 0x33);
    last_ticket.cipher_suite = 0x1303;
    server.store_resumption_ticket(last_ticket);

    client_hello_postprocess_probe client_hello(&server);
    client_hello.add_ciphersuite(0x1303);
    auto modes = new tls_extension_psk_key_exchange_modes(&client_hello);
    modes->add(1);  // psk_dhe_ke
    client_hello.get_extensions().add(modes);
    auto psk = new tls_extension_client_psk(&client_hello);
    client_hello.get_extensions().add(psk);

    binary_t psk_wire;
    return_t ret = psk->write(from_client, psk_wire);
    _test_case.test(ret, __FUNCTION__, "prepare the ClientHello2 PSK identities retained by the server cache");
    if (errorcode_t::success != ret) {
        return;
    }
    const auto& current_identities = psk->get_identities();
    _test_case.assert(2 == current_identities.size(), __FUNCTION__, "retain the two SHA-256 identities compatible with the HRR suite");
    if (2 == current_identities.size()) {
        _test_case.assert(first_ticket.identity == current_identities[0], __FUNCTION__, "preserve the first compatible identity");
        _test_case.assert(last_ticket.identity == current_identities[1], __FUNCTION__, "preserve the later compatible identity after removing the unknown middle PSK");
    }

    binary_t transcript_input(1024, 0);
    ret = client_hello.run_postprocess(from_client, tls_io_operation_t::read, transcript_input.data(), transcript_input.size());
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept ClientHello2 as an ordered subset when the omitted PSK is unknown to the server");
    _test_case.assert(2 == server.get_keyvalue().get(session_client_psk_identity_count), __FUNCTION__, "record the actual ClientHello2 identity count after filtering");
    _test_case.assert((session_status_client_hello & server.get_session_status()) != 0, __FUNCTION__,
                      "commit ClientHello2 status after accepting the filtered identity list");
}

void testcase_gpt_psk_hrr_binder_selection() {
    test_tls13_hrr_mixed_hash_selected_identity_mapping();
    test_tls13_hrr_mixed_ticket_external_psk_snapshot_continuity();
    test_tls13_client_suppresses_incompatible_psks_after_hrr();
    test_tls13_clienthello2_can_remove_unknown_psk_identity();
}
