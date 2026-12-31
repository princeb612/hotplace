/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_external.cpp
 * @author GPT
 * @desc   TLS 1.3 application-provisioned external PSK offer, identity lookup, binder and suite selection.
 */

#include <chrono>
#include <memory>

#include "testcase_gpt_common.hpp"

static void test_tls13_client_constructs_external_psk_offer() {
    // Scenario under test: the client builds a TLS 1.3 offer from an application-provisioned external PSK.
    // Action: provision a SHA-256 or SHA-384 identity and serialize ClientHello with its matching binder.
    // Expected: preserve identity order, binder hash, and external-PSK provenance without creating a ticket offer.
    struct external_psk_case {
        crypto::hash_algorithm_t hash;
        uint16 cipher_suite;
        size_t psk_length;
    };
    const external_psk_case cases[] = {
        {crypto::hash_algorithm_t::sha2_256, 0x1301, 20},
        {crypto::hash_algorithm_t::sha2_384, 0x1302, 21},
    };

    _test_case.begin("TLS 1.3 ClientHello external PSK identity and binder construction");
    for (const auto& item : cases) {
        tls_session client;
        client.set_type(session_type_t::tls);
        auto& protection = client.get_tls_protection();
        protection.set_tls_version(tls1_3);
        // The PSK binder writer may temporarily select a matching suite, then
        // restore this caller preference. ServerHello validation must retain
        // the hash of the actual first offered binder, not this prior value.
        protection.set_cipher_suite((0x1302 == item.cipher_suite) ? 0x1301 : item.cipher_suite);

        tls_external_psk external_psk;
        external_psk.identity = binary_t{0x00, 0x45, 0xff, 0x00, static_cast<byte_t>(item.cipher_suite & 0xff)};
        external_psk.psk.assign(item.psk_length, 0xa5);
        external_psk.hash = item.hash;
        auto external_store = std::make_shared<tls_external_psk_store>();
        client.set_tls13_external_psk_store(external_store);
        return_t ret = client.store_external_psk(external_psk);
        _test_case.test(ret, __FUNCTION__, "provision external PSK for ClientHello construction");
        if (errorcode_t::success != ret) {
            continue;
        }

        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(item.cipher_suite);
        auto versions = new tls_extension_client_supported_versions(hello);
        versions->add(tls1_3);
        hello->get_extensions().add(versions);
        auto modes = new tls_extension_psk_key_exchange_modes(hello);
        modes->add(1);  // psk_dhe_ke
        hello->get_extensions().add(modes);
        auto psk = new tls_extension_client_psk(hello);
        hello->get_extensions().add(psk);

        tls_record_handshake record(&client);
        record << hello;
        binary_t wire;
        ret = record.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "serialize ClientHello with an application-provisioned external PSK");
        if (errorcode_t::success != ret) {
            continue;
        }

        const auto& identities = psk->get_identities();
        const auto& binder_psks = psk->get_binder_psks();
        const auto& binder_suites = psk->get_binder_cipher_suites();
        const auto& legacy_flags = psk->get_binder_legacy_singleton_flags();
        const auto& external_flags = psk->get_binder_external_psk_flags();
        _test_case.assert(1 == identities.size() && external_psk.identity == identities[0], __FUNCTION__,
                          "serialize the opaque external identity as the offered PSK identity");
        _test_case.assert(1 == binder_psks.size() && external_psk.psk == binder_psks[0], __FUNCTION__, "associate the provisioned key with its ClientHello binder");
        _test_case.assert(1 == binder_suites.size() && item.cipher_suite == binder_suites[0], __FUNCTION__,
                          "select a TLS 1.3 cipher suite with the external PSK's associated hash");
        _test_case.assert(static_cast<uint16>(item.hash) == client.get_keyvalue().get(session_client_psk_hash), __FUNCTION__,
                          "retain the first offered external PSK hash for ServerHello validation");
        _test_case.assert(1 == legacy_flags.size() && 0 == legacy_flags[0], __FUNCTION__,
                          "derive an external PSK early secret rather than using legacy singleton ticket state");
        _test_case.assert(1 == external_flags.size() && 1 == external_flags[0], __FUNCTION__, "derive the external binder with the ext binder label");
        _test_case.assert(1 == psk->get_identity_count(), __FUNCTION__, "retain the wire identity count for ServerHello selection validation");
        _test_case.assert(client.get_offered_resumption_tickets().empty(), __FUNCTION__, "keep external PSK offers separate from the resumption-ticket snapshot");
    }
}

static void test_tls13_server_resolves_external_psk() {
    // Scenario under test: a TLS 1.3 server resolves an external identity and authenticates its binder.
    // Action: parse a real ClientHello carrying an external PSK with SNI/ALPN scope, then test bad binders and scope mismatches.
    // Expected: select only an exact, in-scope identity with a valid ext binder; never mark it as ticket resumption.
    _test_case.begin("TLS 1.3 server resolves and verifies external PSK identities");

    auto run_case = [&](crypto::hash_algorithm_t hash, uint16 cipher_suite, size_t psk_length, bool corrupt_binder, bool sni_matches, bool alpn_matches,
                        bool expect_selected, const char* description, bool cert_with_extern_psk = false) {
        tls_session client;
        tls_session server;
        client.set_type(session_type_t::tls);
        server.set_type(session_type_t::tls);
        // This fixture validates external-PSK identity, binder, and SNI/ALPN scope.
        // Keep server ALPN selection policy independent of those PSK checks.
        server.get_keyvalue().set(session_conf_no_strict_alpn, 1);
        client.get_tls_protection().set_tls_version(tls1_3);
        client.get_tls_protection().set_cipher_suite(cipher_suite);

        const binary_t identity{0x00, 0x91, 0xff, 0x00};
        const binary_t psk_bytes(psk_length, 0x6d);
        const binary_t server_name{'p', 's', 'k', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'};
        const binary_t offered_alpn{0x02, 'h', '2'};

        tls_external_psk client_psk;
        client_psk.identity = identity;
        client_psk.psk = psk_bytes;
        client_psk.hash = hash;
        return_t ret = client.store_external_psk(client_psk);
        _test_case.test(ret, __FUNCTION__, "provision the client-side external PSK");

        tls_external_psk server_psk = client_psk;
        server_psk.server_name = sni_matches ? server_name : binary_t{'o', 't', 'h', 'e', 'r'};
        server_psk.alpn = alpn_matches ? offered_alpn : binary_t{0x02, 'h', '3'};
        ret = server.store_external_psk(server_psk);
        _test_case.test(ret, __FUNCTION__, "provision the server-side external PSK and its peer scope");

        // A server may hold unrelated resumption tickets for other clients.
        // Their presence must not prevent lookup of an external-only identity.
        tls13_resumption_ticket unrelated_ticket;
        unrelated_ticket.identity = binary_t{0x44, 0x55};
        unrelated_ticket.psk = binary_t(32, 0x33);
        unrelated_ticket.version = tls1_3;
        unrelated_ticket.cipher_suite = 0x1301;
        server.store_resumption_ticket(unrelated_ticket);

        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(cipher_suite);
        auto versions = new tls_extension_client_supported_versions(hello);
        versions->add(tls1_3);
        hello->get_extensions().add(versions);

        auto sni = new tls_extension_sni(hello);
        sni->set_hostname("psk.example");
        hello->get_extensions().add(sni);

        auto alpn = new tls_extension_alpn(hello);
        alpn->set_protocols(offered_alpn);
        hello->get_extensions().add(alpn);

        if (cert_with_extern_psk) {
            auto groups = new tls_extension_supported_groups(hello);
            groups->add(tls_group_t::x25519);
            hello->get_extensions().add(groups);

            auto key_share = new tls_extension_client_key_share(hello);
            ret = key_share->add(tls_group_t::x25519);
            _test_case.test(ret, __FUNCTION__, "construct a valid X25519 key share for the RFC 9973 profile");
            if (errorcode_t::success != ret) {
                key_share->release();
                hello->release();
                return;
            }
            hello->get_extensions().add(key_share);
        }

        auto modes = new tls_extension_psk_key_exchange_modes(hello);
        modes->add(cert_with_extern_psk ? 1 : 0);  // RFC 9973 requires psk_dhe_ke; ordinary PSK stays psk_ke.
        hello->get_extensions().add(modes);

        if (cert_with_extern_psk) {
            tls_extension_builder builder;
            tls_extension* profile = builder.set(hello).set(from_client).set(tls_extension_type_t::cert_with_extern_psk).build();
            _test_case.assert(nullptr != profile, __FUNCTION__, "build the RFC 9973 type-33 offer marker");
            if (nullptr == profile) {
                hello->release();
                return;
            }
            hello->get_extensions().add(profile);
        }

        auto psk = new tls_extension_client_psk(hello);
        hello->get_extensions().add(psk);

        tls_record_handshake record(&client);
        record << hello;
        binary_t wire;
        ret = record.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "serialize a ClientHello carrying the external PSK offer");
        if (errorcode_t::success != ret) {
            return;
        }
        if (expect_selected && (false == corrupt_binder)) {
            _test_case.assert(tls_flow_t::one_rtt == client.get_tls_protection().get_flow(), __FUNCTION__,
                              "exercise external PSK binder construction in the initial one-RTT ClientHello");
            _test_case.assert(false == client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                              "retain the external PSK Early Secret after serializing the initial ClientHello");
        }
        if (corrupt_binder && (false == wire.empty())) {
            wire.back() ^= 0x01;
        }

        tls_records records;
        ret = records.read(&server, from_client, wire);
        if (corrupt_binder) {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, description);
            const tls_alertdesc_t expected_alert = cert_with_extern_psk ? tls_alertdesc_t::illegal_parameter : tls_alertdesc_t::decrypt_error;
            const tls_alertdesc_t other_alert = cert_with_extern_psk ? tls_alertdesc_t::decrypt_error : tls_alertdesc_t::illegal_parameter;
            _test_case.assert(1 == test_count_fatal_alert(server, from_client, expected_alert), __FUNCTION__,
                              cert_with_extern_psk ? "report fatal illegal_parameter for an invalid RFC 9973 external PSK binder"
                                                   : "report fatal decrypt_error for an invalid ordinary external PSK binder");
            _test_case.assert(0 == test_count_fatal_alert(server, from_client, other_alert), __FUNCTION__,
                              "do not report the alert assigned to the other external-PSK profile");
            _test_case.assert(0xffff == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "do not retain selected_identity after external binder failure");
            _test_case.assert(server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                              "clear the external Early Secret after binder failure");
        } else if (expect_selected) {
            _test_case.test(ret, __FUNCTION__, description);
            if (errorcode_t::success == ret) {
                auto& server_protection = server.get_tls_protection();
                _test_case.assert(0 == server_protection.get_cipher_suite(), __FUNCTION__, "authenticate the external PSK before selecting the connection cipher suite");
                binary_t server_transcript_digest;
                ret = server_protection.calc_transcript_hash(&server, nullptr, 0, server_transcript_digest);
                _test_case.test(ret, __FUNCTION__, "read the external-PSK transcript digest before ServerHello");
                if (errorcode_t::success == ret) {
                    size_t expected_hash_size = (crypto::hash_algorithm_t::sha2_384 == hash) ? 48 : 32;
                    _test_case.assert(expected_hash_size == server_transcript_digest.size(), __FUNCTION__,
                                      "initialize the pre-negotiation transcript with the external PSK's associated hash");
                }
            }
            _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "select the exact external identity offered by the client");
            _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__,
                              "keep external PSK provenance distinct from ticket resumption");
            _test_case.assert(cipher_suite == server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__,
                              "retain the TLS 1.3 cipher suite associated with the external PSK hash");
            _test_case.assert(false == server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                              "derive the external PSK Early Secret before completing the handshake");
            _test_case.assert(0 == server.get_session_info(from_server).get_keyvalue().get(session_early_data_limit), __FUNCTION__,
                              "do not enable ticket-backed early data for an external PSK");

            auto server_hello = new tls_handshake_server_hello(&server);
            server_hello->set_cipher_suite(cipher_suite);
            auto server_versions = new tls_extension_server_supported_versions(server_hello);
            server_versions->set(tls1_3);
            server_hello->get_extensions().add(server_versions);
            auto selected_psk = new tls_extension_server_psk(server_hello);
            selected_psk->set_selected_identity(0);
            server_hello->get_extensions().add(selected_psk);

            tls_record_handshake server_record(&server);
            server_record << server_hello;
            binary_t server_hello_wire;
            ret = server_record.write(from_server, server_hello_wire);
            _test_case.test(ret, __FUNCTION__, "serialize ServerHello selecting the verified external identity zero");
            if (errorcode_t::success == ret) {
                tls_records client_records;
                ret = client_records.read(&client, from_server, server_hello_wire);
                _test_case.test(ret, __FUNCTION__, "validate the server's external PSK selection and matching binder hash");
                _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                                  "commit selected_identity zero after validating the ServerHello");
                _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "retain external PSK provenance on the client");
                _test_case.assert(server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early) ==
                                      client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early),
                                  __FUNCTION__, "derive matching external PSK Early Secrets at both endpoints");
            }
        } else {
            _test_case.test(ret, __FUNCTION__, description);
            _test_case.assert(0xffff == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "decline an external PSK whose configured SNI/ALPN scope does not match");
            _test_case.assert(server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                              "do not retain an Early Secret when the external PSK scope does not match");
        }
    };

    run_case(crypto::hash_algorithm_t::sha2_256, 0x1301, 32, false, true, true, true,
             "accept a SHA-256 external PSK with matching SNI and ALPN after verifying ext binder");
    run_case(crypto::hash_algorithm_t::sha2_384, 0x1302, 48, false, true, true, true,
             "accept a SHA-384 external PSK with matching SNI and ALPN after verifying ext binder");
    run_case(crypto::hash_algorithm_t::sha2_256, 0x1301, 32, true, true, true, false, "reject a recognized external identity with a corrupted binder");
    run_case(crypto::hash_algorithm_t::sha2_256, 0x1301, 32, true, true, true, false, "reject an invalid RFC 9973 external PSK binder with fatal illegal_parameter",
             true);
    run_case(crypto::hash_algorithm_t::sha2_256, 0x1301, 32, false, false, true, false, "decline an external PSK whose exact SNI scope does not match");
    run_case(crypto::hash_algorithm_t::sha2_256, 0x1301, 32, false, true, false, false, "decline an external PSK whose ALPN ProtocolName scope was not offered");
}

static void test_tls13_server_prefers_external_psk_hash_compatible_cipher_suite() {
    // Scenario under test: external PSK provenance changes the compatible-suite preference, but not ticket/ordinary policy.
    // Action: vary external PSKs, resumption tickets, and HRR state while keeping ClientHello offer order explicit.
    // Expected: external PSKs prefer the first hash-compatible suite; tickets, ordinary handshakes, and HRR preserve order.
    _test_case.begin("TLS 1.3 server prefers a hash-compatible suite for external PSK only");

    auto run_case = [&](bool psk_selected, bool psk_is_resumption, uint16 psk_cipher_suite, bool offer_sha256_suites, bool sha256_first, bool after_hrr,
                        uint16 expected_cipher_suite, const char* description) {
        tls_session server;
        server.set_type(session_type_t::tls);
        if (after_hrr) {
            server.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        }
        auto& keyvalue = server.get_keyvalue();
        keyvalue.set(session_server_psk_selected_identity, psk_selected ? 0 : 0xffff);
        keyvalue.set(session_server_psk_is_resumption, psk_is_resumption ? 1 : 0);
        keyvalue.set(session_server_psk_cipher_suite, psk_cipher_suite);

        protection_context offered;
        offered.add_supported_version(tls1_3);
        if (offer_sha256_suites && sha256_first) {
            offered.add_cipher_suite(0x1303);  // TLS_CHACHA20_POLY1305_SHA256
            offered.add_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256
        }
        offered.add_cipher_suite(0x1302);  // TLS_AES_256_GCM_SHA384
        if (offer_sha256_suites && (false == sha256_first)) {
            offered.add_cipher_suite(0x1303);  // TLS_CHACHA20_POLY1305_SHA256
            offered.add_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256
        }

        protection_context negotiated;
        return_t ret = negotiated.select_from(offered, &server, tls1_3, tls1_3);
        _test_case.test(ret, __FUNCTION__, description);
        if (errorcode_t::success == ret) {
            _test_case.assert(expected_cipher_suite == negotiated.get0_cipher_suite(), __FUNCTION__,
                              "select the expected suite under external-PSK, ticket, HRR, or ordinary negotiation policy");
            _test_case.assert(tls1_3 == negotiated.get0_supported_version(), __FUNCTION__, "retain TLS 1.3 as the negotiated version");
        }
    };

    run_case(true, false, 0x1303, true, false, false, 0x1303, "prefer the first offered SHA-256 suite compatible with the external PSK");
    run_case(true, false, 0x1303, true, true, false, 0x1303, "select the first offered SHA-256 suite when the ClientHello places it first");
    run_case(true, true, 0x1303, true, false, false, 0x1302, "preserve ClientHello order for a resumption ticket with a different hash");
    run_case(true, false, 0x1302, true, false, false, 0x1302, "preserve ClientHello order when its first suite matches the external PSK hash");
    run_case(true, false, 0x1303, true, false, true, 0x1302, "do not let PSK hash change cipher-suite selection after HelloRetryRequest");
    run_case(false, false, 0, true, false, false, 0x1302, "preserve ordinary ClientHello order when no PSK is selected");
    run_case(true, false, 0x1303, false, false, false, 0x1302, "preserve ordinary negotiation when no offered suite matches the external PSK hash");
}

static void test_tls13_server_prefers_hash_compatible_suite_for_external_psk() {
    // Scenario under test: a verified SHA-384 external PSK is offered with SHA-256 first and SHA-384 second.
    // Action: construct ServerHello after binder verification with both suites locally enabled.
    // Expected: select the first offered suite compatible with the external PSK and acknowledge identity zero.
    _test_case.begin("TLS 1.3 server prefers a hash-compatible suite for an external PSK");

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);
    server.get_tls_protection().set_tls_version(tls1_3);

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x45, 0x58, 0x54, 0x2d, 0x48, 0x41, 0x53, 0x48};
    external_psk.psk = binary_t(48, 0x84);
    external_psk.hash = crypto::hash_algorithm_t::sha2_384;
    return_t ret = client.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the SHA-384 external PSK on the client");
    ret = server.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the matching SHA-384 external PSK on the server");
    if (errorcode_t::success != ret) {
        return;
    }

    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite(0x1301);  // SHA-256: first in ClientHello order
    hello->add_ciphersuite(0x1302);  // SHA-384: compatible with the external PSK
    auto versions = new tls_extension_client_supported_versions(hello);
    versions->add(tls1_3);
    hello->get_extensions().add(versions);

    auto groups = new tls_extension_supported_groups(hello);
    groups->add(tls_group_t::x25519);
    hello->get_extensions().add(groups);

    auto key_share = new tls_extension_client_key_share(hello);
    ret = key_share->add(tls_group_t::x25519);
    _test_case.test(ret, __FUNCTION__, "construct an X25519 share for the PSK-DHE handshake");
    if (errorcode_t::success != ret) {
        key_share->release();
        hello->release();
        return;
    }
    hello->get_extensions().add(key_share);

    auto modes = new tls_extension_psk_key_exchange_modes(hello);
    modes->add(1);  // psk_dhe_ke
    hello->get_extensions().add(modes);
    hello->get_extensions().add(new tls_extension_client_psk(hello));

    tls_record_handshake client_record(&client);
    client_record << hello;
    binary_t client_hello_wire;
    ret = client_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the SHA-384 external PSK binder with both cipher-suite hashes offered");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records server_records;
    ret = server_records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "verify the external PSK binder before cipher-suite negotiation");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "recognize the external identity before suite negotiation");
    _test_case.assert(0x1302 == server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__,
                      "retain the SHA-384 suite metadata associated with the verified external PSK");
    _test_case.assert(0 == server.get_tls_protection().get_cipher_suite(), __FUNCTION__, "leave the connection suite unset while the external binder is verified");

    // The first offered suite uses SHA-256, but the verified external PSK
    // uses SHA-384. Prefer the first offered SHA-384-compatible suite.
    auto& server_context = server.get_tls_protection().get_protection_context();
    server_context.clear_cipher_suites();
    server_context.add_cipher_suite(0x1301).add_cipher_suite(0x1302);

    tls_handshake* server_hello = nullptr;
    ret = tls_composer::construct_server_hello(&server_hello, &server, nullptr);
    _test_case.test(ret, __FUNCTION__, "construct a PSK ServerHello using the SHA-384-compatible suite");
    if ((errorcode_t::success != ret) || (nullptr == server_hello)) {
        if (nullptr != server_hello) {
            server_hello->release();
        }
        return;
    }

    auto selected_server_hello = static_cast<tls_handshake_server_hello*>(server_hello);
    _test_case.assert(0x1302 == selected_server_hello->get_cipher_suite(), __FUNCTION__, "select the offered SHA-384 suite compatible with the external PSK");
    auto selected_psk_extension = static_cast<tls_extension_server_psk*>(server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key));
    _test_case.assert(nullptr != selected_psk_extension, __FUNCTION__, "acknowledge the verified external PSK in ServerHello");
    if (nullptr != selected_psk_extension) {
        _test_case.assert(0 == selected_psk_extension->get_selected_identity(), __FUNCTION__, "acknowledge external identity zero");
    }
    _test_case.assert(nullptr != server_hello->get_extensions().get(tls_extension_type_t::key_share), __FUNCTION__, "retain key_share for the PSK-DHE handshake");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "retain selected_identity after choosing the compatible suite");
    _test_case.assert(0x1302 == server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__, "retain the SHA-384 PSK suite metadata");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "preserve external-PSK provenance rather than ticket resumption");
    _test_case.assert(false == server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                      "retain the external PSK Early Secret for the PSK handshake");

    server_hello->release();
}

static void test_tls13_server_selects_sha256_suite_after_binder_verification() {
    // Scenario under test: an external SHA-256 PSK is offered with SHA-384 first and SHA-256 second.
    // Action: verify the binder, then construct ServerHello with both suites locally enabled.
    // Expected: select the first offered SHA-256-compatible suite and acknowledge the external PSK.
    _test_case.begin("TLS 1.3 server selects a SHA-256-compatible suite after external binder verification");

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);
    server.get_tls_protection().set_tls_version(tls1_3);

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x45, 0x58, 0x54, 0x2d, 0x53, 0x32, 0x35, 0x36};
    external_psk.psk = binary_t(32, 0x56);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    return_t ret = client.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the SHA-256 external PSK on the client");
    ret = server.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the matching SHA-256 external PSK on the server");
    if (errorcode_t::success != ret) {
        return;
    }

    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite(0x1302);  // SHA-384: first in ClientHello order
    hello->add_ciphersuite(0x1301);  // SHA-256: compatible with the external PSK
    auto versions = new tls_extension_client_supported_versions(hello);
    versions->add(tls1_3);
    hello->get_extensions().add(versions);

    auto groups = new tls_extension_supported_groups(hello);
    groups->add(tls_group_t::x25519);
    hello->get_extensions().add(groups);

    auto key_share = new tls_extension_client_key_share(hello);
    ret = key_share->add(tls_group_t::x25519);
    _test_case.test(ret, __FUNCTION__, "construct an X25519 share for the PSK-DHE handshake");
    if (errorcode_t::success != ret) {
        key_share->release();
        hello->release();
        return;
    }
    hello->get_extensions().add(key_share);

    auto modes = new tls_extension_psk_key_exchange_modes(hello);
    modes->add(1);  // psk_dhe_ke
    hello->get_extensions().add(modes);
    auto psk = new tls_extension_client_psk(hello);
    hello->get_extensions().add(psk);

    tls_record_handshake client_record(&client);
    client_record << hello;
    binary_t client_hello_wire;
    ret = client_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the SHA-256 external PSK binder with SHA-384 offered first");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == psk->get_identity_count(), __FUNCTION__, "offer exactly one external PSK identity");

    tls_records server_records;
    ret = server_records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "verify the SHA-256 binder before cipher-suite negotiation");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "recognize the external identity after successful SHA-256 binder verification");
    _test_case.assert(0x1301 == server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__, "retain SHA-256 metadata for the verified external PSK");
    _test_case.assert(0 == server.get_tls_protection().get_cipher_suite(), __FUNCTION__, "leave the connection cipher suite unset during binder verification");
    _test_case.assert(false == server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                      "derive and retain the Early Secret only after the SHA-256 binder validates");
    binary_t server_transcript_digest;
    ret = server.get_tls_protection().calc_transcript_hash(&server, nullptr, 0, server_transcript_digest);
    _test_case.test(ret, __FUNCTION__, "read the provisional transcript after binder verification");
    if (errorcode_t::success == ret) {
        _test_case.assert(32 == server_transcript_digest.size(), __FUNCTION__, "use SHA-256 for the PSK-bound ClientHello transcript");
    }

    // Keep the ordinary ClientHello preference list, but choose its first
    // SHA-256-compatible suite for the verified external PSK.
    auto& server_context = server.get_tls_protection().get_protection_context();
    server_context.clear_cipher_suites();
    server_context.add_cipher_suite(0x1302).add_cipher_suite(0x1301);

    tls_handshake* server_hello = nullptr;
    ret = tls_composer::construct_server_hello(&server_hello, &server, nullptr);
    _test_case.test(ret, __FUNCTION__, "construct a PSK ServerHello using the SHA-256-compatible suite");
    if ((errorcode_t::success != ret) || (nullptr == server_hello)) {
        if (nullptr != server_hello) {
            server_hello->release();
        }
        return;
    }

    auto selected_server_hello = static_cast<tls_handshake_server_hello*>(server_hello);
    _test_case.assert(0x1301 == selected_server_hello->get_cipher_suite(), __FUNCTION__, "select the offered SHA-256 suite compatible with the external PSK");
    auto selected_psk_extension = static_cast<tls_extension_server_psk*>(server_hello->get_extensions().get(tls_extension_type_t::pre_shared_key));
    _test_case.assert(nullptr != selected_psk_extension, __FUNCTION__, "acknowledge the verified external PSK in ServerHello");
    if (nullptr != selected_psk_extension) {
        _test_case.assert(0 == selected_psk_extension->get_selected_identity(), __FUNCTION__, "acknowledge external identity zero");
    }
    _test_case.assert(nullptr != server_hello->get_extensions().get(tls_extension_type_t::key_share), __FUNCTION__, "retain key_share for the PSK-DHE handshake");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "retain selected_identity after choosing the compatible suite");
    _test_case.assert(0x1301 == server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__, "retain the SHA-256 PSK suite metadata");
    _test_case.assert(false == server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                      "retain the SHA-256 external PSK Early Secret for the PSK handshake");

    server_hello->release();
}

static void test_tls13_server_selects_nonzero_external_psk() {
    // Scenario under test: TLS 1.3 selected_identity maps to the exact external PSK in the ClientHello offer.
    // Action: offer SHA-256 then SHA-384 identities while the server provisions only the second identity.
    // Expected: the server selects identity one and both peers derive the SHA-384 PSK Early Secret.
    _test_case.begin("TLS 1.3 external PSK selected_identity maps to the matching offered key");

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);

    tls_external_psk first_psk;
    first_psk.identity = binary_t{0x00, 0x31, 0xff, 0x00};
    first_psk.psk = binary_t(32, 0x31);
    first_psk.hash = crypto::hash_algorithm_t::sha2_256;
    return_t ret = client.store_external_psk(first_psk);
    _test_case.test(ret, __FUNCTION__, "provision the first SHA-256 external PSK on the client");

    tls_external_psk selected_psk;
    selected_psk.identity = binary_t{0x00, 0x32, 0xff, 0x00};
    selected_psk.psk = binary_t(48, 0x42);
    selected_psk.hash = crypto::hash_algorithm_t::sha2_384;
    ret = client.store_external_psk(selected_psk);
    _test_case.test(ret, __FUNCTION__, "provision the second SHA-384 external PSK on the client");
    ret = server.store_external_psk(selected_psk);
    _test_case.test(ret, __FUNCTION__, "provision only the second external PSK on the server");

    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite(0x1301);
    hello->add_ciphersuite(0x1302);
    auto versions = new tls_extension_client_supported_versions(hello);
    versions->add(tls1_3);
    hello->get_extensions().add(versions);

    auto modes = new tls_extension_psk_key_exchange_modes(hello);
    modes->add(0);  // psk_ke: keep this regression independent of key-share negotiation
    hello->get_extensions().add(modes);
    auto psk = new tls_extension_client_psk(hello);
    hello->get_extensions().add(psk);

    tls_record_handshake client_record(&client);
    client_record << hello;
    binary_t client_hello_wire;
    ret = client_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize both external identities and their hash-specific binders");
    if (errorcode_t::success != ret) {
        return;
    }

    auto offered_external_psks = client.get_offered_external_psks();
    _test_case.assert(2 == offered_external_psks.size(), __FUNCTION__, "retain both external PSKs in the exact ClientHello identity order");
    if (2 == offered_external_psks.size()) {
        _test_case.assert(first_psk.identity == offered_external_psks[0].identity && selected_psk.identity == offered_external_psks[1].identity, __FUNCTION__,
                          "preserve the wire identity order in the client-side selection snapshot");
        _test_case.assert(crypto::hash_algorithm_t::sha2_256 == offered_external_psks[0].hash && crypto::hash_algorithm_t::sha2_384 == offered_external_psks[1].hash,
                          __FUNCTION__, "retain each offered identity's associated binder hash");
    }

    tls_records server_records;
    ret = server_records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "skip the unknown first identity and verify the second external PSK binder");
    _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "select the second identity in the ClientHello offer");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "keep the selected external PSK distinct from ticket resumption");
    _test_case.assert(0x1302 == server.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__,
                      "select the TLS 1.3 cipher suite matching the second PSK's SHA-384 hash");

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_cipher_suite(0x1302);
    auto server_versions = new tls_extension_server_supported_versions(server_hello);
    server_versions->set(tls1_3);
    server_hello->get_extensions().add(server_versions);
    auto selected_identity = new tls_extension_server_psk(server_hello);
    selected_identity->set_selected_identity(1);
    server_hello->get_extensions().add(selected_identity);

    tls_record_handshake server_record(&server);
    server_record << server_hello;
    binary_t server_hello_wire;
    ret = server_record.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ServerHello selecting external identity one");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records client_records;
    ret = client_records.read(&client, from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "validate selected_identity one against its own PSK hash");
    _test_case.assert(1 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "commit selected_identity one after validation");
    _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "retain external PSK provenance on the client");
    _test_case.assert(
        server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early) == client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early),
        __FUNCTION__, "derive the same SHA-384 Early Secret at both endpoints");
    _test_case.assert(client.get_offered_external_psks().empty(), __FUNCTION__, "retire the external PSK offer snapshot after final ServerHello");
}

static void test_tls13_client_mixes_ticket_and_external_psk_identities() {
    // Scenario under test: ticket and external PSKs share one ClientHello identities/binders vector.
    // Action: offer a cached ticket first and an external PSK second; the server knows only the external PSK.
    // Expected: the server selects wire identity one and the client restores the matching external Early Secret.
    _test_case.begin("TLS 1.3 ClientHello mixes ticket and external PSK identities");

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);
    server.get_tls_protection().set_tls_version(tls1_3);
    server.get_tls_protection().set_cipher_suite(0x1301);

    tls13_resumption_ticket ticket;
    ticket.identity = binary_t{0x51, 0x54, 0x4b, 0x54};
    ticket.psk = binary_t(32, 0x51);
    ticket.cipher_suite = 0x1301;
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.lifetime = 3600;
    ticket.age_add = 0x10203040;
    ticket.timestamp = now_ms - 100;
    client.store_resumption_ticket(ticket);

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x45, 0x58, 0x54, 0x50, 0x53, 0x4b};
    external_psk.psk = binary_t(32, 0x62);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    tls_external_psk colliding_external_psk = external_psk;
    colliding_external_psk.identity = ticket.identity;
    colliding_external_psk.psk = binary_t(32, 0x63);
    return_t ret = client.store_external_psk(colliding_external_psk);
    _test_case.test(ret, __FUNCTION__, "provision a client external identity that collides with the cached ticket");
    ret = client.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the external PSK on the client");
    ret = server.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision only the external PSK on the server");

    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(hello);
    versions->add(tls1_3);
    hello->get_extensions().add(versions);
    auto modes = new tls_extension_psk_key_exchange_modes(hello);
    modes->add(0);
    hello->get_extensions().add(modes);
    auto psk = new tls_extension_client_psk(hello);
    hello->get_extensions().add(psk);

    tls_record_handshake client_record(&client);
    client_record << hello;
    binary_t client_hello_wire;
    ret = client_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ticket and external PSK identities with matching binders");
    if (errorcode_t::success != ret) {
        return;
    }

    auto offered_psks = client.get_offered_psks();
    auto offered_external_psks = client.get_offered_external_psks();
    _test_case.assert(1 == offered_external_psks.size() && (external_psk.identity == offered_external_psks[0].identity), __FUNCTION__,
                      "omit an external identity that collides with the emitted ticket identity");
    _test_case.assert(2 == offered_psks.size(), __FUNCTION__, "snapshot both emitted PSKs in the combined wire order");
    if (2 == offered_psks.size()) {
        _test_case.assert((false == offered_psks[0].external) && (ticket.identity == offered_psks[0].ticket.identity), __FUNCTION__,
                          "keep the cached ticket at wire identity zero");
        _test_case.assert(offered_psks[1].external && (external_psk.identity == offered_psks[1].external_psk.identity), __FUNCTION__,
                          "keep the external PSK at wire identity one");
    }

    tls_records server_records;
    ret = server_records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "skip the unknown ticket and verify the external binder at identity one");
    _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "select the external PSK at its combined-list index");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__,
                      "retain external-PSK provenance rather than ticket-resumption provenance");

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_cipher_suite(0x1301);
    auto server_versions = new tls_extension_server_supported_versions(server_hello);
    server_versions->set(tls1_3);
    server_hello->get_extensions().add(server_versions);
    auto selected_identity = new tls_extension_server_psk(server_hello);
    selected_identity->set_selected_identity(1);
    server_hello->get_extensions().add(selected_identity);

    tls_record_handshake server_record(&server);
    server_record << server_hello;
    binary_t server_hello_wire;
    ret = server_record.write(from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ServerHello selecting the external identity from the mixed offer");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records client_records;
    ret = client_records.read(&client, from_server, server_hello_wire);
    _test_case.test(ret, __FUNCTION__, "validate mixed-list selected_identity and restore the external PSK");
    _test_case.assert(1 == client.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "commit selected_identity one after mixed-list validation");
    _test_case.assert(0 == client.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "preserve external PSK provenance on the client");
    _test_case.assert(
        server.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early) == client.get_tls_protection().get_secrets().get(tls_secret_t::resumption_early),
        __FUNCTION__, "derive matching Early Secrets from the selected external PSK");
    _test_case.assert(client.get_offered_psks().empty(), __FUNCTION__, "retire the combined offer snapshot after final ServerHello");
}

void testcase_gpt_psk_external() {
    // Begin with client offer construction, then verify server lookup and binder policy.
    test_tls13_client_constructs_external_psk_offer();
    test_tls13_server_resolves_external_psk();
    // Verify that cipher-suite choice follows the selected PSK hash without reordering peer offers.
    test_tls13_server_prefers_external_psk_hash_compatible_cipher_suite();
    test_tls13_server_prefers_hash_compatible_suite_for_external_psk();
    test_tls13_server_selects_sha256_suite_after_binder_verification();
    test_tls13_server_selects_nonzero_external_psk();
    // Finish with mixed ticket/external identity mapping in the same ClientHello vector.
    test_tls13_client_mixes_ticket_and_external_psk_identities();
}
