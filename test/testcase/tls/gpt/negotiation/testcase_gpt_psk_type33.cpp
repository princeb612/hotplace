/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_type33.cpp
 * @author GPT
 * @desc   RFC 9973 type-33 external-PSK certificate-authentication profile tests.
 */

#include <algorithm>
#include <chrono>
#include <iterator>

#include "testcase_gpt_common.hpp"

static void test_tls13_client_filters_resumption_psks_for_cert_with_extern_psk() {
    // Scenario under test: RFC 9973 type 33 changes the ClientHello PSK list to external identities only.
    // Action: provision both a valid cached ticket and an external PSK, then serialize the PSK extension.
    // Expected: emit the external identity and binder only; retain no resumption-ticket offer snapshot.
    _test_case.begin("TLS 1.3 RFC 9973 ClientHello offers external PSKs only");

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);

    tls13_resumption_ticket ticket;
    ticket.identity = binary_t{0x54, 0x49, 0x43, 0x4b, 0x45, 0x54};
    ticket.psk = binary_t(32, 0x51);
    ticket.cipher_suite = 0x1301;
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.lifetime = 3600;
    ticket.timestamp = now_ms - 100;
    client.store_resumption_ticket(ticket);

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x45, 0x58, 0x54, 0x2d, 0x50, 0x53, 0x4b};
    external_psk.psk = binary_t(32, 0x62);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    return_t ret = client.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the external PSK alongside the cached resumption ticket");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake_client_hello hello(&client);
    hello.add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(&hello);
    versions->add(tls1_3);
    hello.get_extensions().add(versions);
    auto modes = new tls_extension_psk_key_exchange_modes(&hello);
    modes->add(1);  // psk_dhe_ke
    hello.get_extensions().add(modes);

    tls_extension_builder builder;
    tls_extension* profile = builder.set(&hello).set(from_client).set(tls_extension_type_t::cert_with_extern_psk).build();
    _test_case.assert(nullptr != profile, __FUNCTION__, "build the RFC 9973 type-33 offer marker");
    if (nullptr == profile) {
        return;
    }
    hello.get_extensions().add(profile);

    auto psk = new tls_extension_client_psk(&hello);
    hello.get_extensions().add(psk);
    binary_t psk_body;
    ret = psk->write(from_client, psk_body);
    _test_case.test(ret, __FUNCTION__, "serialize the RFC 9973 PSK identities and binders");
    if (errorcode_t::success != ret) {
        return;
    }

    const auto& identities = psk->get_identities();
    const auto offered_psks = client.get_offered_psks();
    const auto offered_tickets = client.get_offered_resumption_tickets();
    const auto offered_external_psks = client.get_offered_external_psks();
    _test_case.assert(1 == identities.size() && (external_psk.identity == identities[0]), __FUNCTION__, "emit only the application-provisioned external identity");
    _test_case.assert(identities.end() == std::find(identities.begin(), identities.end(), ticket.identity), __FUNCTION__,
                      "exclude the cached resumption-ticket identity from the type-33 offer");
    _test_case.assert(1 == offered_psks.size() && offered_psks[0].external && (external_psk.identity == offered_psks[0].external_psk.identity), __FUNCTION__,
                      "snapshot only the emitted external PSK in wire order");
    _test_case.assert(offered_tickets.empty(), __FUNCTION__, "retain no resumption-ticket offer snapshot for type 33");
    _test_case.assert(1 == offered_external_psks.size() && (external_psk.identity == offered_external_psks[0].identity), __FUNCTION__,
                      "retain the external PSK snapshot used for the binder");
    _test_case.assert(1 == psk->get_binder_external_psk_flags().size() && (1 == psk->get_binder_external_psk_flags()[0]), __FUNCTION__,
                      "mark the sole emitted binder as external-PSK-derived");
}

static void test_tls13_cert_with_extern_psk_requires_psk_dhe_ke_before_binder() {
    // Scenario under test: RFC 9973 type 33 requires psk_dhe_ke in the initial ClientHello.
    // Action: serialize a valid profile ClientHello, then change its offered mode to psk_ke before server parsing.
    // Expected: reject with fatal illegal_parameter before attempting PSK binder verification.
    _test_case.begin("TLS 1.3 RFC 9973 requires psk_dhe_ke before PSK binder verification");

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);
    server.get_tls_protection().set_tls_version(tls1_3);
    server.get_tls_protection().set_cipher_suite(0x1301);

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x52, 0x46, 0x43, 0x39, 0x39, 0x37, 0x33};
    external_psk.psk = binary_t(32, 0x73);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    return_t ret = client.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the external PSK on the client");
    ret = server.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the same external PSK on the server");
    if (errorcode_t::success != ret) {
        return;
    }

    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(hello);
    versions->add(tls1_3);
    hello->get_extensions().add(versions);

    auto groups = new tls_extension_supported_groups(hello);
    groups->add(tls_group_t::x25519);
    hello->get_extensions().add(groups);

    auto key_share = new tls_extension_client_key_share(hello);
    ret = key_share->add(tls_group_t::x25519);
    _test_case.test(ret, __FUNCTION__, "construct a valid initial X25519 key share");
    if (errorcode_t::success != ret) {
        return;
    }
    hello->get_extensions().add(key_share);

    auto modes = new tls_extension_psk_key_exchange_modes(hello);
    modes->add(1);  // psk_dhe_ke in the valid source message
    hello->get_extensions().add(modes);

    tls_extension_builder builder;
    tls_extension* profile = builder.set(hello).set(from_client).set(tls_extension_type_t::cert_with_extern_psk).build();
    _test_case.assert(nullptr != profile, __FUNCTION__, "build the RFC 9973 type-33 offer marker");
    if (nullptr == profile) {
        return;
    }
    hello->get_extensions().add(profile);
    hello->get_extensions().add(new tls_extension_client_psk(hello));

    tls_record_handshake record(&client);
    record << hello;
    binary_t wire;
    ret = record.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize a valid type-33 ClientHello with psk_dhe_ke");
    if (errorcode_t::success != ret) {
        return;
    }

    const binary_t psk_dhe_modes_extension = {0x00, 0x2d, 0x00, 0x02, 0x01, 0x01};
    auto mode_position = std::search(wire.begin(), wire.end(), psk_dhe_modes_extension.begin(), psk_dhe_modes_extension.end());
    _test_case.assert(wire.end() != mode_position, __FUNCTION__, "locate the serialized psk_key_exchange_modes extension");
    if (wire.end() == mode_position) {
        return;
    }
    const size_t mode_offset = static_cast<size_t>(std::distance(wire.begin(), mode_position)) + 5;
    binary_stream mutated_wire;
    mutated_wire.append(wire.data(), mode_offset).append(static_cast<byte_t>(0)).append(wire.data() + mode_offset + 1, wire.size() - mode_offset - 1);
    wire.swap(mutated_wire.get());  // replace psk_dhe_ke with psk_ke while keeping the wire edit in a fluent stream chain

    tls_records records;
    ret = records.read(&server, from_client, wire);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject type 33 when the peer offers only psk_ke");
    size_t illegal_parameter_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report exactly one fatal illegal_parameter for the missing psk_dhe_ke mode");
    size_t decrypt_error_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::decrypt_error);
    _test_case.assert(0 == decrypt_error_count, __FUNCTION__, "reject the profile mode before attempting binder verification");
}

static void test_tls13_cert_with_extern_psk_offer_marker_survives_hrr() {
    // Scenario under test: RFC 9973 ClientHello2 must preserve the exact type-33 offer state from ClientHello1.
    // Action: construct ClientHello1 and ClientHello2 with matching, omitted, or newly added type-33 markers.
    // Expected: accept an unchanged marker and reject either direction of marker change with fatal illegal_parameter.
    _test_case.begin("TLS 1.3 RFC 9973 type-33 offer marker continuity across HRR");

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x48, 0x52, 0x52, 0x2d, 0x50, 0x53, 0x4b};
    external_psk.psk = binary_t(32, 0x6d);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;

    auto write_client_hello = [](tls_session& client, bool include_profile, binary_t& wire) -> return_t {
        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(0x1301);

        auto versions = new tls_extension_client_supported_versions(hello);
        versions->add(tls1_3);
        hello->get_extensions().add(versions);

        auto groups = new tls_extension_supported_groups(hello);
        groups->add(tls_group_t::x25519);
        hello->get_extensions().add(groups);

        auto key_share = new tls_extension_client_key_share(hello);
        return_t ret = key_share->add(tls_group_t::x25519);
        if (errorcode_t::success != ret) {
            key_share->release();
            hello->release();
            return ret;
        }
        hello->get_extensions().add(key_share);

        auto modes = new tls_extension_psk_key_exchange_modes(hello);
        modes->add(1);  // psk_dhe_ke
        hello->get_extensions().add(modes);

        if (include_profile) {
            tls_extension_builder builder;
            tls_extension* profile = builder.set(hello).set(from_client).set(tls_extension_type_t::cert_with_extern_psk).build();
            if (nullptr == profile) {
                hello->release();
                return errorcode_t::invalid_parameter;
            }
            hello->get_extensions().add(profile);
        }
        hello->get_extensions().add(new tls_extension_client_psk(hello));

        tls_record_handshake record(&client);
        record << hello;
        ret = record.write(from_client, wire);
        return ret;
    };

    auto run_case = [&](bool initial_profile, bool retry_profile, bool expect_success, const char* description) {
        tls_session initial_client;
        initial_client.set_type(session_type_t::tls);
        initial_client.get_tls_protection().set_tls_version(tls1_3);
        initial_client.get_tls_protection().set_cipher_suite(0x1301);
        return_t ret = initial_client.store_external_psk(external_psk);
        _test_case.test(ret, __FUNCTION__, "provision the external PSK for ClientHello1");
        if (errorcode_t::success != ret) {
            return;
        }

        binary_t client_hello1_wire;
        ret = write_client_hello(initial_client, initial_profile, client_hello1_wire);
        _test_case.test(ret, __FUNCTION__, "serialize ClientHello1 with the selected type-33 offer state");
        if (errorcode_t::success != ret) {
            return;
        }
        const uint64 initial_offer_state = initial_client.get_keyvalue().get(session_client_cert_with_extern_psk_offered);
        _test_case.assert((initial_profile ? 1u : 0u) == initial_offer_state, __FUNCTION__, "record the actual type-33 presence from ClientHello1");

        tls_session retry_client;
        retry_client.set_type(session_type_t::tls);
        auto& retry_protection = retry_client.get_tls_protection();
        retry_protection.set_tls_version(tls1_3);
        retry_protection.set_cipher_suite(0x1301);
        retry_protection.set_flow(tls_flow_t::hello_retry_request);
        ret = retry_client.store_external_psk(external_psk);
        _test_case.test(ret, __FUNCTION__, "provision the external PSK for ClientHello2");
        if (errorcode_t::success != ret) {
            return;
        }

        retry_client.set_offered_psks(initial_client.get_offered_psks());
        retry_client.set_offered_external_psks(initial_client.get_offered_external_psks());
        retry_client.get_keyvalue().set(session_client_cert_with_extern_psk_offered, initial_offer_state);
        retry_client.get_keyvalue().set(session_tls_version, tls1_3);
        retry_client.get_keyvalue().set(session_handshake_finished, 1);
        retry_client.update_session_status(session_status_server_finished);
        retry_client.update_session_status(session_status_client_finished);
        retry_client.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
        retry_client.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
        retry_client.get_session_info(from_server)
            .get_keyvalue()
            .set(session_key_share_group, static_cast<unsigned long long>(tls_advisor::get_instance()->valueof_group("x25519")));

        auto& initial_secrets = initial_client.get_tls_protection().get_secrets();
        auto& retry_secrets = retry_protection.get_secrets();
        retry_secrets.assign(tls_secret_t::client_hello_psk_identities, initial_secrets.get(tls_secret_t::client_hello_psk_identities));
        retry_secrets.assign(tls_secret_t::client_hello_psk_modes, initial_secrets.get(tls_secret_t::client_hello_psk_modes));

        binary_stream transcript_prefix_stream;
        binary_t message_hash(32, 0x31);
        const binary_t hello_retry_request = {0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0xaa, 0xbb};
        transcript_prefix_stream.append(static_cast<uint8>(tls_handshake_type_t::message_hash))
            .append24(static_cast<uint32>(message_hash.size()))
            .append(message_hash)
            .append(hello_retry_request);
        binary_t transcript_prefix = transcript_prefix_stream.get();
        retry_secrets.assign(tls_secret_t::hello_retry_request_transcript_prefix, transcript_prefix);
        ret = retry_protection.reset_transcript_hash(&retry_client);
        _test_case.test(ret, __FUNCTION__, "reset the ClientHello2 transcript hash");
        ret = retry_protection.update_transcript_hash(&retry_client, transcript_prefix.data(), transcript_prefix.size());
        _test_case.test(ret, __FUNCTION__, "seed the ClientHello2 transcript with message_hash and HelloRetryRequest");
        if (errorcode_t::success != ret) {
            return;
        }

        binary_t client_hello2_wire;
        ret = write_client_hello(retry_client, retry_profile, client_hello2_wire);
        if (expect_success) {
            _test_case.test(ret, __FUNCTION__, description);
            _test_case.assert(1 == retry_client.get_keyvalue().get(session_client_cert_with_extern_psk_offered), __FUNCTION__,
                              "retain the type-33 offer marker after a matching ClientHello2");
        } else {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, description);
            size_t illegal_parameter_count = test_count_fatal_alert(retry_client, from_client, tls_alertdesc_t::illegal_parameter);
            _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "abort a changed type-33 offer with fatal illegal_parameter");
        }
    };

    run_case(true, true, true, "accept ClientHello2 when the type-33 offer is unchanged");
    run_case(true, false, false, "reject ClientHello2 when it omits the ClientHello1 type-33 offer");
    run_case(false, true, false, "reject ClientHello2 when it adds a type-33 offer absent from ClientHello1");
}

static void test_tls13_cert_with_extern_psk_server_hello_acknowledgement() {
    // Scenario under test: RFC 9973 negotiation requires an explicit final ServerHello acknowledgement.
    // Action: complete external-PSK ClientHello/ServerHello processing with and without type 33, then forge an unoffered acknowledgement.
    // Expected: negotiate only after a valid type-33 offer, external PSK selection, and DHE key_share; reject invalid acknowledgements.
    _test_case.begin("TLS 1.3 RFC 9973 ServerHello acknowledgement and negotiated state");

    auto run_case = [&](bool client_offers_profile, bool server_forces_offer, bool server_marks_resumption, bool include_acknowledgement, bool expect_server_write,
                        bool expect_client_read, const char* description) {
        tls_session client;
        tls_session server;
        client.set_type(session_type_t::tls);
        server.set_type(session_type_t::tls);
        client.get_tls_protection().set_tls_version(tls1_3);
        client.get_tls_protection().set_cipher_suite(0x1301);
        server.get_tls_protection().set_tls_version(tls1_3);

        tls_external_psk external_psk;
        external_psk.identity = binary_t{0x43, 0x45, 0x50, 0x53, 0x4b};
        external_psk.psk = binary_t(32, 0x71);
        external_psk.hash = crypto::hash_algorithm_t::sha2_256;
        return_t ret = client.store_external_psk(external_psk);
        _test_case.test(ret, __FUNCTION__, "provision the client external PSK");
        ret = server.store_external_psk(external_psk);
        _test_case.test(ret, __FUNCTION__, "provision the matching server external PSK");

        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(0x1301);
        auto versions = new tls_extension_client_supported_versions(hello);
        versions->add(tls1_3);
        hello->get_extensions().add(versions);

        auto groups = new tls_extension_supported_groups(hello);
        groups->add(tls_group_t::x25519);
        hello->get_extensions().add(groups);

        auto client_key_share = new tls_extension_client_key_share(hello);
        ret = client_key_share->add(tls_group_t::x25519);
        _test_case.test(ret, __FUNCTION__, "prepare the client X25519 key share");
        if (errorcode_t::success != ret) {
            client_key_share->release();
            hello->release();
            return;
        }
        hello->get_extensions().add(client_key_share);

        auto modes = new tls_extension_psk_key_exchange_modes(hello);
        modes->add(1);  // psk_dhe_ke
        hello->get_extensions().add(modes);

        if (client_offers_profile) {
            tls_extension_builder builder;
            tls_extension* profile = builder.set(hello).set(from_client).set(tls_extension_type_t::cert_with_extern_psk).build();
            _test_case.assert(nullptr != profile, __FUNCTION__, "build the ClientHello type-33 offer");
            if (nullptr == profile) {
                hello->release();
                return;
            }
            hello->get_extensions().add(profile);
        }
        hello->get_extensions().add(new tls_extension_client_psk(hello));

        tls_record_handshake client_record(&client);
        client_record << hello;
        binary_t client_hello_wire;
        ret = client_record.write(from_client, client_hello_wire);
        _test_case.test(ret, __FUNCTION__, "serialize the external-PSK ClientHello");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_records server_records;
        ret = server_records.read(&server, from_client, client_hello_wire);
        _test_case.test(ret, __FUNCTION__, "parse and verify the external-PSK ClientHello binder");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "select the offered external PSK");
        _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "retain external-PSK provenance");

        if (server_forces_offer) {
            // Deliberately corrupt only the server's remembered ClientHello offer
            // state so the client-side independent check sees an unoffered ack.
            server.get_keyvalue().set(session_client_cert_with_extern_psk_offered, 1);
        }
        if (server_marks_resumption) {
            // Exercise the writer's provenance guard independently of the
            // external-only ClientHello parser's earlier ticket-identity guard.
            server.get_keyvalue().set(session_server_psk_is_resumption, 1);
        }

        auto server_hello = new tls_handshake_server_hello(&server);
        ret = server_hello->set_cipher_suite(0x1301);
        _test_case.test(ret, __FUNCTION__, "select the offered TLS 1.3 cipher suite");
        auto server_versions = new tls_extension_server_supported_versions(server_hello);
        server_versions->set(tls1_3);
        server_hello->get_extensions().add(server_versions);

        auto server_key_share = new tls_extension_server_key_share(server_hello);
        ret = server_key_share->add_keyshare();
        _test_case.test(ret, __FUNCTION__, "prepare the matching server X25519 key share");
        if (errorcode_t::success != ret) {
            server_key_share->release();
            server_hello->release();
            return;
        }
        server_hello->get_extensions().add(server_key_share);

        auto selected_psk = new tls_extension_server_psk(server_hello);
        selected_psk->set_selected_identity(0);
        server_hello->get_extensions().add(selected_psk);

        if (include_acknowledgement) {
            tls_extension_builder builder;
            tls_extension* profile = builder.set(server_hello).set(from_server).set(tls_extension_type_t::cert_with_extern_psk).build();
            _test_case.assert(nullptr != profile, __FUNCTION__, "build the ServerHello type-33 acknowledgement");
            if (nullptr == profile) {
                server_hello->release();
                return;
            }
            server_hello->get_extensions().add(profile);
        }

        tls_record_handshake server_record(&server);
        server_record << server_hello;
        binary_t server_hello_wire;
        ret = server_record.write(from_server, server_hello_wire);
        if (false == expect_server_write) {
            _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, description);
            _test_case.assert(server_hello_wire.empty(), __FUNCTION__, "do not emit an invalid type-33 ServerHello acknowledgement");
            return;
        }
        _test_case.test(ret, __FUNCTION__, description);
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert((include_acknowledgement ? 1u : 0u) == server.get_keyvalue().get(session_client_cert_with_extern_psk_negotiated), __FUNCTION__,
                          "commit negotiated state on the server after successful ServerHello serialization");

        tls_records client_records;
        ret = client_records.read(&client, from_server, server_hello_wire);
        if (expect_client_read) {
            _test_case.test(ret, __FUNCTION__, "accept the ServerHello after independently validating its type-33 acknowledgement");
            _test_case.assert((include_acknowledgement ? 1u : 0u) == client.get_keyvalue().get(session_client_cert_with_extern_psk_negotiated), __FUNCTION__,
                              "commit only the negotiated state, not the mere offer state");
        } else {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ServerHello acknowledgement that the client did not offer");
            _test_case.assert(1 == test_count_fatal_alert(client, from_server, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                              "report fatal illegal_parameter for an unoffered ServerHello acknowledgement");
            _test_case.assert(0 == client.get_keyvalue().get(session_client_cert_with_extern_psk_negotiated), __FUNCTION__,
                              "do not commit negotiated state after an invalid acknowledgement");
        }
    };

    run_case(true, false, false, true, true, true, "serialize a valid type-33 acknowledgement for an offered external PSK");
    run_case(true, false, false, false, true, true, "accept external-PSK DHE without type 33 as an ordinary PSK-only handshake");
    run_case(false, false, false, true, false, false, "reject a ServerHello acknowledgement when the ClientHello omitted type 33");
    run_case(false, true, false, true, true, false, "client rejects a peer's type-33 acknowledgement without a prior offer");
    run_case(true, false, true, true, false, false, "reject a type-33 acknowledgement when the selected PSK is marked as resumption");
}

void testcase_gpt_psk_type33() {
    // Filter ticket identities before applying the type-33 profile's DHE-only requirement.
    test_tls13_client_filters_resumption_psks_for_cert_with_extern_psk();
    test_tls13_cert_with_extern_psk_requires_psk_dhe_ke_before_binder();
    // Verify ClientHello2 continuity and the final ServerHello acknowledgement.
    test_tls13_cert_with_extern_psk_offer_marker_survives_hrr();
    test_tls13_cert_with_extern_psk_server_hello_acknowledgement();
}
