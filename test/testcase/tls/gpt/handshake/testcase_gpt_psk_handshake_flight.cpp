/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_handshake_flight.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK and RFC 9973 handshake-flight composition, including certificate-authenticated external-PSK paths.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"

class testable_tls13_client_handshake_composer : public tls_composer {
   public:
    explicit testable_tls13_client_handshake_composer(tls_session* session) : tls_composer(session) {}

    return_t compose_client_handshake_flight(unsigned wto, std::function<return_t(tls_session*, binary_t&)> send) {
        return do_tls_client_handshake_flight(wto, false, std::move(send));
    }
};

static void test_tls13_composer_type33_clienthello_opt_in() {
    // Scenario under test: an application explicitly opts a TLS 1.3 client into RFC 9973.
    // Action: construct a ClientHello with both cached ticket and external PSK credentials.
    // Expected: type 33 is emitted, the PSK extension remains last, and only external identities are offered.
    _test_case.begin("TLS 1.3 composer emits RFC 9973 type 33 only for an explicit external-PSK opt-in");

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);
    client.get_keyvalue().set(session_conf_enable_cert_with_extern_psk, 1);

    tls13_resumption_ticket ticket;
    ticket.identity = binary_t{0x74, 0x69, 0x63, 0x6b, 0x65, 0x74};
    ticket.psk = binary_t(32, 0x31);
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.cipher_suite = 0x1301;
    ticket.lifetime = 3600;
    ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count()) - 10;
    client.store_resumption_ticket(ticket);

    return_t ret = errorcode_t::success;
    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x65, 0x78, 0x74, 0x00, 0x50, 0x53, 0x4b};
    external_psk.psk = binary_t(32, 0x72);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    ret = client.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the external PSK required by the opt-in profile");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake* handshake = nullptr;
    ret = tls_composer::construct_client_hello(&handshake, &client, nullptr, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "construct a TLS 1.3 ClientHello with the RFC 9973 profile opt-in");
    if (errorcode_t::success != ret || nullptr == handshake) {
        if (handshake) {
            handshake->release();
        }
        return;
    }

    auto hello = dynamic_cast<tls_handshake_client_hello*>(handshake);
    _test_case.assert(nullptr != hello, __FUNCTION__, "construct the expected ClientHello message");
    if (nullptr == hello) {
        handshake->release();
        return;
    }
    auto profile = hello->get_extensions().get(tls_extension_type_t::cert_with_extern_psk);
    auto psk = dynamic_cast<tls_extension_client_psk*>(hello->get_extensions().get(tls_extension_type_t::pre_shared_key));
    _test_case.assert(nullptr != profile, __FUNCTION__, "emit the empty type-33 extension on explicit opt-in");
    _test_case.assert(nullptr != psk, __FUNCTION__, "retain the PSK offer alongside type 33");
    tls_extension* last_extension = hello->get_extensions().empty() ? nullptr : hello->get_extensions().getat(hello->get_extensions().size() - 1);
    _test_case.assert(nullptr != last_extension && (tls_extension_type_t::pre_shared_key == last_extension->get_type()), __FUNCTION__,
                      "keep pre_shared_key as the final ClientHello extension");
    tls_record_handshake record(&client);
    record << handshake;
    binary_t wire;
    ret = record.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize the opt-in ClientHello and calculate its external PSK binder");
    if (errorcode_t::success == ret) {
        if (psk) {
            const auto& identities = psk->get_identities();
            _test_case.assert(1 == identities.size(), __FUNCTION__, "offer exactly one identity under the type-33 external-only profile");
            if (1 == identities.size()) {
                _test_case.assert(external_psk.identity == identities[0], __FUNCTION__, "exclude the cached resumption-ticket identity from the type-33 PSK list");
            }
        }
        _test_case.assert(0 == client.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "do not confuse a local profile offer with a received main-handshake CertificateRequest");
        _test_case.assert(1 == client.get_keyvalue().get(session_client_cert_with_extern_psk_offered), __FUNCTION__, "record the serialized type-33 offer state");
    }
}

static void test_tls13_composer_type33_clienthello2_uses_original_psk_snapshot() {
    // Scenario under test: RFC 9973 ClientHello2 is rebuilt after the mutable external-PSK store changes.
    // Action: complete ClientHello1 and HRR processing, remove the external PSK from the client store,
    //         then construct ClientHello2 through the production composer.
    // Expected: the composer still emits type 33 and pre_shared_key from the original PSK snapshot,
    //           and the server validates the ClientHello2 binder.
    _test_case.begin("TLS 1.3 RFC 9973 ClientHello2 composer retains the original PSK snapshot after store removal");

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);
    server.get_tls_protection().set_tls_version(tls1_3);
    server.get_tls_protection().set_cipher_suite(0x1301);
    client.get_keyvalue().set(session_conf_enable_cert_with_extern_psk, 1);

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x68, 0x72, 0x72, 0x2d, 0x70, 0x73, 0x6b};
    external_psk.psk = binary_t(32, 0x6d);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    return_t ret = client.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the client external PSK");
    ret = server.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the matching server external PSK");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake* client_hello1 = nullptr;
    ret = tls_composer::construct_client_hello(&client_hello1, &client, nullptr, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello1 through the production composer");
    if ((errorcode_t::success != ret) || (nullptr == client_hello1)) {
        if (client_hello1) {
            client_hello1->release();
        }
        return;
    }

    tls_record_handshake client_hello1_record(&client);
    client_hello1_record << client_hello1;
    binary_t client_hello1_wire;
    ret = client_hello1_record.write(from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello1 and snapshot the emitted external PSK");
    if (errorcode_t::success != ret) {
        return;
    }
    const auto client_hello1_snapshot = client.get_offered_psks();
    _test_case.assert(
        1 == client_hello1_snapshot.size() && client_hello1_snapshot[0].external && (external_psk.identity == client_hello1_snapshot[0].external_psk.identity),
        __FUNCTION__, "retain the exact external PSK emitted in ClientHello1");

    tls_records server_clienthello1_records;
    ret = server_clienthello1_records.read(&server, from_client, client_hello1_wire);
    _test_case.test(ret, __FUNCTION__, "server parses ClientHello1 and validates its external PSK binder");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                      "select the external PSK offered at ClientHello1 identity zero");

    // RFC 8446 §4.2.8: HRR must request a group that was supported but not
    // already present in ClientHello1's key_share vector.
    tls_group_t retry_group = tls_group_t::unknown;
    auto& server_context = server.get_tls_protection().get_protection_context();
    server_context.for_each_supported_groups([&](tls_group_t candidate, bool*) -> void {
        if (tls_group_t::unknown != retry_group) {
            return;
        }
        bool already_shared = false;
        server_context.for_each_keyshare_groups([&](tls_group_t offered, bool*) -> void {
            if (candidate == offered) {
                already_shared = true;
            }
        });
        if (false == already_shared) {
            auto advisor = crypto_advisor::get_instance();
            if (nullptr != advisor->hintof_tls_group(candidate)) {
                retry_group = candidate;
            }
        }
    });
    _test_case.assert(tls_group_t::unknown != retry_group, __FUNCTION__, "choose an HRR group supported by ClientHello1 but absent from its key_share vector");
    if (tls_group_t::unknown == retry_group) {
        return;
    }
    server.get_keyvalue().set(session_conf_enforce_key_share_group, static_cast<uint16>(retry_group));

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
    _test_case.test(ret, __FUNCTION__, "request the supported group omitted from ClientHello1 key_share in HRR");
    if (errorcode_t::success != ret) {
        hrr_key_share->release();
        hrr->release();
        return;
    }
    hrr->get_extensions().add(hrr_key_share);

    tls_record_handshake hrr_record(&server);
    hrr_record << hrr;
    binary_t hrr_wire;
    ret = hrr_record.write(from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the HelloRetryRequest");
    if (errorcode_t::success != ret) {
        return;
    }
    tls_records client_hrr_records;
    ret = client_hrr_records.read(&client, from_server, hrr_wire);
    _test_case.test(ret, __FUNCTION__, "client processes HRR and retains its original PSK snapshot");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::hello_retry_request == client.get_tls_protection().get_flow(), __FUNCTION__, "enter HRR flow before constructing ClientHello2");
    _test_case.assert(1 == client.get_session_info(from_server).get_keyvalue().get(session_hrr_key_share_group_only), __FUNCTION__,
                      "parse the HRR key_share extension as selected_group only");

    client.remove_external_psk(external_psk.identity);
    _test_case.assert(client.get_external_psks().empty(), __FUNCTION__, "remove the mutable external-PSK store entry while HRR is pending");
    _test_case.assert(1 == client.get_offered_psks().size(), __FUNCTION__, "retain the independent ClientHello1 PSK snapshot");

    tls_handshake* client_hello2 = nullptr;
    ret = tls_composer::construct_client_hello(&client_hello2, &client, nullptr, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello2 from the retained PSK snapshot");
    if ((errorcode_t::success != ret) || (nullptr == client_hello2)) {
        if (client_hello2) {
            client_hello2->release();
        }
        return;
    }

    auto hello2 = dynamic_cast<tls_handshake_client_hello*>(client_hello2);
    _test_case.assert(nullptr != hello2, __FUNCTION__, "construct the expected ClientHello2 message");
    if (nullptr == hello2) {
        client_hello2->release();
        return;
    }
    auto profile2 = hello2->get_extensions().get(tls_extension_type_t::cert_with_extern_psk);
    auto psk2 = dynamic_cast<tls_extension_client_psk*>(hello2->get_extensions().get(tls_extension_type_t::pre_shared_key));
    _test_case.assert(nullptr != profile2, __FUNCTION__, "retain the RFC 9973 type-33 offer in ClientHello2");
    _test_case.assert(nullptr != psk2, __FUNCTION__, "emit pre_shared_key from the original HRR snapshot");
    tls_extension* last_extension = hello2->get_extensions().empty() ? nullptr : hello2->get_extensions().getat(hello2->get_extensions().size() - 1);
    _test_case.assert(nullptr != last_extension && (tls_extension_type_t::pre_shared_key == last_extension->get_type()), __FUNCTION__,
                      "keep pre_shared_key as the final ClientHello2 extension");

    tls_record_handshake client_hello2_record(&client);
    client_hello2_record << client_hello2;
    binary_t client_hello2_wire;
    ret = client_hello2_record.write(from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 and recompute the original external PSK binder");
    if (errorcode_t::success != ret) {
        return;
    }
    if (psk2) {
        const auto& identities = psk2->get_identities();
        _test_case.assert(1 == identities.size() && (external_psk.identity == identities[0]), __FUNCTION__,
                          "offer the original external identity and no newly provisioned identity");
    }

    tls_records server_clienthello2_records;
    ret = server_clienthello2_records.read(&server, from_client, client_hello2_wire);
    _test_case.test(ret, __FUNCTION__, "server accepts ClientHello2 and verifies the binder from the original snapshot");
    if (errorcode_t::success == ret) {
        _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                          "retain selected_identity zero in the filtered ClientHello2 vector");
        _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "preserve external-PSK provenance after HRR");
    }
}

static void test_tls13_composer_rejects_half_client_identity_before_flight() {
    // Scenario: a type-33 client has a certificate but its private key is missing when the response flight is due.
    // Action: complete the simulated server flight and invoke the production client handshake composer.
    // Expected: fail preflight with bad_request before emitting a client Certificate or Finished.
    _test_case.begin("TLS 1.3 type-33 composer rejects a half-configured client identity before the response flight");

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_keyvalue().set(session_conf_enable_cert_with_extern_psk, 1);

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x2d, 0x61, 0x75, 0x74, 0x68};
    external_psk.psk = binary_t(32, 0x41);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    return_t ret = client.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the external PSK required by the type-33 ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    const bool identity_ready = test_install_tls13_client_identity(client);
    _test_case.assert(identity_ready, __FUNCTION__, "install a complete client certificate identity");
    if (false == identity_ready) {
        return;
    }
    client.get_tls_protection().get_key().erase(KID_TLS_CLIENT_CERTIFICATE_PRIVATE);

    auto tlsadvisor = tls_advisor::get_instance();
    _test_case.assert(nullptr != tlsadvisor->get_cert(&client, KID_TLS_CLIENT_CERTIFICATE_PUBLIC), __FUNCTION__,
                      "retain the client certificate while removing its private key");
    _test_case.assert(nullptr == tlsadvisor->get_key(&client, KID_TLS_CLIENT_CERTIFICATE_PRIVATE), __FUNCTION__, "leave the client identity half-configured");

    // Configure the negotiated TLS 1.3 state, then publish the peer flight
    // only after ClientHello has been serialized by handshake().
    auto& protection = client.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::one_rtt);
    size_t send_count = 0;
    binary_t client_hello_wire;
    ret = client.get_tls_composer()->handshake(from_client, 100, [&](tls_session*, binary_t& output) -> return_t {
        ++send_count;
        client_hello_wire = output;
        // ClientHello preprocessing clears the prior handshake's request state.
        // Publish the simulated peer CertificateRequest only after ClientHello is sent.
        client.get_keyvalue().set(session_tls13_main_handshake_certificate_request, 1);
        client.get_keyvalue().set(session_server_psk_selected_identity, 0);
        client.get_keyvalue().set(session_server_psk_is_resumption, 0);
        client.get_keyvalue().set(session_client_cert_with_extern_psk_negotiated, 1);
        client.update_session_statuses(session_status_server_hello | session_status_encrypted_extensions | session_status_server_finished | session_status_server_cert |
                                       session_status_server_cert_verified);
        return errorcode_t::success;
    });

    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject the half-configured client identity before constructing the TLS 1.3 client response flight");
    _test_case.assert(1 == send_count, __FUNCTION__, "send only ClientHello and no client Certificate/Finished flight");
    _test_case.assert(false == client_hello_wire.empty(), __FUNCTION__, "serialize the type-33 ClientHello before response preflight");
    _test_case.assert(0 == (client.get_session_status() & session_status_client_finished), __FUNCTION__,
                      "do not mark client Finished when identity preflight rejects the response");
}

static void test_tls13_composer_type33_opt_in_requires_external_psk() {
    // Scenario: an application opts into RFC 9973 type 33 but has only a ticket PSK or no original PSK snapshot.
    // Action: construct initial, HRR-retry, and TLS 1.2 ClientHello messages under the opt-in setting.
    // Expected: reject missing external-PSK credentials with bad_request and reject the TLS 1.2 profile as unsupported.
    _test_case.begin("TLS 1.3 composer rejects RFC 9973 opt-in without an external PSK");

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);
    client.get_keyvalue().set(session_conf_enable_cert_with_extern_psk, 1);
    tls13_resumption_ticket ticket;
    ticket.identity = binary_t{0x74, 0x69, 0x63, 0x6b, 0x65, 0x74};
    ticket.psk = binary_t(32, 0x31);
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.cipher_suite = 0x1301;
    ticket.lifetime = 3600;
    ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count()) - 10;
    client.store_resumption_ticket(ticket);

    tls_handshake* handshake = nullptr;
    return_t ret = tls_composer::construct_client_hello(&handshake, &client, nullptr, tls1_3, tls1_3);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject type-33 opt-in when no external PSK is provisioned");
    _test_case.assert(nullptr == handshake, __FUNCTION__, "do not return a partially constructed ClientHello");
    if (handshake) {
        handshake->release();
    }

    tls_session retry_client;
    retry_client.set_type(session_type_t::tls);
    retry_client.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
    retry_client.get_keyvalue().set(session_conf_enable_cert_with_extern_psk, 1);
    tls_handshake* retry_handshake = nullptr;
    ret = tls_composer::construct_client_hello(&retry_handshake, &retry_client, nullptr, tls1_3, tls1_3);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject a type-33 ClientHello2 when no original PSK snapshot exists");
    _test_case.assert(nullptr == retry_handshake, __FUNCTION__, "do not return a marker-only ClientHello2 without its original PSK offer");
    if (retry_handshake) {
        retry_handshake->release();
    }

    tls_session tls12_client;
    tls12_client.set_type(session_type_t::tls);
    tls12_client.get_tls_protection().set_tls_version(tls1_2);
    tls12_client.get_keyvalue().set(session_conf_enable_cert_with_extern_psk, 1);
    tls_handshake* tls12_handshake = nullptr;
    ret = tls_composer::construct_client_hello(&tls12_handshake, &tls12_client, nullptr, tls1_2, tls1_2);
    _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "reject the TLS 1.3-only profile opt-in for TLS 1.2");
    _test_case.assert(nullptr == tls12_handshake, __FUNCTION__, "do not construct a TLS 1.2 ClientHello for the type-33 profile");
    if (tls12_handshake) {
        tls12_handshake->release();
    }

    tls_session dtls_client;
    dtls_client.set_type(session_type_t::dtls);
    dtls_client.get_tls_protection().set_tls_version(dtls1_3);
    dtls_client.get_keyvalue().set(session_conf_enable_cert_with_extern_psk, 1);
    tls_handshake* dtls_handshake = nullptr;
    ret = tls_composer::construct_client_hello(&dtls_handshake, &dtls_client, nullptr, dtls1_3, dtls1_3);
    _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "reject the TLS-only type-33 profile for DTLS 1.3");
    _test_case.assert(nullptr == dtls_handshake, __FUNCTION__, "do not construct a DTLS ClientHello for the type-33 profile");
    if (dtls_handshake) {
        dtls_handshake->release();
    }
}

static void test_tls13_psk_server_flight_omits_certificate_authentication() {
    // Scenario under test: the server selects a ticket-backed TLS 1.3 PSK.
    // Action: compose the complete server handshake flight and parse it on the client.
    // Expected: EncryptedExtensions is followed directly by Finished, without Certificate or CertificateVerify.
    _test_case.begin("TLS 1.3 PSK server flight omits Certificate and CertificateVerify");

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
    _test_case.test(ret, __FUNCTION__, "prepare the empty transcript hash for a fresh PSK handshake");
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

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(client_hello);
    versions->add(tls1_3);
    client_hello->get_extensions().add(versions);
    auto modes = new tls_extension_psk_key_exchange_modes(client_hello);
    modes->add(0);  // psk_ke: no key_share is required.
    client_hello->get_extensions().add(modes);
    client_hello->get_extensions().add(new tls_extension_client_psk(client_hello));

    tls_record_handshake client_hello_record(&client);
    client_hello_record << client_hello;
    binary_t client_hello_wire;
    ret = client_hello_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the ticket-backed PSK ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records server_client_hello_records;
    ret = server_client_hello_records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "validate the ClientHello binder against the server ticket");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "select the offered ticket identity");
    _test_case.assert(1 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "record verified ticket-resumption provenance");

    binary_stream server_flight_builder;
    size_t send_count = 0;
    ret = server.get_tls_composer()->session_status_changed(session_status_client_hello, from_server, 3000, [&](tls_session*, binary_t& output) -> return_t {
        server_flight_builder.append(output);
        ++send_count;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "compose the ServerHello and complete PSK-authenticated server flight");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(2 == send_count, __FUNCTION__, "send ServerHello and the protected server flight as separate composer batches");
    _test_case.assert(false == server_flight_builder.get().empty(), __FUNCTION__, "produce the complete server handshake flight");

    const uint32 server_status = server.get_session_status();
    _test_case.assert(0 != (server_status & session_status_server_finished), __FUNCTION__, "complete the server Finished after composing the PSK flight");
    _test_case.assert(0 == (server_status & session_status_server_cert), __FUNCTION__, "do not mark a server Certificate as sent for PSK authentication");
    _test_case.assert(0 == (server_status & session_status_server_cert_verified), __FUNCTION__, "do not mark server certificate verification for PSK authentication");

    tls_records client_server_flight_records;
    ret = client_server_flight_records.read(&client, from_server, server_flight_builder.get());
    _test_case.test(ret, __FUNCTION__, "parse and authenticate the complete PSK server flight on the client");
    if (errorcode_t::success != ret) {
        return;
    }

    const uint32 client_status = client.get_session_status();
    _test_case.assert(0 != (client_status & session_status_server_finished), __FUNCTION__, "accept the server Finished immediately after EncryptedExtensions");
    _test_case.assert(0 == (client_status & session_status_server_cert), __FUNCTION__, "parse no server Certificate in the PSK flight");
    _test_case.assert(0 == (client_status & session_status_server_cert_verified), __FUNCTION__, "do not require server certificate verification for the selected PSK");
    _test_case.assert(tls_flow_t::one_rtt == server.get_tls_protection().get_flow(), __FUNCTION__, "finish the server PSK flight in one-RTT");
    _test_case.assert(tls_flow_t::one_rtt == client.get_tls_protection().get_flow(), __FUNCTION__, "finish client parsing in one-RTT");
    _test_case.assert(1 == client.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__,
                      "retain ticket provenance after the client accepts the PSK ServerHello");
}

static void test_tls13_external_psk_certificate_flight(bool cert_with_extern_psk, bool request_client_auth = false, bool client_identity = false) {
    // Scenario: TLS 1.3 external-PSK authentication is negotiated with or without the RFC 9973 certificate profile.
    // Action: compose and parse the complete server/client flight, optionally requesting client authentication.
    // Expected: ordinary external PSK remains PSK-only; type 33 adds server Certificate/CertificateVerify and optional client response.
    _test_case.begin(request_client_auth ? (cert_with_extern_psk ? "TLS 1.3 type-33 server flight emits main-handshake CertificateRequest"
                                                                 : "TLS 1.3 ordinary external PSK refuses main-handshake CertificateRequest")
                                         : (cert_with_extern_psk ? "TLS 1.3 RFC 9973 external PSK server flight includes Certificate and CertificateVerify"
                                                                 : "TLS 1.3 ordinary external PSK server flight remains PSK-only"));

    tls_session client;
    tls_session server;
    client.set_type(session_type_t::tls);
    server.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_tls_protection().set_cipher_suite(0x1301);
    server.get_tls_protection().set_tls_version(tls1_3);
    server.get_tls_protection().set_cipher_suite(0x1301);

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x72, 0x66, 0x63, 0x39, 0x39, 0x37, 0x33};
    external_psk.psk = binary_t(32, 0x73);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    return_t ret = client.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the client external PSK");
    ret = server.store_external_psk(external_psk);
    _test_case.test(ret, __FUNCTION__, "provision the matching server external PSK");
    if (errorcode_t::success != ret) {
        return;
    }

    if (cert_with_extern_psk) {
        const bool identity_ready = test_install_tls13_server_identity(server);
        _test_case.assert(identity_ready, __FUNCTION__, "install the server certificate and private key for the negotiated profile");
        if (false == identity_ready) {
            return;
        }
    }
    if (request_client_auth && client_identity) {
        const bool identity_ready = test_install_tls13_client_identity(client);
        _test_case.assert(identity_ready, __FUNCTION__, "install the client certificate and private key for CertificateVerify");
        if (false == identity_ready) {
            return;
        }
    }
    if (request_client_auth) {
        ret = server.get_tls_composer()->set_main_handshake_certificate_request([](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);

            auto certificate_algorithms = new tls_extension_signature_algorithms_cert(request);
            certificate_algorithms->add(tls_sigscheme_t::rsa_pkcs1_sha256);
            request->get_extensions().add(certificate_algorithms);
            return errorcode_t::success;
        });
        _test_case.test(ret, __FUNCTION__, "configure the main-handshake CertificateRequest before ClientHello processing");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(hello);
    versions->add(tls1_3);
    hello->get_extensions().add(versions);

    auto signatures = new tls_extension_signature_algorithms(hello);
    signatures->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
    hello->get_extensions().add(signatures);

    // The server Certificate chain is signed independently of the
    // CertificateVerify key; explicitly permit the fixture's RSA issuer
    // signatures for this certificate-authenticated external-PSK profile.
    auto certificate_signatures = new tls_extension_signature_algorithms_cert(hello);
    certificate_signatures->add(tls_sigscheme_t::rsa_pkcs1_sha256);
    certificate_signatures->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
    hello->get_extensions().add(certificate_signatures);

    auto groups = new tls_extension_supported_groups(hello);
    groups->add(tls_group_t::x25519);
    hello->get_extensions().add(groups);

    auto key_share = new tls_extension_client_key_share(hello);
    ret = key_share->add(tls_group_t::x25519);
    _test_case.test(ret, __FUNCTION__, "construct the client X25519 key share");
    if (errorcode_t::success != ret) {
        key_share->release();
        hello->release();
        return;
    }
    hello->get_extensions().add(key_share);

    auto modes = new tls_extension_psk_key_exchange_modes(hello);
    modes->add(1);  // psk_dhe_ke
    hello->get_extensions().add(modes);

    if (cert_with_extern_psk) {
        tls_extension_builder extension_builder;
        tls_extension* profile = extension_builder.set(hello).set(from_client).set(tls_extension_type_t::cert_with_extern_psk).build();
        _test_case.assert(nullptr != profile, __FUNCTION__, "build the RFC 9973 type-33 ClientHello offer");
        if (nullptr == profile) {
            hello->release();
            return;
        }
        hello->get_extensions().add(profile);
    }
    hello->get_extensions().add(new tls_extension_client_psk(hello));

    tls_record_handshake client_hello_record(&client);
    client_hello_record << hello;
    binary_t client_hello_wire;
    ret = client_hello_record.write(from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the external-PSK ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records server_client_hello_records;
    ret = server_client_hello_records.read(&server, from_client, client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "parse and verify the external-PSK ClientHello binder");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "select the offered external PSK");
    _test_case.assert(0 == server.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "retain external-PSK provenance");

    binary_stream server_flight_builder;
    size_t send_count = 0;
    ret = server.get_tls_composer()->session_status_changed(session_status_client_hello, from_server, 3000, [&](tls_session*, binary_t& output) -> return_t {
        server_flight_builder.append(output);
        ++send_count;
        return errorcode_t::success;
    });
    if (request_client_auth && (false == cert_with_extern_psk)) {
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "refuse a main-handshake CertificateRequest for ordinary external PSK");
        _test_case.assert(2 == send_count, __FUNCTION__, "send ServerHello followed by a fatal handshake-failure alert");
        _test_case.assert(0 == server.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "do not record a CertificateRequest when ordinary external PSK is selected");
        _test_case.assert(0 == (server.get_session_status() & session_status_server_finished), __FUNCTION__,
                          "do not send the remainder of the server flight after refusing the request");
        return;
    }
    _test_case.test(ret, __FUNCTION__, "compose the ServerHello and complete external-PSK server flight");
    if (errorcode_t::success != ret) {
        return;
    }

    const uint64 negotiated = server.get_keyvalue().get(session_client_cert_with_extern_psk_negotiated);
    _test_case.assert((cert_with_extern_psk ? 1u : 0u) == negotiated, __FUNCTION__, "commit type-33 negotiated state only for an acknowledged offer");
    _test_case.assert(2 == send_count, __FUNCTION__, "send ServerHello and the protected server flight as separate composer batches");

    const uint32 server_status = server.get_session_status();
    _test_case.assert(0 != (server_status & session_status_server_finished), __FUNCTION__, "complete the server Finished");
    _test_case.assert((cert_with_extern_psk ? 1u : 0u) == (0 != (server_status & session_status_server_cert)), __FUNCTION__,
                      "send a server Certificate only for the negotiated type-33 profile");
    _test_case.assert((cert_with_extern_psk ? 1u : 0u) == (0 != (server_status & session_status_server_cert_verified)), __FUNCTION__,
                      "send CertificateVerify only for the negotiated type-33 profile");

    tls_records client_server_flight_records;
    ret = client_server_flight_records.read(&client, from_server, server_flight_builder.get());
    _test_case.test(ret, __FUNCTION__, "parse and authenticate the complete external-PSK server flight");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert((cert_with_extern_psk ? 1u : 0u) == client.get_keyvalue().get(session_client_cert_with_extern_psk_negotiated), __FUNCTION__,
                      "validate the type-33 acknowledgement independently on the client");
    const uint32 client_status = client.get_session_status();
    _test_case.assert(0 != (client_status & session_status_server_finished), __FUNCTION__, "accept the server Finished");
    _test_case.assert((cert_with_extern_psk ? 1u : 0u) == (0 != (client_status & session_status_server_cert)), __FUNCTION__,
                      "receive a server Certificate only for the negotiated type-33 profile");
    _test_case.assert((cert_with_extern_psk ? 1u : 0u) == (0 != (client_status & session_status_server_cert_verified)), __FUNCTION__,
                      "verify server CertificateVerify only for the negotiated type-33 profile");
    if (request_client_auth) {
        _test_case.assert(1 == server.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "record the emitted main-handshake CertificateRequest on the server");
        _test_case.assert(1 == client.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "record the received main-handshake CertificateRequest on the client");
        auto& client_context = client.get_tls_protection().get_protection_context();
        _test_case.assert(client_context.is_certificate_request_signature_algorithm_offered(tls_sigscheme_t::rsa_pss_rsae_sha256), __FUNCTION__,
                          "retain the requested client CertificateVerify signature scheme");
    } else {
        _test_case.assert(0 == server.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "do not emit a main-handshake CertificateRequest when the application did not configure one");
        _test_case.assert(0 == client.get_keyvalue().get(session_tls13_main_handshake_certificate_request), __FUNCTION__,
                          "do not infer a client CertificateRequest from the negotiated type-33 profile");
    }

    // Exercise the same production post-ServerHello composer phase whether or
    // not the peer requested client authentication. Without a request, the
    // client must send Finished only; it must not send a Certificate message.
    binary_t client_flight;
    size_t client_send_count = 0;
    testable_tls13_client_handshake_composer client_composer(&client);
    ret = client_composer.compose_client_handshake_flight(3000, [&](tls_session*, binary_t& output) -> return_t {
        ++client_send_count;
        client_flight = output;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "compose the automatic client response through the post-ServerHello composer phase");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == client_send_count, __FUNCTION__, "send the complete client response flight in one composer batch");
    _test_case.assert(false == client_flight.empty(), __FUNCTION__, "produce the protected client response and Finished flight");
    _test_case.assert(0 != (client.get_session_status() & session_status_client_finished), __FUNCTION__,
                      "complete the client Finished state after the automatic composer sends the response");

    tls_records server_client_flight_records;
    ret = server_client_flight_records.read(&server, from_client, client_flight);
    _test_case.test(ret, __FUNCTION__, "validate the main-handshake client response and Finished");
    if (errorcode_t::success == ret) {
        const uint32 response_status = server.get_session_status();
        if (request_client_auth) {
            _test_case.assert(0 != (response_status & session_status_client_cert), __FUNCTION__, "receive the requested client Certificate");
            _test_case.assert((client_identity ? 1u : 0u) == (0 != (response_status & session_status_client_cert_verified)), __FUNCTION__,
                              "verify CertificateVerify only when a non-empty client Certificate was sent");
            _test_case.assert((client_identity ? 1u : 0u) == server.get_keyvalue().get(session_tls13_main_handshake_client_certificate_present), __FUNCTION__,
                              "retain whether the main-handshake client Certificate was non-empty");
        } else {
            _test_case.assert(0 == (response_status & session_status_client_cert), __FUNCTION__,
                              "do not send a client Certificate without a main-handshake CertificateRequest");
            _test_case.assert(0 == (response_status & session_status_client_cert_verified), __FUNCTION__, "do not send CertificateVerify without a client Certificate");
            _test_case.assert(0 == server.get_keyvalue().get(session_tls13_main_handshake_client_certificate_present), __FUNCTION__,
                              "do not record client-certificate presence when no request was sent");
        }
        _test_case.assert(0 != (response_status & session_status_client_finished), __FUNCTION__, "complete client Finished after its response flight");
        _test_case.assert(0 == test_count_fatal_alerts(server, from_client), __FUNCTION__, "complete client response without a fatal alert");
    }
}

static void test_tls13_external_psk_server_flight_profile_policy() {
    test_tls13_external_psk_certificate_flight(false);
    test_tls13_external_psk_certificate_flight(true);
    test_tls13_external_psk_certificate_flight(true, true, false);
    test_tls13_external_psk_certificate_flight(true, true, true);
    test_tls13_external_psk_certificate_flight(false, true);
}

void testcase_gpt_psk_handshake_flight() {
    test_tls13_composer_type33_clienthello_opt_in();
    test_tls13_composer_type33_clienthello2_uses_original_psk_snapshot();
    test_tls13_composer_rejects_half_client_identity_before_flight();
    test_tls13_composer_type33_opt_in_requires_external_psk();
    test_tls13_psk_server_flight_omits_certificate_authentication();
    test_tls13_external_psk_server_flight_profile_policy();
}
