/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_offer_session.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK offer session reset, HRR filtering, and early-data failure edges.
 */

#include <algorithm>
#include <chrono>

#include "testcase_gpt_common.hpp"

class testable_tls13_client_hello_preprocess : public tls_handshake_client_hello {
   public:
    explicit testable_tls13_client_hello_preprocess(tls_session* session) : tls_handshake_client_hello(session) {}
    return_t preprocess_for_test(tls_direction_t dir) { return do_preprocess(dir, tls_io_operation_t::read); }
};

static void test_tls13_resumption_session_duplicate_starts_fresh() {
    // Scenario under test: duplicate a connection as a TLS 1.3 resumption session.
    // Action: copy the resumption cache from a session with active connection state.
    // Expected: retain only the TLS 1.3 ticket cache and start with fresh handshake state.
    _test_case.begin("TLS 1.3 resumption session duplicate starts with fresh state");

    tls_session source;
    source.set_type(session_type_t::tls);

    tls13_resumption_ticket ticket;
    ticket.identity = {0x11, 0x22, 0x33};
    ticket.psk = binary_t(32, 0x5a);
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.cipher_suite = 0x1301;
    ticket.lifetime = 3600;
    ticket.timestamp = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    source.store_resumption_ticket(ticket);
    source.set_offered_resumption_tickets({ticket});
    source.set_early_data_ticket(ticket);
    source.set_client_server_name(binary_t{'o', 'l', 'd', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'});
    source.update_session_status(session_status_client_hello);
    source.update_session_status(session_status_server_hello);
    source.update_session_status(session_status_client_finished);
    source.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    source.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    const uint32 source_status = source.get_session_status();

    tls_session* unsupported_duplicate = source.duplicate(static_cast<tls_session_copy_t>(0));
    _test_case.assert(nullptr == unsupported_duplicate, __FUNCTION__, "return null for an unsupported session copy purpose");

    tls_session* resumption_session = source.duplicate(tls_session_copy_t::resumption);
    _test_case.assert(nullptr != resumption_session, __FUNCTION__, "create a distinct resumption session");
    if (nullptr == resumption_session) {
        return;
    }

    _test_case.assert(session_type_t::tls == resumption_session->get_type(), __FUNCTION__, "preserve the session transport type");
    _test_case.assert(0 == resumption_session->get_session_status(), __FUNCTION__, "start resumption with an empty aggregate session status");
    _test_case.assert(tls_handshake_type_t::client_hello == resumption_session->get_session_info(from_client).get_status(), __FUNCTION__,
                      "start the client handshake cursor at ClientHello");
    _test_case.assert(tls_handshake_type_t::client_hello == resumption_session->get_session_info(from_server).get_status(), __FUNCTION__,
                      "start the server handshake cursor at ClientHello");

    auto copied_tickets = resumption_session->get_resumption_tickets();
    _test_case.assert(1 == copied_tickets.size(), __FUNCTION__, "copy the TLS 1.3 resumption ticket cache");
    if (1 == copied_tickets.size()) {
        _test_case.assert(ticket.identity == copied_tickets.front().identity, __FUNCTION__, "preserve the ticket identity");
        _test_case.assert(ticket.psk == copied_tickets.front().psk, __FUNCTION__, "preserve the ticket PSK");
        _test_case.assert(ticket.version == copied_tickets.front().version, __FUNCTION__, "preserve the ticket TLS version");
    }

    _test_case.assert(resumption_session->get_offered_resumption_tickets().empty(), __FUNCTION__, "do not copy the previous ClientHello offer snapshot");
    _test_case.assert(resumption_session->get_early_data_ticket().identity.empty(), __FUNCTION__, "do not copy the previous connection's early-data ticket");
    _test_case.assert(resumption_session->get_client_server_name().empty(), __FUNCTION__, "do not copy the previous connection's SNI");
    _test_case.assert(source_status == source.get_session_status(), __FUNCTION__, "leave the source session handshake status unchanged");

    // A fresh duplicate starts with aggregate status zero. ClientHello preprocess
    // must recognize the cached ticket as an initial PSK resumption without
    // duplicating or importing connection state inside the handshake object.
    {
        testable_tls13_client_hello_preprocess client_hello(resumption_session);
        client_hello.add_ciphersuite(0x1301);
        auto supported_versions = new tls_extension_client_supported_versions(&client_hello);
        supported_versions->add(tls1_3);
        client_hello.get_extensions().add(supported_versions);
        auto psk_modes = new tls_extension_psk_key_exchange_modes(&client_hello);
        psk_modes->add(1);
        client_hello.get_extensions().add(psk_modes);
        auto psk = new tls_extension_client_psk(&client_hello);
        client_hello.get_extensions().add(psk);

        return_t preprocess_ret = client_hello.preprocess_for_test(from_client);
        _test_case.test(preprocess_ret, __FUNCTION__, "preprocess ClientHello on a fresh resumption duplicate");
        if (errorcode_t::success == preprocess_ret) {
            _test_case.assert(tls_flow_t::zero_rtt == resumption_session->get_tls_protection().get_flow(), __FUNCTION__,
                              "recognize the cached TLS 1.3 ticket while aggregate session status is zero");
            _test_case.assert(0 == resumption_session->get_session_status(), __FUNCTION__,
                              "keep aggregate status zero until ClientHello postprocessing commits the message");
        }
    }

    {
        trial_tls_client_socket resumed_client(source);
        auto client_session = resumed_client.get_session();
        _test_case.assert(nullptr != client_session, __FUNCTION__, "construct a TLS client socket from the prior session");
        if (nullptr != client_session) {
            _test_case.assert(client_session != &source, __FUNCTION__, "use a distinct connection session");
            _test_case.assert(session_type_t::tls == client_session->get_type(), __FUNCTION__, "retain the TLS transport type");
            _test_case.assert(0 == client_session->get_session_status(), __FUNCTION__, "keep the client connection handshake state fresh");
            _test_case.assert(tls_handshake_type_t::client_hello == client_session->get_session_info(from_client).get_status(), __FUNCTION__,
                              "start the socket's client handshake cursor at ClientHello");
            _test_case.assert(tls_handshake_type_t::client_hello == client_session->get_session_info(from_server).get_status(), __FUNCTION__,
                              "start the socket's server handshake cursor at ClientHello");
            auto socket_tickets = client_session->get_resumption_tickets();
            _test_case.assert(1 == socket_tickets.size(), __FUNCTION__, "make the cached TLS 1.3 ticket available to the live client socket");
            if (1 == socket_tickets.size()) {
                _test_case.assert(ticket.identity == socket_tickets.front().identity, __FUNCTION__, "retain the ticket identity in the live client socket");
            }
        }
    }

    {
        tls_session dtls_source(session_type_t::dtls);
        bool rejected = false;
        try {
            trial_tls_client_socket invalid_client(dtls_source);
            (void)invalid_client;
        } catch (const exception&) {
            rejected = true;
        }
        _test_case.assert(rejected, __FUNCTION__, "reject a DTLS source session for a TLS client socket");
    }

    resumption_session->release();
}

static void test_tls13_clienthello_early_key_schedule_failure_is_terminal() {
    // Scenario: ClientHello early-data key-schedule derivation fails locally.
    // Action: run ClientHello postprocessing for both read and write operations with an unsupported ticket cipher suite.
    // Expected: queue one fatal internal_error and clear all provisional PSK and early-data state.
    _test_case.begin("TLS 1.3 ClientHello early key-schedule failure terminates the session");

    class client_hello_postprocess_probe : public tls_handshake_client_hello {
       public:
        explicit client_hello_postprocess_probe(tls_session* session) : tls_handshake_client_hello(session) {}
        return_t run_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) { return do_postprocess(dir, opdir, stream, size); }
    };

    const byte_t marker = 0;
    for (auto opdir : {tls_io_operation_t::read, tls_io_operation_t::write}) {
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.set_flow(tls_flow_t::zero_rtt);
        return_t ret = protection.reset_transcript_hash(&session);
        _test_case.test(ret, __FUNCTION__, "initialize the TLS 1.3 ClientHello transcript");

        auto& secrets = protection.get_secrets();
        secrets.assign(tls_secret_t::resumption_early, binary_t(32, 0x44));
        secrets.assign(tls_secret_t::c_e_traffic, binary_t(32, 0x55));
        secrets.assign(tls_secret_t::e_exp_master, binary_t(32, 0x66));
        secrets.assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x77));
        secrets.assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x88));

        tls13_resumption_ticket ticket;
        ticket.identity = {0xa1, 0xb2, 0xc3};
        ticket.psk = binary_t(32, 0x44);
        ticket.cipher_suite = 0xffff;  // unsupported TLS cipher suite forces calc() to fail
        ticket.version = static_cast<uint16>(tls1_3);
        ticket.lifetime = 3600;
        ticket.timestamp = 1;
        ticket.max_early_data_size = 1024;
        session.set_early_data_ticket(ticket);
        session.set_offered_resumption_tickets(std::vector<tls13_resumption_ticket>{ticket});
        session.get_keyvalue().set(session_server_psk_selected_identity, 0);
        session.get_keyvalue().set(session_server_psk_key_exchange_mode, 1);
        session.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0xffff);
        session.get_keyvalue().set(session_client_psk_identity_count, 1);

        auto& early_state = session.get_session_info(from_server).get_keyvalue();
        early_state.set(session_early_data_offered, 1);
        early_state.set(session_early_data_offered_initial, 1);
        early_state.set(session_early_data_limit, 1024);

        client_hello_postprocess_probe hello(&session);
        hello.get_extensions().add(new tls_extension_psk_key_exchange_modes(&hello));
        auto psk = new tls_extension_client_psk(&hello);
        psk->set_suppressed(tls_io_operation_t::write == opdir);
        hello.get_extensions().add(psk);
        hello.get_extensions().add(new tls_extension_early_data(&hello));

        ret = hello.run_postprocess(from_client, opdir, &marker, sizeof(marker));
        _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "propagate the unsupported ticket cipher-suite failure");

        size_t fatal_internal_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::internal_error);
        _test_case.assert(1 == fatal_internal_error_count, __FUNCTION__, "queue exactly one fatal internal_error for the local key-schedule failure");
        _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "do not commit ClientHello handshake status after key-schedule failure");
        _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__, "leave zero_rtt after the failed early key schedule");
        _test_case.assert(0xffff == session.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "clear the provisional selected PSK identity");
        _test_case.assert(0 == session.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__, "clear provisional ticket cipher-suite metadata");
        _test_case.assert(session.get_offered_resumption_tickets().empty(), __FUNCTION__, "clear the provisional offered-ticket snapshot");
        _test_case.assert(session.get_early_data_ticket().identity.empty(), __FUNCTION__, "clear the provisional early-data ticket");
        _test_case.assert(0 == early_state.get(session_early_data_offered), __FUNCTION__, "clear the early_data offer state");
        _test_case.assert(0 == early_state.get(session_early_data_offered_initial), __FUNCTION__, "clear the initial early_data offer state");
        _test_case.assert(0 == early_state.get(session_early_data_limit), __FUNCTION__, "clear the early-data allowance");
        _test_case.assert(secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__, "clear the retained resumption Early Secret");
        _test_case.assert(secrets.get(tls_secret_t::c_e_traffic).empty(), __FUNCTION__, "clear the partial client early traffic secret");
        _test_case.assert(secrets.get(tls_secret_t::e_exp_master).empty(), __FUNCTION__, "clear the partial early exporter secret");
        _test_case.assert(secrets.get(tls_secret_t::c_e_traffic_key).empty(), __FUNCTION__, "clear the partial client early traffic key");
        _test_case.assert(secrets.get(tls_secret_t::c_e_traffic_iv).empty(), __FUNCTION__, "clear the partial client early traffic IV");
    }
}

static void test_tls13_serverhello_unsupported_local_cipher_suite_is_terminal() {
    // Scenario: ServerHello transcript hashing cannot initialize from the unsupported local cipher suite after HRR.
    // Action: run ServerHello postprocessing with a TLS 1.3 HRR transcript and no usable local cipher-suite hash.
    // Expected: map the local failure to internal_error, queue one fatal alert, and clear provisional state.
    _test_case.begin("TLS 1.3 ServerHello rejects an unsupported local cipher suite");

    class server_hello_postprocess_probe : public tls_handshake_server_hello {
       public:
        explicit server_hello_postprocess_probe(tls_session* session) : tls_handshake_server_hello(session) {}
        return_t run_postprocess(tls_direction_t dir, tls_io_operation_t opdir, const byte_t* stream, size_t size) { return do_postprocess(dir, opdir, stream, size); }
    };

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0);
    protection.set_flow(tls_flow_t::hello_retry_request);
    return_t ret = protection.reset_transcript_hash(&session);
    _test_case.test(ret, __FUNCTION__, "initialize the HRR transcript before ServerHello");

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::client_hello, binary_t{0x01, 0x00, 0x00, 0x00});
    secrets.assign(tls_secret_t::resumption_early, binary_t(32, 0x44));
    secrets.assign(tls_secret_t::c_e_traffic, binary_t(32, 0x55));
    secrets.assign(tls_secret_t::e_exp_master, binary_t(32, 0x66));
    secrets.assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x77));
    secrets.assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x88));

    session.get_keyvalue().set(session_tls_version, tls1_3);
    session.get_keyvalue().set(session_server_psk_selected_identity, 0);
    session.get_keyvalue().set(session_server_psk_key_exchange_mode, 1);
    session.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1301);

    tls13_resumption_ticket ticket;
    ticket.identity = {0xa1, 0xb2, 0xc3};
    ticket.psk = binary_t(32, 0x44);
    ticket.cipher_suite = 0x1301;
    ticket.version = static_cast<uint16>(tls1_3);
    ticket.lifetime = 3600;
    ticket.timestamp = 1;
    ticket.max_early_data_size = 1024;
    session.set_early_data_ticket(ticket);
    session.set_offered_resumption_tickets(std::vector<tls13_resumption_ticket>{ticket});

    auto& early_state = session.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_offered_initial, 1);
    early_state.set(session_early_data_limit, 1024);

    session.update_session_status(session_status_client_hello);
    session.update_session_status(session_status_hello_retry_request);
    session.get_session_info(from_client).begin_protection();

    server_hello_postprocess_probe hello(&session);
    // A TLS 1.3 ServerHello must carry supported_versions. Without it,
    // do_postprocess() treats the message as TLS 1.2 and exits through the
    // downgrade check before reaching the key schedule.
    hello.get_extensions().add(tls_extension_type_t::supported_versions, from_server, &hello, [](tls_extension* extension) -> return_t {
        static_cast<tls_extension_server_supported_versions*>(extension)->set(tls1_3);
        return errorcode_t::success;
    });
    _test_case.assert(tls1_3 == protection.get_tls_version(), __FUNCTION__, "keep TLS 1.3 selected by the ServerHello supported_versions extension");
    const byte_t marker = 0;
    ret = hello.run_postprocess(from_server, tls_io_operation_t::write, &marker, sizeof(marker));
    _test_case.assert(errorcode_t::internal_error == ret, __FUNCTION__, "map an unsupported local cipher suite to the fatal internal_error result");

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_alert_count = test_collect_fatal_alerts(session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue exactly one fatal alert for the local key-schedule failure");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::internal_error}, __FUNCTION__,
                      "queue internal_error without protocol_version for the local key-schedule failure");
    _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "reset handshake status after ServerHello key-schedule failure");
    _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__, "leave HRR flow after terminal ServerHello failure");
    _test_case.assert(false == session.get_session_info(from_client).apply_protection(), __FUNCTION__,
                      "disable residual client-direction protection after ServerHello failure during HRR");
    _test_case.assert(0xffff == session.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "clear provisional selected_identity");
    _test_case.assert(0 == session.get_keyvalue().get(session_server_psk_ticket_cipher_suite), __FUNCTION__, "clear provisional ticket cipher-suite metadata");
    _test_case.assert(session.get_offered_resumption_tickets().empty(), __FUNCTION__, "clear provisional offered-ticket snapshot");
    _test_case.assert(session.get_early_data_ticket().identity.empty(), __FUNCTION__, "clear provisional early-data ticket");
    _test_case.assert(0 == early_state.get(session_early_data_offered), __FUNCTION__, "clear the early_data offer");
    _test_case.assert(0 == early_state.get(session_early_data_offered_initial), __FUNCTION__, "clear the initial early_data offer");
    _test_case.assert(0 == early_state.get(session_early_data_limit), __FUNCTION__, "clear the early-data allowance");
    _test_case.assert(secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__, "clear the retained resumption Early Secret");
    _test_case.assert(secrets.get(tls_secret_t::c_e_traffic).empty(), __FUNCTION__, "clear the client early traffic secret");
    _test_case.assert(secrets.get(tls_secret_t::e_exp_master).empty(), __FUNCTION__, "clear the early exporter secret");
    _test_case.assert(secrets.get(tls_secret_t::c_e_traffic_key).empty(), __FUNCTION__, "clear the client early traffic key");
    _test_case.assert(secrets.get(tls_secret_t::c_e_traffic_iv).empty(), __FUNCTION__, "clear the client early traffic IV");
}

static void test_tls13_early_data_uses_first_serializable_psk_identity() {
    // Scenario under test: TLS 1.3 early_data allowance follows the first serializable PSK identity.
    // Action: prepare the empty transcript hash for the PSK binder.
    // Expected: derive the early-data allowance from the first identity that can actually be serialized.
    _test_case.begin("TLS 1.3 early_data allowance follows the first serializable PSK identity");

    tls_session client;
    client.set_type(session_type_t::tls);
    auto& protection = client.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    client.get_keyvalue().set(session_tls_version, tls1_3);
    client.update_session_status(session_status_server_finished);
    client.update_session_status(session_status_client_finished);
    client.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    client.get_session_info(from_server).set_status(tls_handshake_type_t::finished);

    uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    tls13_resumption_ticket oversized_ticket;
    oversized_ticket.identity.assign(0x10000, 0x11);
    oversized_ticket.psk = binary_t(32, 0x31);
    oversized_ticket.cipher_suite = 0x1301;
    oversized_ticket.version = static_cast<uint16>(tls1_3);
    oversized_ticket.lifetime = 3600;
    oversized_ticket.timestamp = now_ms - 100;
    oversized_ticket.max_early_data_size = 8192;
    client.store_resumption_ticket(oversized_ticket);

    // This identity length is representable in its uint16 field, but the
    // identity, binder, and enclosing vector lengths exceed the complete
    // pre_shared_key extension body's uint16 limit.
    tls13_resumption_ticket extension_oversized_ticket;
    extension_oversized_ticket.identity.assign(65493, 0x12);
    extension_oversized_ticket.psk = binary_t(32, 0x32);
    extension_oversized_ticket.cipher_suite = 0x1301;
    extension_oversized_ticket.version = static_cast<uint16>(tls1_3);
    extension_oversized_ticket.lifetime = 3600;
    extension_oversized_ticket.timestamp = now_ms - 100;
    extension_oversized_ticket.max_early_data_size = 4096;
    client.store_resumption_ticket(extension_oversized_ticket);

    tls13_resumption_ticket serializable_ticket;
    serializable_ticket.identity = {0x22, 0x23};
    serializable_ticket.psk = binary_t(48, 0x42);
    serializable_ticket.cipher_suite = 0x1302;
    serializable_ticket.version = static_cast<uint16>(tls1_3);
    serializable_ticket.lifetime = 3600;
    serializable_ticket.timestamp = now_ms - 100;
    serializable_ticket.max_early_data_size = 1024;
    client.store_resumption_ticket(serializable_ticket);

    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    return_t ret = digest.digest("sha384", empty, empty_hash);
    _test_case.test(ret, __FUNCTION__, "prepare the empty transcript hash for the PSK binder");
    if (errorcode_t::success != ret) {
        return;
    }
    protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0x1301);
    client_hello->add_ciphersuite(0x1302);
    auto versions = new tls_extension_client_supported_versions(client_hello);
    versions->add(tls1_3);
    client_hello->get_extensions().add(versions);
    auto modes = new tls_extension_psk_key_exchange_modes(client_hello);
    modes->add(1);  // psk_dhe_ke
    client_hello->get_extensions().add(modes);
    client_hello->get_extensions().add(new tls_extension_early_data(client_hello));
    client_hello->get_extensions().add(new tls_extension_client_psk(client_hello));

    tls_record_handshake record(&client);
    record << client_hello;
    binary_t wire;
    ret = record.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello after filtering identities that exceed the complete PSK extension size limit");
    if (errorcode_t::success != ret) {
        return;
    }

    const auto& early_state = client.get_session_info(from_server).get_keyvalue();
    _test_case.assert(1024 == early_state.get(session_early_data_limit), __FUNCTION__,
                      "derive the early-data allowance from the first identity that can actually be serialized");
    _test_case.assert(1 == early_state.get(session_early_data_offered), __FUNCTION__, "retain the eligible early_data offer");
    _test_case.assert(tls_flow_t::zero_rtt == protection.get_flow(), __FUNCTION__, "enter zero_rtt only with the serializable first ticket");
    _test_case.assert(0x1301 == protection.get_cipher_suite(), __FUNCTION__,
                      "preserve the connection cipher suite while using the first ticket suite for early-data keys");

    binary_t expected_serializable_early_secret;
    ret = protection.calc_resumption_early_secret(serializable_ticket.psk, hash_algorithm_t::sha2_384, expected_serializable_early_secret);
    _test_case.test(ret, __FUNCTION__, "derive the Early Secret for the first serializable ticket");
    if (errorcode_t::success == ret) {
        _test_case.assert(expected_serializable_early_secret == protection.get_secrets().get(tls_secret_t::resumption_early), __FUNCTION__,
                          "use the first serializable PSK identity for early traffic-key derivation");
    }
    tls13_resumption_ticket retained_early_ticket = client.get_early_data_ticket();
    _test_case.assert(serializable_ticket.identity == retained_early_ticket.identity, __FUNCTION__,
                      "bind early-data metadata to the first PSK identity emitted on the wire");
    auto offered_tickets = client.get_offered_resumption_tickets();
    _test_case.assert(1 == offered_tickets.size(), __FUNCTION__, "omit both oversized identities from the serialized PSK offer");
    if (1 == offered_tickets.size()) {
        _test_case.assert(serializable_ticket.identity == offered_tickets.front().identity, __FUNCTION__,
                          "keep the offered-ticket index aligned with the PSK identities on the wire");
    }
}

static void test_tls13_client_psk_hrr_filters_mixed_hash_tickets() {
    // Scenario under test: TLS 1.3 ClientHello2 filters PSKs by the HRR-selected hash.
    // Action: prepare the SHA-256 binder hash selected by HelloRetryRequest.
    // Expected: remove the incompatible SHA-384 identity from ClientHello2.
    _test_case.begin("TLS 1.3 ClientHello2 filters PSKs by the HRR-selected hash");

    const uint64 now_ms = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());

    tls13_resumption_ticket sha256_first;
    sha256_first.identity = {0xa1};
    sha256_first.psk = binary_t(32, 0x11);
    sha256_first.lifetime = 3600;
    sha256_first.timestamp = now_ms - 10;
    sha256_first.version = static_cast<uint16>(tls1_3);
    sha256_first.cipher_suite = 0x1301;

    tls13_resumption_ticket sha384_middle;
    sha384_middle.identity = {0xb2};
    sha384_middle.psk = binary_t(48, 0x22);
    sha384_middle.lifetime = 3600;
    sha384_middle.timestamp = now_ms - 10;
    sha384_middle.version = static_cast<uint16>(tls1_3);
    sha384_middle.cipher_suite = 0x1302;

    tls13_resumption_ticket sha256_last = sha256_first;
    sha256_last.identity = {0xc3};
    sha256_last.cipher_suite = 0x1303;

    tls_session client;
    client.set_type(session_type_t::tls);
    auto& protection = client.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1303);
    protection.set_flow(tls_flow_t::hello_retry_request);
    client.get_keyvalue().set(session_tls_version, tls1_3);
    client.store_resumption_ticket(sha256_first);
    client.store_resumption_ticket(sha384_middle);
    client.store_resumption_ticket(sha256_last);

    openssl_digest digest;
    binary_t empty;
    binary_t empty_hash;
    return_t ret = digest.digest("sha256", empty, empty_hash);
    _test_case.test(ret, __FUNCTION__, "prepare the SHA-256 binder hash selected by HelloRetryRequest");
    if (errorcode_t::success != ret) {
        return;
    }
    protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);

    tls_handshake_client_hello hello(&client);
    hello.add_ciphersuite(0x1301);
    hello.add_ciphersuite(0x1303);
    tls_extension_client_psk psk(&hello);
    binary_t wire;
    ret = psk.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 PSK identities under the HRR-selected SHA-256 hash");
    if (errorcode_t::success != ret) {
        return;
    }

    const auto offered = client.get_offered_resumption_tickets();
    _test_case.assert(2 == psk.get_identity_count(), __FUNCTION__, "remove the incompatible SHA-384 identity from ClientHello2");
    _test_case.assert((2 == offered.size()) && (offered[0].identity == sha256_first.identity) && (offered[1].identity == sha256_last.identity), __FUNCTION__,
                      "preserve the relative order of compatible SHA-256 identities");
    _test_case.assert(0x1303 == protection.get_cipher_suite(), __FUNCTION__, "retain the exact cipher suite selected by HelloRetryRequest");
}

void testcase_gpt_psk_offer_session_and_early_data() {
    test_tls13_resumption_session_duplicate_starts_fresh();
    test_tls13_serverhello_unsupported_local_cipher_suite_is_terminal();
    test_tls13_clienthello_early_key_schedule_failure_is_terminal();
    test_tls13_early_data_uses_first_serializable_psk_identity();
    test_tls13_client_psk_hrr_filters_mixed_hash_tickets();
}
