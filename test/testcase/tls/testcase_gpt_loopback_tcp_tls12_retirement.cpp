/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12_retirement.cpp
 * @author GPT
 * @desc   TLS 1.2 live loopback TCP server-session retirement and transport-failure integration tests.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_loopback_tcp_common.hpp"

static return_t test_configure_tls12_loopback_renegotiation_session(tls_session& session) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);
    protection.set_flow(tls_flow_t::renegotiation);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_session_info(from_client).begin_protection();
    session.get_session_info(from_server).begin_protection();
    session.get_session_info(from_client).set_active_cipher_suite(0xc02f);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02f);
    session.update_session_status(session_status_server_key_exchange);
    session.update_session_status(session_status_client_key_exchange);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::client_key, binary_t(16, 0x11));
    secrets.assign(tls_secret_t::client_iv, binary_t(4, 0x21));
    secrets.assign(tls_secret_t::server_key, binary_t(16, 0x12));
    secrets.assign(tls_secret_t::server_iv, binary_t(4, 0x22));

    // Exercise the production TLS 1.2 key-block derivation. The resulting
    // renegotiation keys must remain staged until each direction's CCS.
    const binary_t master_secret(48, 0x31);
    const binary_t client_random(32, 0x41);
    const binary_t server_random(32, 0x42);
    secrets.assign(tls_secret_t::master, master_secret);
    secrets.assign(tls_secret_t::client_hello_random, client_random);
    secrets.assign(tls_secret_t::server_hello_random, server_random);
    return protection.calc_keyblock(hash_algorithm_t::sha2_256, master_secret, client_random, server_random, 0xc02f);
}

static return_t test_configure_tls12_live_peer_session(tls_session& session) {
    session.set_type(session_type_t::tls);
    return_t ret = test_configure_tls12_loopback_renegotiation_session(session);
    if (errorcode_t::success != ret) {
        return ret;
    }

    auto& protection = session.get_tls_protection();
    protection.set_flow(tls_flow_t::one_rtt);
    session.reset_session_status();
    session.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
    session.update_session_status(session_status_client_finished);
    session.update_session_status(session_status_server_finished);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_client).set_active_cipher_suite(0xc02f);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02f);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_keyvalue().set(session_conf_enable_tls12_renegotiation, 1);
    session.get_keyvalue().set(session_tls12_secure_renegotiation, 1);
    protection.get_secrets().assign(tls_secret_t::client_verifydata, binary_t(12, 0x31));
    protection.get_secrets().assign(tls_secret_t::server_verifydata, binary_t(12, 0x42));
    session.set_recordno(from_client, 0);
    session.set_recordno(from_server, 0);
    return errorcode_t::success;
}

static return_t test_write_tls12_renegotiation_client_hello_record(tls_session& session, binary_t& wire, uint16 selected_cipher_suite = 0xc02f) {
    tls_record_builder builder;
    tls_record* record = builder.set(&session).set(tls_content_type_t::handshake).set(from_client).construct().build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }

    record->add(tls_handshake_type_t::client_hello, &session, [selected_cipher_suite](tls_handshake* handshake) -> return_t {
        auto hello = static_cast<tls_handshake_client_hello*>(handshake);
        return_t ret = hello->add_ciphersuite(selected_cipher_suite);
        if (errorcode_t::success != ret) {
            return ret;
        }

        // RFC 5746 requires the renegotiation_info extension on a
        // renegotiating ClientHello; its writer uses the session's
        // client_verifydata for the verify_connection binding.
        hello->get_extensions().add(new tls_extension_renegotiation_info(hello));

        // Advertise the P-256 group used by this TLS 1.2 ECDHE_RSA fixture.
        auto supported_groups = new tls_extension_supported_groups(hello);
        supported_groups->add(tls_group_t::secp256r1);
        hello->get_extensions().add(supported_groups);

        // Advertise RSA/SHA-256 for the TLS 1.2 ECDHE_RSA ServerKeyExchange.
        auto signature_algorithms = new tls_extension_signature_algorithms(hello);
        signature_algorithms->add(tls_sigscheme_t::rsa_pkcs1_sha256);
        hello->get_extensions().add(signature_algorithms);

        auto supported_versions = new tls_extension_client_supported_versions(hello);
        supported_versions->add(tls1_2);
        hello->get_extensions().add(supported_versions);
        return errorcode_t::success;
    });

    return_t ret = record->write(from_client, wire);
    record->release();
    return ret;
}

static void test_tls12_server_send_retires_after_peer_fatal_alert_loopback_tcp() {
    // Scenario: a peer-initiated TLS 1.2 renegotiation arrives while two
    // application sender threads are entering send() concurrently.
    // Action: pause ClientHello status publication while both senders enter,
    // then release the receive path and deliver a protected fatal alert.
    // Expected: both senders retire without serializing application records.
    // The established session is seeded; this is not a full renegotiation.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 peer ClientHello races two concurrent server application sends");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);

    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);
    tls_session peer_session;

    std::thread client_hello_reader;
    std::thread sender_a;
    std::thread sender_b;
    std::atomic<bool> client_hello_hook_entered(false);
    std::atomic<bool> client_hello_reader_started(false);
    std::atomic<bool> release_client_hello_hook(false);
    std::atomic<bool> server_flight_started(false);
    std::atomic<unsigned> senders_started(0);
    std::atomic<bool> senders_start(false);
    return_t client_hello_read_ret = errorcode_t::internal_error;
    return_t send_ret_a = errorcode_t::internal_error;
    return_t send_ret_b = errorcode_t::internal_error;
    size_t sent_a = 99;
    size_t sent_b = 99;
    tls_session* server_session = nullptr;
    uint64 initial_server_recordno = 0;

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the loopback TLS server listener");
        if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
            break;
        }

        sockaddr_in listen_address = {};
        socklen_t listen_address_size = sizeof(listen_address);
        int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
        _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
        if (0 != name_ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the raw TCP peer");
        if (errorcode_t::success != ret) {
            break;
        }

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the peer TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server socket context");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;  // owned by server_transport

        server_session = server_transport->handle.session;

        // Suppress the production status callback while seeding the established
        // state; the fixture's Finished status updates must not compose a flight.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });

        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 connection state");
        if (errorcode_t::success != ret) {
            break;
        }
        ret = test_configure_tls12_live_peer_session(peer_session);
        _test_case.test(ret, function_name, "seed the peer's matching TLS 1.2 connection state");
        if (errorcode_t::success != ret) {
            break;
        }

        auto send_handshake_wire = [&](tls_session*, binary_t& wire) -> return_t {
            server_flight_started.store(true, std::memory_order_release);
            size_t sent = 0;
            return_t wire_ret = server_socket.naive_tcp_server_socket::send(server_transport, (char*)wire.data(), wire.size(), &sent);
            if (errorcode_t::success != wire_ret) {
                return wire_ret;
            }
            if (sent != wire.size()) {
                return errorcode_t::send_failure;
            }
            return errorcode_t::success;
        };
        server_session->set_hook_change_session_status([&](tls_session* session, uint32 status) -> return_t {
            if (0 != (status & session_status_client_hello)) {
                client_hello_hook_entered.store(true, std::memory_order_release);
                while (false == release_client_hello_hook.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
            }
            // Preserve the production tls_accept() status callback: the test
            // adds a deterministic pause but must still compose/send the flight.
            return session->get_tls_composer()->session_status_changed(status, from_server, 1000, send_handshake_wire);
        });

        binary_t client_hello_wire;
        ret = test_write_tls12_renegotiation_client_hello_record(peer_session, client_hello_wire);
        _test_case.test(ret, function_name, "construct the protected RFC 5746 renegotiation ClientHello");
        if (errorcode_t::success != ret) {
            break;
        }

        auto send_all = [&](const binary_t& wire) -> bool {
            size_t offset = 0;
            while (offset < wire.size()) {
                size_t sent_bytes = 0;
                return_t send_result = peer_transport.send((const char*)wire.data() + offset, wire.size() - offset, &sent_bytes);
                if ((errorcode_t::success != send_result) || (0 == sent_bytes)) {
                    return false;
                }
                offset += sent_bytes;
            }
            return true;
        };

        auto receive_and_process = [&](const binary_t& expected_wire) -> return_t {
            binary_t received(expected_wire.size());
            size_t offset = 0;
            while (offset < received.size()) {
                size_t received_bytes = 0;
                return_t read_result =
                    server_socket.naive_tcp_server_socket::read(server_transport, 0, (char*)received.data() + offset, received.size() - offset, &received_bytes);
                if (errorcode_t::success != read_result) {
                    return read_result;
                }
                if (0 == received_bytes) {
                    return errorcode_t::closed;
                }
                offset += received_bytes;
            }
            if (received != expected_wire) {
                return errorcode_t::mismatch;
            }

            size_t input_size = received.size();
            return server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)received.data(), received.size(), &input_size);
        };

        const bool client_hello_sent = send_all(client_hello_wire);
        _test_case.assert(client_hello_sent, function_name, "send the protected renegotiation ClientHello over TCP");
        if (false == client_hello_sent) {
            break;
        }

        client_hello_reader = std::thread([&]() {
            client_hello_reader_started.store(true, std::memory_order_release);
            client_hello_read_ret = receive_and_process(client_hello_wire);
        });

        const auto reader_start_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while ((false == client_hello_reader_started.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < reader_start_deadline)) {
            std::this_thread::yield();
        }
        const bool client_hello_reader_started_ok = client_hello_reader_started.load(std::memory_order_acquire);
        _test_case.assert(client_hello_reader_started_ok, function_name, "start the peer ClientHello reader thread");
        if (false == client_hello_reader_started_ok) {
            release_client_hello_hook.store(true, std::memory_order_release);
            break;
        }

        const auto hook_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while ((false == client_hello_hook_entered.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < hook_deadline)) {
            std::this_thread::yield();
        }
        const bool client_hello_paused = client_hello_hook_entered.load(std::memory_order_acquire);
        _test_case.assert(client_hello_paused, function_name, "pause the peer ClientHello receive path inside its status callback");
        if (false == client_hello_paused) {
            release_client_hello_hook.store(true, std::memory_order_release);
            break;
        }

        sender_a = std::thread([&]() {
            while (false == senders_start.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            senders_started.fetch_add(1, std::memory_order_release);
            send_ret_a = server_socket.send(server_transport, "sender-a", 8, &sent_a);
        });
        sender_b = std::thread([&]() {
            while (false == senders_start.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            senders_started.fetch_add(1, std::memory_order_release);
            send_ret_b = server_socket.send(server_transport, "sender-b", 8, &sent_b);
        });

        senders_start.store(true, std::memory_order_release);
        const auto senders_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while ((2 != senders_started.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < senders_deadline)) {
            std::this_thread::yield();
        }
        const bool both_senders_entered = (2 == senders_started.load(std::memory_order_acquire));
        _test_case.assert(both_senders_entered, function_name, "start both application senders while peer ClientHello processing holds the TLS I/O lock");
        if (false == both_senders_entered) {
            release_client_hello_hook.store(true, std::memory_order_release);
            break;
        }

        release_client_hello_hook.store(true, std::memory_order_release);
        if (client_hello_reader.joinable()) {
            client_hello_reader.join();
        }
        _test_case.test(client_hello_read_ret, function_name, "finish processing the peer ClientHello after releasing both senders");
        if (errorcode_t::success != client_hello_read_ret) {
            break;
        }

        _test_case.assert(tls_flow_t::renegotiation == server_session->get_tls_protection().get_flow(), function_name,
                          "enter renegotiation flow after the peer ClientHello");
        _test_case.assert(0 != (server_session->get_session_status() & session_status_client_hello), function_name,
                          "publish the peer ClientHello status before the concurrent senders continue");

        const auto server_hello_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while ((false == server_flight_started.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < server_hello_deadline)) {
            std::this_thread::yield();
        }
        const bool server_flight_wrote_wire = server_flight_started.load(std::memory_order_acquire);
        _test_case.assert(server_flight_wrote_wire, function_name, "observe the production server-flight transport callback");

        initial_server_recordno = server_session->get_recordno(from_server);

        binary_t fatal_alert_wire;
        tls_record_alert fatal_alert(&peer_session, tls_alertlevel_t::fatal, tls_alertdesc_t::handshake_failure);
        ret = fatal_alert.write(from_client, fatal_alert_wire);
        _test_case.test(ret, function_name, "construct the protected peer fatal handshake_failure alert");
        if (errorcode_t::success != ret) {
            break;
        }

        const bool fatal_alert_sent = send_all(fatal_alert_wire);
        _test_case.assert(fatal_alert_sent, function_name, "send the protected fatal alert over the same TCP connection");
        if (true == fatal_alert_sent) {
            ret = receive_and_process(fatal_alert_wire);
            _test_case.assert(errorcode_t::handshake_failure == ret, function_name,
                              "surface the received fatal alert from the production TLS read path (actual return 0x%08x)", static_cast<uint32>(ret));
        } else {
            ret = errorcode_t::send_failure;
        }

        if (errorcode_t::success != ret) {
            server_session->mark_terminal();
            server_session->get_secure_prosumer()->notify_transport_closed();
        }
    } while (false);

    release_client_hello_hook.store(true, std::memory_order_release);
    if (client_hello_reader.joinable()) {
        client_hello_reader.join();
    }
    if ((sender_a.joinable() || sender_b.joinable()) && (nullptr != server_session) && (false == server_session->is_terminal())) {
        server_session->mark_terminal();
        server_session->get_secure_prosumer()->notify_transport_closed();
    }
    if (sender_a.joinable()) {
        sender_a.join();
    }
    if (sender_b.joinable()) {
        sender_b.join();
    }

    if (0 != senders_started.load(std::memory_order_acquire)) {
        _test_case.assert((nullptr != server_session) && server_session->is_terminal(), function_name, "terminalize the server session after the fatal peer response");
        if (nullptr != server_session) {
            _test_case.assert(initial_server_recordno == server_session->get_recordno(from_server), function_name,
                              "do not serialize an application record while peer renegotiation fails");
        }
        _test_case.assert(errorcode_t::disconnect == send_ret_a, function_name, "wake concurrent sender A with disconnect (actual return 0x%08x)",
                          static_cast<uint32>(send_ret_a));
        _test_case.assert(errorcode_t::disconnect == send_ret_b, function_name, "wake concurrent sender B with disconnect (actual return 0x%08x)",
                          static_cast<uint32>(send_ret_b));
        _test_case.assert(0 == sent_a, function_name, "report no application bytes sent by sender A after the fatal peer response");
        _test_case.assert(0 == sent_b, function_name, "report no application bytes sent by sender B after the fatal peer response");
    }

    peer_transport.close();
    if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

static void test_tls12_server_send_retires_after_peer_response_timeout_loopback_tcp() {
    // Scenario: a server application send reaches the TLS 1.2 reserve and
    // starts renegotiation; the peer receives HelloRequest but never answers.
    // Action: let the production composer wait expire on the real TCP socket.
    // Expected: timeout retires the TLS session, wakes secure readers, and
    // never retries or reports the original application payload as sent.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 peer response timeout retires a reserve-triggered server send over loopback TCP");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);

    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);

    std::thread sender;
    std::thread reader;
    tls_session* server_session = nullptr;
    return_t server_send_ret = errorcode_t::internal_error;
    return_t reader_ret = errorcode_t::internal_error;
    size_t server_sent = 99;
    size_t reader_bytes = 99;
    std::atomic<bool> reader_started(false);
    uint64 server_recordno_after_hello_request = 0;
    bool hello_request_received = false;

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the loopback TLS server listener");
        if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
            break;
        }

        sockaddr_in listen_address = {};
        socklen_t listen_address_size = sizeof(listen_address);
        int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
        _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
        if (0 != name_ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the raw TCP peer");
        if (errorcode_t::success != ret) {
            break;
        }

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the peer TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server socket context");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;
        server_session = server_transport->handle.session;

        // Suppress the production callback while seeding the established
        // connection state; restore its composer behavior before the test.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 state");
        if (errorcode_t::success != ret) {
            break;
        }

        auto server_send_wire = [&server_socket, server_transport](tls_session*, binary_t& wire) -> return_t {
            size_t sent = 0;
            return_t send_ret = server_socket.naive_tcp_server_socket::send(server_transport, (char*)wire.data(), wire.size(), &sent);
            if (errorcode_t::success != send_ret) {
                return send_ret;
            }
            return (sent == wire.size()) ? errorcode_t::success : errorcode_t::send_failure;
        };
        server_session->set_hook_param(server_transport);
        server_session->set_hook_change_session_status([server_send_wire](tls_session* current, uint32 status) -> return_t {
            return current->get_tls_composer()->session_status_changed(status, from_server, 1000, server_send_wire);
        });

        constexpr uint64 sequence_max = ~static_cast<uint64>(0);
        constexpr uint64 sequence_reserve = 65535;
        constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
        server_session->set_recordno(from_server, sequence_reserve_start);

        sender = std::thread([&]() {
            const char application_payload[] = "must-not-send";
            server_send_ret = server_socket.send(server_transport, application_payload, sizeof(application_payload) - 1, &server_sent);
        });

        auto read_exact = [&](char* output, size_t size) -> bool {
            size_t offset = 0;
            while (offset < size) {
                size_t received = 0;
                return_t read_ret = peer_transport.read(output + offset, size - offset, &received);
                if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                    return false;
                }
                if (0 == received) {
                    return false;
                }
                offset += received;
            }
            return true;
        };

        byte_t hello_request_header[5] = {};
        const bool header_read = read_exact((char*)hello_request_header, sizeof(hello_request_header));
        _test_case.assert(header_read, function_name, "receive the server HelloRequest record over TCP");
        if (false == header_read) {
            break;
        }

        const size_t hello_request_size = (static_cast<size_t>(hello_request_header[3]) << 8) | static_cast<size_t>(hello_request_header[4]);
        _test_case.assert((0x16 == hello_request_header[0]) && (0x03 == hello_request_header[1]) && (0x03 == hello_request_header[2]) && (0 != hello_request_size),
                          function_name, "receive a non-empty TLS 1.2 handshake record for HelloRequest");
        if ((0x16 != hello_request_header[0]) || (0x03 != hello_request_header[1]) || (0x03 != hello_request_header[2]) || (0 == hello_request_size)) {
            break;
        }

        byte_t hello_request_body[18432] = {};
        _test_case.assert(hello_request_size <= sizeof(hello_request_body), function_name, "keep the HelloRequest record within the TLS record limit");
        if (hello_request_size > sizeof(hello_request_body)) {
            break;
        }
        const bool body_read = read_exact((char*)hello_request_body, hello_request_size);
        _test_case.assert(body_read, function_name, "receive the complete HelloRequest record body");
        if (false == body_read) {
            break;
        }

        hello_request_received = true;
        server_recordno_after_hello_request = server_session->get_recordno(from_server);
        _test_case.assert(sequence_reserve_start + 1 == server_recordno_after_hello_request, function_name,
                          "consume exactly one old-key record for the server HelloRequest");

        // Start a real secure application reader while the server sender is
        // waiting for the peer. Timeout retirement must wake this blocked read.
        reader = std::thread([&]() {
            char plaintext[1] = {};
            reader_started.store(true, std::memory_order_release);
            reader_ret = server_session->get_secure_prosumer()->consume(SOCK_STREAM, 5000, plaintext, sizeof(plaintext), &reader_bytes, nullptr, nullptr);
        });
        while (true) {
            if (reader_started.load(std::memory_order_acquire)) {
                break;
            }
            std::this_thread::yield();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));

        // Deliberately send no ClientHello or alert. The production composer
        // must time out using the server socket's 1000 ms wait interval.
        sender.join();
        reader.join();
        _test_case.assert(errorcode_t::timeout == server_send_ret, function_name, "return timeout when the peer does not answer HelloRequest (actual return 0x%08x)",
                          static_cast<uint32>(server_send_ret));
        _test_case.assert((nullptr != server_session) && server_session->is_terminal(), function_name, "terminalize the server session after the peer-response timeout");
        _test_case.assert(0 == server_sent, function_name, "report no application bytes sent after timeout");
        _test_case.assert(server_recordno_after_hello_request == server_session->get_recordno(from_server), function_name,
                          "do not serialize an application record after the timed-out HelloRequest");
        _test_case.assert(errorcode_t::disconnect == reader_ret, function_name,
                          "wake the blocked secure application reader with disconnect after timeout retirement (actual return 0x%08x)", static_cast<uint32>(reader_ret));
        _test_case.assert(0 == reader_bytes, function_name, "deliver no application plaintext after timeout retirement");
        _test_case.assert(0 == test_count_fatal_alerts(*server_session, from_server), function_name,
                          "do not synthesize a fatal TLS alert for a local peer-response timeout");
    } while (false);

    if (sender.joinable()) {
        sender.join();
    }
    if (reader.joinable()) {
        reader.join();
    }
    if (hello_request_received && (nullptr != server_session)) {
        _test_case.assert(errorcode_t::timeout == server_send_ret, function_name, "complete the reserve-triggered sender with timeout");
        _test_case.assert(server_session->is_terminal(), function_name, "retire the timed-out TLS session");
        _test_case.assert(0 == server_sent, function_name, "do not report the application payload as sent");
    }

    peer_transport.close();
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    } else if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

static void test_tls12_server_send_retires_after_malformed_peer_client_hello_loopback_tcp() {
    // Scenario: a server application send reaches the TLS 1.2 reserve and
    // starts renegotiation; the peer answers with a protected ClientHello
    // whose RFC 5746 client Finished binding is incorrect.
    // Action: process that record through the production server socket read path.
    // Expected: return illegal_parameter, terminalize the session, wake the
    // waiting sender with disconnect, and never retry the application record.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 malformed peer ClientHello retires a reserve-triggered server send over loopback TCP");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);

    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);
    tls_session peer_session;

    std::thread sender;
    tls_session* server_session = nullptr;
    return_t server_send_ret = errorcode_t::internal_error;
    return_t malformed_read_ret = errorcode_t::internal_error;
    size_t server_sent = 99;
    uint64 server_recordno_after_hello_request = 0;
    bool hello_request_received = false;
    bool malformed_client_hello_sent = false;

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the loopback TLS server listener");
        if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
            break;
        }

        sockaddr_in listen_address = {};
        socklen_t listen_address_size = sizeof(listen_address);
        int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
        _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
        if (0 != name_ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the raw TCP peer");
        if (errorcode_t::success != ret) {
            break;
        }

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the peer TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server socket context");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;
        server_session = server_transport->handle.session;

        // Suppress the production callback while seeding the established
        // connection state; restore its composer behavior before the test.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 state");
        if (errorcode_t::success != ret) {
            break;
        }
        ret = test_configure_tls12_live_peer_session(peer_session);
        _test_case.test(ret, function_name, "seed the peer's matching TLS 1.2 record protection state");
        if (errorcode_t::success != ret) {
            break;
        }

        // Keep the ClientHello record cryptographically valid, but make only
        // its RFC 5746 binding disagree with the server's previous client Finished.
        peer_session.get_tls_protection().get_secrets().assign(tls_secret_t::client_verifydata, binary_t(12, 0x32));

        auto server_send_wire = [&server_socket, server_transport](tls_session*, binary_t& wire) -> return_t {
            size_t sent = 0;
            return_t send_ret = server_socket.naive_tcp_server_socket::send(server_transport, (char*)wire.data(), wire.size(), &sent);
            if (errorcode_t::success != send_ret) {
                return send_ret;
            }
            return (sent == wire.size()) ? errorcode_t::success : errorcode_t::send_failure;
        };
        server_session->set_hook_param(server_transport);
        server_session->set_hook_change_session_status([server_send_wire](tls_session* current, uint32 status) -> return_t {
            return current->get_tls_composer()->session_status_changed(status, from_server, 1000, server_send_wire);
        });

        constexpr uint64 sequence_max = ~static_cast<uint64>(0);
        constexpr uint64 sequence_reserve = 65535;
        constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
        server_session->set_recordno(from_server, sequence_reserve_start);

        sender = std::thread([&]() {
            const char application_payload[] = "must-not-send";
            server_send_ret = server_socket.send(server_transport, application_payload, sizeof(application_payload) - 1, &server_sent);
        });

        auto read_exact = [&](char* output, size_t size) -> bool {
            size_t offset = 0;
            while (offset < size) {
                size_t received = 0;
                return_t read_ret = peer_transport.read(output + offset, size - offset, &received);
                if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                    return false;
                }
                if (0 == received) {
                    return false;
                }
                offset += received;
            }
            return true;
        };

        byte_t hello_request_header[5] = {};
        const bool header_read = read_exact((char*)hello_request_header, sizeof(hello_request_header));
        _test_case.assert(header_read, function_name, "receive the server HelloRequest record over TCP");
        if (false == header_read) {
            break;
        }

        const size_t hello_request_size = (static_cast<size_t>(hello_request_header[3]) << 8) | static_cast<size_t>(hello_request_header[4]);
        _test_case.assert((0x16 == hello_request_header[0]) && (0x03 == hello_request_header[1]) && (0x03 == hello_request_header[2]) && (0 != hello_request_size),
                          function_name, "receive a non-empty TLS 1.2 handshake record for HelloRequest");
        if ((0x16 != hello_request_header[0]) || (0x03 != hello_request_header[1]) || (0x03 != hello_request_header[2]) || (0 == hello_request_size)) {
            break;
        }

        binary_t hello_request_wire(sizeof(hello_request_header) + hello_request_size);
        memcpy(hello_request_wire.data(), hello_request_header, sizeof(hello_request_header));
        const bool hello_request_body_read = read_exact((char*)hello_request_wire.data() + sizeof(hello_request_header), hello_request_size);
        _test_case.assert(hello_request_body_read, function_name, "receive the complete protected HelloRequest record");
        if (false == hello_request_body_read) {
            break;
        }
        hello_request_received = true;
        server_recordno_after_hello_request = server_session->get_recordno(from_server);
        _test_case.assert(sequence_reserve_start + 1 == server_recordno_after_hello_request, function_name,
                          "consume exactly one old-key record for the server HelloRequest");

        binary_t malformed_client_hello_wire;
        ret = test_write_tls12_renegotiation_client_hello_record(peer_session, malformed_client_hello_wire);
        _test_case.test(ret, function_name, "serialize a protected ClientHello with a mismatched RFC 5746 binding");
        if (errorcode_t::success != ret) {
            break;
        }

        size_t offset = 0;
        while (offset < malformed_client_hello_wire.size()) {
            size_t sent = 0;
            ret = peer_transport.send((const char*)malformed_client_hello_wire.data() + offset, malformed_client_hello_wire.size() - offset, &sent);
            if ((errorcode_t::success != ret) || (0 == sent)) {
                break;
            }
            offset += sent;
        }
        malformed_client_hello_sent = (errorcode_t::success == ret) && (offset == malformed_client_hello_wire.size());
        _test_case.assert(malformed_client_hello_sent, function_name, "send the malformed but correctly protected ClientHello over TCP");
        if (false == malformed_client_hello_sent) {
            break;
        }

        size_t input_size = malformed_client_hello_wire.size();
        malformed_read_ret = server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)malformed_client_hello_wire.data(),
                                                malformed_client_hello_wire.size(), &input_size);
        _test_case.assert(errorcode_t::illegal_parameter == malformed_read_ret, function_name,
                          "surface the RFC 5746 binding mismatch from the production TLS read path (actual return 0x%08x)", static_cast<uint32>(malformed_read_ret));
        _test_case.assert(1 == test_count_fatal_alert(*server_session, from_client, tls_alertdesc_t::illegal_parameter), function_name,
                          "queue one fatal illegal_parameter for the malformed ClientHello binding");
    } while (false);

    if (sender.joinable()) {
        sender.join();
    }

    if (hello_request_received && malformed_client_hello_sent) {
        _test_case.assert(errorcode_t::illegal_parameter == malformed_read_ret, function_name, "reject the malformed peer ClientHello with illegal_parameter");
        _test_case.assert((nullptr != server_session) && server_session->is_terminal(), function_name,
                          "terminalize the server session after the malformed peer handshake");
        _test_case.assert(errorcode_t::disconnect == server_send_ret, function_name, "wake the waiting application sender with disconnect (actual return 0x%08x)",
                          static_cast<uint32>(server_send_ret));
        _test_case.assert(0 == server_sent, function_name, "report no application bytes sent after the malformed peer handshake");
        if (nullptr != server_session) {
            _test_case.assert(server_recordno_after_hello_request == server_session->get_recordno(from_server), function_name,
                              "do not serialize a server application record after the malformed ClientHello");
        }
    }

    peer_transport.close();
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    } else if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

static void test_tls12_server_send_retires_after_server_flight_callback_failure_loopback_tcp() {
    // Scenario: a server application sender joins a peer-initiated TLS 1.2
    // renegotiation and waits for the peer ClientHello / server flight.
    // Action: the peer ClientHello crosses loopback TCP; the production
    // handshake composer is invoked, but its server-flight transport callback
    // deterministically reports send_failure.
    // Expected: the read path propagates the callback failure, terminalizes
    // the session, wakes the waiting sender with disconnect, and sends no
    // application payload. The established session is seeded; this is not a
    // complete TLS renegotiation interoperability test.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 server application send retires after server-flight callback failure over loopback TCP");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);
    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);
    tls_session peer_session;

    std::thread sender;
    std::atomic<bool> sender_started(false);
    std::atomic<bool> sender_finished(false);
    std::atomic<unsigned> server_flight_send_attempts(0);
    return_t send_ret = errorcode_t::internal_error;
    size_t sent = 99;
    tls_session* server_session = nullptr;
    uint64 initial_server_recordno = 0;

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the loopback TLS server listener");
        if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
            break;
        }

        sockaddr_in listen_address = {};
        socklen_t listen_address_size = sizeof(listen_address);
        int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
        _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
        if (0 != name_ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the raw TCP peer");
        if (errorcode_t::success != ret) {
            break;
        }

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the peer TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server socket context");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;

        server_session = server_transport->handle.session;
        // Avoid invoking the production hook while the test seeds the
        // established Finished state, then install a composer-backed callback.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 connection state");
        if (errorcode_t::success != ret) {
            break;
        }
        ret = test_configure_tls12_live_peer_session(peer_session);
        _test_case.test(ret, function_name, "seed the peer's matching TLS 1.2 connection state");
        if (errorcode_t::success != ret) {
            break;
        }

        // Model the state after the peer has initiated renegotiation but
        // before its ClientHello has been consumed. The sender must wait.
        server_session->get_tls_protection().set_flow(tls_flow_t::renegotiation);
        server_session->clear_session_status(session_status_client_finished | session_status_server_finished);
        server_session->set_hook_change_session_status([&server_flight_send_attempts](tls_session* session, uint32 status) -> return_t {
            return session->get_tls_composer()->session_status_changed(status, from_server, 1000, [&server_flight_send_attempts](tls_session*, binary_t&) -> return_t {
                server_flight_send_attempts.fetch_add(1, std::memory_order_acq_rel);
                return errorcode_t::send_failure;
            });
        });

        binary_t client_hello_wire;
        ret = test_write_tls12_renegotiation_client_hello_record(peer_session, client_hello_wire);
        _test_case.test(ret, function_name, "construct the protected RFC 5746 renegotiation ClientHello");
        if (errorcode_t::success != ret) {
            break;
        }

        auto send_all = [&](const binary_t& wire) -> bool {
            size_t offset = 0;
            while (offset < wire.size()) {
                size_t sent_bytes = 0;
                return_t send_result = peer_transport.send((const char*)wire.data() + offset, wire.size() - offset, &sent_bytes);
                if ((errorcode_t::success != send_result) || (0 == sent_bytes)) {
                    return false;
                }
                offset += sent_bytes;
            }
            return true;
        };

        auto receive_and_process = [&](const binary_t& expected_wire) -> return_t {
            binary_t received(expected_wire.size());
            size_t offset = 0;
            while (offset < received.size()) {
                size_t received_bytes = 0;
                return_t read_result =
                    server_socket.naive_tcp_server_socket::read(server_transport, 0, (char*)received.data() + offset, received.size() - offset, &received_bytes);
                if (errorcode_t::success != read_result) {
                    return read_result;
                }
                if (0 == received_bytes) {
                    return errorcode_t::closed;
                }
                offset += received_bytes;
            }
            if (received != expected_wire) {
                return errorcode_t::mismatch;
            }

            size_t input_size = received.size();
            return server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)received.data(), received.size(), &input_size);
        };

        initial_server_recordno = server_session->get_recordno(from_server);
        sender = std::thread([&]() {
            sender_started.store(true, std::memory_order_release);
            send_ret = server_socket.send(server_transport, "pending", 7, &sent);
            sender_finished.store(true, std::memory_order_release);
        });
        while (false == sender_started.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        _test_case.assert(false == sender_finished.load(std::memory_order_acquire), function_name,
                          "keep the application sender waiting for the peer ClientHello and server flight");

        const bool client_hello_sent = send_all(client_hello_wire);
        _test_case.assert(client_hello_sent, function_name, "send the protected renegotiation ClientHello over TCP");
        if (false == client_hello_sent) {
            break;
        }

        ret = receive_and_process(client_hello_wire);
        _test_case.assert(errorcode_t::send_failure == ret, function_name, "return the injected server-flight transport error (actual return 0x%08x)",
                          static_cast<uint32>(ret));
        _test_case.assert(1 == server_flight_send_attempts.load(std::memory_order_acquire), function_name, "attempt exactly one server-flight transport callback");
        _test_case.assert(server_session->is_terminal(), function_name, "terminalize the TLS session after server-flight transport failure");
        _test_case.assert(initial_server_recordno + 1 == server_session->get_recordno(from_server), function_name,
                          "serialize only the first server-flight record before the callback fails");
    } while (false);

    if ((nullptr != server_session) && (true == sender_started.load(std::memory_order_acquire)) && (false == sender_finished.load(std::memory_order_acquire))) {
        server_session->mark_terminal();
        server_session->get_secure_prosumer()->notify_transport_closed();
    }
    if (sender.joinable()) {
        sender.join();
    }

    if (true == sender_started.load(std::memory_order_acquire)) {
        _test_case.assert(errorcode_t::disconnect == send_ret, function_name, "wake the waiting application sender with disconnect (actual return 0x%08x)",
                          static_cast<uint32>(send_ret));
        _test_case.assert(0 == sent, function_name, "report no application bytes sent after server-flight callback failure");
    }

    peer_transport.close();
    if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

static void test_tls12_server_send_retires_after_server_flight_os_send_failure_loopback_tcp() {
    // Scenario: a server application sender joins a peer-initiated TLS 1.2
    // renegotiation and waits for the peer ClientHello / server flight.
    // Action: the peer sends a protected ClientHello over loopback TCP, then
    // closes with SO_LINGER(0) to reset the TCP connection before the parser
    // invokes the server-flight transport callback.
    // Expected: the real socket send fails at the OS boundary, the production
    // TLS read path propagates that failure and terminalizes the session, and
    // the waiting application sender sends no application data. The session
    // is seeded; this is not a complete renegotiation interoperability test.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 server application send retires after OS-level server-flight TCP send failure");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);
    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);
    tls_session peer_session;

    std::thread sender;
    std::atomic<bool> sender_started(false);
    std::atomic<bool> sender_finished(false);
    std::atomic<unsigned> server_flight_send_attempts(0);
    return_t send_ret = errorcode_t::internal_error;
    return_t server_flight_send_ret = errorcode_t::success;
    size_t sent = 99;
    tls_session* server_session = nullptr;
    uint64 initial_server_recordno = 0;
    bool peer_socket_aborted = false;

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the loopback TLS server listener");
        if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
            break;
        }

        sockaddr_in listen_address = {};
        socklen_t listen_address_size = sizeof(listen_address);
        int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
        _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
        if (0 != name_ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the raw TCP peer");
        if (errorcode_t::success != ret) {
            break;
        }

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the peer TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server socket context");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;

        server_session = server_transport->handle.session;
        // Temporarily suppress the production status hook while seeding the
        // established connection, then install a composer callback whose
        // transport operation is the real production TCP socket send.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 connection state");
        if (errorcode_t::success != ret) {
            break;
        }
        ret = test_configure_tls12_live_peer_session(peer_session);
        _test_case.test(ret, function_name, "seed the peer's matching TLS 1.2 connection state");
        if (errorcode_t::success != ret) {
            break;
        }

        server_session->get_tls_protection().set_flow(tls_flow_t::renegotiation);
        server_session->clear_session_status(session_status_client_finished | session_status_server_finished);
        server_session->set_hook_change_session_status([&](tls_session* session, uint32 status) -> return_t {
            return session->get_tls_composer()->session_status_changed(status, from_server, 1000, [&](tls_session*, binary_t& wire) -> return_t {
                server_flight_send_attempts.fetch_add(1, std::memory_order_acq_rel);
                size_t sent_bytes = 0;
                server_flight_send_ret = server_socket.naive_tcp_server_socket::send(server_transport, (const char*)wire.data(), wire.size(), &sent_bytes);
                if (errorcode_t::success != server_flight_send_ret) {
                    return server_flight_send_ret;
                }
                if (sent_bytes != wire.size()) {
                    server_flight_send_ret = errorcode_t::send_failure;
                    return server_flight_send_ret;
                }
                return errorcode_t::success;
            });
        });

        binary_t client_hello_wire;
        ret = test_write_tls12_renegotiation_client_hello_record(peer_session, client_hello_wire);
        _test_case.test(ret, function_name, "construct the protected RFC 5746 renegotiation ClientHello");
        if (errorcode_t::success != ret) {
            break;
        }

        initial_server_recordno = server_session->get_recordno(from_server);
        sender = std::thread([&]() {
            sender_started.store(true, std::memory_order_release);
            send_ret = server_socket.send(server_transport, "pending", 7, &sent);
            sender_finished.store(true, std::memory_order_release);
        });
        while (false == sender_started.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        _test_case.assert(false == sender_finished.load(std::memory_order_acquire), function_name,
                          "keep the application sender waiting for the peer ClientHello and server flight");

        size_t peer_sent = 0;
        while (peer_sent < client_hello_wire.size()) {
            size_t sent_bytes = 0;
            ret = peer_transport.send((const char*)client_hello_wire.data() + peer_sent, client_hello_wire.size() - peer_sent, &sent_bytes);
            if ((errorcode_t::success != ret) || (0 == sent_bytes)) {
                break;
            }
            peer_sent += sent_bytes;
        }
        _test_case.test(ret, function_name, "send the protected renegotiation ClientHello over TCP");
        _test_case.assert(client_hello_wire.size() == peer_sent, function_name, "send the complete ClientHello record");
        if ((errorcode_t::success != ret) || (client_hello_wire.size() != peer_sent)) {
            break;
        }

        // Read the complete ClientHello from the accepted TCP socket without
        // parsing it yet. This ensures the peer's reset cannot discard input
        // before the production TLS parser gets the already-buffered record.
        binary_t received(client_hello_wire.size());
        size_t received_offset = 0;
        while (received_offset < received.size()) {
            size_t received_bytes = 0;
            ret = server_socket.naive_tcp_server_socket::read(server_transport, 0, (char*)received.data() + received_offset, received.size() - received_offset,
                                                              &received_bytes);
            if (errorcode_t::success != ret) {
                break;
            }
            if (0 == received_bytes) {
                ret = errorcode_t::closed;
                break;
            }
            received_offset += received_bytes;
        }
        _test_case.test(ret, function_name, "receive the complete protected ClientHello before parsing it");
        _test_case.assert(received == client_hello_wire, function_name, "preserve the exact protected ClientHello bytes");
        if ((errorcode_t::success != ret) || (received != client_hello_wire)) {
            break;
        }

        struct linger reset_on_close = {};
        reset_on_close.l_onoff = 1;
        reset_on_close.l_linger = 0;
        int linger_ret = setsockopt(peer_transport.get_socket(), SOL_SOCKET, SO_LINGER, (const char*)&reset_on_close, (socklen_t)sizeof(reset_on_close));
        _test_case.assert(0 == linger_ret, function_name, "configure an abortive TCP close for the peer");
        if (0 != linger_ret) {
            break;
        }
#if defined __linux__
        int peer_close_ret = ::close(peer_transport.get_socket());
#elif defined _WIN32 || defined _WIN64
        int peer_close_ret = ::closesocket(peer_transport.get_socket());
#endif
        peer_socket_aborted = (0 == peer_close_ret);
        _test_case.assert(peer_socket_aborted, function_name, "abortively close the peer TCP socket with SO_LINGER(0)");
        if (false == peer_socket_aborted) {
            break;
        }

        // Wait until the server TCP stack reports the reset before processing
        // the buffered ClientHello and invoking the production socket send.
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(server_transport->fd, &readfds);
        timeval wait_reset = {};
        wait_reset.tv_sec = 3;
#if defined _WIN32 || defined _WIN64
        int select_ret = ::select(0, &readfds, nullptr, nullptr, &wait_reset);
#else
        int select_ret = ::select((int)server_transport->fd + 1, &readfds, nullptr, nullptr, &wait_reset);
#endif
        _test_case.assert((1 == select_ret) && FD_ISSET(server_transport->fd, &readfds), function_name, "observe the peer TCP reset on the server socket");
        if ((1 != select_ret) || (false == FD_ISSET(server_transport->fd, &readfds))) {
            break;
        }
        char reset_probe = 0;
        int probe_ret = ::recv(server_transport->fd, &reset_probe, 1, MSG_PEEK);
        _test_case.assert(-1 == probe_ret, function_name, "confirm the server socket reports the peer reset");
        if (-1 != probe_ret) {
            break;
        }

        size_t input_size = received.size();
        ret = server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)received.data(), received.size(), &input_size);
        _test_case.assert((errorcode_t::success != server_flight_send_ret) && (errorcode_t::send_failure != server_flight_send_ret), function_name,
                          "observe an OS send error rather than a synthesized short-write result");
        _test_case.assert(errorcode_t::success != ret, function_name, "return the server-flight socket send error from the production TLS read path");
        _test_case.assert(ret.error_code() == server_flight_send_ret.error_code(), function_name,
                          "propagate the exact OS send error through the production TLS read path");
        _test_case.assert(1 == server_flight_send_attempts.load(std::memory_order_acquire), function_name, "attempt exactly one server-flight TCP send");
        _test_case.assert(server_session->is_terminal(), function_name, "terminalize the TLS session after the OS send failure");
        _test_case.assert(initial_server_recordno + 1 == server_session->get_recordno(from_server), function_name,
                          "serialize only the first server-flight record before the TCP send fails");
    } while (false);

    if ((nullptr != server_session) && (true == sender_started.load(std::memory_order_acquire)) && (false == sender_finished.load(std::memory_order_acquire))) {
        server_session->mark_terminal();
        server_session->get_secure_prosumer()->notify_transport_closed();
    }
    if (sender.joinable()) {
        sender.join();
    }

    if (true == sender_started.load(std::memory_order_acquire)) {
        _test_case.assert(errorcode_t::disconnect == send_ret, function_name, "wake the waiting application sender with disconnect (actual return 0x%08x)",
                          static_cast<uint32>(send_ret));
        _test_case.assert(0 == sent, function_name, "report no application bytes sent after the OS send failure");
    }

    if (false == peer_socket_aborted) {
        peer_transport.close();
    }
    if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

static void test_tls12_server_send_retires_after_server_flight_short_tcp_write_loopback_tcp() {
    // Scenario: a server application sender joins a peer-initiated TLS 1.2
    // renegotiation and waits for the peer ClientHello / server flight.
    // Action: the peer sends a protected ClientHello over loopback TCP. The
    // server-flight callback deliberately submits only a prefix of the TLS
    // record to the real TCP socket send function.
    // Expected: the partial record is written to TCP, the callback detects
    // that fewer bytes than the complete TLS record were sent and returns
    // send_failure, and the production read path terminalizes the session.
    // The session is seeded; this is not a complete renegotiation test.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 server application send retires after a short server-flight TCP write");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);
    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);
    tls_session peer_session;

    std::thread sender;
    std::atomic<bool> sender_started(false);
    std::atomic<bool> sender_finished(false);
    std::atomic<unsigned> server_flight_send_attempts(0);
    return_t send_ret = errorcode_t::internal_error;
    return_t server_flight_send_ret = errorcode_t::success;
    size_t server_flight_wire_size = 0;
    size_t server_flight_sent_bytes = 0;
    binary_t server_flight_prefix;
    size_t sent = 99;
    tls_session* server_session = nullptr;
    uint64 initial_server_recordno = 0;

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the loopback TLS server listener");
        if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
            break;
        }

        sockaddr_in listen_address = {};
        socklen_t listen_address_size = sizeof(listen_address);
        int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
        _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
        if (0 != name_ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the raw TCP peer");
        if (errorcode_t::success != ret) {
            break;
        }

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the peer TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server socket context");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;

        server_session = server_transport->handle.session;
        // Temporarily suppress the production status hook while seeding the
        // established connection, then install a composer callback whose
        // transport operation is the real production TCP socket send.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 connection state");
        if (errorcode_t::success != ret) {
            break;
        }
        ret = test_configure_tls12_live_peer_session(peer_session);
        _test_case.test(ret, function_name, "seed the peer's matching TLS 1.2 connection state");
        if (errorcode_t::success != ret) {
            break;
        }

        server_session->get_tls_protection().set_flow(tls_flow_t::renegotiation);
        server_session->clear_session_status(session_status_client_finished | session_status_server_finished);
        server_session->set_hook_change_session_status([&](tls_session* session, uint32 status) -> return_t {
            return session->get_tls_composer()->session_status_changed(status, from_server, 1000, [&](tls_session*, binary_t& wire) -> return_t {
                server_flight_send_attempts.fetch_add(1, std::memory_order_acq_rel);
                if (wire.size() <= 1) {
                    return errorcode_t::invalid_parameter;
                }
                const size_t partial_size = wire.size() - 1;
                size_t sent_bytes = 0;
                server_flight_send_ret = server_socket.naive_tcp_server_socket::send(server_transport, (const char*)wire.data(), partial_size, &sent_bytes);
                server_flight_wire_size = wire.size();
                server_flight_sent_bytes = sent_bytes;
                server_flight_prefix.assign(wire.begin(), wire.begin() + sent_bytes);
                if (errorcode_t::success != server_flight_send_ret) {
                    return server_flight_send_ret;
                }
                if (sent_bytes != wire.size()) {
                    return errorcode_t::send_failure;
                }
                return errorcode_t::success;
            });
        });

        binary_t client_hello_wire;
        ret = test_write_tls12_renegotiation_client_hello_record(peer_session, client_hello_wire);
        _test_case.test(ret, function_name, "construct the protected RFC 5746 renegotiation ClientHello");
        if (errorcode_t::success != ret) {
            break;
        }

        initial_server_recordno = server_session->get_recordno(from_server);
        sender = std::thread([&]() {
            sender_started.store(true, std::memory_order_release);
            send_ret = server_socket.send(server_transport, "pending", 7, &sent);
            sender_finished.store(true, std::memory_order_release);
        });
        while (false == sender_started.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        _test_case.assert(false == sender_finished.load(std::memory_order_acquire), function_name,
                          "keep the application sender waiting for the peer ClientHello and server flight");

        size_t peer_sent = 0;
        while (peer_sent < client_hello_wire.size()) {
            size_t sent_bytes = 0;
            ret = peer_transport.send((const char*)client_hello_wire.data() + peer_sent, client_hello_wire.size() - peer_sent, &sent_bytes);
            if ((errorcode_t::success != ret) || (0 == sent_bytes)) {
                break;
            }
            peer_sent += sent_bytes;
        }
        _test_case.test(ret, function_name, "send the protected renegotiation ClientHello over TCP");
        _test_case.assert(client_hello_wire.size() == peer_sent, function_name, "send the complete ClientHello record");
        if ((errorcode_t::success != ret) || (client_hello_wire.size() != peer_sent)) {
            break;
        }

        // Read the complete ClientHello from the accepted TCP socket without
        // parsing it yet, so the production TLS parser can process the exact
        // buffered record after the peer has sent it.
        binary_t received(client_hello_wire.size());
        size_t received_offset = 0;
        while (received_offset < received.size()) {
            size_t received_bytes = 0;
            ret = server_socket.naive_tcp_server_socket::read(server_transport, 0, (char*)received.data() + received_offset, received.size() - received_offset,
                                                              &received_bytes);
            if (errorcode_t::success != ret) {
                break;
            }
            if (0 == received_bytes) {
                ret = errorcode_t::closed;
                break;
            }
            received_offset += received_bytes;
        }
        _test_case.test(ret, function_name, "receive the complete protected ClientHello before resetting the TCP peer");
        _test_case.assert(received == client_hello_wire, function_name, "preserve the exact protected ClientHello bytes");
        if ((errorcode_t::success != ret) || (received != client_hello_wire)) {
            break;
        }

        // Parse the buffered ClientHello. The status hook writes a strict
        // prefix of the first server-flight record to the peer TCP socket.
        size_t input_size = received.size();
        ret = server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)received.data(), received.size(), &input_size);
        _test_case.assert(errorcode_t::success == server_flight_send_ret, function_name, "the underlying TCP send accepts the deliberately shortened write");
        _test_case.assert((0 < server_flight_sent_bytes) && (server_flight_sent_bytes + 1 == server_flight_wire_size), function_name,
                          "write exactly all but the final byte of the TLS server-flight record");
        _test_case.assert(errorcode_t::send_failure == ret, function_name, "propagate send_failure when the server-flight TCP write is short");
        binary_t received_prefix(server_flight_sent_bytes);
        size_t received_prefix_offset = 0;
        while (received_prefix_offset < received_prefix.size()) {
            size_t received_bytes = 0;
            return_t read_ret =
                peer_transport.read((char*)received_prefix.data() + received_prefix_offset, received_prefix.size() - received_prefix_offset, &received_bytes);
            if (((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) || (0 == received_bytes)) {
                break;
            }
            received_prefix_offset += received_bytes;
        }
        _test_case.assert(received_prefix.size() == received_prefix_offset, function_name, "receive the partial TLS server-flight record prefix at the raw TCP peer");
        _test_case.assert(received_prefix == server_flight_prefix, function_name, "verify the exact prefix written before the short-write failure");
        _test_case.assert(1 == server_flight_send_attempts.load(std::memory_order_acquire), function_name, "attempt exactly one server-flight TCP send");
        _test_case.assert(server_session->is_terminal(), function_name, "terminalize the TLS session after the short TCP write");
        _test_case.assert(initial_server_recordno + 1 == server_session->get_recordno(from_server), function_name,
                          "serialize only the first server-flight record before the short write is reported");
    } while (false);

    if ((nullptr != server_session) && (true == sender_started.load(std::memory_order_acquire)) && (false == sender_finished.load(std::memory_order_acquire))) {
        server_session->mark_terminal();
        server_session->get_secure_prosumer()->notify_transport_closed();
    }
    if (sender.joinable()) {
        sender.join();
    }

    if (true == sender_started.load(std::memory_order_acquire)) {
        _test_case.assert(errorcode_t::disconnect == send_ret, function_name, "wake the waiting application sender with disconnect (actual return 0x%08x)",
                          static_cast<uint32>(send_ret));
        _test_case.assert(0 == sent, function_name, "report no application bytes sent after the short TCP write");
    }

    peer_transport.close();
    if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

static void test_tls12_server_send_retires_through_network_event_loop_loopback_tcp() {
    // Scenario: a real network_server owns an accepted TLS 1.2 session on
    // Linux epoll or Windows IOCP. The application send reaches the reserve
    // while local renegotiation is disabled.
    // Action: production retire_transport() marks the session terminal and
    // shuts down the accepted socket; the peer observes EOF and closes.
    // Expected: the platform event loop dispatches session_closed(), removes
    // the session mapping, emits one disconnect callback, and releases the
    // accepted socket_context_t through network_session destruction.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 reserve retirement closes the accepted socket through the network event loop");

    test_network_server_retirement_state state;
    test_network_server_socket server_socket(&state);
    network_server server;
    network_multiplexer_context_t* server_context = nullptr;
    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);

    bool server_open = false;
    bool peer_connected = false;
    return_t ret = errorcode_t::success;
    return_t send_ret = errorcode_t::internal_error;
    return_t peer_read_ret = errorcode_t::internal_error;
    size_t application_bytes_sent = 0;
    size_t peer_bytes_received = 0;

    server_conf conf;
    conf.set(netserver_config_t::serverconf_concurrent_event, 16);
    conf.set(netserver_config_t::serverconf_concurrent_tls_accept, 1);
    conf.set(netserver_config_t::serverconf_concurrent_network, 1);
    conf.set(netserver_config_t::serverconf_concurrent_consume, 1);

    do {
        ret = server.open(&server_context, AF_INET, 0, &server_socket, &conf, test_network_server_retirement_callback, &state);
        _test_case.test(ret, function_name, "open the real TLS network_server on an ephemeral loopback port");
        if (errorcode_t::success != ret) {
            break;
        }
        server_open = true;

        const uint16 listen_port = state.listen_port.load(std::memory_order_acquire);
        _test_case.assert(0 != listen_port, function_name, "capture the ephemeral listener port");
        if (0 == listen_port) {
            break;
        }

        ret = server.event_loop_run(server_context, 1);
        _test_case.test(ret, function_name, "start the platform network event loop");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", listen_port, 3);
        _test_case.test(ret, function_name, "connect a raw loopback TCP peer to the network_server");
        if (errorcode_t::success != ret) {
            break;
        }
        peer_connected = true;

        ret = state.connected.wait(3000);
        _test_case.test(ret, function_name, "wait for TLS accept and network_session registration");
        if (errorcode_t::success != ret) {
            break;
        }

        auto transport = state.transport.load(std::memory_order_acquire);
        auto session = state.session.load(std::memory_order_acquire);
        _test_case.assert((nullptr != transport) && (nullptr != session), function_name, "capture the accepted TLS socket context and session");
        if ((nullptr == transport) || (nullptr == session)) {
            break;
        }

        ret = test_configure_tls12_live_peer_session(*session);
        _test_case.test(ret, function_name, "seed the accepted TLS session with established TLS 1.2 state");
        if (errorcode_t::success != ret) {
            break;
        }

        // Force the production reserve path to retire rather than renegotiate.
        session->get_keyvalue().set(session_conf_enable_tls12_renegotiation, 0);
        constexpr uint64 sequence_max = ~static_cast<uint64>(0);
        constexpr uint64 sequence_reserve = 65535;
        constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
        session->set_recordno(from_server, sequence_reserve_start);

        const char application_payload[] = "must-not-send";
        send_ret = server_socket.send(transport, application_payload, sizeof(application_payload) - 1, &application_bytes_sent);
        _test_case.assert(errorcode_t::exceed == send_ret, function_name, "refuse the reserved application record and return exceed (actual 0x%08x)",
                          static_cast<uint32>(send_ret));
        _test_case.assert(0 == application_bytes_sent, function_name, "report zero application bytes sent");
        _test_case.assert(session->is_terminal(), function_name, "mark the TLS session terminal before event-loop retirement");

        // The production shutdown must be visible to the peer before it closes.
        char peer_buffer[16] = {};
        peer_read_ret = peer_transport.read(peer_buffer, sizeof(peer_buffer), &peer_bytes_received);
        _test_case.assert(errorcode_t::closed == peer_read_ret, function_name, "observe EOF from production socket shutdown (actual 0x%08x)",
                          static_cast<uint32>(peer_read_ret));
        _test_case.assert(0 == peer_bytes_received, function_name, "do not deliver the application payload to the peer");
        peer_transport.close();
        peer_connected = false;

        ret = state.disconnected.wait(3000);
        _test_case.test(ret, function_name, "receive the network_server disconnect callback from epoll/IOCP");
        ret = state.accepted_context_closed.wait(3000);
        _test_case.test(ret, function_name, "release the accepted socket_context_t after session_closed");
        _test_case.assert(1 == state.disconnect_count.load(std::memory_order_acquire), function_name, "dispatch exactly one disconnect callback");
        _test_case.assert(1 == state.accepted_context_close_count.load(std::memory_order_acquire), function_name, "close the accepted socket context exactly once");
    } while (false);

    if (true == peer_connected) {
        peer_transport.close();
    }
    if (true == server_open) {
        return_t close_ret = server.close(server_context);
        _test_case.test(close_ret, function_name, "stop the network_server and release its listener/event-loop resources");
        server_context = nullptr;
    }

    // server.close() joins the event-loop threads. Only then is it safe to
    // release the test's independent reference to the captured TLS session.
    auto retained_session = state.session.exchange(nullptr, std::memory_order_acq_rel);
    if (nullptr != retained_session) {
        retained_session->release();
    }
}

void testcase_gpt_loopback_tcp_tls12_retirement() {
    // Start with peer alert and response-timeout retirement.
    test_tls12_server_send_retires_after_peer_fatal_alert_loopback_tcp();
    test_tls12_server_send_retires_after_peer_response_timeout_loopback_tcp();
    // Exercise malformed peer input and server-flight callback failure.
    test_tls12_server_send_retires_after_malformed_peer_client_hello_loopback_tcp();
    test_tls12_server_send_retires_after_server_flight_callback_failure_loopback_tcp();
    // Move to operating-system send failures and short writes.
    test_tls12_server_send_retires_after_server_flight_os_send_failure_loopback_tcp();
    test_tls12_server_send_retires_after_server_flight_short_tcp_write_loopback_tcp();
    // Finish with full network-event-loop session retirement.
    test_tls12_server_send_retires_through_network_event_loop_loopback_tcp();
}
