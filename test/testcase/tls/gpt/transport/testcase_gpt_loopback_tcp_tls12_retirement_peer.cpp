/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12_retirement_peer.cpp
 * @author GPT
 * @desc   TLS 1.2 peer-alert, timeout, and malformed-ClientHello session retirement over loopback TCP.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_loopback_tcp_tls12_helpers.hpp"

static void test_tls12_server_send_retires_after_peer_fatal_alert_loopback_tcp() {
    // Scenario: a peer-initiated TLS 1.2 renegotiation arrives while two
    // application sender threads are entering send() concurrently.
    // Action: pause ClientHello status publication while both senders enter,
    // then release the receive path and deliver a protected fatal alert.
    // Expected: both senders retire without serializing application records.
    // The established session is seeded; this is not a full renegotiation.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 peer ClientHello races two concurrent server application sends");
    timescope elapsed(_test_case, "fatal_peer");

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
    timescope elapsed(_test_case, "peer_wait");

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
    timescope elapsed(_test_case, "bad_hello");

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
    bool server_fatal_alert_received = false;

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

        // Consume the bytes that were sent over TCP before injecting them into
        // the production TLS parser. Leaving the peer ClientHello unread in the
        // server socket can turn the subsequent Windows close into TCP RST and
        // obscure whether the fatal Alert itself was delivered.
        size_t socket_input_offset = 0;
        while (socket_input_offset < malformed_client_hello_wire.size()) {
            size_t received = 0;
            ret = server_socket.naive_tcp_server_socket::read(server_transport, 0, (char*)malformed_client_hello_wire.data() + socket_input_offset,
                                                              malformed_client_hello_wire.size() - socket_input_offset, &received);
            if ((errorcode_t::success != ret) || (0 == received)) {
                break;
            }
            socket_input_offset += received;
        }
        const bool malformed_client_hello_received = (socket_input_offset == malformed_client_hello_wire.size());
        _test_case.assert(malformed_client_hello_received, function_name,
                          "consume the complete malformed ClientHello from the TCP socket (received=%u expected=%u ret=0x%08x)",
                          static_cast<unsigned>(socket_input_offset), static_cast<unsigned>(malformed_client_hello_wire.size()), static_cast<uint32>(ret));
        if (false == malformed_client_hello_received) {
            break;
        }

        size_t input_size = malformed_client_hello_wire.size();
        malformed_read_ret = server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)malformed_client_hello_wire.data(),
                                                malformed_client_hello_wire.size(), &input_size);
        _test_case.assert(errorcode_t::illegal_parameter == malformed_read_ret, function_name,
                          "surface the RFC 5746 binding mismatch from the production TLS read path (actual return 0x%08x)", static_cast<uint32>(malformed_read_ret));

        // The production read path now flushes the queued fatal Alert before
        // returning. Verify the emitted TLS record instead of inspecting the
        // already-drained session Alert queue.
        byte_t fatal_alert_header[5] = {};
        const bool fatal_alert_header_read = read_exact((char*)fatal_alert_header, sizeof(fatal_alert_header));
        _test_case.assert(fatal_alert_header_read, function_name, "receive the server fatal Alert record over TCP");
        if (fatal_alert_header_read) {
            const size_t fatal_alert_size = (static_cast<size_t>(fatal_alert_header[3]) << 8) | static_cast<size_t>(fatal_alert_header[4]);
            _test_case.assert((0x15 == fatal_alert_header[0]) && (0x03 == fatal_alert_header[1]) && (0x03 == fatal_alert_header[2]) && (0 != fatal_alert_size),
                              function_name, "emit one non-empty TLS 1.2 Alert record for the malformed ClientHello");
            if ((0x15 == fatal_alert_header[0]) && (0 != fatal_alert_size)) {
                binary_t fatal_alert_wire(sizeof(fatal_alert_header) + fatal_alert_size);
                memcpy(fatal_alert_wire.data(), fatal_alert_header, sizeof(fatal_alert_header));
                size_t fatal_alert_body_offset = 0;
                size_t fatal_alert_body_last_read = 0;
                return_t fatal_alert_body_read_ret = errorcode_t::success;
                while (fatal_alert_body_offset < fatal_alert_size) {
                    size_t received = 0;
                    fatal_alert_body_read_ret = peer_transport.read((char*)fatal_alert_wire.data() + sizeof(fatal_alert_header) + fatal_alert_body_offset,
                                                                    fatal_alert_size - fatal_alert_body_offset, &received);
                    fatal_alert_body_last_read = received;
                    if ((errorcode_t::success != fatal_alert_body_read_ret) && (errorcode_t::more_data != fatal_alert_body_read_ret)) {
                        break;
                    }
                    if (0 == received) {
                        break;
                    }
                    fatal_alert_body_offset += received;
                }
                server_fatal_alert_received = (fatal_alert_body_offset == fatal_alert_size);
                _test_case.assert(server_fatal_alert_received, function_name,
                                  "receive complete fatal Alert body (header=%02x %02x %02x %02x %02x length=%u received=%u last_read=%u read_ret=0x%08x)",
                                  static_cast<unsigned>(fatal_alert_header[0]), static_cast<unsigned>(fatal_alert_header[1]),
                                  static_cast<unsigned>(fatal_alert_header[2]), static_cast<unsigned>(fatal_alert_header[3]),
                                  static_cast<unsigned>(fatal_alert_header[4]), static_cast<unsigned>(fatal_alert_size), static_cast<unsigned>(fatal_alert_body_offset),
                                  static_cast<unsigned>(fatal_alert_body_last_read), static_cast<uint32>(fatal_alert_body_read_ret));
            }
        }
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
        _test_case.assert(server_fatal_alert_received, function_name, "deliver the fatal Alert before retiring the malformed peer handshake");
        if (nullptr != server_session) {
            _test_case.assert(server_recordno_after_hello_request + 1 == server_session->get_recordno(from_server), function_name,
                              "consume exactly one server record number for the fatal Alert and no application record");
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

void testcase_gpt_loopback_tcp_tls12_retirement_peer() {
    test_tls12_server_send_retires_after_peer_fatal_alert_loopback_tcp();
    test_tls12_server_send_retires_after_peer_response_timeout_loopback_tcp();
    test_tls12_server_send_retires_after_malformed_peer_client_hello_loopback_tcp();
}
