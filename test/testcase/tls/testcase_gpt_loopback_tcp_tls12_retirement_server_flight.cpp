/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12_retirement_server_flight.cpp
 * @author GPT
 * @desc   TLS 1.2 server-flight callback and transport-send failure retirement over loopback TCP.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_loopback_tcp_tls12_helpers.hpp"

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

void testcase_gpt_loopback_tcp_tls12_retirement_server_flight() {
    test_tls12_server_send_retires_after_server_flight_callback_failure_loopback_tcp();
    test_tls12_server_send_retires_after_server_flight_os_send_failure_loopback_tcp();
    test_tls12_server_send_retires_after_server_flight_short_tcp_write_loopback_tcp();
}
