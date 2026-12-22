/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12_retirement_event_loop.cpp
 * @author GPT
 * @desc   TLS 1.2 session retirement through the production network event loop.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_loopback_tcp_tls12_helpers.hpp"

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
    size_t peer_bytes_received = 0;
    size_t application_bytes_sent = 0;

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

        ret = server.consumer_loop_run(server_context, 1);
        _test_case.test(ret, function_name, "start the network session consumer loop");
        if (errorcode_t::success != ret) {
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

#if defined(_WIN32) || defined(_WIN64)
static void test_tls12_network_session_send_completes_over_iocp_loopback_tcp() {
    const char* function_name = __FUNCTION__;
    _test_case.begin("Trial TLS 1.2 Network Session Send reaches the loopback peer through IOCP and decrypts as application data");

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
    const binary_t payload{'i', 'o', 'c', 'p', '-', 't', 'l', 's'};

    tls_session peer_session;
    ret = test_configure_tls12_live_peer_session(peer_session);
    _test_case.test(ret, function_name, "prepare the matching TLS 1.2 peer read state");
    if (errorcode_t::success != ret) {
        return;
    }

    server_conf conf;
    conf.set(netserver_config_t::serverconf_concurrent_event, 16);
    conf.set(netserver_config_t::serverconf_concurrent_tls_accept, 1);
    conf.set(netserver_config_t::serverconf_concurrent_network, 1);
    conf.set(netserver_config_t::serverconf_concurrent_consume, 1);

    do {
        ret = server.open(&server_context, AF_INET, 0, &server_socket, &conf, test_network_server_retirement_callback, &state);
        _test_case.test(ret, function_name, "open the Trial TLS network_server on an ephemeral loopback port");
        if (errorcode_t::success != ret) {
            break;
        }
        server_open = true;

        const uint16 listen_port = state.listen_port.load(std::memory_order_acquire);
        _test_case.assert(0 != listen_port, function_name, "capture the ephemeral listener port");
        if (0 == listen_port) {
            break;
        }

        ret = server.consumer_loop_run(server_context, 1);
        _test_case.test(ret, function_name, "start the Network Session consumer loop");
        if (errorcode_t::success != ret) {
            break;
        }
        ret = server.event_loop_run(server_context, 1);
        _test_case.test(ret, function_name, "start the Windows IOCP event loop");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", listen_port, 3);
        _test_case.test(ret, function_name, "connect the loopback TCP peer");
        if (errorcode_t::success != ret) {
            break;
        }
        peer_connected = true;

        ret = state.connected.wait(3000);
        _test_case.test(ret, function_name, "wait for TLS accept and Network Session registration");
        if (errorcode_t::success != ret) {
            break;
        }

        auto tls = state.session.load(std::memory_order_acquire);
        auto network = state.network.load(std::memory_order_acquire);
        _test_case.assert((nullptr != tls) && (nullptr != network), function_name, "capture the accepted TLS and Network Session objects");
        if ((nullptr == tls) || (nullptr == network)) {
            break;
        }

        // This isolates the established-session IOCP Send path; the TLS record
        // state is seeded, so this is not a full ClientHello/handshake test.
        ret = test_configure_tls12_live_peer_session(*tls);
        _test_case.test(ret, function_name, "seed the accepted server TLS 1.2 session state");
        if (errorcode_t::success != ret) {
            break;
        }

        send_ret = network->send(payload.data(), payload.size());
        _test_case.assert(errorcode_t::success == send_ret, function_name, "queue application plaintext through Network Session Send (actual 0x%08x)",
                          static_cast<uint32>(send_ret));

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

        byte_t header[5] = {};
        const bool header_read = read_exact((char*)header, sizeof(header));
        _test_case.assert(header_read, function_name, "receive the TLS record header from the IOCP-managed socket");
        if (header_read) {
            const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | static_cast<size_t>(header[4]);
            const bool valid_header = (0x17 == header[0]) && (0x03 == header[1]) && (0x03 == header[2]) && (0 != fragment_size);
            _test_case.assert(valid_header, function_name, "receive a non-empty TLS 1.2 application-data record");
            if (valid_header) {
                binary_t wire(sizeof(header) + fragment_size);
                memcpy(wire.data(), header, sizeof(header));
                const bool body_read = read_exact((char*)wire.data() + sizeof(header), fragment_size);
                _test_case.assert(body_read, function_name, "receive the complete protected record body");
                if (body_read) {
                    tls_record_application_data reader(&peer_session);
                    size_t consumed = 0;
                    ret = reader.read(from_server, wire.data(), wire.size(), consumed);
                    _test_case.test(ret, function_name, "authenticate and decrypt the IOCP-delivered TLS record");
                    _test_case.assert((errorcode_t::success == ret) && (wire.size() == consumed), function_name, "consume the complete protected record");
                    _test_case.assert(payload == reader.get_binary(), function_name, "recover the exact Network Session plaintext");
                }
            }
        }

        _test_case.assert(1 == tls->get_recordno(from_server), function_name, "advance the server TLS write sequence exactly once");
        _test_case.assert(1 == peer_session.get_recordno(from_server), function_name, "advance the peer TLS read sequence exactly once");
    } while (false);

    if (peer_connected) {
        peer_transport.close();
        peer_connected = false;
    }
    if (server_open) {
        return_t disconnect_ret = state.disconnected.wait(3000);
        _test_case.test(disconnect_ret, function_name, "observe IOCP Session disconnect after the peer closes");
        return_t close_ret = server.close(server_context);
        _test_case.test(close_ret, function_name, "stop IOCP and retire the accepted TLS Network Session");
        server_context = nullptr;
    }

    state.network.store(nullptr, std::memory_order_release);
    auto retained_tls = state.session.exchange(nullptr, std::memory_order_acq_rel);
    if (retained_tls) {
        retained_tls->release();
    }
}
#endif

void testcase_gpt_loopback_tcp_tls12_retirement_event_loop() {
    test_tls12_server_send_retires_through_network_event_loop_loopback_tcp();
#if defined(_WIN32) || defined(_WIN64)
    test_tls12_network_session_send_completes_over_iocp_loopback_tcp();
#endif
}
