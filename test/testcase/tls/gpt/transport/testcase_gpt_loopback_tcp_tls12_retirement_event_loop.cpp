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
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(1 == state.disconnect_count.load(std::memory_order_acquire), function_name, "dispatch exactly one disconnect callback");

        // Drop the observation reference so network_session destruction can
        // invoke the adapter close callback before this test waits for it.
        auto retained_session = state.session.exchange(nullptr, std::memory_order_acq_rel);
        if (nullptr != retained_session) {
            retained_session->release();
        }
        ret = state.accepted_context_closed.wait(3000);
        _test_case.test(ret, function_name, "release the accepted socket_context_t after session_closed");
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

    // server.close() joins the event-loop threads after session retirement.
    // The captured TLS session reference was released before awaiting adapter close.
}

void testcase_gpt_loopback_tcp_tls12_retirement_event_loop() { test_tls12_server_send_retires_through_network_event_loop_loopback_tcp(); }
