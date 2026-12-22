/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_finished.cpp
 * @author GPT
 * @desc   TLS 1.3 Finished-failure and network-session retirement loopback tests.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_loopback_tcp_common.hpp"

static return_t test_configure_tls13_live_finished_session(tls_session& session) {
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::one_rtt);
    protection.use_pre_master_secret(true);
    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::s_hs_traffic, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::c_hs_traffic, binary_t(32, 0x22));
    secrets.assign(tls_secret_t::s_ap_traffic, binary_t(32, 0x33));
    secrets.assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x44));
    secrets.assign(tls_secret_t::application, binary_t(32, 0x99));
    secrets.assign(tls_secret_t::handshake_server_key, binary_t(16, 0x55));
    secrets.assign(tls_secret_t::handshake_server_iv, binary_t(12, 0x66));
    secrets.assign(tls_secret_t::handshake_client_key, binary_t(16, 0x77));
    secrets.assign(tls_secret_t::handshake_client_iv, binary_t(12, 0x88));
    session.update_session_status(session_status_server_hello);
    session.update_session_status(session_status_encrypted_extensions);
    session.get_keyvalue().set(session_client_psk_identity_count, 1);
    session.get_keyvalue().set(session_server_psk_selected_identity, 0);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::encrypted_extensions);
    session.get_session_info(from_server).begin_protection();
    session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    session.get_session_info(from_client).begin_protection();
    session.set_recordno(from_server, 0);
    session.set_recordno(from_client, 0);
    return errorcode_t::success;
}

class test_tls13_corrupt_finished : public tls_handshake_finished {
   public:
    explicit test_tls13_corrupt_finished(tls_session* session) : tls_handshake_finished(session) {}

   protected:
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin) override {
        return_t ret = tls_handshake_finished::do_write_body(dir, bin);
        if ((errorcode_t::success == ret) && (false == bin.empty())) {
            bin.back() ^= 0x01;
        }
        return ret;
    }
};

static return_t test_write_tls13_corrupt_finished_record(tls_session& session, tls_direction_t dir, binary_t& wire) {
    tls_record_builder builder;
    auto record = builder.set(&session).set(tls_content_type_t::handshake).set(dir).construct().build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }
    *record << new test_tls13_corrupt_finished(&session);
    return_t ret = record->write(dir, wire);
    record->release();
    return ret;
}

static return_t test_write_tls13_finished_record(tls_session& session, tls_direction_t dir, binary_t& wire) {
    tls_record_builder builder;
    auto record = builder.set(&session).set(tls_content_type_t::handshake).set(dir).construct().build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }
    *record << new tls_handshake_finished(&session);
    return_t ret = record->write(dir, wire);
    record->release();
    return ret;
}

class test_live_tls13_finished_client_socket : public trial_tls_client_socket {
   public:
    test_live_tls13_finished_client_socket() : trial_tls_client_socket(tls1_3), _secure_result(static_cast<uint32>(errorcode_t::unexpected)) {}

    return_t wait_for_secure_result(uint32 wto = 3000) { return _secure_completed.wait(wto); }
    return_t secure_result() const { return static_cast<return_t>(_secure_result.load(std::memory_order_acquire)); }

   protected:
    virtual return_t do_handshake() override { return test_configure_tls13_live_finished_session(*get_session()); }

    virtual return_t do_secure() override {
        return_t ret = secure_client_socket::do_secure();
        _secure_result.store(static_cast<uint32>(ret), std::memory_order_release);
        _secure_completed.signal();
        return ret;
    }

   private:
    semaphore _secure_completed;
    std::atomic<uint32> _secure_result;
};

static void test_tls13_client_finished_failure_sends_protected_alert_loopback_tcp() {
    // Scenario: the TLS client receives a protected Server Finished with invalid verify_data over TCP.
    // Action: the production secure-client consumer verifies Finished and flushes its queued fatal alert.
    // Expected: the peer receives a protected TLS 1.3 decrypt_error, and the client reader is disconnected.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 client sends protected decrypt_error after invalid Server Finished over loopback TCP");

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    test_live_tls13_finished_client_socket client;
    client.set_wto(3000);
    bool client_connected = false;

    return_t ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open the loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
        return;
    }

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        listener.close(listen_context);
        return;
    }

    ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
    _test_case.test(ret, function_name, "connect the TLS client and seed its established handshake-protection state");
    if (errorcode_t::success != ret) {
        listener.close(listen_context);
        return;
    }
    client_connected = true;

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the raw TCP peer");
    if (errorcode_t::success != ret) {
        client.close();
        listener.close(listen_context);
        return;
    }
    socket_context_t peer_transport(accepted_socket, closesocket_ondestroy);

    tls_session peer_session;
    ret = test_configure_tls13_live_finished_session(peer_session);
    _test_case.test(ret, function_name, "configure the matching TLS 1.3 peer traffic keys");
    binary_t invalid_finished_wire;
    if (errorcode_t::success == ret) {
        ret = test_write_tls13_corrupt_finished_record(peer_session, from_server, invalid_finished_wire);
    }
    _test_case.test(ret, function_name, "construct a protected Server Finished with only verify_data corrupted");

    if (errorcode_t::success == ret) {
        size_t offset = 0;
        while (offset < invalid_finished_wire.size()) {
            size_t sent = 0;
            ret = listener.send(&peer_transport, (const char*)invalid_finished_wire.data() + offset, invalid_finished_wire.size() - offset, &sent);
            if ((errorcode_t::success != ret) || (0 == sent)) {
                break;
            }
            offset += sent;
        }
        _test_case.assert((errorcode_t::success == ret) && (invalid_finished_wire.size() == offset), function_name,
                          "send the complete corrupted Finished record over TCP");
    }

    if (errorcode_t::success == ret) {
        ret = client.wait_for_secure_result(5000);
        _test_case.test(ret, function_name, "wait for the production TLS client receive path to process the corrupted Finished");
        if (errorcode_t::success == ret) {
            const return_t secure_result = client.secure_result();
            if (errorcode_t::verification_failure != secure_result) {
                const std::string message =
                    "expected verification_failure after Finished verify_data rejection; actual return code=" + std::to_string(static_cast<uint32>(secure_result));
                _test_case.assert(false, function_name, message.c_str());
                ret = secure_result;
            }
        }
    }

    binary_t alert_wire;
    if (errorcode_t::success == ret) {
        return_t ready_ret = wait_socket(peer_transport.fd, 3000, SOCK_WAIT_READABLE);
        _test_case.test(ready_ret, function_name, "wait for the client protected fatal alert on the accepted TCP socket");
        if (errorcode_t::success != ready_ret) {
            ret = ready_ret;
        }
    }
    if (errorcode_t::success == ret) {
        byte_t header[5] = {};
        size_t offset = 0;
        while (offset < sizeof(header)) {
            return_t ready_ret = wait_socket(peer_transport.fd, 3000, SOCK_WAIT_READABLE);
            if (errorcode_t::success != ready_ret) {
                ret = ready_ret;
                break;
            }
            size_t received = 0;
            return_t read_ret = listener.read(&peer_transport, 0, (char*)header + offset, sizeof(header) - offset, &received);
            if (((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) || (0 == received)) {
                ret = read_ret;
                break;
            }
            ret = errorcode_t::success;
            offset += received;
        }
        if ((errorcode_t::success == ret) && (sizeof(header) == offset)) {
            const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | header[4];
            alert_wire.resize(sizeof(header) + fragment_size);
            memcpy(alert_wire.data(), header, sizeof(header));
            offset = 0;
            while (offset < fragment_size) {
                return_t ready_ret = wait_socket(peer_transport.fd, 3000, SOCK_WAIT_READABLE);
                if (errorcode_t::success != ready_ret) {
                    ret = ready_ret;
                    break;
                }
                size_t received = 0;
                return_t read_ret = listener.read(&peer_transport, 0, (char*)alert_wire.data() + sizeof(header) + offset, fragment_size - offset, &received);
                if (((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) || (0 == received)) {
                    ret = read_ret;
                    break;
                }
                ret = errorcode_t::success;
                offset += received;
            }
            if ((errorcode_t::success != ret) || (fragment_size != offset)) {
                alert_wire.clear();
            }
        }
    }

    if (errorcode_t::success == ret) {
        _test_case.assert(false == alert_wire.empty(), function_name, "receive the client's fatal alert record over TCP");
    }
    if ((errorcode_t::success == ret) && (false == alert_wire.empty())) {
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == alert_wire[0], function_name,
                          "send the TLS 1.3 alert using the protected application_data outer type");
        tls_records alert_records;
        ret = alert_records.read(&peer_session, from_client, alert_wire);
        _test_case.test(ret, function_name, "authenticate and decode the protected client alert");
        _test_case.assert(peer_session.is_terminal(), function_name, "make the peer terminal after receiving fatal decrypt_error");
        _test_case.assert(1 == test_count_fatal_alert(peer_session, from_client, tls_alertdesc_t::decrypt_error), function_name,
                          "deliver exactly one fatal decrypt_error to the peer");
    }

    if (errorcode_t::success == ret) {
        _test_case.assert(client.get_session()->is_terminal(), function_name, "terminalize the client after Finished verification failure");
        char plaintext[8] = {};
        size_t plaintext_size = 0;
        return_t read_ret = client.read(plaintext, sizeof(plaintext), &plaintext_size);
        _test_case.assert(errorcode_t::disconnect == read_ret, function_name, "wake client application readers with disconnect after terminalization");
    }

    if (true == client_connected) {
        client.close();
    }
    listener.close(listen_context);
}

static void test_tls13_server_finished_failure_retires_network_session_loopback_tcp() {
    // Scenario: the platform network event loop owns an established TLS 1.3 server session.
    // Action: receive a protected Client Finished with invalid verify_data, send the fatal alert,
    // and let the normal read-error path retire the accepted network_session.
    // Expected: the peer receives protected decrypt_error, one disconnect is dispatched,
    // and the accepted socket_context_t is closed exactly once.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 invalid Client Finished sends decrypt_error and retires the network session");

    test_network_server_retirement_state state;
    test_network_server_socket server_socket(&state);
    network_server server;
    network_multiplexer_context_t* server_context = nullptr;
    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);

    bool server_open = false;
    bool peer_connected = false;
    return_t ret = errorcode_t::success;

    server_conf conf;
    conf.set(netserver_config_t::serverconf_concurrent_event, 16);
    conf.set(netserver_config_t::serverconf_concurrent_tls_accept, 1);
    conf.set(netserver_config_t::serverconf_concurrent_network, 1);
    conf.set(netserver_config_t::serverconf_concurrent_consume, 1);

    do {
        ret = server.open(&server_context, AF_INET, 0, &server_socket, &conf, test_network_server_retirement_callback, &state);
        _test_case.test(ret, function_name, "open the real TLS network_server");
        if (errorcode_t::success != ret) {
            break;
        }
        server_open = true;

        const uint16 listen_port = state.listen_port.load(std::memory_order_acquire);
        _test_case.assert(0 != listen_port, function_name, "capture the ephemeral TLS listener port");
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
        _test_case.test(ret, function_name, "connect the raw TLS 1.3 peer");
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
        auto server_session = state.session.load(std::memory_order_acquire);
        _test_case.assert((nullptr != transport) && (nullptr != server_session), function_name, "capture the accepted TLS socket context and session");
        if ((nullptr == transport) || (nullptr == server_session)) {
            break;
        }

        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls13_live_finished_session(*server_session);
        _test_case.test(ret, function_name, "seed the accepted server's TLS 1.3 handshake-protection state");
        if (errorcode_t::success != ret) {
            break;
        }

        tls_session peer_session;
        ret = test_configure_tls13_live_finished_session(peer_session);
        _test_case.test(ret, function_name, "configure the peer's matching TLS 1.3 traffic keys");
        if (errorcode_t::success != ret) {
            break;
        }

        binary_t server_finished_wire;
        ret = test_write_tls13_finished_record(*server_session, from_server, server_finished_wire);
        _test_case.test(ret, function_name, "construct the protected Server Finished and activate the server application epoch");
        if (errorcode_t::success != ret) {
            break;
        }

        size_t sent_offset = 0;
        while (sent_offset < server_finished_wire.size()) {
            size_t sent = 0;
            ret = server_socket.naive_tcp_server_socket::send(transport, (const char*)server_finished_wire.data() + sent_offset,
                                                              server_finished_wire.size() - sent_offset, &sent);
            if ((errorcode_t::success != ret) || (0 == sent)) {
                break;
            }
            sent_offset += sent;
        }
        _test_case.assert((errorcode_t::success == ret) && (server_finished_wire.size() == sent_offset), function_name,
                          "send the protected Server Finished through the accepted TCP socket");
        if (errorcode_t::success != ret) {
            break;
        }

        binary_t received_server_finished(server_finished_wire.size());
        size_t received_offset = 0;
        while (received_offset < received_server_finished.size()) {
            size_t received = 0;
            return_t read_ret =
                peer_transport.read((char*)received_server_finished.data() + received_offset, received_server_finished.size() - received_offset, &received);
            if (((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) || (0 == received)) {
                ret = read_ret;
                break;
            }
            received_offset += received;
        }
        _test_case.assert((errorcode_t::success == ret) && (received_server_finished == server_finished_wire), function_name,
                          "receive the exact protected Server Finished bytes at the peer");
        if (errorcode_t::success != ret) {
            break;
        }

        tls_records server_finished_records;
        ret = server_finished_records.read(&peer_session, from_server, received_server_finished);
        _test_case.test(ret, function_name, "authenticate Server Finished and activate matching peer application keys");
        if (errorcode_t::success != ret) {
            break;
        }

        binary_t invalid_client_finished_wire;
        ret = test_write_tls13_corrupt_finished_record(peer_session, from_client, invalid_client_finished_wire);
        _test_case.test(ret, function_name, "construct a protected Client Finished with invalid verify_data");
        if (errorcode_t::success != ret) {
            break;
        }

        sent_offset = 0;
        while (sent_offset < invalid_client_finished_wire.size()) {
            size_t sent = 0;
            ret = peer_transport.send((const char*)invalid_client_finished_wire.data() + sent_offset, invalid_client_finished_wire.size() - sent_offset, &sent);
            if ((errorcode_t::success != ret) || (0 == sent)) {
                break;
            }
            sent_offset += sent;
        }
        _test_case.assert((errorcode_t::success == ret) && (invalid_client_finished_wire.size() == sent_offset), function_name,
                          "send the corrupted Client Finished over TCP");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = state.tls_read_completed.wait(5000);
        _test_case.test(ret, function_name, "wait for the production TLS server read path to process the corrupted Client Finished");
        if (errorcode_t::success == ret) {
            return_t server_read_result = static_cast<return_t>(state.tls_read_result.load(std::memory_order_acquire));
            if (errorcode_t::verification_failure != server_read_result) {
                const bool fatal_alert_queued = server_session->has_alert(from_client, tls_alertlevel_t::fatal);
                const bool terminal = server_session->is_terminal();
                const uint32 tls_version = static_cast<uint32>(server_session->get_tls_protection().get_tls_version());
                const uint32 session_status = server_session->get_session_status();
                const uint32 client_handshake_status = static_cast<uint32>(server_session->get_session_info(from_client).get_status());
                const std::string message =
                    "expected verification_failure after Finished verify_data rejection; actual return code=" + std::to_string(static_cast<uint32>(server_read_result)) +
                    "; fatal_alert_queued=" + std::to_string(fatal_alert_queued) + "; terminal=" + std::to_string(terminal) +
                    "; tls_version=" + std::to_string(tls_version) + "; session_status=" + std::to_string(session_status) +
                    "; client_handshake_status=" + std::to_string(client_handshake_status);
                _test_case.assert(false, function_name, message.c_str());
                ret = server_read_result;
                break;
            }
        }

        byte_t header[5] = {};
        size_t header_offset = 0;
        while (header_offset < sizeof(header)) {
            size_t received = 0;
            return_t read_ret = peer_transport.read((char*)header + header_offset, sizeof(header) - header_offset, &received);
            if (((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) || (0 == received)) {
                ret = read_ret;
                break;
            }
            header_offset += received;
        }
        binary_t alert_wire;
        if (sizeof(header) == header_offset) {
            const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | header[4];
            alert_wire.resize(sizeof(header) + fragment_size);
            memcpy(alert_wire.data(), header, sizeof(header));
            size_t fragment_offset = 0;
            while (fragment_offset < fragment_size) {
                size_t received = 0;
                return_t read_ret = peer_transport.read((char*)alert_wire.data() + sizeof(header) + fragment_offset, fragment_size - fragment_offset, &received);
                if (((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) || (0 == received)) {
                    alert_wire.clear();
                    break;
                }
                fragment_offset += received;
            }
            if (fragment_size != fragment_offset) {
                alert_wire.clear();
            }
        }

        _test_case.assert(false == alert_wire.empty(), function_name, "receive the protected fatal alert before peer EOF");
        if (false == alert_wire.empty()) {
            _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == alert_wire[0], function_name,
                              "use the TLS 1.3 protected application_data outer type");
            tls_records alert_records;
            return_t alert_ret = alert_records.read(&peer_session, from_server, alert_wire);
            _test_case.test(alert_ret, function_name, "authenticate the server's protected fatal alert");
            _test_case.assert(peer_session.is_terminal(), function_name, "make the peer terminal after fatal decrypt_error");
            _test_case.assert(1 == test_count_fatal_alert(peer_session, from_server, tls_alertdesc_t::decrypt_error), function_name,
                              "deliver exactly one fatal decrypt_error to the peer");
        }

        ret = state.disconnected.wait(5000);
        _test_case.test(ret, function_name, "receive the network_server disconnect callback after the fatal Finished error");
        ret = state.accepted_context_closed.wait(5000);
        _test_case.test(ret, function_name, "close the accepted socket context through network_session retirement");

        _test_case.assert(1 == state.disconnect_count.load(std::memory_order_acquire), function_name, "dispatch exactly one disconnect callback");
        _test_case.assert(1 == state.accepted_context_close_count.load(std::memory_order_acquire), function_name, "close the accepted socket context exactly once");
        _test_case.assert(server_session->is_terminal(), function_name, "mark the server TLS session terminal before network retirement");
    } while (false);

    if (true == peer_connected) {
        peer_transport.close();
    }
    if (true == server_open) {
        return_t close_ret = server.close(server_context);
        _test_case.test(close_ret, function_name, "stop the TLS network_server and release event-loop resources");
        server_context = nullptr;
    }

    auto retained_session = state.session.exchange(nullptr, std::memory_order_acq_rel);
    if (nullptr != retained_session) {
        retained_session->release();
    }
}

void testcase_gpt_loopback_tcp_finished() {
    // Verify server-side Finished failure and network-session retirement.
    test_tls13_server_finished_failure_retires_network_session_loopback_tcp();
    // Then verify client-side fatal-alert flush to the peer over the live socket.
    test_tls13_client_finished_failure_sends_protected_alert_loopback_tcp();
}
