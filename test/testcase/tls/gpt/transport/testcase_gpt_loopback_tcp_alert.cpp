/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_alert.cpp
 * @author GPT
 * @desc   TLS 1.3 composer-generated protected fatal Alert over loopback TCP.
 */

#include <atomic>
#include <cstdio>
#include <thread>
#include <vector>

#include "testcase_gpt_common.hpp"

class test_tls13_loopback_alert_client_socket : public trial_tls_client_socket {
   public:
    test_tls13_loopback_alert_client_socket() : trial_tls_client_socket(tls1_3), _secure_result(static_cast<uint32>(errorcode_t::unexpected)) {}
    return_t wait_for_fatal_alert(uint32 wto = 5000) { return _fatal_alert_received.wait(wto); }
    return_t secure_result() const { return static_cast<return_t>(_secure_result.load(std::memory_order_acquire)); }

   protected:
    virtual return_t do_secure() override {
        return_t ret = secure_client_socket::do_secure();
        _secure_result.store(static_cast<uint32>(ret), std::memory_order_release);
        if (get_session()->has_alert(from_server, tls_alertlevel_t::fatal) || get_session()->is_terminal()) _fatal_alert_received.signal();
        return ret;
    }

   private:
    semaphore _fatal_alert_received;
    std::atomic<uint32> _secure_result;
};

static void test_tls13_composer_sends_protected_no_certificate_alert_loopback_tcp() {
    // Scenario: a TLS 1.3 Trial server has no usable server identity when the client begins a loopback handshake.
    // Action: connect a real loopback client and drive the production server composer/record path.
    // Expected: deliver a protected fatal no_certificate alert and retire the failed handshake cleanly.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 composer sends protected no_certificate after missing server identity over loopback TCP");

    // get_cert() falls back to the process-wide certificate store after session-local keys.
    // Isolate this identifier so the missing-identity case stays deterministic.
    auto tlsadvisor = tls_advisor::get_instance();
    test_tls_certificate_key_scope global_server_certificate_scope(tlsadvisor->get_certs(), KID_TLS_SERVER_CERTIFICATE_PUBLIC);

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    trial_tls_server_socket server_socket(tls1_3, tls1_3);
    socket_context_t* server_context = nullptr;
    test_tls13_loopback_alert_client_socket client;
    client.set_wto(5000);

    bool listener_open = false;
    bool server_context_open = false;
    bool client_thread_started = false;
    std::atomic<uint32> client_connect_result(static_cast<uint32>(errorcode_t::unexpected));
    std::atomic<bool> client_connect_done(false);
    std::atomic<uint32> server_send_count(0);
    std::atomic<uint32> server_send_result(static_cast<uint32>(errorcode_t::unexpected));
    std::atomic<size_t> server_send_bytes(0);
    uint32 wait_result = static_cast<uint32>(errorcode_t::unexpected);
    uint32 tcp_read_result = static_cast<uint32>(errorcode_t::unexpected);
    uint32 tls_read_result = static_cast<uint32>(errorcode_t::unexpected);
    size_t tcp_received = 0;
    std::thread client_connect_thread;
    std::vector<byte_t> server_record_types;

    return_t server_ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(server_ret, function_name, "open an ephemeral loopback TCP listener");
    if ((errorcode_t::success != server_ret) || (nullptr == listen_context)) {
        return;
    }
    listener_open = true;

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    const int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        listener.close(listen_context);
        return;
    }
    const uint16 port = ntohs(listen_address.sin_port);

    client_connect_thread = std::thread([&]() {
        const return_t client_ret = client.connect("127.0.0.1", port, 5);
        client_connect_result.store(static_cast<uint32>(client_ret), std::memory_order_release);
        client_connect_done.store(true, std::memory_order_release);
    });
    client_thread_started = true;

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    server_ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(server_ret, function_name, "accept the production TLS client TCP connection");
    if (errorcode_t::success == server_ret) {
        server_ret = server_socket.tls_accept(&server_context, accepted_socket);
        _test_case.test(server_ret, function_name, "create the production TLS 1.3 server socket context");
        server_context_open = (errorcode_t::success == server_ret) && (nullptr != server_context);
        if (false == server_context_open) {
            close_socket(accepted_socket, true, 0);
        }
    }

    if (server_context_open) {
        auto server_session = server_context->handle.session;
        // Replace only the transport callback so the test can inspect the
        // actual bytes emitted by the production handshake composer.
        // No server identity is installed: Certificate serialization must
        // queue no_certificate and the composer must send it as protected
        // TLSInnerPlaintext inside an application_data record.
        server_session->set_hook_change_session_status([&](tls_session* session, uint32 status) -> return_t {
            return session->get_tls_composer()->session_status_changed(status, from_server, 5000, [&](tls_session*, binary_t& wire) -> return_t {
                if (wire.empty()) {
                    server_send_result.store(static_cast<uint32>(errorcode_t::bad_format), std::memory_order_release);
                    return errorcode_t::bad_format;
                }
                server_record_types.push_back(wire[0]);
                server_send_count.fetch_add(1, std::memory_order_acq_rel);
                size_t sent = 0;
                return_t send_ret = server_socket.naive_tcp_server_socket::send(server_context, reinterpret_cast<const char*>(wire.data()), wire.size(), &sent);
                server_send_bytes.fetch_add(sent, std::memory_order_acq_rel);
                server_send_result.store(static_cast<uint32>(send_ret), std::memory_order_release);
                if (errorcode_t::success != send_ret) {
                    return send_ret;
                }
                const return_t complete_ret = (sent == wire.size()) ? errorcode_t::success : errorcode_t::send_failure;
                server_send_result.store(static_cast<uint32>(complete_ret), std::memory_order_release);
                return complete_ret;
            });
        });
    }

    while ((errorcode_t::success == server_ret) && server_context_open) {
        if (client_connect_done.load(std::memory_order_acquire) &&
            (errorcode_t::success != static_cast<return_t>(client_connect_result.load(std::memory_order_acquire)))) {
            break;
        }
        server_ret = wait_socket(server_context->fd, 5000, SOCK_WAIT_READABLE);
        wait_result = static_cast<uint32>(server_ret);
        if (errorcode_t::success != server_ret) {
            break;
        }

        byte_t buffer[16384] = {};
        size_t received = 0;
        server_ret = listener.read(server_context, 0, (char*)buffer, sizeof(buffer), &received);
        tcp_read_result = static_cast<uint32>(server_ret);
        tcp_received += received;
        if ((errorcode_t::success != server_ret) && (errorcode_t::more_data != server_ret)) {
            break;
        }
        if (0 == received) {
            server_ret = errorcode_t::closed;
            break;
        }

        size_t available = received;
        server_ret = server_socket.read(server_context, read_bio_write, (char*)buffer, received, &available);
        tls_read_result = static_cast<uint32>(server_ret);
    }

    if (client_thread_started && client_connect_thread.joinable()) {
        client_connect_thread.join();
    }
    const return_t client_connect_ret = static_cast<return_t>(client_connect_result.load(std::memory_order_acquire));
    const return_t client_alert_wait = client.wait_for_fatal_alert(1000);
    const return_t client_secure_ret = client.secure_result();
    if ((errorcode_t::handshake_failure != server_ret) || (errorcode_t::success != client_connect_ret) || (errorcode_t::success != client_alert_wait) ||
        (2 > server_record_types.size())) {
        auto session = server_context_open ? server_context->handle.session : nullptr;
        std::fprintf(
            stderr,
            "[loopback-alert] server=%08lx connect=%08lx wait=%08lx tcp_read=%08lx tcp_bytes=%zu tls_read=%08lx "
            "send_count=%lu send_result=%08lx send_bytes=%zu record_types=%02x,%02x status=%lu "
            "client_alert_wait=%08lx client_secure=%08lx client_terminal=%u client_done=%u\n",
            static_cast<unsigned long>(server_ret), static_cast<unsigned long>(client_connect_ret), static_cast<unsigned long>(wait_result),
            static_cast<unsigned long>(tcp_read_result), tcp_received, static_cast<unsigned long>(tls_read_result),
            static_cast<unsigned long>(server_send_count.load(std::memory_order_acquire)), static_cast<unsigned long>(server_send_result.load(std::memory_order_acquire)),
            server_send_bytes.load(std::memory_order_acquire), server_record_types.size() > 0 ? static_cast<unsigned int>(server_record_types[0]) : 0u,
            server_record_types.size() > 1 ? static_cast<unsigned int>(server_record_types[1]) : 0u,
            nullptr == session ? 0ul : static_cast<unsigned long>(session->get_session_status()), static_cast<unsigned long>(client_alert_wait),
            static_cast<unsigned long>(client_secure_ret), client.get_session()->is_terminal() ? 1u : 0u, client_connect_done.load(std::memory_order_acquire) ? 1u : 0u);
        std::fflush(stderr);
    }

    _test_case.assert(errorcode_t::handshake_failure == server_ret, function_name,
                      "return the Certificate construction failure after the composer flushes the fatal Alert");
    _test_case.assert(errorcode_t::disconnect == client_connect_ret, function_name, "interrupt the client's handshake wait after receiving the server fatal Alert");
    _test_case.test(client_alert_wait, function_name, "wait until the client consumer processes the server fatal Alert");
    _test_case.assert(errorcode_t::handshake_failure == client_secure_ret, function_name,
                      "return the peer's fatal handshake_failure after processing its protected Alert");

    _test_case.assert(2 <= server_record_types.size(), function_name, "emit ServerHello followed by the protected fatal Alert");
    if (2 <= server_record_types.size()) {
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::handshake) == server_record_types[0], function_name,
                          "send the ServerHello as a plaintext Handshake record");
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == server_record_types[1], function_name,
                          "send the composer-generated fatal Alert with the protected application_data outer type");
    }

    auto client_session = client.get_session();
    size_t no_certificate_count = 0;
    size_t unexpected_message_count = 0;
    size_t fatal_alert_count = 0;
    client_session->get_alert(from_server, [&](tls_alertlevel_t level, tls_alertdesc_t desc) {
        if (tls_alertlevel_t::fatal == level) {
            ++fatal_alert_count;
            if (tls_alertdesc_t::no_certificate == desc) {
                ++no_certificate_count;
            }
            if (tls_alertdesc_t::unexpected_message == desc) {
                ++unexpected_message_count;
            }
        }
    });
    _test_case.assert(1 == fatal_alert_count, function_name, "receive exactly one fatal Alert from the server");
    _test_case.assert(1 == no_certificate_count, function_name, "receive the original fatal no_certificate Alert");
    _test_case.assert(0 == unexpected_message_count, function_name, "do not generate a second unexpected_message while serializing the protected Alert");
    _test_case.assert(client_session->is_terminal(), function_name, "make the client terminal after the fatal Alert");
    if (server_context_open) {
        _test_case.assert(0 == server_context->handle.session->get_session_status(), function_name,
                          "preserve the reset handshake status that existed when the composer serialized the Alert");
    }

    client.close();
    if (server_context_open) {
        server_socket.close(server_context);
        server_context = nullptr;
    }
    if (listener_open) {
        listener.close(listen_context);
        listen_context = nullptr;
    }
}

class test_tls_alpn_policy_scope {
   public:
    explicit test_tls_alpn_policy_scope(const char* protocol) : _advisor(tls_advisor::get_instance()), _result(errorcode_t::success) {
        _result = _advisor->enable_alpn(nullptr);
        if ((errorcode_t::success == _result) && (nullptr != protocol)) {
            _result = _advisor->enable_alpn(protocol);
        }
    }

    ~test_tls_alpn_policy_scope() {
        const return_t ignored = _advisor->enable_alpn(nullptr);
        (void)ignored;
    }

    return_t get_returncode() const { return _result; }

   private:
    tls_advisor* _advisor;
    return_t _result;
};

static return_t test_build_alpn_client_hello(tls_session& client, tls_version_t version, binary_t& wire) {
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(version);

    tls_handshake* client_hello = nullptr;
    return_t ret = tls_composer::construct_client_hello(&client_hello, &client, nullptr, version, version);
    if (errorcode_t::success != ret) {
        if (nullptr != client_hello) {
            client_hello->release();
        }
        return ret;
    }

    const binary_t protocols = {2, 'h', '2'};
    client_hello->get_extensions().add(tls_extension_type_t::application_layer_protocol_negotiation, from_client, client_hello,
                                       [protocols](tls_extension* extension) -> return_t {
                                           static_cast<tls_extension_alpn*>(extension)->set_protocols(protocols);
                                           return errorcode_t::success;
                                       });

    tls_record_handshake record(&client);
    record << client_hello;
    return record.write(from_client, wire);
}

static void test_tls_server_alpn_no_match_loopback_case(tls_version_t version, const char* server_protocol, const char* label) {
    const char* function_name = __FUNCTION__;
    _test_case.begin(label);

    test_tls_alpn_policy_scope policy(server_protocol);
    _test_case.test(policy.get_returncode(), function_name, "configure the Trial server ALPN policy");
    if (errorcode_t::success != policy.get_returncode()) {
        return;
    }

    return_t identity_ret = load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
    _test_case.test(identity_ret, function_name, "install the server identity so certificate selection does not mask the ALPN result");
    if (errorcode_t::success != identity_ret) {
        return;
    }

    tls_session client_session;
    binary_t client_hello_wire;
    return_t ret = test_build_alpn_client_hello(client_session, version, client_hello_wire);
    _test_case.test(ret, function_name, "compose a ClientHello carrying the h2 ALPN offer");
    if (errorcode_t::success != ret) {
        return;
    }

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    trial_tls_server_socket server_socket(version, version);
    socket_context_t* server_context = nullptr;
    naive_tcp_client_socket client;
    bool listener_open = false;
    bool client_open = false;
    bool server_context_open = false;

    auto cleanup = [&]() -> void {
        if (client_open) {
            client.close();
            client_open = false;
        }
        if (server_context_open) {
            server_socket.close(server_context);
            server_context = nullptr;
            server_context_open = false;
        }
        if (listener_open) {
            listener.close(listen_context);
            listen_context = nullptr;
            listener_open = false;
        }
    };

    ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open an ephemeral loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
        cleanup();
        return;
    }
    listener_open = true;

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    const int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        cleanup();
        return;
    }

    ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 5);
    _test_case.test(ret, function_name, "connect the raw loopback ALPN peer");
    if (errorcode_t::success != ret) {
        cleanup();
        return;
    }
    client_open = true;

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the raw loopback ALPN peer");
    if (errorcode_t::success != ret) {
        cleanup();
        return;
    }

    ret = server_socket.tls_accept(&server_context, accepted_socket);
    _test_case.test(ret, function_name, "create the Trial TLS server Session");
    server_context_open = (errorcode_t::success == ret) && (nullptr != server_context);
    if (false == server_context_open) {
        close_socket(accepted_socket, true, 0);
        cleanup();
        return;
    }

    size_t sent = 0;
    ret = client.send(reinterpret_cast<const char*>(client_hello_wire.data()), client_hello_wire.size(), &sent);
    _test_case.test(ret, function_name, "send the ClientHello over the loopback TCP connection");
    _test_case.assert((errorcode_t::success == ret) && (sent == client_hello_wire.size()), function_name, "send the complete ClientHello record");
    if ((errorcode_t::success != ret) || (sent != client_hello_wire.size())) {
        cleanup();
        return;
    }

    ret = wait_socket(server_context->fd, 5000, SOCK_WAIT_READABLE);
    _test_case.test(ret, function_name, "wait for the loopback ClientHello");
    if (errorcode_t::success != ret) {
        cleanup();
        return;
    }

    char input[16384] = {};
    size_t received = 0;
    ret = listener.read(server_context, 0, input, sizeof(input), &received);
    _test_case.assert(((errorcode_t::success == ret) || (errorcode_t::more_data == ret)) && (0 < received), function_name,
                      "receive the ClientHello bytes from the loopback peer");
    if (((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) || (0 == received)) {
        cleanup();
        return;
    }

    size_t available = received;
    ret = server_socket.read(server_context, read_bio_write, input, received, &available);
    _test_case.assert(errorcode_t::handshake_failure == ret, function_name, "reject the ALPN offer before sending a ServerHello");

    ret = wait_socket(client.get_socket(), 5000, SOCK_WAIT_READABLE);
    _test_case.test(ret, function_name, "wait for the server's ALPN rejection Alert");
    if (errorcode_t::success == ret) {
        byte_t response[4096] = {};
        size_t response_size = 0;
        ret = client.read(reinterpret_cast<char*>(response), sizeof(response), &response_size);
        _test_case.test(ret, function_name, "receive the server's Alert record");
        const bool alert_received = (response_size >= 7) && (static_cast<byte_t>(tls_content_type_t::alert) == response[0]) &&
                                    (static_cast<byte_t>(tls_alertlevel_t::fatal) == response[5]) &&
                                    (static_cast<byte_t>(tls_alertdesc_t::no_application_protocol) == response[6]);
        _test_case.assert(alert_received, function_name, "receive fatal no_application_protocol on the wire");
    }

    cleanup();
}

static void test_tls_server_alpn_no_match_loopback() {
    test_tls_server_alpn_no_match_loopback_case(tls1_2, nullptr, "TLS 1.2 Trial server rejects ALPN when no server protocol is configured over loopback TCP");
    test_tls_server_alpn_no_match_loopback_case(tls1_2, "http/1.1", "TLS 1.2 Trial server rejects an ALPN offer with no common protocol over loopback TCP");
    test_tls_server_alpn_no_match_loopback_case(tls1_3, nullptr, "TLS 1.3 Trial server rejects ALPN when no server protocol is configured over loopback TCP");
    test_tls_server_alpn_no_match_loopback_case(tls1_3, "http/1.1", "TLS 1.3 Trial server rejects an ALPN offer with no common protocol over loopback TCP");
}

void testcase_gpt_loopback_tcp_alert() {
    test_tls13_composer_sends_protected_no_certificate_alert_loopback_tcp();
    test_tls_server_alpn_no_match_loopback();
}
