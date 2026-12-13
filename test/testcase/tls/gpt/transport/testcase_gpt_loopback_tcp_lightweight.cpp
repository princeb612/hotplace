/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_lightweight.cpp
 * @author GPT
 * @desc   TLS 1.3 lightweight-session application-data loopback integration test.
 */

#include <atomic>
#include <cstring>
#include <thread>

#include "testcase_gpt_common.hpp"

static return_t test_tls13_lightweight_read_exact(naive_tcp_server_socket& listener, socket_context_t* context, char* output, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        return_t ret = wait_socket(context->fd, 5000, SOCK_WAIT_READABLE);
        if (errorcode_t::success != ret) {
            return ret;
        }
        size_t received = 0;
        ret = listener.read(context, 0, output + offset, length - offset, &received);
        if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
            return ret;
        }
        if (0 == received) {
            return errorcode_t::closed;
        }
        offset += received;
    }
    return errorcode_t::success;
}

static return_t test_tls13_lightweight_send_server_close_notify(trial_tls_server_socket& server_socket, socket_context_t* context, tls_session* server_session,
                                                                tls_session* client_session) {
    if ((nullptr == context) || (nullptr == server_session) || (nullptr == client_session)) {
        return errorcode_t::invalid_parameter;
    }
    tls_record_builder builder;
    auto record = builder.set(server_session).set(tls_content_type_t::alert).set(from_server).construct().build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }
    *record << new tls_record_alert(server_session, tls_alertlevel_t::warning, tls_alertdesc_t::close_notify);
    binary_t wire;
    return_t ret = record->write(from_server, wire);
    record->release();
    if (errorcode_t::success != ret) {
        return ret;
    }
    size_t sent = 0;
    ret = server_socket.naive_tcp_server_socket::send(context, (const char*)wire.data(), wire.size(), &sent);
    if ((errorcode_t::success == ret) && (sent != wire.size())) {
        ret = errorcode_t::send_failure;
    }
    if (errorcode_t::success == ret) {
        ret = client_session->wait_change_session_status(session_status_server_close_notified, 5000, true);
    }
    return ret;
}

void testcase_gpt_loopback_tcp_lightweight() {
    // Scenario under test: TLS 1.3 loopback endpoints use lightweight-session secret compaction after Finished.
    // Action: complete a real client/server handshake, exchange protected application data in both directions, then send close_notify.
    // Expected: discard handshake/intermediate secrets while retaining application traffic keys and resumption state; data and graceful close still work.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 lightweight session keeps bidirectional application data working over loopback TCP");

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    trial_tls_server_socket server_socket(tls1_3, tls1_3);
    server_socket.set_lightweight_session(true);
    socket_context_t* server_context = nullptr;
    trial_tls_client_socket client(tls1_3);
    client.set_wto(5000);
    client.get_session()->get_keyvalue().set(session_conf_lightweight_session, 1);

    bool listener_open = false;
    bool server_context_open = false;
    bool client_connected = false;
    std::atomic<uint32> client_connect_result(static_cast<uint32>(errorcode_t::unexpected));
    std::atomic<bool> client_connect_done(false);
    std::thread client_connect_thread;

    return_t ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open an ephemeral loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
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

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the real TLS client TCP connection");
    if (errorcode_t::success == ret) {
        ret = server_socket.tls_accept(&server_context, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server session with lightweight mode enabled");
        server_context_open = (errorcode_t::success == ret) && (nullptr != server_context);
        if (false == server_context_open) {
            close_socket(accepted_socket, true, 0);
        }
    }

    if (server_context_open) {
        const bool identity_ready = test_install_tls13_server_identity(*server_context->handle.session);
        _test_case.assert(identity_ready, function_name, "install the server certificate and private key");
        if (false == identity_ready) {
            ret = errorcode_t::internal_error;
        }
    }

    // Drive the production server parser while the client performs a real TLS 1.3 handshake.
    if (server_context_open && (errorcode_t::success == ret)) {
        auto server_session = server_context->handle.session;
        const uint32 finished_status = session_status_server_finished | session_status_client_finished;
        while (finished_status != (server_session->get_session_status() & finished_status)) {
            if (client_connect_done.load(std::memory_order_acquire) &&
                (errorcode_t::success != static_cast<return_t>(client_connect_result.load(std::memory_order_acquire)))) {
                break;
            }
            ret = wait_socket(server_context->fd, 5000, SOCK_WAIT_READABLE);
            if (errorcode_t::success != ret) {
                break;
            }
            byte_t buffer[16384] = {};
            size_t received = 0;
            ret = listener.read(server_context, 0, (char*)buffer, sizeof(buffer), &received);
            if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
                break;
            }
            if (0 == received) {
                ret = errorcode_t::closed;
                break;
            }
            size_t available = received;
            ret = server_socket.read(server_context, read_bio_write, (char*)buffer, received, &available);
            if (errorcode_t::success != ret) {
                break;
            }
        }
    }

    if (client_connect_thread.joinable()) {
        client_connect_thread.join();
    }
    const return_t client_ret = static_cast<return_t>(client_connect_result.load(std::memory_order_acquire));
    client_connected = (errorcode_t::success == client_ret);
    _test_case.test(ret, function_name, "complete the server side of the TLS 1.3 handshake");
    _test_case.test(client_ret, function_name, "complete the client side of the TLS 1.3 handshake");

    if ((errorcode_t::success == ret) && (errorcode_t::success == client_ret) && server_context_open) {
        auto server_session = server_context->handle.session;
        auto client_session = client.get_session();
        const uint32 finished_status = session_status_server_finished | session_status_client_finished;
        _test_case.assert(finished_status == (server_session->get_session_status() & finished_status), function_name,
                          "authenticate both Finished messages on the server");
        _test_case.assert(finished_status == (client_session->get_session_status() & finished_status), function_name, "complete both Finished messages on the client");
        _test_case.assert(false == server_session->is_terminal() && false == client_session->is_terminal(), function_name,
                          "keep both endpoints active after lightweight compaction");

        auto& server_secrets = server_session->get_tls_protection().get_secrets();
        auto& client_secrets = client_session->get_tls_protection().get_secrets();
        _test_case.assert(server_secrets.get(tls_secret_t::c_hs_traffic).empty() && server_secrets.get(tls_secret_t::s_hs_traffic).empty(), function_name,
                          "discard server-side handshake traffic secrets");
        _test_case.assert(client_secrets.get(tls_secret_t::c_hs_traffic).empty() && client_secrets.get(tls_secret_t::s_hs_traffic).empty(), function_name,
                          "discard client-side handshake traffic secrets");
        _test_case.assert(false == server_secrets.get(tls_secret_t::c_ap_traffic).empty() && false == server_secrets.get(tls_secret_t::s_ap_traffic).empty(),
                          function_name, "retain server-side application traffic secrets");
        _test_case.assert(false == client_secrets.get(tls_secret_t::c_ap_traffic).empty() && false == client_secrets.get(tls_secret_t::s_ap_traffic).empty(),
                          function_name, "retain client-side application traffic secrets");
        _test_case.assert(
            false == server_secrets.get(tls_secret_t::application_server_key).empty() && false == server_secrets.get(tls_secret_t::application_client_key).empty(),
            function_name, "retain server-side TLS record keys");
        _test_case.assert(
            false == client_secrets.get(tls_secret_t::application_server_key).empty() && false == client_secrets.get(tls_secret_t::application_client_key).empty(),
            function_name, "retain client-side TLS record keys");
        _test_case.assert(false == server_secrets.get(tls_secret_t::res_master).empty() && false == client_secrets.get(tls_secret_t::res_master).empty(), function_name,
                          "retain resumption master secrets after compaction");
        _test_case.assert(server_secrets.get(tls_secret_t::application).empty() && client_secrets.get(tls_secret_t::application).empty(), function_name,
                          "remove the intermediate application key-schedule secret");
        auto has_no_server_hello_intermediates = [](t_binaries<tls_secret_t>& secrets) -> bool {
            return secrets.get(tls_secret_t::early_secret).empty() && secrets.get(tls_secret_t::handshake_derived).empty() &&
                   secrets.get(tls_secret_t::handshake).empty() && secrets.get(tls_secret_t::application_derived).empty() &&
                   secrets.get(tls_secret_t::shared_secret).empty() && secrets.get(tls_secret_t::resumption_early).empty();
        };
        _test_case.assert(has_no_server_hello_intermediates(server_secrets), function_name,
                          "securely remove ServerHello key-schedule intermediates after their final calculation");
        _test_case.assert(has_no_server_hello_intermediates(client_secrets), function_name,
                          "securely remove client ServerHello key-schedule intermediates after their final calculation");

        const binary_t client_payload{'l', 'i', 'g', 'h', 't', 'w', 'e', 'i', 'g', 'h', 't', '-', 'c', '2', 's'};
        size_t sent = 0;
        ret = client.send((const char*)client_payload.data(), client_payload.size(), &sent);
        _test_case.test(ret, function_name, "send client application data after lightweight compaction");
        _test_case.assert(client_payload.size() == sent, function_name, "send the complete client payload");

        byte_t header[5] = {};
        if (errorcode_t::success == ret) {
            ret = test_tls13_lightweight_read_exact(listener, server_context, (char*)header, sizeof(header));
            _test_case.test(ret, function_name, "receive the client TLS record header over TCP");
        }
        binary_t client_wire;
        if (errorcode_t::success == ret) {
            const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | header[4];
            _test_case.assert((static_cast<byte_t>(tls_content_type_t::application_data) == header[0]) && (0 != fragment_size), function_name,
                              "receive a non-empty protected application-data record");
            client_wire.resize(sizeof(header) + fragment_size);
            memcpy(client_wire.data(), header, sizeof(header));
            ret = test_tls13_lightweight_read_exact(listener, server_context, (char*)client_wire.data() + sizeof(header), fragment_size);
            _test_case.test(ret, function_name, "receive the complete client application record over TCP");
        }
        if (errorcode_t::success == ret) {
            size_t available = client_wire.size();
            ret = server_socket.read(server_context, read_bio_write, (char*)client_wire.data(), client_wire.size(), &available);
            _test_case.test(ret, function_name, "decrypt client application data through the production server TLS reader");
        }
        if (errorcode_t::success == ret) {
            char plaintext[64] = {};
            size_t plaintext_size = sizeof(plaintext);
            ret = server_socket.read(server_context, read_ssl_read, plaintext, sizeof(plaintext), &plaintext_size);
            _test_case.test(ret, function_name, "deliver decrypted client application data to the server application reader");
            _test_case.assert(
                (errorcode_t::success == ret) && (client_payload.size() == plaintext_size) && (0 == memcmp(client_payload.data(), plaintext, client_payload.size())),
                function_name, "preserve the client payload after lightweight compaction");
        }

        const binary_t server_payload{'l', 'i', 'g', 'h', 't', 'w', 'e', 'i', 'g', 'h', 't', '-', 's', '2', 'c'};
        sent = 0;
        if (errorcode_t::success == ret) {
            ret = server_socket.send(server_context, (const char*)server_payload.data(), server_payload.size(), &sent);
            _test_case.test(ret, function_name, "send server application data after lightweight compaction");
            _test_case.assert(server_payload.size() == sent, function_name, "send the complete server payload");
        }
        if (errorcode_t::success == ret) {
            char plaintext[64] = {};
            size_t plaintext_size = 0;
            ret = client.read(plaintext, sizeof(plaintext), &plaintext_size);
            _test_case.test(ret, function_name, "receive and decrypt server application data on the client socket");
            _test_case.assert(
                (errorcode_t::success == ret) && (server_payload.size() == plaintext_size) && (0 == memcmp(server_payload.data(), plaintext, server_payload.size())),
                function_name, "preserve the server payload after lightweight compaction");
        }

        _test_case.assert(false == server_session->is_terminal() && false == client_session->is_terminal(), function_name,
                          "keep both sessions usable after bidirectional application data");
        _test_case.assert(1 == server_session->get_recordno(from_client), function_name, "advance the server client-direction record sequence once");
        _test_case.assert(1 == server_session->get_recordno(from_server), function_name, "advance the server-direction record sequence once");
        _test_case.assert(1 == client_session->get_recordno(from_client), function_name, "advance the client write record sequence once");
        _test_case.assert(1 == client_session->get_recordno(from_server), function_name, "advance the client read record sequence once");

        const return_t close_ret = test_tls13_lightweight_send_server_close_notify(server_socket, server_context, server_session, client_session);
        _test_case.test(close_ret, function_name, "close the established lightweight TLS connection gracefully");
    }

    if (client_connected) {
        client.close();
    }
    if (server_context_open) {
        server_socket.close(server_context);
        server_context = nullptr;
    }
    if (listener_open) {
        listener.close(listen_context);
        listen_context = nullptr;
    }
}
