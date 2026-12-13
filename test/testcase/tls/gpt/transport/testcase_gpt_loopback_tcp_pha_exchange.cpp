/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_pha_exchange.cpp
 * @author GPT
 * @desc   TLS 1.3 PHA request, response, alert, and decline loopback socket flows.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"

static return_t test_tls13_send_server_request_loopback_close_notify(trial_tls_server_socket& server_socket, socket_context_t* server_context, tls_session* session,
                                                                     tls_session* client_session, unsigned timeout) {
    if ((nullptr == server_context) || (nullptr == session) || (nullptr == client_session)) {
        return errorcode_t::invalid_parameter;
    }

    const uint32 established = session_status_client_finished | session_status_server_finished;
    if ((established != (session->get_session_status() & established)) || session->is_terminal()) {
        return errorcode_t::success;
    }

    tls_record_builder builder;
    auto record = builder.set(session).set(tls_content_type_t::alert).set(from_server).construct().build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }

    *record << new tls_record_alert(session, tls_alertlevel_t::warning, tls_alertdesc_t::close_notify);
    binary_t wire;
    return_t ret = record->write(from_server, wire);
    record->release();
    if (errorcode_t::success != ret) {
        return ret;
    }

    size_t sent = 0;
    ret = server_socket.naive_tcp_server_socket::send(server_context, reinterpret_cast<const char*>(wire.data()), wire.size(), &sent);
    if ((errorcode_t::success == ret) && (sent != wire.size())) {
        ret = errorcode_t::send_failure;
    }
    if (errorcode_t::success == ret) {
        timescope elapsed(_test_case, "scope.pwait");
        ret = client_session->wait_change_session_status(session_status_server_close_notified, timeout, true);
    }
    return ret;
}

class test_tls13_pha_client_socket : public trial_tls_client_socket {
   public:
    test_tls13_pha_client_socket() : trial_tls_client_socket(tls1_3) {}

    return_t wait_for_pha_request(unsigned wto = 3000) { return _pha_request_received.wait(wto); }
    return_t wait_for_terminal_alert(unsigned wto = 3000) { return _terminal_alert_sent.wait(wto); }

   protected:
    virtual return_t do_handshake() override {
        auto session = get_session();
        test_configure_tls13_inner_plaintext_session(*session, true, true);
        session->update_session_status(session_status_server_cert_verified);
        session->update_session_status(session_status_client_hello);
        session->update_session_status(session_status_encrypted_extensions);
        session->get_keyvalue().set(session_client_post_handshake_auth, 1);
        session->get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x5a));
        return errorcode_t::success;
    }

    virtual return_t do_secure() override {
        return_t ret = secure_client_socket::do_secure();
        if ((errorcode_t::success == ret) && (false == get_session()->get_pending_certificate_request_contexts().empty())) {
            _pha_request_received.signal();
        }
        if (get_session()->is_terminal()) {
            _terminal_alert_sent.signal();
        }
        return ret;
    }

   private:
    semaphore _pha_request_received;
    semaphore _terminal_alert_sent;
};

static return_t test_configure_tls13_pha_socket_session(tls_session& session) {
    session.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(session, true, true);
    session.update_session_status(session_status_server_cert_verified);
    session.update_session_status(session_status_client_hello);
    session.update_session_status(session_status_encrypted_extensions);
    session.get_keyvalue().set(session_client_post_handshake_auth, 1);
    session.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x5a));
    return errorcode_t::success;
}

void test_tls13_pha_server_request_over_socket_loopback_tcp() {
    // Scenario under test: the production TLS 1.3 server socket sends a post-handshake CertificateRequest to a connected client.
    // Action: initiate PHA on the accepted loopback connection and process the peer's response through the socket path.
    // Expected: deliver the request and preserve the PHA exchange's protocol and transport state.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 PHA CertificateRequest is delivered over the server socket loopback TCP path");

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    trial_tls_server_socket server_socket(tls1_3, tls1_3);
    socket_context_t* server_context = nullptr;
    test_tls13_pha_client_socket client;
    client.set_wto(3000);
    bool listener_open = false;
    bool client_connected = false;
    bool server_context_open = false;

    return_t ret;
    {
        timescope elapsed(_test_case, "scope.open");
        ret = listener.open(&listen_context, AF_INET, 0);
    }
    _test_case.test(ret, function_name, "open the raw loopback TCP listener");
    if ((errorcode_t::success == ret) && (nullptr != listen_context)) {
        listener_open = true;
    }

    do {
        if (false == listener_open) {
            break;
        }

        sockaddr_in listen_address = {};
        socklen_t listen_address_size = sizeof(listen_address);
        int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
        _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
        if (0 != name_ret) {
            break;
        }

        {
            timescope elapsed(_test_case, "scope.conn");
            ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        }
        _test_case.test(ret, function_name, "connect the TLS client with an established TLS 1.3 test session");
        if (errorcode_t::success != ret) {
            break;
        }
        client_connected = true;

        socket_t accepted_socket = INVALID_SOCKET;
        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        {
            timescope elapsed(_test_case, "scope.accpt");
            ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        }
        _test_case.test(ret, function_name, "accept the raw loopback TCP peer");
        if (errorcode_t::success != ret) {
            break;
        }

        {
            timescope elapsed(_test_case, "scope.tlsac");
            ret = server_socket.tls_accept(&server_context, accepted_socket);
        }
        _test_case.test(ret, function_name, "create the production TLS server socket context for the accepted peer");
        if ((errorcode_t::success != ret) || (nullptr == server_context)) {
            close_socket(accepted_socket, true, 0);
            break;
        }
        server_context_open = true;

        auto server_session = server_context->handle.session;
        // tls_accept() installs the normal handshake status hook. This test
        // seeds an already-established session, so suppress that hook while
        // publishing fixture status bits; otherwise ClientHello status would
        // incorrectly start a second ServerHello flight.
        server_session->set_hook_change_session_status({});
        {
            timescope elapsed(_test_case, "scope.conf");
            ret = test_configure_tls13_pha_socket_session(*server_session);
        }
        _test_case.test(ret, function_name, "configure the accepted server session with established TLS 1.3 state");
        if (errorcode_t::success != ret) {
            break;
        }

        const binary_t request_context{0x70, 0x68, 0x61, 0x53};
        {
            timescope elapsed(_test_case, "scope.req");
            ret = server_socket.request_post_handshake_auth(server_context, request_context, [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            });
        }
        _test_case.test(ret, function_name, "send the protected PHA CertificateRequest through the production server socket API");

        if (errorcode_t::success == ret) {
            timescope elapsed(_test_case, "scope.wait");
            ret = client.wait_for_pha_request(3000);
            _test_case.test(ret, function_name, "wait for the client socket consumer to process CertificateRequest");
        }

        if (errorcode_t::success == ret) {
            _test_case.assert(client.get_session()->has_pending_certificate_request_context(request_context), function_name,
                              "retain the received PHA request context on the client");
            _test_case.assert(server_session->has_pending_certificate_request_context(request_context), function_name,
                              "register the sent PHA request context on the server");
            _test_case.assert(1 == server_session->get_recordno(from_server), function_name, "advance the server application record sequence once");
            _test_case.assert(1 == client.get_session()->get_recordno(from_server), function_name, "advance the client read application record sequence once");
            _test_case.assert(false == server_session->is_terminal(), function_name, "keep the server session active after delivery");
            _test_case.assert(false == client.get_session()->is_terminal(), function_name, "keep the client session active after receipt");
            _test_case.assert(0 == test_count_fatal_alerts(*server_session, from_server), function_name, "send the PHA request without a fatal alert");
            _test_case.assert(0 == test_count_fatal_alerts(*client.get_session(), from_server), function_name, "receive the PHA request without a fatal alert");
        }
    } while (false);

    if (client_connected) {
        return_t close_notify_ret = test_tls13_send_server_request_loopback_close_notify(
            server_socket, server_context, server_context ? server_context->handle.session : nullptr, client.get_session(), 3000);
        _test_case.test(close_notify_ret, function_name, "send the peer close_notify before client shutdown");
        timescope elapsed(_test_case, "scope.ccls");
        client.close();
    }
    if (server_context_open) {
        timescope elapsed(_test_case, "scope.scls");
        server_socket.close(server_context);
        server_context = nullptr;
    }
    if (listener_open) {
        timescope elapsed(_test_case, "scope.lcls");
        listener.close(listen_context);
        listen_context = nullptr;
    }
}

void test_tls13_authenticated_pha_client_response_over_socket_loopback_tcp() {
    // Scenario under test: an authenticated TLS 1.3 PHA client response traverses a live loopback TCP socket.
    // Action: deliver CertificateRequest and process the client's Certificate, CertificateVerify, and Finished response.
    // Expected: the production socket path accepts the authenticated response and completes the PHA exchange.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 authenticated PHA client response is delivered over loopback TCP");

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    test_tls13_pha_client_socket client;
    client.set_wto(3000);
    bool listener_open = false;
    bool client_connected = false;
    return_t ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open the raw loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
        return;
    }
    listener_open = true;

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        listener.close(listen_context);
        return;
    }

    const bool identity_ready = test_install_tls13_client_identity(*client.get_session());
    _test_case.assert(identity_ready, function_name, "install a client certificate and private key before connecting");
    if (false == identity_ready) {
        listener.close(listen_context);
        return;
    }

    ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
    _test_case.test(ret, function_name, "connect the TLS client with an established TLS 1.3 test session");
    if (errorcode_t::success != ret) {
        listener.close(listen_context);
        return;
    }
    client_connected = true;

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the raw loopback TCP peer");
    if (errorcode_t::success != ret) {
        client.close();
        listener.close(listen_context);
        return;
    }

    std::unique_ptr<socket_context_t> peer_transport(new socket_context_t(accepted_socket, closesocket_ondestroy));
    tls_session server;
    ret = test_configure_tls13_pha_socket_session(server);
    _test_case.test(ret, function_name, "configure the matching established TLS 1.3 server session");
    if (errorcode_t::success == ret) {
        const binary_t request_context{0x70, 0x68, 0x61, 0x54};
        ret = server.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& wire) -> return_t {
                size_t offset = 0;
                return_t send_ret = errorcode_t::success;
                while (offset < wire.size()) {
                    size_t sent = 0;
                    send_ret = listener.send(peer_transport.get(), (const char*)wire.data() + offset, wire.size() - offset, &sent);
                    if (errorcode_t::success != send_ret) {
                        break;
                    }
                    if (0 == sent) {
                        send_ret = errorcode_t::send_failure;
                        break;
                    }
                    offset += sent;
                }
                return send_ret;
            });
        _test_case.test(ret, function_name, "send a protected PHA CertificateRequest through the server composer");
    }

    const binary_t request_context{0x70, 0x68, 0x61, 0x54};
    if (errorcode_t::success == ret) {
        ret = client.wait_for_pha_request(3000);
        _test_case.test(ret, function_name, "wait for the client socket consumer to process CertificateRequest");
        _test_case.assert(client.get_session()->has_pending_certificate_request_context(request_context), function_name,
                          "retain the received PHA request context on the client");
    }

    if (errorcode_t::success == ret) {
        ret = client.authenticate_post_handshake_auth(request_context);
        _test_case.test(ret, function_name, "deliver Certificate, CertificateVerify, and Finished through the client socket API");
    }

    auto read_exact = [&](byte_t* output, size_t length) -> return_t {
        size_t offset = 0;
        return_t read_result = errorcode_t::success;
        while (offset < length) {
            return_t ready_ret = wait_socket(peer_transport->fd, 3000, SOCK_WAIT_READABLE);
            if (errorcode_t::success != ready_ret) {
                read_result = ready_ret;
                break;
            }
            size_t received = 0;
            return_t read_ret = listener.read(peer_transport.get(), 0, (char*)output + offset, length - offset, &received);
            if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                read_result = read_ret;
                break;
            }
            if (0 == received) {
                read_result = errorcode_t::closed;
                break;
            }
            offset += received;
        }
        return read_result;
    };

    binary_t response_wire;
    if (errorcode_t::success == ret) {
        byte_t header[5] = {};
        ret = read_exact(header, sizeof(header));
        _test_case.test(ret, function_name, "read the protected PHA response record header from TCP");
        if (errorcode_t::success == ret) {
            const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | header[4];
            response_wire.resize(sizeof(header) + fragment_size);
            memcpy(response_wire.data(), header, sizeof(header));
            if (0 != fragment_size) {
                ret = read_exact(response_wire.data() + sizeof(header), fragment_size);
                _test_case.test(ret, function_name, "read the complete protected PHA response record from TCP");
            }
        }
    }

    if (errorcode_t::success == ret) {
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == response_wire[0], function_name,
                          "send the PHA response as a protected application_data record");
        ret = server.get_secure_prosumer()->produce(&server, from_client, response_wire.data(), response_wire.size());
        _test_case.test(ret, function_name, "authenticate the socket-delivered PHA response at the server");
    }

    if (errorcode_t::success == ret) {
        _test_case.assert(false == client.get_session()->is_pha_certificate_response_active(), function_name, "retire the client PHA response after sending Finished");
        _test_case.assert(client.get_session()->get_pending_certificate_request_contexts().empty(), function_name, "retire the matching client request context");
        _test_case.assert(1 == client.get_session()->get_recordno(from_client), function_name, "advance the client application record sequence once");
        _test_case.assert(false == server.is_pha_certificate_response_active(), function_name, "retire the server PHA response after authenticating Finished");
        _test_case.assert(server.get_pending_certificate_request_contexts().empty(), function_name, "retire the matching server request context");
        _test_case.assert(1 == server.get_recordno(from_client), function_name, "advance the server read application record sequence once");
        _test_case.assert(0 != (server.get_session_status() & session_status_client_cert_verified), function_name, "verify the client's CertificateVerify");
        _test_case.assert(0 == test_count_fatal_alerts(server, from_client), function_name, "accept the socket-delivered PHA response without a fatal alert");
    }

    // socket_context_t closes the accepted descriptor when its owner is destroyed.
    peer_transport.reset();
    if (client_connected) {
        client.close();
    }
    if (listener_open) {
        listener.close(listen_context);
    }
}

void test_tls13_client_flushes_unoffered_pha_alert_over_loopback_tcp() {
    // Scenario under test: a TLS 1.3 client receives a PHA request although its ClientHello did not offer post_handshake_auth.
    // Action: deliver the request over loopback TCP and observe the client's protected fatal-alert flush.
    // Expected: the client sends the protocol alert under the active application traffic keys and terminates the connection.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 client flushes protected fatal alert for an unoffered PHA request");

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    test_tls13_pha_client_socket client;
    client.set_wto(5000);
    bool listener_open = false;
    bool client_connected = false;
    return_t ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open the raw loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
        return;
    }
    listener_open = true;

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        listener.close(listen_context);
        return;
    }

    ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
    _test_case.test(ret, function_name, "connect the established TLS 1.3 client session");
    if (errorcode_t::success != ret) {
        listener.close(listen_context);
        return;
    }
    client_connected = true;

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the raw loopback TCP peer");
    if (errorcode_t::success != ret) {
        client.close();
        listener.close(listen_context);
        return;
    }

    std::unique_ptr<socket_context_t> peer_transport(new socket_context_t(accepted_socket, closesocket_ondestroy));
    tls_session server;
    ret = test_configure_tls13_pha_socket_session(server);
    _test_case.test(ret, function_name, "configure the established TLS 1.3 server session");
    if (errorcode_t::success == ret) {
        // The server believes PHA was offered, while the client deliberately
        // rejects the request as an unoffered post-handshake authentication.
        client.get_session()->get_keyvalue().set(session_client_post_handshake_auth, 0);
        const binary_t request_context{0x70, 0x68, 0x61, 0x4e};
        ret = server.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& wire) -> return_t {
                size_t offset = 0;
                return_t send_ret = errorcode_t::success;
                while (offset < wire.size()) {
                    size_t sent = 0;
                    send_ret = listener.send(peer_transport.get(), (const char*)wire.data() + offset, wire.size() - offset, &sent);
                    if (errorcode_t::success != send_ret) {
                        break;
                    }
                    if (0 == sent) {
                        send_ret = errorcode_t::send_failure;
                        break;
                    }
                    offset += sent;
                }
                return send_ret;
            });
        _test_case.test(ret, function_name, "send the protected PHA CertificateRequest to the client");
    }

    if (errorcode_t::success == ret) {
        ret = client.wait_for_terminal_alert(5000);
        _test_case.test(ret, function_name, "wait for the client to flush its protected fatal alert");
        _test_case.assert(client.get_session()->is_terminal(), function_name, "retire the client connection after sending the fatal alert");
        _test_case.assert(0 == client.get_session()->get_session_status(), function_name, "reset client handshake state after alert transmission");
        _test_case.assert(client.get_session()->get_pending_certificate_request_contexts().empty(), function_name,
                          "retire client PHA request state after alert transmission");
        _test_case.assert(1 == client.get_session()->get_recordno(from_client), function_name, "advance the client record sequence for the protected alert");
    }

    auto read_exact = [&](byte_t* output, size_t length) -> return_t {
        size_t offset = 0;
        return_t read_result = errorcode_t::success;
        while (offset < length) {
            return_t ready_ret = wait_socket(peer_transport->fd, 5000, SOCK_WAIT_READABLE);
            if (errorcode_t::success != ready_ret) {
                read_result = ready_ret;
                break;
            }
            size_t received = 0;
            return_t read_ret = listener.read(peer_transport.get(), 0, (char*)output + offset, length - offset, &received);
            if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                read_result = read_ret;
                break;
            }
            if (0 == received) {
                read_result = errorcode_t::closed;
                break;
            }
            offset += received;
        }
        return read_result;
    };

    binary_t alert_wire;
    if (errorcode_t::success == ret) {
        byte_t header[5] = {};
        ret = read_exact(header, sizeof(header));
        _test_case.test(ret, function_name, "read the protected client fatal-alert record header");
        if (errorcode_t::success == ret) {
            const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | header[4];
            alert_wire.resize(sizeof(header) + fragment_size);
            memcpy(alert_wire.data(), header, sizeof(header));
            if (0 != fragment_size) {
                ret = read_exact(alert_wire.data() + sizeof(header), fragment_size);
                _test_case.test(ret, function_name, "read the complete protected client fatal-alert record");
            }
        }
    }

    if (errorcode_t::success == ret) {
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == alert_wire[0], function_name,
                          "protect the client fatal alert with TLS 1.3 application traffic keys");
        server.get_secure_prosumer()->produce(&server, from_client, alert_wire.data(), alert_wire.size());
        _test_case.assert(1 == test_count_fatal_alert(server, from_client, tls_alertdesc_t::unexpected_message), function_name,
                          "deliver exactly one protected unexpected_message alert to the server");
        _test_case.assert(1 == server.get_recordno(from_client), function_name, "advance the server read sequence for the protected fatal alert");
    }

    peer_transport.reset();
    if (client_connected) {
        client.close();
    }
    if (listener_open) {
        listener.close(listen_context);
    }
}

void test_tls13_declined_pha_client_response_over_socket_loopback_tcp() {
    // Scenario under test: a TLS 1.3 client without a configured identity declines a PHA request over loopback TCP.
    // Action: deliver CertificateRequest and let the production client socket compose the response.
    // Expected: send an empty Certificate response and complete the decline path without fabricating a client identity.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 declined PHA client response is delivered over loopback TCP");

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    test_tls13_pha_client_socket client;
    client.set_wto(3000);
    bool listener_open = false;
    bool client_connected = false;
    return_t ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open the raw loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
        return;
    }
    listener_open = true;

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        listener.close(listen_context);
        return;
    }

    _test_case.assert(nullptr == tls_advisor::get_instance()->get_cert(client.get_session(), KID_TLS_CLIENT_CERTIFICATE_PUBLIC), function_name,
                      "keep the client identity unconfigured to exercise the empty-Certificate decline path");

    ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
    _test_case.test(ret, function_name, "connect the TLS client with an established TLS 1.3 test session");
    if (errorcode_t::success != ret) {
        listener.close(listen_context);
        return;
    }
    client_connected = true;

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the raw loopback TCP peer");
    if (errorcode_t::success != ret) {
        client.close();
        listener.close(listen_context);
        return;
    }

    std::unique_ptr<socket_context_t> peer_transport(new socket_context_t(accepted_socket, closesocket_ondestroy));
    tls_session server;
    ret = test_configure_tls13_pha_socket_session(server);
    _test_case.test(ret, function_name, "configure the matching established TLS 1.3 server session");
    if (errorcode_t::success == ret) {
        const binary_t request_context{0x70, 0x68, 0x61, 0x54};
        ret = server.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& wire) -> return_t {
                size_t offset = 0;
                return_t send_ret = errorcode_t::success;
                while (offset < wire.size()) {
                    size_t sent = 0;
                    send_ret = listener.send(peer_transport.get(), (const char*)wire.data() + offset, wire.size() - offset, &sent);
                    if (errorcode_t::success != send_ret) {
                        break;
                    }
                    if (0 == sent) {
                        send_ret = errorcode_t::send_failure;
                        break;
                    }
                    offset += sent;
                }
                return send_ret;
            });
        _test_case.test(ret, function_name, "send a protected PHA CertificateRequest through the server composer");
    }

    const binary_t request_context{0x70, 0x68, 0x61, 0x54};
    if (errorcode_t::success == ret) {
        ret = client.wait_for_pha_request(3000);
        _test_case.test(ret, function_name, "wait for the client socket consumer to process CertificateRequest");
        _test_case.assert(client.get_session()->has_pending_certificate_request_context(request_context), function_name,
                          "retain the received PHA request context on the client");
    }

    if (errorcode_t::success == ret) {
        ret = client.decline_post_handshake_auth(request_context);
        _test_case.test(ret, function_name, "deliver an empty Certificate and Finished through the client socket API");
    }

    auto read_exact = [&](byte_t* output, size_t length) -> return_t {
        size_t offset = 0;
        return_t read_result = errorcode_t::success;
        while (offset < length) {
            return_t ready_ret = wait_socket(peer_transport->fd, 3000, SOCK_WAIT_READABLE);
            if (errorcode_t::success != ready_ret) {
                read_result = ready_ret;
                break;
            }
            size_t received = 0;
            return_t read_ret = listener.read(peer_transport.get(), 0, (char*)output + offset, length - offset, &received);
            if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                read_result = read_ret;
                break;
            }
            if (0 == received) {
                read_result = errorcode_t::closed;
                break;
            }
            offset += received;
        }
        return read_result;
    };

    binary_t response_wire;
    if (errorcode_t::success == ret) {
        byte_t header[5] = {};
        ret = read_exact(header, sizeof(header));
        _test_case.test(ret, function_name, "read the protected PHA response record header from TCP");
        if (errorcode_t::success == ret) {
            const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | header[4];
            response_wire.resize(sizeof(header) + fragment_size);
            memcpy(response_wire.data(), header, sizeof(header));
            if (0 != fragment_size) {
                ret = read_exact(response_wire.data() + sizeof(header), fragment_size);
                _test_case.test(ret, function_name, "read the complete protected PHA response record from TCP");
            }
        }
    }

    if (errorcode_t::success == ret) {
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == response_wire[0], function_name,
                          "send the PHA response as a protected application_data record");
        ret = server.get_secure_prosumer()->produce(&server, from_client, response_wire.data(), response_wire.size());
        _test_case.test(ret, function_name, "authenticate the socket-delivered PHA response at the server");
    }

    if (errorcode_t::success == ret) {
        _test_case.assert(false == client.get_session()->is_pha_certificate_response_active(), function_name, "retire the client PHA response after sending Finished");
        _test_case.assert(client.get_session()->get_pending_certificate_request_contexts().empty(), function_name, "retire the matching client request context");
        _test_case.assert(1 == client.get_session()->get_recordno(from_client), function_name, "advance the client application record sequence once");
        _test_case.assert(false == server.is_pha_certificate_response_active(), function_name, "retire the server PHA response after authenticating Finished");
        _test_case.assert(server.get_pending_certificate_request_contexts().empty(), function_name, "retire the matching server request context");
        _test_case.assert(1 == server.get_recordno(from_client), function_name, "advance the server read application record sequence once");
        _test_case.assert(0 == (server.get_session_status() & session_status_client_cert_verified), function_name,
                          "leave the client certificate unverified after the empty Certificate response");
        _test_case.assert(0 == test_count_fatal_alerts(server, from_client), function_name, "accept the socket-delivered PHA response without a fatal alert");
    }

    // socket_context_t closes the accepted descriptor when its owner is destroyed.
    peer_transport.reset();
    if (client_connected) {
        client.close();
    }
    if (listener_open) {
        listener.close(listen_context);
    }
}
