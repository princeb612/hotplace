/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_pha_ticket.cpp
 * @author GPT
 * @desc   TLS 1.3 NewSessionTicket issuance and ticket-backed resumption over independent loopback TCP connections.
 */

#include <atomic>
#include <thread>
#include <vector>

#include "testcase_gpt_common.hpp"
#include "testcase_gpt_loopback_tcp_tls13_client.hpp"

static return_t test_tls13_send_ticket_loopback_close_notify(trial_tls_server_socket& server_socket, socket_context_t* server_context, tls_session* session,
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

void test_tls13_full_handshake_new_session_ticket_over_loopback_tcp() {
    // Scenario under test: a full TLS 1.3 handshake issues a ticket that is later used on a fresh loopback TCP connection.
    // Action: complete the first connection, collect NewSessionTicket, then connect again with the cached ticket.
    // Expected: the second connection resumes using the ticket-backed PSK.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 NewSessionTicket is resumed on a new loopback TCP connection");

    std::vector<return_t> watched;
    watched.push_back(errorcode_t::closed);
    watched.push_back(errorcode_t::handshake_failure);
    // set_return_t_assignment_hook(watched, test_return_t_assignment_hook);

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    trial_tls_server_socket server_socket(tls1_3, tls1_3);
    socket_context_t* server_context = nullptr;
    test_tls13_ticket_client_socket client;
    client.set_wto(5000);
    bool listener_open = false;
    bool server_context_open = false;
    std::atomic<uint32> client_connect_result(static_cast<uint32>(errorcode_t::unexpected));
    std::atomic<bool> client_connect_done(false);

    return_t server_ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(server_ret, function_name, "open an ephemeral loopback TCP listener");
    if ((errorcode_t::success != server_ret) || (nullptr == listen_context)) {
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

    const uint16 port = ntohs(listen_address.sin_port);
    std::thread client_connect_thread([&]() {
        return_t client_ret = client.connect("127.0.0.1", port, 5);
        client_connect_result.store(static_cast<uint32>(client_ret), std::memory_order_release);
        client_connect_done.store(true, std::memory_order_release);
    });

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    server_ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(server_ret, function_name, "accept the real TLS client TCP connection");
    if (errorcode_t::success == server_ret) {
        server_ret = server_socket.tls_accept(&server_context, accepted_socket);
        _test_case.test(server_ret, function_name, "create the production TLS server socket context");
        server_context_open = (errorcode_t::success == server_ret) && (nullptr != server_context);
        if ((errorcode_t::success != server_ret) || (nullptr == server_context)) {
            close_socket(accepted_socket, true, 0);
        }
    }

    if (server_context_open) {
        auto server_session = server_context->handle.session;
        const bool identity_ready = test_install_tls13_server_identity(*server_session);
        _test_case.assert(identity_ready, function_name, "install an ephemeral server certificate and private key");
        if (false == identity_ready) {
            server_ret = errorcode_t::internal_error;
        }
    }

    // Drive the production server socket's receive/parser path while the
    // client socket performs its real ClientHello/ServerHello/Finished exchange.
    {
        timescope elapsed(_test_case, "scope.hsdrv");
        while ((errorcode_t::success == server_ret) && (true == server_context_open)) {
            auto server_session = server_context->handle.session;
            const uint32 finished_status = session_status_server_finished | session_status_client_finished;
            const uint32 current_status = server_session->get_session_status();
            if (finished_status == (current_status & finished_status)) {
                break;
            }
            if (true == client_connect_done.load(std::memory_order_acquire)) {
                const return_t client_ret = static_cast<return_t>(client_connect_result.load(std::memory_order_acquire));
                if (errorcode_t::success != client_ret) {
                    // The client result is reported after joining its thread below;
                    // do not relabel it as a server-side receive/parser failure.
                    break;
                }
            }

            server_ret = wait_socket(server_context->fd, 5000, SOCK_WAIT_READABLE);
            if (errorcode_t::success != server_ret) {
                break;
            }

            byte_t buffer[16384] = {};
            size_t received = 0;
            server_ret = listener.read(server_context, 0, (char*)buffer, sizeof(buffer), &received);
            if ((errorcode_t::success != server_ret) && (errorcode_t::more_data != server_ret)) {
                break;
            }
            if (0 == received) {
                server_ret = errorcode_t::closed;
                break;
            }

            size_t available = received;
            server_ret = server_socket.read(server_context, read_bio_write, (char*)buffer, received, &available);
        }
    }

    {
        timescope elapsed(_test_case, "scope.join");
        client_connect_thread.join();
    }
    const return_t client_ret = static_cast<return_t>(client_connect_result.load(std::memory_order_acquire));

    // Keep the two endpoint outcomes independent: a failure observed by one
    // endpoint must not overwrite or hide the result reported by the other.
    _test_case.test(server_ret, function_name, "drive the server-side TLS handshake from the received TCP records");
    _test_case.test(client_ret, function_name, "complete the real TLS 1.3 client handshake over TCP");

    // Continue with ticket issuance only after both sides completed the handshake.
    return_t ret = (errorcode_t::success == server_ret) ? client_ret : server_ret;

    if ((errorcode_t::success == ret) && server_context_open) {
        auto server_session = server_context->handle.session;
        const uint32 finished_status = session_status_server_finished | session_status_client_finished;
        _test_case.assert(finished_status == (server_session->get_session_status() & finished_status), function_name,
                          "authenticate both Finished messages on the server");
        _test_case.assert(tls_flow_t::one_rtt == server_session->get_tls_protection().get_flow(), function_name, "complete the initial full handshake in one-RTT");
        _test_case.assert(false == server_session->get_tls_protection().get_secrets().get(tls_secret_t::res_master).empty(), function_name,
                          "derive the resumption master secret during the initial handshake");

        {
            timescope elapsed(_test_case, "scope.issue");
            ret = server_socket.issue_new_session_ticket(server_context);
        }
        _test_case.test(ret, function_name, "issue a protected NewSessionTicket through the production server socket API");
    }

    if (errorcode_t::success == ret) {
        {
            timescope elapsed(_test_case, "scope.twait");
            ret = client.wait_for_ticket(5000);
        }
        _test_case.test(ret, function_name, "receive and cache the server-issued NewSessionTicket on the client socket");
    }

    if ((errorcode_t::success == ret) && server_context_open) {
        auto server_tickets = server_context->handle.session->get_resumption_tickets();
        auto client_tickets = client.get_session()->get_resumption_tickets();
        _test_case.assert(1 == server_tickets.size(), function_name, "retain one independently addressable ticket on the server");
        _test_case.assert(1 == client_tickets.size(), function_name, "cache the received ticket on the client");
        if ((1 == server_tickets.size()) && (1 == client_tickets.size())) {
            _test_case.assert(server_tickets[0].identity == client_tickets[0].identity, function_name, "associate the same opaque ticket identity on both endpoints");
            _test_case.assert(server_tickets[0].nonce == client_tickets[0].nonce, function_name, "retain the same ticket nonce on both endpoints");
            _test_case.assert(server_tickets[0].psk == client_tickets[0].psk, function_name, "derive the same RFC 8446 resumption PSK on both endpoints");
            _test_case.assert(server_tickets[0].psk.size() == 32, function_name, "derive a SHA-256-sized ticket PSK for TLS_AES_128_GCM_SHA256");
        }
    }

    // Start a fresh TCP connection from the client's cached ticket. The
    // server socket must make the ticket available to this new TLS session.
    if (errorcode_t::success == ret) {
        timescope elapsed(_test_case, "scope.resum");
        test_tls13_ticket_client_socket resumed_client(*client.get_session());
        auto resumed_client_session = resumed_client.get_session();
        auto resumed_client_tickets = resumed_client_session->get_resumption_tickets();
        _test_case.assert(1 == resumed_client_tickets.size(), function_name, "copy the cached ticket into the fresh client session");
        if ((1 == resumed_client_tickets.size()) && (1 == client.get_session()->get_resumption_tickets().size())) {
            _test_case.assert(resumed_client_tickets[0].identity == client.get_session()->get_resumption_tickets()[0].identity, function_name,
                              "preserve the exact cached ticket identity in the fresh client session");
        }
        resumed_client.set_wto(5000);
        resumed_client_session->get_keyvalue().set(session_conf_enable_post_handshake_auth, 1);
        std::atomic<uint32> resumed_client_connect_result(static_cast<uint32>(errorcode_t::unexpected));
        std::atomic<bool> resumed_client_connect_done(false);
        std::thread resumed_client_connect_thread([&]() {
            return_t resumed_ret = resumed_client.connect("127.0.0.1", port, 5);
            resumed_client_connect_result.store(static_cast<uint32>(resumed_ret), std::memory_order_release);
            resumed_client_connect_done.store(true, std::memory_order_release);
        });

        socket_t resumed_accepted_socket = INVALID_SOCKET;
        sockaddr_storage_t resumed_accepted_address = {};
        socklen_t resumed_accepted_address_size = sizeof(resumed_accepted_address);
        return_t resumed_server_ret;
        {
            timescope elapsed(_test_case, "scope.racc");
            resumed_server_ret = listener.accept(&resumed_accepted_socket, listen_context->fd, (sockaddr*)&resumed_accepted_address, &resumed_accepted_address_size);
        }
        _test_case.test(resumed_server_ret, function_name, "accept a second TCP connection for ticket resumption");

        socket_context_t* resumed_server_context = nullptr;
        bool resumed_server_context_open = false;
        if (errorcode_t::success == resumed_server_ret) {
            resumed_server_ret = server_socket.tls_accept(&resumed_server_context, resumed_accepted_socket);
            _test_case.test(resumed_server_ret, function_name, "create a fresh server TLS session for ticket resumption");
            resumed_server_context_open = (errorcode_t::success == resumed_server_ret) && (nullptr != resumed_server_context);
            if (false == resumed_server_context_open) {
                close_socket(resumed_accepted_socket, true, 0);
            }
        }

        if (resumed_server_context_open) {
            auto resumed_server_session = resumed_server_context->handle.session;
            auto server_tickets = resumed_server_session->get_resumption_tickets();
            _test_case.assert(1 == server_tickets.size(), function_name, "load the listener's issued TLS 1.3 ticket into the new server session");
            if ((1 == server_tickets.size()) && (1 == client.get_session()->get_resumption_tickets().size())) {
                _test_case.assert(server_tickets[0].identity == client.get_session()->get_resumption_tickets()[0].identity, function_name,
                                  "make the same ticket identity available to the resumed server connection");
            }
        }

        {
            timescope elapsed(_test_case, "scope.rhs");
            while ((errorcode_t::success == resumed_server_ret) && resumed_server_context_open) {
                auto resumed_server_session = resumed_server_context->handle.session;
                const uint32 finished_status = session_status_server_finished | session_status_client_finished;
                const uint32 current_status = resumed_server_session->get_session_status();
                if (finished_status == (current_status & finished_status)) {
                    break;
                }
                if (true == resumed_client_connect_done.load(std::memory_order_acquire)) {
                    const return_t resumed_client_ret = static_cast<return_t>(resumed_client_connect_result.load(std::memory_order_acquire));
                    if (errorcode_t::success != resumed_client_ret) {
                        break;
                    }
                }

                resumed_server_ret = wait_socket(resumed_server_context->fd, 5000, SOCK_WAIT_READABLE);
                if (errorcode_t::success != resumed_server_ret) {
                    break;
                }

                byte_t resumed_buffer[16384] = {};
                size_t resumed_received = 0;
                resumed_server_ret = listener.read(resumed_server_context, 0, (char*)resumed_buffer, sizeof(resumed_buffer), &resumed_received);
                if ((errorcode_t::success != resumed_server_ret) && (errorcode_t::more_data != resumed_server_ret)) {
                    break;
                }
                if (0 == resumed_received) {
                    resumed_server_ret = errorcode_t::closed;
                    break;
                }

                size_t resumed_available = resumed_received;
                resumed_server_ret = server_socket.read(resumed_server_context, read_bio_write, (char*)resumed_buffer, resumed_received, &resumed_available);
            }
        }

        {
            timescope elapsed(_test_case, "scope.rjoin");
            resumed_client_connect_thread.join();
        }
        const return_t resumed_client_ret = static_cast<return_t>(resumed_client_connect_result.load(std::memory_order_acquire));
        _test_case.test(resumed_server_ret, function_name, "complete the server side of a new-connection PSK resumption handshake");
        _test_case.test(resumed_client_ret, function_name, "complete the client side of a new-connection PSK resumption handshake");

        if ((errorcode_t::success == resumed_server_ret) && (errorcode_t::success == resumed_client_ret) && resumed_server_context_open) {
            auto resumed_server_session = resumed_server_context->handle.session;
            auto resumed_client_session = resumed_client.get_session();
            // ServerHello processing consumes and clears the transient offered-ticket list.
            // The selected identity and provenance assertions below verify that the
            // ClientHello offer was accepted as this locally cached ticket.
            _test_case.assert(tls_flow_t::one_rtt == resumed_server_session->get_tls_protection().get_flow(), function_name,
                              "complete the resumed server handshake in one-RTT");
            _test_case.assert(tls_flow_t::one_rtt == resumed_client_session->get_tls_protection().get_flow(), function_name,
                              "complete the resumed client handshake in one-RTT");
            _test_case.assert(0 == resumed_server_session->get_keyvalue().get(session_server_psk_selected_identity), function_name,
                              "select the offered ticket identity on the server");
            _test_case.assert(0 == resumed_client_session->get_keyvalue().get(session_server_psk_selected_identity), function_name,
                              "accept the selected ticket identity on the client");
            _test_case.assert(1 == resumed_server_session->get_keyvalue().get(session_server_psk_is_resumption), function_name,
                              "record ticket-backed PSK provenance on the server");
            _test_case.assert(1 == resumed_client_session->get_keyvalue().get(session_server_psk_is_resumption), function_name,
                              "record ticket-backed PSK provenance on the client");
            _test_case.assert(0 == resumed_client_session->get_session_info(from_server).get_keyvalue().get(session_early_data_offered), function_name,
                              "resume the ticket without offering early application data");
            _test_case.assert(0 == resumed_server_session->get_session_info(from_server).get_keyvalue().get(session_early_data_offered), function_name,
                              "parse the resumed ClientHello without an early_data offer");
            _test_case.assert(0 == resumed_client_session->get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), function_name,
                              "record that the server did not accept early data");
            _test_case.assert(0 == resumed_server_session->get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), function_name,
                              "do not mark early data accepted on the server");
            _test_case.assert(0 == (resumed_server_session->get_session_status() & session_status_server_cert), function_name,
                              "omit server Certificate authentication from the resumed handshake");
            _test_case.assert(0 == (resumed_client_session->get_session_status() & session_status_server_cert_verified), function_name,
                              "do not require server certificate verification for the resumed handshake");
            _test_case.assert(1 == resumed_server_session->get_keyvalue().get(session_client_post_handshake_auth), function_name,
                              "recognize the client's post_handshake_auth offer on the resumed server session");
            _test_case.assert(1 == resumed_client_session->get_keyvalue().get(session_client_post_handshake_auth), function_name,
                              "retain the post_handshake_auth offer on the resumed client session");
        }

        if ((errorcode_t::success == resumed_server_ret) && (errorcode_t::success == resumed_client_ret) && resumed_server_context_open) {
            timescope elapsed(_test_case, "scope.pha");
            auto resumed_server_session = resumed_server_context->handle.session;
            auto resumed_client_session = resumed_client.get_session();
            const binary_t decline_context{0x74, 0x69, 0x63, 0x6b, 0x65, 0x74, 0x44, 0x45, 0x43};
            const binary_t request_context{0x74, 0x69, 0x63, 0x6b, 0x65, 0x74, 0x50, 0x48, 0x41};

            auto read_exact = [&](byte_t* output, size_t length) -> return_t {
                size_t offset = 0;
                return_t read_result = errorcode_t::success;
                while (offset < length) {
                    return_t ready_ret = wait_socket(resumed_server_context->fd, 5000, SOCK_WAIT_READABLE);
                    if (errorcode_t::success != ready_ret) {
                        read_result = ready_ret;
                        break;
                    }
                    size_t received = 0;
                    return_t read_ret = listener.read(resumed_server_context, 0, (char*)output + offset, length - offset, &received);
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

            auto deliver_pha_response = [&](const char* stage, return_t expected_result) -> return_t {
                binary_t response_wire;
                byte_t header[5] = {};
                return_t response_ret = errorcode_t::success;
                {
                    timescope elapsed(_test_case, "scope.recv");
                    response_ret = read_exact(header, sizeof(header));
                    _test_case.test(response_ret, function_name, stage);
                    if (errorcode_t::success == response_ret) {
                        const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | header[4];
                        response_wire.resize(sizeof(header) + fragment_size);
                        memcpy(response_wire.data(), header, sizeof(header));
                        if (0 != fragment_size) {
                            response_ret = read_exact(response_wire.data() + sizeof(header), fragment_size);
                            _test_case.test(response_ret, function_name, "read the complete protected PHA response record from TCP");
                        }
                    }
                }
                if (errorcode_t::success == response_ret) {
                    _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == response_wire[0], function_name,
                                      "protect each ticket-resumed PHA response as application_data");
                    size_t available = response_wire.size();
                    {
                        timescope elapsed(_test_case, "scope.parse");
                        response_ret = server_socket.read(resumed_server_context, read_bio_write, (char*)response_wire.data(), response_wire.size(), &available);
                    }
                    if (errorcode_t::success == expected_result) {
                        _test_case.test(response_ret, function_name, "process the ticket-resumed PHA response on the production server socket");
                    } else {
                        _test_case.assert(expected_result == response_ret, function_name,
                                          "reject the invalid ticket-resumed PHA response with the expected parser result");
                    }
                }
                return response_ret;
            };

            // Explicitly decline the first request even though the client has
            // a configured identity; reuse it for an authenticated PHA exchange.
            bool identity_ready = false;
            {
                timescope elapsed(_test_case, "scope.ident");
                identity_ready = test_install_tls13_client_identity(*resumed_client_session);
            }
            _test_case.assert(identity_ready, function_name, "install a client identity before explicitly declining the first PHA request");
            return_t pha_ret = errorcode_t::internal_error;
            if (identity_ready) {
                timescope elapsed(_test_case, "scope.preq1");
                pha_ret = server_socket.request_post_handshake_auth(resumed_server_context, decline_context, [](tls_handshake_certificate_request* request) -> return_t {
                    auto algorithms = new tls_extension_signature_algorithms(request);
                    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                    request->get_extensions().add(algorithms);
                    return errorcode_t::success;
                });
            }
            _test_case.test(pha_ret, function_name, "send an initial PHA CertificateRequest for the empty-Certificate decline path");

            if (errorcode_t::success == pha_ret) {
                timescope elapsed(_test_case, "scope.wait1");
                pha_ret = resumed_client.wait_for_pha_request(5000);
                _test_case.test(pha_ret, function_name, "receive the decline-path PHA CertificateRequest on the ticket-resumed client socket");
            }

            _test_case.assert(resumed_client_session->has_pending_certificate_request_context(decline_context), function_name,
                              "retain the decline-path request context on the ticket-resumed client");
            _test_case.assert(resumed_server_session->has_pending_certificate_request_context(decline_context), function_name,
                              "register the decline-path request context on the ticket-resumed server");

            if (errorcode_t::success == pha_ret) {
                timescope elapsed(_test_case, "scope.resp1");
                pha_ret = resumed_client.decline_post_handshake_auth(decline_context);
                _test_case.test(pha_ret, function_name, "send an empty Certificate followed by Finished over the resumed client socket");
            }
            if (errorcode_t::success == pha_ret) {
                pha_ret = deliver_pha_response("read the empty-Certificate PHA response record header from TCP", errorcode_t::success);
            }

            if (errorcode_t::success == pha_ret) {
                _test_case.assert(false == resumed_client_session->is_pha_certificate_response_active(), function_name,
                                  "complete the client's empty-Certificate PHA decline response");
                _test_case.assert(resumed_client_session->get_pending_certificate_request_contexts().empty(), function_name,
                                  "retire the client's declined PHA request context");
                _test_case.assert(false == resumed_server_session->is_pha_certificate_response_active(), function_name,
                                  "complete the server's empty-Certificate PHA decline response");
                _test_case.assert(resumed_server_session->get_pending_certificate_request_contexts().empty(), function_name,
                                  "retire the server's declined PHA request context");
                _test_case.assert(0 == (resumed_server_session->get_session_status() & session_status_client_cert_verified), function_name,
                                  "do not authenticate a client certificate when PHA is declined");
                _test_case.assert(0 == test_count_fatal_alerts(*resumed_server_session, from_client), function_name,
                                  "complete the empty-Certificate decline without a client fatal alert");
                _test_case.assert(0 == test_count_fatal_alerts(*resumed_client_session, from_server), function_name,
                                  "complete the empty-Certificate decline without a server fatal alert");
            }

            // A second request on the same resumed connection exercises the
            // authenticated Certificate/CertificateVerify/Finished response.
            if (errorcode_t::success == pha_ret) {
                timescope elapsed(_test_case, "scope.preq2");
                pha_ret = server_socket.request_post_handshake_auth(resumed_server_context, request_context, [](tls_handshake_certificate_request* request) -> return_t {
                    auto algorithms = new tls_extension_signature_algorithms(request);
                    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                    request->get_extensions().add(algorithms);
                    return errorcode_t::success;
                });
                _test_case.test(pha_ret, function_name, "send a second PHA CertificateRequest after the client declined the first");
            }

            if (errorcode_t::success == pha_ret) {
                timescope elapsed(_test_case, "scope.wait2");
                pha_ret = resumed_client.wait_for_pha_request(5000);
                _test_case.test(pha_ret, function_name, "receive the authenticated PHA CertificateRequest on the same resumed client socket");
            }

            _test_case.assert(resumed_client_session->has_pending_certificate_request_context(request_context), function_name,
                              "retain the authenticated PHA request context on the ticket-resumed client");
            _test_case.assert(resumed_server_session->has_pending_certificate_request_context(request_context), function_name,
                              "register the authenticated PHA request context on the ticket-resumed server");

            if (errorcode_t::success == pha_ret) {
                timescope elapsed(_test_case, "scope.resp2");
                pha_ret = resumed_client.authenticate_post_handshake_auth(request_context);
                _test_case.test(pha_ret, function_name, "send Certificate, CertificateVerify, and Finished over the resumed client socket");
            }

            if (errorcode_t::success == pha_ret) {
                pha_ret = deliver_pha_response("read the authenticated PHA response record header from TCP", errorcode_t::success);
            }

            if (errorcode_t::success == pha_ret) {
                _test_case.assert(false == resumed_client_session->is_pha_certificate_response_active(), function_name,
                                  "complete the authenticated client PHA response on the resumed connection");
                _test_case.assert(resumed_client_session->get_pending_certificate_request_contexts().empty(), function_name,
                                  "retire the authenticated client PHA request context");
                _test_case.assert(false == resumed_server_session->is_pha_certificate_response_active(), function_name,
                                  "complete the authenticated server PHA response on the resumed connection");
                _test_case.assert(resumed_server_session->get_pending_certificate_request_contexts().empty(), function_name,
                                  "retire the authenticated server PHA request context");
                _test_case.assert(0 != (resumed_server_session->get_session_status() & session_status_client_cert_verified), function_name,
                                  "verify the client CertificateVerify during ticket-resumed PHA");
                _test_case.assert(0 == test_count_fatal_alerts(*resumed_server_session, from_client), function_name,
                                  "complete ticket-resumed authenticated PHA without a client fatal alert");
                _test_case.assert(0 == test_count_fatal_alerts(*resumed_client_session, from_server), function_name,
                                  "complete ticket-resumed authenticated PHA without a server fatal alert");
            }

            // A policy violation is a protocol error (bad_format), not a
            // cryptographic verification_failure. The production server socket
            // must still send its queued protected fatal alert before retirement.
            if (errorcode_t::success == pha_ret) {
                const binary_t rejected_context{0x74, 0x69, 0x63, 0x6b, 0x65, 0x74, 0x42, 0x41, 0x44};
                const uint64 server_record_before_rejected_exchange = resumed_client_session->get_recordno(from_server);
                {
                    timescope elapsed(_test_case, "scope.preq3");
                    pha_ret =
                        server_socket.request_post_handshake_auth(resumed_server_context, rejected_context, [](tls_handshake_certificate_request* request) -> return_t {
                            auto algorithms = new tls_extension_signature_algorithms(request);
                            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                            request->get_extensions().add(algorithms);
                            return errorcode_t::success;
                        });
                }
                _test_case.test(pha_ret, function_name, "send a third PHA request for the fatal protocol-error path");
                if (errorcode_t::success == pha_ret) {
                    timescope elapsed(_test_case, "scope.wait3");
                    pha_ret = resumed_client.wait_for_pha_request(5000);
                    _test_case.test(pha_ret, function_name, "receive the third PHA request before the policy mismatch");
                }

                const bool policy_replaced = resumed_server_session->set_certificate_request_signature_algorithms(
                    rejected_context, std::vector<tls_sigscheme_t>{tls_sigscheme_t::ecdsa_secp256r1_sha256});
                _test_case.assert(policy_replaced, function_name, "replace the server-side request policy with a mismatching signature scheme");

                if (errorcode_t::success == pha_ret) {
                    pha_ret = resumed_client.authenticate_post_handshake_auth(rejected_context);
                    _test_case.test(pha_ret, function_name, "send an RSA CertificateVerify that violates the server's correlated PHA policy");
                }
                if (errorcode_t::success == pha_ret) {
                    pha_ret = deliver_pha_response("read the policy-mismatch PHA response record header from TCP", errorcode_t::bad_format);
                }

                if (errorcode_t::bad_format == pha_ret) {
                    timescope elapsed(_test_case, "scope.alert");
                    return_t alert_wait_ret = resumed_client.wait_for_fatal_alert(5000);
                    _test_case.test(alert_wait_ret, function_name, "receive the protected fatal alert generated by the server's PHA policy rejection");
                    // The server socket has already consumed its queued alert while
                    // flushing it. Inspect the peer's received alert queue exactly once:
                    // get_alert() drains that queue.
                    size_t fatal_alerts = 0;
                    size_t illegal_parameter_alerts = 0;
                    resumed_client_session->get_alert(from_server, [&](tls_alertlevel_t level, tls_alertdesc_t desc) -> void {
                        if (tls_alertlevel_t::fatal == level) {
                            ++fatal_alerts;
                            if (tls_alertdesc_t::illegal_parameter == desc) {
                                ++illegal_parameter_alerts;
                            }
                        }
                    });
                    _test_case.assert(1 == fatal_alerts, function_name, "deliver exactly one fatal alert to the ticket-resumed client");
                    _test_case.assert(1 == illegal_parameter_alerts, function_name, "preserve fatal illegal_parameter as the peer-visible PHA policy alert");
                    _test_case.assert(true == resumed_server_session->is_terminal(), function_name, "retire the server connection after flushing the fatal PHA alert");
                    _test_case.assert(false == resumed_server_session->is_pha_certificate_response_active(), function_name,
                                      "clear the server PHA response state after the fatal policy rejection");
                    _test_case.assert(resumed_server_session->get_pending_certificate_request_contexts().empty(), function_name,
                                      "clear pending server PHA contexts after the fatal policy rejection");
                    _test_case.assert(server_record_before_rejected_exchange + 2 == resumed_client_session->get_recordno(from_server), function_name,
                                      "consume both the third CertificateRequest and the protected fatal alert record");
                }
            }
        }

        if (errorcode_t::success == resumed_client_ret) {
            timescope elapsed(_test_case, "scope.rccls");
            resumed_client.close();
        }
        if (resumed_server_context_open) {
            timescope elapsed(_test_case, "scope.rscls");
            server_socket.close(resumed_server_context);
            resumed_server_context = nullptr;
        }
    }

    if (errorcode_t::success == client_ret) {
        return_t close_notify_ret = test_tls13_send_ticket_loopback_close_notify(server_socket, server_context, server_context ? server_context->handle.session : nullptr,
                                                                                 client.get_session(), 5000);
        _test_case.test(close_notify_ret, function_name, "send the peer close_notify before closing the initial ticket connection");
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

    // clear_return_t_assignment_hook();
}
