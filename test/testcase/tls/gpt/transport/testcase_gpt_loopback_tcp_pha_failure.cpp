/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_pha_failure.cpp
 * @author GPT
 * @desc   TLS 1.3 PHA verification-failure and protected-alert loopback tests.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_loopback_tcp_common.hpp"

class test_tls13_corrupt_certificate_verify : public tls_handshake_certificate_verify {
   public:
    explicit test_tls13_corrupt_certificate_verify(tls_session* session) : tls_handshake_certificate_verify(session) {}

   protected:
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin) override {
        return_t ret = tls_handshake_certificate_verify::do_write_body(dir, bin);
        if ((errorcode_t::success == ret) && (false == bin.empty())) {
            bin.back() ^= 0x01;
        }
        return ret;
    }
};

static return_t test_write_tls13_corrupt_pha_response_record(tls_session& session, const binary_t& request_context, binary_t& wire) {
    tls_record_builder builder;
    auto record = builder.set(&session).set(tls_content_type_t::handshake).set(from_client).construct().set_protected(true).build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }

    auto certificate = new tls_handshake_certificate(&session);
    certificate->set_request_context(request_context);
    *record << certificate;
    *record << new test_tls13_corrupt_certificate_verify(&session);
    *record << new tls_handshake_finished(&session);

    return_t ret = record->write(from_client, wire);
    record->release();
    return ret;
}

class test_tls13_corrupt_pha_finished : public tls_handshake_finished {
   public:
    explicit test_tls13_corrupt_pha_finished(tls_session* session) : tls_handshake_finished(session) {}

   protected:
    virtual return_t do_write_body(tls_direction_t dir, binary_t& bin) override {
        return_t ret = tls_handshake_finished::do_write_body(dir, bin);
        if ((errorcode_t::success == ret) && (false == bin.empty())) {
            bin.back() ^= 0x01;
        }
        return ret;
    }
};

static return_t test_write_tls13_corrupt_pha_finished_response_record(tls_session& session, const binary_t& request_context, binary_t& wire) {
    tls_record_builder builder;
    auto record = builder.set(&session).set(tls_content_type_t::handshake).set(from_client).construct().set_protected(true).build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }

    auto certificate = new tls_handshake_certificate(&session);
    certificate->set_request_context(request_context);
    *record << certificate;
    *record << new tls_handshake_certificate_verify(&session);
    *record << new test_tls13_corrupt_pha_finished(&session);

    return_t ret = record->write(from_client, wire);
    record->release();
    return ret;
}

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

static void test_tls13_pha_certificate_verify_failure_sends_protected_alert_loopback_tcp() {
    // Scenario: the production network_server receives a protected TLS 1.3 PHA response.
    // Action: corrupt only the CertificateVerify signature before protecting the client record.
    // Expected: the server returns verification_failure, flushes protected decrypt_error,
    // and retires the accepted network_session after the peer authenticates the alert.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 invalid PHA CertificateVerify sends protected decrypt_error and retires the network session");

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

        ret = server.event_loop_run(server_context, 1);
        _test_case.test(ret, function_name, "start the platform network event loop");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", listen_port, 3);
        _test_case.test(ret, function_name, "connect the raw TLS 1.3 PHA peer");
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
        ret = test_configure_tls13_pha_socket_session(*server_session);
        _test_case.test(ret, function_name, "seed the accepted server's established TLS 1.3 PHA state");
        if (errorcode_t::success != ret) {
            break;
        }

        tls_session peer_session;
        ret = test_configure_tls13_pha_socket_session(peer_session);
        _test_case.test(ret, function_name, "configure matching peer TLS 1.3 application traffic keys");
        if (errorcode_t::success != ret) {
            break;
        }
        const bool identity_ready = test_install_tls13_client_identity(peer_session);
        _test_case.assert(identity_ready, function_name, "install a client certificate and private key for the PHA response");
        if (false == identity_ready) {
            ret = errorcode_t::internal_error;
            break;
        }

        const binary_t request_context{0x70, 0x68, 0x61, 0x43, 0x56};
        ret = server_socket.request_post_handshake_auth(transport, request_context, [](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        });
        _test_case.test(ret, function_name, "send the protected PHA CertificateRequest through the production server socket API");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(server_session->has_pending_certificate_request_context(request_context), function_name,
                          "register the PHA request context on the production server session");

        auto read_exact = [&](byte_t* output, size_t length) -> return_t {
            size_t offset = 0;
            while (offset < length) {
                size_t received = 0;
                return_t read_ret = peer_transport.read((char*)output + offset, length - offset, &received);
                if (((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) || (0 == received)) {
                    return (errorcode_t::success == read_ret) ? return_t(errorcode_t::closed) : read_ret;
                }
                offset += received;
            }
            return errorcode_t::success;
        };

        byte_t request_header[5] = {};
        ret = read_exact(request_header, sizeof(request_header));
        _test_case.test(ret, function_name, "receive the protected PHA CertificateRequest record header");
        if (errorcode_t::success != ret) {
            break;
        }
        const size_t request_fragment_size = (static_cast<size_t>(request_header[3]) << 8) | request_header[4];
        binary_t request_wire(sizeof(request_header) + request_fragment_size);
        memcpy(request_wire.data(), request_header, sizeof(request_header));
        if (0 != request_fragment_size) {
            ret = read_exact(request_wire.data() + sizeof(request_header), request_fragment_size);
            _test_case.test(ret, function_name, "receive the complete protected PHA CertificateRequest");
            if (errorcode_t::success != ret) {
                break;
            }
        }
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == request_wire[0], function_name,
                          "protect the PHA CertificateRequest as TLS 1.3 application_data");

        tls_records request_records;
        ret = request_records.read(&peer_session, from_server, request_wire);
        _test_case.test(ret, function_name, "authenticate the PHA CertificateRequest and register its signature policy at the peer");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(peer_session.has_pending_certificate_request_context(request_context), function_name, "retain the correlated PHA request context at the peer");

        peer_session.set_pha_certificate_response(request_context, true);
        _test_case.assert(peer_session.is_pha_certificate_response_active(), function_name, "arm the peer's correlated PHA response state");

        binary_t invalid_response_wire;
        ret = test_write_tls13_corrupt_pha_response_record(peer_session, request_context, invalid_response_wire);
        _test_case.test(ret, function_name, "compose Certificate and Finished around a CertificateVerify with one corrupted signature byte");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == invalid_response_wire[0], function_name,
                          "protect the corrupted PHA response as a TLS 1.3 application_data record");

        size_t sent_offset = 0;
        while (sent_offset < invalid_response_wire.size()) {
            size_t sent = 0;
            ret = peer_transport.send((const char*)invalid_response_wire.data() + sent_offset, invalid_response_wire.size() - sent_offset, &sent);
            if ((errorcode_t::success != ret) || (0 == sent)) {
                break;
            }
            sent_offset += sent;
        }
        _test_case.assert((errorcode_t::success == ret) && (invalid_response_wire.size() == sent_offset), function_name,
                          "send the complete corrupted PHA response over TCP");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = state.tls_read_completed.wait(5000);
        _test_case.test(ret, function_name, "wait for the production TLS server receive path to reject CertificateVerify");
        if (errorcode_t::success != ret) {
            break;
        }
        const return_t server_read_result = static_cast<return_t>(state.tls_read_result.load(std::memory_order_acquire));
        if (errorcode_t::verification_failure != server_read_result) {
            const std::string message = "expected verification_failure after PHA CertificateVerify signature rejection; actual return code=" +
                                        std::to_string(static_cast<uint32>(server_read_result));
            _test_case.assert(false, function_name, message.c_str());
            ret = server_read_result;
            break;
        }

        byte_t alert_header[5] = {};
        ret = read_exact(alert_header, sizeof(alert_header));
        _test_case.test(ret, function_name, "receive the protected fatal alert record header before peer EOF");
        if (errorcode_t::success != ret) {
            break;
        }
        const size_t alert_fragment_size = (static_cast<size_t>(alert_header[3]) << 8) | alert_header[4];
        binary_t alert_wire(sizeof(alert_header) + alert_fragment_size);
        memcpy(alert_wire.data(), alert_header, sizeof(alert_header));
        if (0 != alert_fragment_size) {
            ret = read_exact(alert_wire.data() + sizeof(alert_header), alert_fragment_size);
            _test_case.test(ret, function_name, "receive the complete protected fatal alert");
            if (errorcode_t::success != ret) {
                break;
            }
        }

        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == alert_wire[0], function_name,
                          "send fatal decrypt_error as protected TLS 1.3 application_data");
        tls_records alert_records;
        ret = alert_records.read(&peer_session, from_server, alert_wire);
        _test_case.test(ret, function_name, "authenticate the server's protected fatal alert at the peer");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(peer_session.is_terminal(), function_name, "make the peer terminal after receiving fatal decrypt_error");
        size_t fatal_alert_count = 0;
        size_t decrypt_error_count = 0;
        peer_session.get_alert(from_server, [&](tls_alertlevel_t level, tls_alertdesc_t desc) {
            if (tls_alertlevel_t::fatal == level) {
                ++fatal_alert_count;
                if (tls_alertdesc_t::decrypt_error == desc) {
                    ++decrypt_error_count;
                }
            }
        });
        _test_case.assert(1 == fatal_alert_count, function_name, "deliver exactly one fatal alert to the peer");
        _test_case.assert(1 == decrypt_error_count, function_name, "deliver exactly one fatal decrypt_error and no other fatal alert");
        _test_case.assert(2 == peer_session.get_recordno(from_server), function_name, "consume the PHA request and fatal alert at consecutive server record numbers");

        ret = state.disconnected.wait(5000);
        _test_case.test(ret, function_name, "receive the network_server disconnect callback after the PHA signature failure");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(1 == state.disconnect_count.load(std::memory_order_acquire), function_name, "dispatch exactly one disconnect callback");
        _test_case.assert(server_session->is_terminal(), function_name, "mark the server session terminal after alert flush");
        _test_case.assert(false == server_session->is_pha_certificate_response_active(), function_name, "retire the active PHA response after alert flush");
        _test_case.assert(server_session->get_pending_certificate_request_contexts().empty(), function_name, "retire pending PHA request contexts after alert flush");
        _test_case.assert(0 == server_session->get_session_status(), function_name, "reset handshake status only after protected alert delivery");

        // Release the test's retained session reference before waiting for
        // adapter close: the network_session destructor owns that callback.
        auto retained_session = state.session.exchange(nullptr, std::memory_order_acq_rel);
        if (nullptr != retained_session) {
            retained_session->release();
        }
        ret = state.accepted_context_closed.wait(5000);
        _test_case.test(ret, function_name, "close the accepted socket context through network_session retirement");
        _test_case.assert(1 == state.accepted_context_close_count.load(std::memory_order_acquire), function_name, "close the accepted socket context exactly once");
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
static void test_tls13_pha_finished_failure_sends_protected_alert_loopback_tcp() {
    // Scenario: the production network_server receives a protected TLS 1.3 PHA response.
    // Action: preserve a valid CertificateVerify and corrupt only PHA Finished verify_data.
    // Expected: the server returns verification_failure, flushes protected decrypt_error,
    // and retires the accepted network_session after the peer authenticates the alert.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 invalid PHA Finished sends protected decrypt_error and retires the network session");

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

        ret = server.event_loop_run(server_context, 1);
        _test_case.test(ret, function_name, "start the platform network event loop");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = peer_transport.connect("127.0.0.1", listen_port, 3);
        _test_case.test(ret, function_name, "connect the raw TLS 1.3 PHA peer");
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
        ret = test_configure_tls13_pha_socket_session(*server_session);
        _test_case.test(ret, function_name, "seed the accepted server's established TLS 1.3 PHA state");
        if (errorcode_t::success != ret) {
            break;
        }

        tls_session peer_session;
        ret = test_configure_tls13_pha_socket_session(peer_session);
        _test_case.test(ret, function_name, "configure matching peer TLS 1.3 application traffic keys");
        if (errorcode_t::success != ret) {
            break;
        }
        const bool identity_ready = test_install_tls13_client_identity(peer_session);
        _test_case.assert(identity_ready, function_name, "install a client certificate and private key for the PHA response");
        if (false == identity_ready) {
            ret = errorcode_t::internal_error;
            break;
        }

        const binary_t request_context{0x70, 0x68, 0x61, 0x43, 0x56};
        ret = server_socket.request_post_handshake_auth(transport, request_context, [](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        });
        _test_case.test(ret, function_name, "send the protected PHA CertificateRequest through the production server socket API");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(server_session->has_pending_certificate_request_context(request_context), function_name,
                          "register the PHA request context on the production server session");

        auto read_exact = [&](byte_t* output, size_t length) -> return_t {
            size_t offset = 0;
            while (offset < length) {
                size_t received = 0;
                return_t read_ret = peer_transport.read((char*)output + offset, length - offset, &received);
                if (((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) || (0 == received)) {
                    return (errorcode_t::success == read_ret) ? return_t(errorcode_t::closed) : read_ret;
                }
                offset += received;
            }
            return errorcode_t::success;
        };

        byte_t request_header[5] = {};
        ret = read_exact(request_header, sizeof(request_header));
        _test_case.test(ret, function_name, "receive the protected PHA CertificateRequest record header");
        if (errorcode_t::success != ret) {
            break;
        }
        const size_t request_fragment_size = (static_cast<size_t>(request_header[3]) << 8) | request_header[4];
        binary_t request_wire(sizeof(request_header) + request_fragment_size);
        memcpy(request_wire.data(), request_header, sizeof(request_header));
        if (0 != request_fragment_size) {
            ret = read_exact(request_wire.data() + sizeof(request_header), request_fragment_size);
            _test_case.test(ret, function_name, "receive the complete protected PHA CertificateRequest");
            if (errorcode_t::success != ret) {
                break;
            }
        }
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == request_wire[0], function_name,
                          "protect the PHA CertificateRequest as TLS 1.3 application_data");

        tls_records request_records;
        ret = request_records.read(&peer_session, from_server, request_wire);
        _test_case.test(ret, function_name, "authenticate the PHA CertificateRequest and register its signature policy at the peer");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(peer_session.has_pending_certificate_request_context(request_context), function_name, "retain the correlated PHA request context at the peer");

        peer_session.set_pha_certificate_response(request_context, true);
        _test_case.assert(peer_session.is_pha_certificate_response_active(), function_name, "arm the peer's correlated PHA response state");

        binary_t invalid_response_wire;
        ret = test_write_tls13_corrupt_pha_finished_response_record(peer_session, request_context, invalid_response_wire);
        _test_case.test(ret, function_name, "compose Certificate and a valid CertificateVerify before Finished with one corrupted verify_data byte");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == invalid_response_wire[0], function_name,
                          "protect the corrupted PHA response as a TLS 1.3 application_data record");

        size_t sent_offset = 0;
        while (sent_offset < invalid_response_wire.size()) {
            size_t sent = 0;
            ret = peer_transport.send((const char*)invalid_response_wire.data() + sent_offset, invalid_response_wire.size() - sent_offset, &sent);
            if ((errorcode_t::success != ret) || (0 == sent)) {
                break;
            }
            sent_offset += sent;
        }
        _test_case.assert((errorcode_t::success == ret) && (invalid_response_wire.size() == sent_offset), function_name,
                          "send the complete corrupted PHA response over TCP");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = state.tls_read_completed.wait(5000);
        _test_case.test(ret, function_name, "wait for the production TLS server receive path to reject PHA Finished verify_data");
        if (errorcode_t::success != ret) {
            break;
        }
        const return_t server_read_result = static_cast<return_t>(state.tls_read_result.load(std::memory_order_acquire));
        if (errorcode_t::verification_failure != server_read_result) {
            const std::string message =
                "expected verification_failure after PHA Finished verify_data rejection; actual return code=" + std::to_string(static_cast<uint32>(server_read_result));
            _test_case.assert(false, function_name, message.c_str());
            ret = server_read_result;
            break;
        }

        byte_t alert_header[5] = {};
        ret = read_exact(alert_header, sizeof(alert_header));
        _test_case.test(ret, function_name, "receive the protected fatal alert record header before peer EOF");
        if (errorcode_t::success != ret) {
            break;
        }
        const size_t alert_fragment_size = (static_cast<size_t>(alert_header[3]) << 8) | alert_header[4];
        binary_t alert_wire(sizeof(alert_header) + alert_fragment_size);
        memcpy(alert_wire.data(), alert_header, sizeof(alert_header));
        if (0 != alert_fragment_size) {
            ret = read_exact(alert_wire.data() + sizeof(alert_header), alert_fragment_size);
            _test_case.test(ret, function_name, "receive the complete protected fatal alert");
            if (errorcode_t::success != ret) {
                break;
            }
        }

        _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == alert_wire[0], function_name,
                          "send fatal decrypt_error as protected TLS 1.3 application_data");
        tls_records alert_records;
        ret = alert_records.read(&peer_session, from_server, alert_wire);
        _test_case.test(ret, function_name, "authenticate the server's protected fatal alert at the peer");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(peer_session.is_terminal(), function_name, "make the peer terminal after receiving fatal decrypt_error");
        size_t fatal_alert_count = 0;
        size_t decrypt_error_count = 0;
        peer_session.get_alert(from_server, [&](tls_alertlevel_t level, tls_alertdesc_t desc) {
            if (tls_alertlevel_t::fatal == level) {
                ++fatal_alert_count;
                if (tls_alertdesc_t::decrypt_error == desc) {
                    ++decrypt_error_count;
                }
            }
        });
        _test_case.assert(1 == fatal_alert_count, function_name, "deliver exactly one fatal alert to the peer");
        _test_case.assert(1 == decrypt_error_count, function_name, "deliver exactly one fatal decrypt_error and no other fatal alert");
        _test_case.assert(2 == peer_session.get_recordno(from_server), function_name, "consume the PHA request and fatal alert at consecutive server record numbers");

        ret = state.disconnected.wait(5000);
        _test_case.test(ret, function_name, "receive the network_server disconnect callback after the PHA Finished failure");
        if (errorcode_t::success != ret) {
            break;
        }
        _test_case.assert(1 == state.disconnect_count.load(std::memory_order_acquire), function_name, "dispatch exactly one disconnect callback");
        _test_case.assert(server_session->is_terminal(), function_name, "mark the server session terminal after alert flush");
        _test_case.assert(false == server_session->is_pha_certificate_response_active(), function_name, "retire the active PHA response after alert flush");
        _test_case.assert(server_session->get_pending_certificate_request_contexts().empty(), function_name, "retire pending PHA request contexts after alert flush");
        _test_case.assert(0 == server_session->get_session_status(), function_name, "reset handshake status only after protected alert delivery");

        // Release the test's retained session reference before waiting for
        // adapter close: the network_session destructor owns that callback.
        auto retained_session = state.session.exchange(nullptr, std::memory_order_acq_rel);
        if (nullptr != retained_session) {
            retained_session->release();
        }
        ret = state.accepted_context_closed.wait(5000);
        _test_case.test(ret, function_name, "close the accepted socket context through network_session retirement");
        _test_case.assert(1 == state.accepted_context_close_count.load(std::memory_order_acquire), function_name, "close the accepted socket context exactly once");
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

void testcase_gpt_loopback_tcp_pha_failure() {
    // Fail CertificateVerify authentication before reaching Finished.
    test_tls13_pha_certificate_verify_failure_sends_protected_alert_loopback_tcp();
    // Then fail Finished authentication after a valid CertificateVerify.
    test_tls13_pha_finished_failure_sends_protected_alert_loopback_tcp();
}
