/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp.cpp
 * @author GPT
 * @desc   TLS loopback TCP integration tests.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"

static return_t test_configure_tls12_loopback_renegotiation_session(tls_session& session) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);
    protection.set_flow(tls_flow_t::renegotiation);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_session_info(from_client).begin_protection();
    session.get_session_info(from_server).begin_protection();
    session.get_session_info(from_client).set_active_cipher_suite(0xc02f);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02f);
    session.update_session_status(session_status_server_key_exchange);
    session.update_session_status(session_status_client_key_exchange);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::client_key, binary_t(16, 0x11));
    secrets.assign(tls_secret_t::client_iv, binary_t(4, 0x21));
    secrets.assign(tls_secret_t::server_key, binary_t(16, 0x12));
    secrets.assign(tls_secret_t::server_iv, binary_t(4, 0x22));

    // Exercise the production TLS 1.2 key-block derivation. The resulting
    // renegotiation keys must remain staged until each direction's CCS.
    const binary_t master_secret(48, 0x31);
    const binary_t client_random(32, 0x41);
    const binary_t server_random(32, 0x42);
    secrets.assign(tls_secret_t::master, master_secret);
    secrets.assign(tls_secret_t::client_hello_random, client_random);
    secrets.assign(tls_secret_t::server_hello_random, server_random);
    return protection.calc_keyblock(hash_algorithm_t::sha2_256, master_secret, client_random, server_random, 0xc02f);
}

static return_t test_configure_tls12_live_peer_session(tls_session& session) {
    session.set_type(session_type_t::tls);
    return_t ret = test_configure_tls12_loopback_renegotiation_session(session);
    if (errorcode_t::success != ret) {
        return ret;
    }

    auto& protection = session.get_tls_protection();
    protection.set_flow(tls_flow_t::one_rtt);
    session.reset_session_status();
    session.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
    session.update_session_status(session_status_client_finished);
    session.update_session_status(session_status_server_finished);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_client).set_active_cipher_suite(0xc02f);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02f);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_keyvalue().set(session_conf_enable_tls12_renegotiation, 1);
    session.get_keyvalue().set(session_tls12_secure_renegotiation, 1);
    protection.get_secrets().assign(tls_secret_t::client_verifydata, binary_t(12, 0x31));
    protection.get_secrets().assign(tls_secret_t::server_verifydata, binary_t(12, 0x42));
    session.set_recordno(from_client, 0);
    session.set_recordno(from_server, 0);
    return errorcode_t::success;
}

struct test_tls12_network_server_retirement_state {
    semaphore connected;
    semaphore disconnected;
    semaphore accepted_context_closed;
    semaphore tls_read_completed;
    std::atomic<uint32> tls_read_result;
    std::atomic<socket_context_t*> transport;
    std::atomic<tls_session*> session;
    std::atomic<socket_t> accepted_fd;
    std::atomic<uint16> listen_port;
    std::atomic<uint32> disconnect_count;
    std::atomic<uint32> accepted_context_close_count;

    test_tls12_network_server_retirement_state()
        : tls_read_result(static_cast<uint32>(errorcode_t::unexpected)),
          transport(nullptr),
          session(nullptr),
          accepted_fd(INVALID_SOCKET),
          listen_port(0),
          disconnect_count(0),
          accepted_context_close_count(0) {}
};

class test_tls12_network_server_socket : public trial_tls_server_socket {
   public:
    explicit test_tls12_network_server_socket(test_tls12_network_server_retirement_state* state) : _state(state) {}

    virtual return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = trial_tls_server_socket::open(handle, family, port);
        if ((errorcode_t::success == ret) && (nullptr != handle) && (nullptr != *handle) && (nullptr != _state)) {
            sockaddr_in listen_address = {};
            socklen_t listen_address_size = sizeof(listen_address);
            if (0 == getsockname((*handle)->fd, (sockaddr*)&listen_address, &listen_address_size)) {
                _state->listen_port.store(ntohs(listen_address.sin_port), std::memory_order_release);
            }
        }
        return ret;
    }

    virtual return_t close(socket_context_t* handle) override {
        const bool accepted_context = (nullptr != handle) && (nullptr != _state) && (handle->fd == _state->accepted_fd.load(std::memory_order_acquire));
        return_t ret = trial_tls_server_socket::close(handle);
        if (true == accepted_context) {
            _state->accepted_context_close_count.fetch_add(1, std::memory_order_acq_rel);
            _state->accepted_context_closed.signal();
        }
        return ret;
    }

    virtual return_t read(socket_context_t* handle, int mode, char* ptr_data, size_t size_data, size_t* cbread) override {
        return_t ret = trial_tls_server_socket::read(handle, mode, ptr_data, size_data, cbread);
        if ((nullptr != _state) && (read_bio_write & mode)) {
            _state->tls_read_result.store(static_cast<uint32>(ret), std::memory_order_release);
            _state->tls_read_completed.signal();
        }
        return ret;
    }

   private:
    test_tls12_network_server_retirement_state* _state;
};

static return_t test_tls12_network_server_retirement_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control,
                                                              void* user_context) {
    auto state = static_cast<test_tls12_network_server_retirement_state*>(user_context);
    if ((nullptr == state) || (nullptr == data_array) || (0 == data_count)) {
        return errorcode_t::invalid_parameter;
    }

    if (multiplexer_event_type_t::mux_connect == type) {
        auto socket_info = static_cast<netsocket_t*>(data_array[0]);
        if ((nullptr != socket_info) && (nullptr != socket_info->event_handle) && (nullptr != socket_info->event_handle->handle.session)) {
            auto session = socket_info->event_handle->handle.session;
            // Keep the test's observation pointer alive independently of the
            // network_session/socket_context_t owner, which may be released
            // by the event-loop thread as soon as session_closed() runs.
            session->addref();
            state->accepted_fd.store(socket_info->event_handle->fd, std::memory_order_release);
            state->transport.store(socket_info->event_handle, std::memory_order_release);
            state->session.store(session, std::memory_order_release);
            state->connected.signal();
        }
    } else if (multiplexer_event_type_t::mux_disconnect == type) {
        state->disconnect_count.fetch_add(1, std::memory_order_acq_rel);
        state->disconnected.signal();
    }

    return errorcode_t::success;
}

class test_live_tls12_client_socket : public trial_tls_client_socket {
   public:
    test_live_tls12_client_socket() : trial_tls_client_socket(tls1_2) {}

    return_t wait_for_hello_request(unsigned wto = 3000) { return _hello_request_processed.wait(wto); }

   protected:
    virtual return_t do_handshake() override { return test_configure_tls12_live_peer_session(*get_session()); }

    virtual return_t do_secure() override {
        return_t ret = secure_client_socket::do_secure();
        if (tls_flow_t::renegotiation == get_session()->get_tls_protection().get_flow()) {
            _hello_request_processed.signal();
        }
        return ret;
    }

   private:
    semaphore _hello_request_processed;
};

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

static return_t test_configure_tls13_pha_socket_session(tls_session& session);

static void test_tls13_pha_certificate_verify_failure_sends_protected_alert_loopback_tcp() {
    // Scenario: the production network_server receives a protected TLS 1.3 PHA response.
    // Action: corrupt only the CertificateVerify signature before protecting the client record.
    // Expected: the server returns verification_failure, flushes protected decrypt_error,
    // and retires the accepted network_session after the peer authenticates the alert.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 invalid PHA CertificateVerify sends protected decrypt_error and retires the network session");

    test_tls12_network_server_retirement_state state;
    test_tls12_network_server_socket server_socket(&state);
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
        ret = server.open(&server_context, AF_INET, 0, &server_socket, &conf, test_tls12_network_server_retirement_callback, &state);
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
        ret = state.accepted_context_closed.wait(5000);
        _test_case.test(ret, function_name, "close the accepted socket context through network_session retirement");

        _test_case.assert(1 == state.disconnect_count.load(std::memory_order_acquire), function_name, "dispatch exactly one disconnect callback");
        _test_case.assert(1 == state.accepted_context_close_count.load(std::memory_order_acquire), function_name, "close the accepted socket context exactly once");
        _test_case.assert(server_session->is_terminal(), function_name, "mark the server session terminal after alert flush");
        _test_case.assert(false == server_session->is_pha_certificate_response_active(), function_name, "retire the active PHA response after alert flush");
        _test_case.assert(server_session->get_pending_certificate_request_contexts().empty(), function_name, "retire pending PHA request contexts after alert flush");
        _test_case.assert(0 == server_session->get_session_status(), function_name, "reset handshake status only after protected alert delivery");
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

    test_tls12_network_server_retirement_state state;
    test_tls12_network_server_socket server_socket(&state);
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
        ret = server.open(&server_context, AF_INET, 0, &server_socket, &conf, test_tls12_network_server_retirement_callback, &state);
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
        ret = state.accepted_context_closed.wait(5000);
        _test_case.test(ret, function_name, "close the accepted socket context through network_session retirement");

        _test_case.assert(1 == state.disconnect_count.load(std::memory_order_acquire), function_name, "dispatch exactly one disconnect callback");
        _test_case.assert(1 == state.accepted_context_close_count.load(std::memory_order_acquire), function_name, "close the accepted socket context exactly once");
        _test_case.assert(server_session->is_terminal(), function_name, "mark the server session terminal after alert flush");
        _test_case.assert(false == server_session->is_pha_certificate_response_active(), function_name, "retire the active PHA response after alert flush");
        _test_case.assert(server_session->get_pending_certificate_request_contexts().empty(), function_name, "retire pending PHA request contexts after alert flush");
        _test_case.assert(0 == server_session->get_session_status(), function_name, "reset handshake status only after protected alert delivery");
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

static void test_tls13_server_finished_failure_retires_network_session_loopback_tcp() {
    // Scenario: the platform network event loop owns an established TLS 1.3 server session.
    // Action: receive a protected Client Finished with invalid verify_data, send the fatal alert,
    // and let the normal read-error path retire the accepted network_session.
    // Expected: the peer receives protected decrypt_error, one disconnect is dispatched,
    // and the accepted socket_context_t is closed exactly once.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 invalid Client Finished sends decrypt_error and retires the network session");

    test_tls12_network_server_retirement_state state;
    test_tls12_network_server_socket server_socket(&state);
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
        ret = server.open(&server_context, AF_INET, 0, &server_socket, &conf, test_tls12_network_server_retirement_callback, &state);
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
                const std::string message =
                    "expected verification_failure after Finished verify_data rejection; actual return code=" + std::to_string(static_cast<uint32>(server_read_result));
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

static void test_tls12_socket_hello_request_loopback_tcp() {
    // Scenario: a client and peer have an established, securely renegotiable
    // TLS 1.2 session. The peer sends a protected HelloRequest over loopback TCP.
    // Action: the real socket consumer processes it; client send() initiates
    // renegotiation; the peer captures and parses the protected ClientHello,
    // then sends a protected no_renegotiation warning.
    // Expected: the ClientHello crosses the TCP connection before the refusal;
    // the client returns negotiation_failure and retires the connection.
    // This is a live TCP/record/handshake-message test, not a complete peer
    // handshake or interoperability test: the peer flight is deliberately
    // limited to HelloRequest and no_renegotiation.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 peer HelloRequest and client ClientHello traverse a loopback TCP connection");

    tls_session peer_session;
    return_t ret = test_configure_tls12_live_peer_session(peer_session);
    _test_case.test(ret, function_name, "prepare the loopback peer's established TLS 1.2 record state");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t hello_request_wire;
    {
        tls_record_builder builder;
        tls_record* record = builder.set(&peer_session).set(tls_content_type_t::handshake).set(from_server).construct().build();
        _test_case.assert(nullptr != record, function_name, "construct the protected server handshake record");
        if (nullptr == record) {
            return;
        }
        record->add(tls_handshake_type_t::hello_request, &peer_session);
        ret = record->write(from_server, hello_request_wire);
        record->release();
        _test_case.test(ret, function_name, "serialize the protected HelloRequest record");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    binary_t refusal_wire;
    {
        tls_record_alert refusal(&peer_session, tls_alertlevel_t::warning, tls_alertdesc_t::no_renegotiation);
        ret = refusal.write(from_server, refusal_wire);
        _test_case.test(ret, function_name, "serialize the protected peer no_renegotiation warning");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open an ephemeral loopback TCP listener");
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
    const uint16 port = ntohs(listen_address.sin_port);

    test_live_tls12_client_socket client;
    client.set_wto(3000);
    ret = client.connect("127.0.0.1", port, 3);
    _test_case.test(ret, function_name, "connect the TLS client socket to the loopback peer");
    if (errorcode_t::success != ret) {
        listener.close(listen_context);
        return;
    }

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the actual client TCP connection");
    if (errorcode_t::success != ret) {
        client.close();
        listener.close(listen_context);
        return;
    }
    socket_context_t peer_transport(accepted_socket, closesocket_ondestroy);

    std::atomic<bool> peer_hello_sent(false);
    std::atomic<bool> peer_client_hello_parsed(false);
    std::atomic<bool> peer_refusal_sent(false);
    std::atomic<bool> client_send_finished(false);
    std::atomic<bool> refusal_status_hook_entered(false);
    std::atomic<bool> release_refusal_status_hook(false);
    constexpr uint32 completed_status = session_status_client_finished | session_status_server_finished;
    client.get_session()->set_hook_change_session_status([&](tls_session*, uint32 status) -> return_t {
        if (completed_status == status) {
            refusal_status_hook_entered.store(true, std::memory_order_release);
            while (false == release_refusal_status_hook.load(std::memory_order_acquire)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
        return errorcode_t::success;
    });
    binary_t captured_client_hello;

    std::thread peer([&]() {
        auto send_all = [&](const binary_t& wire) -> bool {
            size_t offset = 0;
            while (offset < wire.size()) {
                size_t sent = 0;
                return_t send_ret = listener.send(&peer_transport, (const char*)wire.data() + offset, wire.size() - offset, &sent);
                if ((errorcode_t::success != send_ret) || (0 == sent)) {
                    return false;
                }
                offset += sent;
            }
            return true;
        };

        auto read_exact = [&](char* output, size_t size) -> bool {
            size_t offset = 0;
            while (offset < size) {
                size_t received = 0;
                return_t read_ret = listener.read(&peer_transport, 0, output + offset, size - offset, &received);
                if ((errorcode_t::success != read_ret) || (0 == received)) {
                    return false;
                }
                offset += received;
            }
            return true;
        };

        if (false == send_all(hello_request_wire)) {
            return;
        }
        peer_hello_sent.store(true);

        char header[5] = {};
        if (false == read_exact(header, sizeof(header))) {
            return;
        }
        const size_t fragment_size = (static_cast<size_t>(static_cast<byte_t>(header[3])) << 8) | static_cast<size_t>(static_cast<byte_t>(header[4]));
        captured_client_hello.resize(sizeof(header) + fragment_size);
        memcpy(captured_client_hello.data(), header, sizeof(header));
        if ((0 == fragment_size) || (false == read_exact((char*)captured_client_hello.data() + sizeof(header), fragment_size))) {
            captured_client_hello.clear();
            return;
        }
        if ((0x16 != static_cast<byte_t>(header[0])) || (0x03 != static_cast<byte_t>(header[1])) || (0x03 != static_cast<byte_t>(header[2]))) {
            captured_client_hello.clear();
            return;
        }
        tls_record_builder parser;
        tls_record* client_record = parser.set(&peer_session).set(static_cast<tls_content_type_t>(captured_client_hello[0])).set(from_client).construct().build();
        if (nullptr == client_record) {
            captured_client_hello.clear();
            return;
        }
        size_t client_hello_pos = 0;
        return_t parse_ret = client_record->read(from_client, captured_client_hello.data(), captured_client_hello.size(), client_hello_pos);
        auto* handshake_record = static_cast<tls_record_handshake*>(client_record);
        tls_handshake* first_handshake = (nullptr != handshake_record) ? handshake_record->get_handshakes().getat(0) : nullptr;
        const bool parsed_client_hello = (nullptr != first_handshake) && (tls_handshake_type_t::client_hello == first_handshake->get_type());
        client_record->release();
        if ((errorcode_t::success != parse_ret) || (captured_client_hello.size() != client_hello_pos) || (false == parsed_client_hello)) {
            captured_client_hello.clear();
            return;
        }
        peer_client_hello_parsed.store(true);
        if (true == send_all(refusal_wire)) {
            peer_refusal_sent.store(true);
            const auto close_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while ((false == client_send_finished.load()) && (std::chrono::steady_clock::now() < close_deadline)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
    });

    return_t hello_request_ret = client.wait_for_hello_request(5000);
    _test_case.test(hello_request_ret, function_name, "process the peer HelloRequest through the real socket consumer");

    const binary_t application_data{'l', 'i', 'v', 'e'};
    size_t sent = 99;
    return_t send_ret = errorcode_t::internal_error;
    std::thread sender([&]() {
        send_ret = client.send((const char*)application_data.data(), application_data.size(), &sent);
        client_send_finished.store(true);
    });

    const auto hook_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while ((false == refusal_status_hook_entered.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < hook_deadline)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const bool hook_entered = refusal_status_hook_entered.load(std::memory_order_acquire);
    _test_case.assert(hook_entered, function_name, "reach the status hook after the refusal state has been published");
    if (hook_entered) {
        const uint32 status = client.get_session()->get_session_status();
        const tls_flow_t flow = client.get_session()->get_tls_protection().get_flow();
        const tls_handshake_type_t client_handshake = client.get_session()->get_session_info(from_client).get_status();
        const tls_handshake_type_t server_handshake = client.get_session()->get_session_info(from_server).get_status();
        _test_case.assert(completed_status == status, function_name, "publish only the completed Finished status before notifying the composer");
        _test_case.assert(tls_flow_t::one_rtt == flow, function_name, "restore the TLS flow before notifying the composer");
        _test_case.assert(tls_handshake_type_t::finished == client_handshake, function_name, "restore the client handshake cursor before notifying the composer");
        _test_case.assert(tls_handshake_type_t::finished == server_handshake, function_name, "restore the server handshake cursor before notifying the composer");
    }
    release_refusal_status_hook.store(true, std::memory_order_release);
    sender.join();

    _test_case.assert(errorcode_t::negotiation_failure == send_ret, function_name, "surface the peer refusal after the real ClientHello write (actual return 0x%08x)",
                      static_cast<uint32>(send_ret));
    _test_case.assert(0 == sent, function_name, "do not report application data sent after peer refusal");

    peer.join();

    _test_case.assert(peer_hello_sent.load(), function_name, "send HelloRequest through the accepted TCP connection");
    _test_case.assert(peer_client_hello_parsed.load(), function_name, "decrypt and parse the ClientHello received over TCP before refusing renegotiation");
    _test_case.assert(peer_refusal_sent.load(), function_name, "send the protected no_renegotiation warning after ClientHello");
    _test_case.assert(client.get_session()->is_terminal(), function_name, "retire the session after the peer refuses renegotiation");

    client.close();
    listener.close(listen_context);
}

static void test_tls12_server_concurrent_application_sends_loopback_tcp() {
    // Scenario: an established TLS 1.2 server sends application data to a
    // connected peer while two application threads call send() concurrently.
    // Action: serialize both protected records through trial_tls_server_socket,
    // receive the actual TCP byte stream, and decrypt both records in wire order.
    // Expected: both calls succeed exactly once, both plaintexts arrive intact,
    // and the sender/receiver directional record counters advance twice.
    // The established TLS state is seeded; this is a live TCP record-delivery
    // test, not a full TLS handshake or renegotiation interoperability test.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 concurrent server application sends deliver two protected records over loopback TCP");

    tls_session server_session;
    tls_session peer_session;
    return_t ret = test_configure_tls12_live_peer_session(server_session);
    _test_case.test(ret, function_name, "prepare the established TLS 1.2 server session");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = test_configure_tls12_live_peer_session(peer_session);
    _test_case.test(ret, function_name, "prepare the matching TLS 1.2 peer read state");
    if (errorcode_t::success != ret) {
        return;
    }

    trial_tls_server_socket server_socket(tls1_2, tls1_2);
    socket_context_t* listen_context = nullptr;
    ret = server_socket.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open an ephemeral loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
        return;
    }

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        server_socket.close(listen_context);
        return;
    }

    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);
    ret = peer_transport.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
    _test_case.test(ret, function_name, "connect the raw TCP peer");
    if (errorcode_t::success != ret) {
        server_socket.close(listen_context);
        return;
    }

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the peer TCP connection");
    if (errorcode_t::success != ret) {
        peer_transport.close();
        server_socket.close(listen_context);
        return;
    }

    socket_context_t server_transport(accepted_socket, closesocket_ondestroy);
    // socket_context_t releases its TLS session on destruction. Keep the
    // stack-owned session's initial self-reference alive across that release.
    server_session.addref();
    server_transport.handle.session = &server_session;

    const binary_t payload_a{'s', 'e', 'n', 'd', 'e', 'r', '-', 'a'};
    const binary_t payload_b{'s', 'e', 'n', 'd', 'e', 'r', '-', 'b'};
    return_t send_ret_a = errorcode_t::internal_error;
    return_t send_ret_b = errorcode_t::internal_error;
    size_t sent_a = 99;
    size_t sent_b = 99;
    std::atomic<unsigned> ready(0);
    std::atomic<bool> start(false);

    std::thread sender_a([&]() {
        ready.fetch_add(1, std::memory_order_release);
        while (false == start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        send_ret_a = server_socket.send(&server_transport, (const char*)payload_a.data(), payload_a.size(), &sent_a);
    });
    std::thread sender_b([&]() {
        ready.fetch_add(1, std::memory_order_release);
        while (false == start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        send_ret_b = server_socket.send(&server_transport, (const char*)payload_b.data(), payload_b.size(), &sent_b);
    });

    while (2 != ready.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }
    start.store(true, std::memory_order_release);
    sender_a.join();
    sender_b.join();

    _test_case.assert(errorcode_t::success == send_ret_a, function_name, "complete concurrent sender A (actual return 0x%08x)", static_cast<uint32>(send_ret_a));
    _test_case.assert(errorcode_t::success == send_ret_b, function_name, "complete concurrent sender B (actual return 0x%08x)", static_cast<uint32>(send_ret_b));
    _test_case.assert(payload_a.size() == sent_a, function_name, "report the full sender A plaintext length");
    _test_case.assert(payload_b.size() == sent_b, function_name, "report the full sender B plaintext length");
    _test_case.assert(2 == server_session.get_recordno(from_server), function_name, "serialize exactly two server-direction application records");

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

    bool received_a = false;
    bool received_b = false;
    tls_record_application_data reader(&peer_session);
    for (size_t i = 0; i < 2; ++i) {
        byte_t header[5] = {};
        const bool header_read = read_exact((char*)header, sizeof(header));
        _test_case.assert(header_read, function_name, "receive a complete TLS record header from TCP");
        if (false == header_read) {
            break;
        }

        const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | static_cast<size_t>(header[4]);
        _test_case.assert((0x17 == header[0]) && (0x03 == header[1]) && (0x03 == header[2]) && (0 != fragment_size), function_name,
                          "receive a TLS 1.2 application-data record with a non-empty fragment");
        if ((0x17 != header[0]) || (0x03 != header[1]) || (0x03 != header[2]) || (0 == fragment_size)) {
            break;
        }

        binary_t wire(sizeof(header) + fragment_size);
        memcpy(wire.data(), header, sizeof(header));
        const bool body_read = read_exact((char*)wire.data() + sizeof(header), fragment_size);
        _test_case.assert(body_read, function_name, "receive the complete protected record fragment");
        if (false == body_read) {
            break;
        }

        size_t pos = 0;
        ret = reader.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, function_name, "authenticate and decrypt the received application-data record");
        if ((errorcode_t::success != ret) || (wire.size() != pos)) {
            break;
        }

        const binary_t& plaintext = reader.get_binary();
        if ((payload_a == plaintext) && (false == received_a)) {
            received_a = true;
        } else if ((payload_b == plaintext) && (false == received_b)) {
            received_b = true;
        } else {
            _test_case.assert(false, function_name, "deliver each expected sender payload exactly once");
        }
    }

    _test_case.assert(received_a && received_b, function_name, "decrypt both concurrent sender payloads independent of wire order");
    _test_case.assert(2 == peer_session.get_recordno(from_server), function_name, "advance the peer read sequence exactly twice");
    _test_case.assert(2 == server_session.get_recordno(from_server), function_name, "keep the server write sequence aligned with the two delivered records");

    peer_transport.close();
    server_socket.close(listen_context);
}

static return_t test_write_tls12_renegotiation_client_hello_record(tls_session& session, binary_t& wire, uint16 selected_cipher_suite = 0xc02f) {
    tls_record_builder builder;
    tls_record* record = builder.set(&session).set(tls_content_type_t::handshake).set(from_client).construct().build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }

    record->add(tls_handshake_type_t::client_hello, &session, [selected_cipher_suite](tls_handshake* handshake) -> return_t {
        auto hello = static_cast<tls_handshake_client_hello*>(handshake);
        return_t ret = hello->add_ciphersuite(selected_cipher_suite);
        if (errorcode_t::success != ret) {
            return ret;
        }

        // RFC 5746 requires the renegotiation_info extension on a
        // renegotiating ClientHello; its writer uses the session's
        // client_verifydata for the verify_connection binding.
        hello->get_extensions().add(new tls_extension_renegotiation_info(hello));

        // Advertise the P-256 group used by this TLS 1.2 ECDHE_RSA fixture.
        auto supported_groups = new tls_extension_supported_groups(hello);
        supported_groups->add(tls_group_t::secp256r1);
        hello->get_extensions().add(supported_groups);

        // Advertise RSA/SHA-256 for the TLS 1.2 ECDHE_RSA ServerKeyExchange.
        auto signature_algorithms = new tls_extension_signature_algorithms(hello);
        signature_algorithms->add(tls_sigscheme_t::rsa_pkcs1_sha256);
        hello->get_extensions().add(signature_algorithms);

        auto supported_versions = new tls_extension_client_supported_versions(hello);
        supported_versions->add(tls1_2);
        hello->get_extensions().add(supported_versions);
        return errorcode_t::success;
    });

    return_t ret = record->write(from_client, wire);
    record->release();
    return ret;
}

static void test_tls12_renegotiation_cipher_suite_offer_replacement() {
    // Scenario: an established TLS 1.2 connection accepts a renegotiation ClientHello.
    // Action: seed the prior handshake's suite offer, then send a new ClientHello
    //         offering only a different suite through the protected record path.
    // Expected: both endpoints replace the old offer and reject selection of its suite.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 renegotiation replaces the prior ClientHello cipher-suite offer");

    tls_session client_session;
    return_t ret = test_configure_tls12_live_peer_session(client_session);
    _test_case.test(ret, function_name, "prepare the established TLS 1.2 client session");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session server_session;
    ret = test_configure_tls12_live_peer_session(server_session);
    _test_case.test(ret, function_name, "prepare the established TLS 1.2 server session");
    if (errorcode_t::success != ret) {
        return;
    }

    // Model a stale offer retained from the completed handshake on both peers.
    client_session.get_tls_protection().get_protection_context().add_cipher_suite(0xc02f);
    server_session.get_tls_protection().get_protection_context().add_cipher_suite(0xc02f);

    binary_t client_hello_wire;
    ret = test_write_tls12_renegotiation_client_hello_record(client_session, client_hello_wire, 0xc030);
    _test_case.test(ret, function_name, "write a protected renegotiation ClientHello offering only the new cipher suite");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records incoming;
    ret = incoming.read(&server_session, from_client, client_hello_wire);
    _test_case.test(ret, function_name, "accept the protected renegotiation ClientHello on the server");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake_server_hello client_selection(&client_session);
    ret = client_selection.set_cipher_suite(0xc02f);
    _test_case.assert(errorcode_t::bad_request == ret, function_name, "client rejects a ServerHello suite that appeared only in the prior handshake offer");
    ret = client_selection.set_cipher_suite(0xc030);
    _test_case.assert(errorcode_t::success == ret, function_name, "client accepts a ServerHello suite from the current renegotiation offer");

    tls_handshake_server_hello server_selection(&server_session);
    ret = server_selection.set_cipher_suite(0xc02f);
    _test_case.assert(errorcode_t::bad_request == ret, function_name, "server rejects selecting a suite that appeared only in the prior handshake offer");
    ret = server_selection.set_cipher_suite(0xc030);
    _test_case.assert(errorcode_t::success == ret, function_name, "server accepts selecting the suite from the current renegotiation offer");
}

static void test_tls12_server_initiated_renegotiation_loopback_tcp_case() {
    // Scenario under test: a TLS 1.2 server initiates and completes a full renegotiation with a live loopback TCP client.
    // Action: exchange the renegotiation handshake and protected application data through the production server socket.
    // Expected: both peers complete the new handshake and deliver application data under the renegotiated traffic keys.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 server full renegotiation completes over loopback TCP");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);

    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    test_live_tls12_client_socket client;
    client.set_wto(5000);
    bool client_connected = false;

    std::thread reader;
    std::thread server_sender;
    tls_session* server_session = nullptr;
    tls_session* client_session = nullptr;
    return_t client_send_ret = errorcode_t::internal_error;
    return_t server_send_ret = errorcode_t::internal_error;
    return_t reader_ret = errorcode_t::success;
    size_t client_sent = 0;
    size_t server_sent = 0;
    const binary_t client_payload{'c', 'l', 'i', 'e', 'n', 't'};
    const binary_t server_payload{'s', 'e', 'r', 'v', 'e', 'r'};
    std::atomic<bool> server_sender_finished(false);
    std::atomic<bool> peer_application_record_processed(false);
    auto close_client = [&]() -> void {
        if (client_connected) {
            client.close();
            client_connected = false;
            client_session = nullptr;
        }
    };

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the TLS 1.2 loopback listener");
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

        ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the TLS client with a seeded established TLS 1.2 session");
        if (errorcode_t::success != ret) {
            break;
        }
        client_connected = true;
        client_session = client.get_session();

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the client TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server session");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;
        server_session = server_transport->handle.session;

        // Suppress the production callback while the fixture publishes the
        // established Finished state, then restore the real server composer.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 state");
        if (errorcode_t::success != ret) {
            break;
        }

        // This is a full renegotiation, not a new-connection RFC 5077
        // ticket resumption. The shared live-session fixture defaults this
        // flag for other tests, so explicitly clear it at both endpoints.
        server_session->get_keyvalue().set(session_tls1_2_ticket_resumed, 0);
        client_session->get_keyvalue().set(session_tls1_2_ticket_resumed, 0);

        auto server_send_wire = [&server_socket, server_transport](tls_session*, binary_t& wire) -> return_t {
            size_t sent = 0;
            return_t send_ret = server_socket.naive_tcp_server_socket::send(server_transport, (const char*)wire.data(), wire.size(), &sent);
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
        client_session->set_recordno(from_server, sequence_reserve_start);

        reader = std::thread([&]() {
            auto read_exact = [&](char* output, size_t size) -> bool {
                size_t offset = 0;
                while (offset < size) {
                    size_t received = 0;
                    return_t read_ret = server_socket.naive_tcp_server_socket::read(server_transport, 0, output + offset, size - offset, &received);
                    if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                        reader_ret = read_ret;
                        return false;
                    }
                    if (0 == received) {
                        reader_ret = errorcode_t::closed;
                        return false;
                    }
                    offset += received;
                }
                return true;
            };

            while (false == peer_application_record_processed.load(std::memory_order_acquire)) {
                byte_t header[5] = {};
                if (false == read_exact((char*)header, sizeof(header))) {
                    break;
                }

                const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | static_cast<size_t>(header[4]);
                if (0 == fragment_size) {
                    reader_ret = errorcode_t::bad_format;
                    break;
                }

                binary_t wire(sizeof(header) + fragment_size);
                memcpy(wire.data(), header, sizeof(header));
                if (false == read_exact((char*)wire.data() + sizeof(header), fragment_size)) {
                    break;
                }

                size_t input_size = wire.size();
                reader_ret = server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)wire.data(), wire.size(), &input_size);
                if (errorcode_t::success != reader_ret) {
                    break;
                }
                if (0x17 == header[0]) {
                    peer_application_record_processed.store(true, std::memory_order_release);
                }
            }
        });

        server_sender = std::thread([&]() {
            server_send_ret = server_socket.send(server_transport, (const char*)server_payload.data(), server_payload.size(), &server_sent);
            server_sender_finished.store(true, std::memory_order_release);
        });

        ret = client.wait_for_hello_request();
        _test_case.test(ret, function_name, "receive the real server HelloRequest through the client socket consumer");
        if (errorcode_t::success != ret) {
            close_client();
            break;
        }
        _test_case.assert(tls_flow_t::renegotiation == client_session->get_tls_protection().get_flow(), function_name,
                          "move the client into TLS 1.2 renegotiation after HelloRequest");
        _test_case.assert(false == server_sender_finished.load(std::memory_order_acquire), function_name,
                          "keep the server application sender pending until the renegotiation completes");

        client_send_ret = client.send((const char*)client_payload.data(), client_payload.size(), &client_sent);
        _test_case.test(client_send_ret, function_name, "complete the client side of the live renegotiation and send its application payload");
        if (errorcode_t::success != client_send_ret) {
            close_client();
        }
    } while (false);

    if (server_sender.joinable()) {
        server_sender.join();
    }

    if ((errorcode_t::success == client_send_ret) && (errorcode_t::success == server_send_ret)) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while ((false == peer_application_record_processed.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < deadline)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    if ((false == peer_application_record_processed.load(std::memory_order_acquire)) && client_connected) {
        close_client();
    }
    if (reader.joinable()) {
        reader.join();
    }

    if ((nullptr != server_session) && (nullptr != client_session)) {
        const uint32 completed_status = session_status_client_finished | session_status_server_finished;
        _test_case.assert(completed_status == (server_session->get_session_status() & completed_status), function_name,
                          "publish both Finished messages on the server session");
        _test_case.assert(completed_status == (client_session->get_session_status() & completed_status), function_name,
                          "publish both Finished messages on the client session");
    }

    _test_case.assert(errorcode_t::success == server_send_ret, function_name,
                      "retry and send the original server application payload exactly once (actual return 0x%08x)", static_cast<uint32>(server_send_ret));
    _test_case.assert(server_payload.size() == server_sent, function_name, "report the complete server application payload length");
    _test_case.assert(errorcode_t::success == client_send_ret, function_name, "send the client application payload after renegotiation (actual return 0x%08x)",
                      static_cast<uint32>(client_send_ret));
    _test_case.assert(client_payload.size() == client_sent, function_name, "report the complete client application payload length");
    _test_case.assert(true == peer_application_record_processed.load(std::memory_order_acquire), function_name,
                      "receive the client application record over TCP after the handshake");
    if (true == peer_application_record_processed.load(std::memory_order_acquire)) {
        _test_case.assert(errorcode_t::success == reader_ret, function_name, "process the client application record through the production TLS read path");
    }

    if ((errorcode_t::success == server_send_ret) && client_connected) {
        char received[32] = {};
        size_t received_size = 0;
        return_t read_ret = client.read(received, sizeof(received), &received_size);
        _test_case.test(read_ret, function_name, "read and decrypt the server application payload at the client");
        _test_case.assert((server_payload.size() == received_size) && (0 == memcmp(received, server_payload.data(), server_payload.size())), function_name,
                          "deliver the original server application payload exactly once");
    }

    if ((errorcode_t::success == client_send_ret) && (true == peer_application_record_processed.load(std::memory_order_acquire)) && (nullptr != server_transport)) {
        char received[32] = {};
        size_t received_size = 0;
        return_t read_ret = server_socket.read(server_transport, tls_io_flag_t::read_ssl_read, received, sizeof(received), &received_size);
        _test_case.test(read_ret, function_name, "consume and decrypt the client application payload at the server");
        _test_case.assert((client_payload.size() == received_size) && (0 == memcmp(received, client_payload.data(), client_payload.size())), function_name,
                          "deliver the client application payload exactly once");
    }

    if ((errorcode_t::success == server_send_ret) && (errorcode_t::success == client_send_ret) &&
        (true == peer_application_record_processed.load(std::memory_order_acquire))) {
        _test_case.assert(2 == server_session->get_recordno(from_server), function_name, "use one new-key Finished record and exactly one server application record");
        _test_case.assert(2 == client_session->get_recordno(from_server), function_name,
                          "keep the client read sequence aligned with the server Finished and application records");
        _test_case.assert(2 == client_session->get_recordno(from_client), function_name, "use one new-key Finished record and exactly one client application record");
        _test_case.assert(2 == server_session->get_recordno(from_client), function_name,
                          "keep the server read sequence aligned with the client Finished and application records");
    }

    close_client();
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    } else if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

static void test_tls12_server_initiated_renegotiation_loopback_tcp() { test_tls12_server_initiated_renegotiation_loopback_tcp_case(); }

static void test_tls12_client_initiated_renegotiation_loopback_tcp() {
    // Scenario under test: a TLS 1.2 client reaches its outbound record reserve and initiates full renegotiation over loopback TCP.
    // Action: send application data through the production client socket and complete the peer handshake on the live connection.
    // Expected: renegotiation completes before the application payload is retried and delivered.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 client full renegotiation starts at the application-data reserve over loopback TCP");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);

    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    test_live_tls12_client_socket client;
    client.set_wto(5000);

    std::thread reader;
    tls_session* server_session = nullptr;
    tls_session* client_session = nullptr;
    bool client_connected = false;
    return_t client_send_ret = errorcode_t::internal_error;
    return_t reader_ret = errorcode_t::success;
    size_t client_sent = 0;
    const binary_t client_payload{'c', 'l', 'i', '-', 'f', 'u', 'l', 'l'};
    std::atomic<bool> peer_application_record_processed(false);
    auto close_client = [&]() -> void {
        if (client_connected) {
            client.close();
            client_connected = false;
            client_session = nullptr;
        }
    };

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the TLS 1.2 loopback listener");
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

        ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the TLS client with a seeded established TLS 1.2 session");
        if (errorcode_t::success != ret) {
            break;
        }
        client_connected = true;
        client_session = client.get_session();

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the client TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server session");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;
        server_session = server_transport->handle.session;

        // Suppress the production callback while the fixture publishes the
        // established Finished state, then restore the real server composer.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 state");
        if (errorcode_t::success != ret) {
            break;
        }

        // Force a full renegotiation; this is not RFC 5077 ticket resumption.
        server_session->get_keyvalue().set(session_tls1_2_ticket_resumed, 0);
        client_session->get_keyvalue().set(session_tls1_2_ticket_resumed, 0);

        auto server_send_wire = [&server_socket, server_transport](tls_session*, binary_t& wire) -> return_t {
            size_t sent = 0;
            return_t send_ret = server_socket.naive_tcp_server_socket::send(server_transport, (const char*)wire.data(), wire.size(), &sent);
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
        client_session->set_recordno(from_client, sequence_reserve_start);
        server_session->set_recordno(from_client, sequence_reserve_start);

        reader = std::thread([&]() {
            auto read_exact = [&](char* output, size_t size) -> bool {
                size_t offset = 0;
                while (offset < size) {
                    size_t received = 0;
                    return_t read_ret = server_socket.naive_tcp_server_socket::read(server_transport, 0, output + offset, size - offset, &received);
                    if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                        reader_ret = read_ret;
                        return false;
                    }
                    if (0 == received) {
                        reader_ret = errorcode_t::closed;
                        return false;
                    }
                    offset += received;
                }
                return true;
            };

            while (false == peer_application_record_processed.load(std::memory_order_acquire)) {
                byte_t header[5] = {};
                if (false == read_exact((char*)header, sizeof(header))) {
                    break;
                }

                const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | static_cast<size_t>(header[4]);
                if (0 == fragment_size) {
                    reader_ret = errorcode_t::bad_format;
                    break;
                }

                binary_t wire(sizeof(header) + fragment_size);
                memcpy(wire.data(), header, sizeof(header));
                if (false == read_exact((char*)wire.data() + sizeof(header), fragment_size)) {
                    break;
                }

                size_t input_size = wire.size();
                reader_ret = server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)wire.data(), wire.size(), &input_size);
                if (errorcode_t::success != reader_ret) {
                    break;
                }
                if (0x17 == header[0]) {
                    peer_application_record_processed.store(true, std::memory_order_release);
                }
            }
        });

        _test_case.assert(sequence_reserve_start == client_session->get_recordno(from_client), function_name,
                          "place the client write sequence at the first reserved value");
        _test_case.assert(sequence_reserve_start == server_session->get_recordno(from_client), function_name,
                          "align the server read sequence with the client's reserved write sequence");

        client_send_ret = client.send((const char*)client_payload.data(), client_payload.size(), &client_sent);
        _test_case.test(client_send_ret, function_name, "complete a client-triggered full renegotiation and retry the original application payload");
        if (errorcode_t::success != client_send_ret) {
            close_client();
        }
    } while (false);

    if ((errorcode_t::success == client_send_ret) && (false == peer_application_record_processed.load(std::memory_order_acquire))) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while ((false == peer_application_record_processed.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < deadline)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    if ((false == peer_application_record_processed.load(std::memory_order_acquire)) && client_connected) {
        close_client();
    }
    if (reader.joinable()) {
        reader.join();
    }

    if ((nullptr != server_session) && (nullptr != client_session)) {
        const uint32 completed_status = session_status_client_finished | session_status_server_finished;
        _test_case.assert(completed_status == (server_session->get_session_status() & completed_status), function_name,
                          "publish both Finished messages on the server session");
        _test_case.assert(completed_status == (client_session->get_session_status() & completed_status), function_name,
                          "publish both Finished messages on the client session");
        _test_case.assert(tls_flow_t::one_rtt == server_session->get_tls_protection().get_flow(), function_name,
                          "restore the server to one_rtt after the full renegotiation");
        _test_case.assert(tls_flow_t::one_rtt == client_session->get_tls_protection().get_flow(), function_name,
                          "restore the client to one_rtt after the full renegotiation");
        const uint32 full_handshake_status =
            session_status_server_hello | session_status_server_cert | session_status_server_key_exchange | session_status_server_hello_done;
        _test_case.assert(full_handshake_status == (server_session->get_session_status() & full_handshake_status), function_name,
                          "complete the full server flight rather than an abbreviated handshake");
        _test_case.assert(full_handshake_status == (client_session->get_session_status() & full_handshake_status), function_name,
                          "process ServerHello, Certificate, ServerKeyExchange, and ServerHelloDone at the client");
        _test_case.assert(0 == server_session->get_keyvalue().get(session_tls1_2_ticket_resumed), function_name,
                          "keep the server renegotiation on the full-handshake path");
        _test_case.assert(0 == client_session->get_keyvalue().get(session_tls1_2_ticket_resumed), function_name,
                          "keep the client renegotiation on the full-handshake path");
    }

    _test_case.assert(errorcode_t::success == client_send_ret, function_name,
                      "return success after the original client application payload is retried (actual return 0x%08x)", static_cast<uint32>(client_send_ret));
    _test_case.assert(client_payload.size() == client_sent, function_name, "report the complete original client application payload length");
    _test_case.assert(true == peer_application_record_processed.load(std::memory_order_acquire), function_name, "receive the retried client application record over TCP");
    if (true == peer_application_record_processed.load(std::memory_order_acquire)) {
        _test_case.assert(errorcode_t::success == reader_ret, function_name, "process the client application record through the production TLS read path");
    }

    if ((errorcode_t::success == client_send_ret) && (true == peer_application_record_processed.load(std::memory_order_acquire)) && (nullptr != server_transport)) {
        char received[32] = {};
        size_t received_size = 0;
        return_t read_ret = server_socket.read(server_transport, tls_io_flag_t::read_ssl_read, received, sizeof(received), &received_size);
        _test_case.test(read_ret, function_name, "consume and decrypt the retried client application payload at the server");
        _test_case.assert((client_payload.size() == received_size) && (0 == memcmp(received, client_payload.data(), client_payload.size())), function_name,
                          "deliver the original client application payload exactly once");
    }

    if ((errorcode_t::success == client_send_ret) && (true == peer_application_record_processed.load(std::memory_order_acquire)) && (nullptr != server_session) &&
        (nullptr != client_session)) {
        _test_case.assert(2 == client_session->get_recordno(from_client), function_name,
                          "use one new-key Finished record and exactly one retried client application record");
        _test_case.assert(2 == server_session->get_recordno(from_client), function_name,
                          "keep the server read sequence aligned with the client Finished and application records");
        _test_case.assert(1 == client_session->get_recordno(from_server), function_name, "read the single server Finished record in the new protection state");
        _test_case.assert(1 == server_session->get_recordno(from_server), function_name, "send the single server Finished record in the new protection state");
    }

    close_client();
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    } else if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

static void test_tls12_server_send_retires_after_peer_fatal_alert_loopback_tcp() {
    // Scenario: a peer-initiated TLS 1.2 renegotiation arrives while two
    // application sender threads are entering send() concurrently.
    // Action: pause ClientHello status publication while both senders enter,
    // then release the receive path and deliver a protected fatal alert.
    // Expected: both senders retire without serializing application records.
    // The established session is seeded; this is not a full renegotiation.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 peer ClientHello races two concurrent server application sends");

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

        size_t input_size = malformed_client_hello_wire.size();
        malformed_read_ret = server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)malformed_client_hello_wire.data(),
                                                malformed_client_hello_wire.size(), &input_size);
        _test_case.assert(errorcode_t::illegal_parameter == malformed_read_ret, function_name,
                          "surface the RFC 5746 binding mismatch from the production TLS read path (actual return 0x%08x)", static_cast<uint32>(malformed_read_ret));
        _test_case.assert(1 == test_count_fatal_alert(*server_session, from_client, tls_alertdesc_t::illegal_parameter), function_name,
                          "queue one fatal illegal_parameter for the malformed ClientHello binding");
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
        if (nullptr != server_session) {
            _test_case.assert(server_recordno_after_hello_request == server_session->get_recordno(from_server), function_name,
                              "do not serialize a server application record after the malformed ClientHello");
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

    test_tls12_network_server_retirement_state state;
    test_tls12_network_server_socket server_socket(&state);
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
        ret = server.open(&server_context, AF_INET, 0, &server_socket, &conf, test_tls12_network_server_retirement_callback, &state);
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

static bool test_install_tls13_server_identity(tls_session& session) {
    EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    EVP_PKEY* generated_pkey = nullptr;
    const bool key_generated = (nullptr != keygen.get()) && (1 == EVP_PKEY_keygen_init(keygen.get())) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) &&
                               (1 == EVP_PKEY_keygen(keygen.get(), &generated_pkey));
    EVP_PKEY_ptr pkey(generated_pkey);
    if (false == key_generated) {
        return false;
    }

    X509_ptr certificate(X509_new());
    bool certificate_created = (nullptr != certificate.get()) && (1 == X509_set_version(certificate.get(), 2)) &&
                               (1 == ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 2)) &&
                               (nullptr != X509_gmtime_adj(X509_get_notBefore(certificate.get()), 0)) &&
                               (nullptr != X509_gmtime_adj(X509_get_notAfter(certificate.get()), 3600)) && (1 == X509_set_pubkey(certificate.get(), pkey.get()));
    X509_NAME* subject = certificate_created ? const_cast<X509_NAME*>(X509_get_subject_name(certificate.get())) : nullptr;
    certificate_created = certificate_created && (nullptr != subject) &&
                          (1 == X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("TLS Ticket Server"), -1, -1, 0)) &&
                          (1 == X509_set_subject_name(certificate.get(), subject)) && (1 == X509_set_issuer_name(certificate.get(), subject)) &&
                          (1 < X509_sign(certificate.get(), pkey.get(), EVP_sha256()));
    if (false == certificate_created) {
        return false;
    }

    auto& keys = session.get_tls_protection().get_key();
    hotplace::crypto::crypto_key_object private_key(pkey.get(), hotplace::crypto::keydesc(KID_TLS_SERVER_CERTIFICATE_PRIVATE));
    hotplace::crypto::crypto_key_object public_certificate(pkey.get(), certificate.get(), hotplace::crypto::keydesc(KID_TLS_SERVER_CERTIFICATE_PUBLIC));
    pkey.reset();
    certificate.reset();

    return_t ret = keys.add(std::move(private_key), true);
    if (errorcode_t::success != ret) {
        return false;
    }
    ret = keys.add(std::move(public_certificate), true);
    return errorcode_t::success == ret;
}

class test_tls13_ticket_client_socket : public trial_tls_client_socket {
   public:
    test_tls13_ticket_client_socket() : trial_tls_client_socket(tls1_3) {}
    explicit test_tls13_ticket_client_socket(const tls_session& resumption_source) : trial_tls_client_socket(resumption_source, tls1_3) {}

    return_t wait_for_ticket(unsigned wto = 3000) { return _ticket_received.wait(wto); }
    return_t wait_for_pha_request(unsigned wto = 3000) { return _pha_request_received.wait(wto); }
    return_t wait_for_fatal_alert(unsigned wto = 3000) { return _fatal_alert_received.wait(wto); }

   protected:
    virtual return_t do_secure() override {
        return_t ret = secure_client_socket::do_secure();
        if (errorcode_t::success == ret) {
            if (false == get_session()->get_resumption_tickets().empty()) {
                _ticket_received.signal();
            }
            if (false == get_session()->get_pending_certificate_request_contexts().empty()) {
                _pha_request_received.signal();
            }
        }
        if (get_session()->has_alert(from_server, tls_alertlevel_t::fatal)) {
            _fatal_alert_received.signal();
        }
        return ret;
    }

   private:
    semaphore _ticket_received;
    semaphore _pha_request_received;
    semaphore _fatal_alert_received;
};

// static void test_return_t_assignment_hook(const return_t* target, uint32 previous, uint32 assigned) { int debug_here = 1; }

static void test_tls13_post_handshake_auth_clienthello_version_gate() {
    // Scenario under test: the post_handshake_auth ClientHello extension is restricted to TLS 1.3.
    // Action: construct ClientHello messages with TLS 1.2-only and TLS 1.3-only version ranges while the option is enabled.
    // Expected: omit the extension for TLS 1.2 and include it for TLS 1.3.
    const char* function_name = __FUNCTION__;
    _test_case.begin("post_handshake_auth ClientHello extension is limited to TLS 1.3");

    auto verify_case = [&](tls_version_t minver, tls_version_t maxver, bool expected_offer, const char* description) {
        tls_session client;
        client.get_keyvalue().set(session_conf_enable_post_handshake_auth, 1);

        tls_handshake* client_hello = nullptr;
        return_t ret = tls_composer::construct_client_hello(
            &client_hello, &client, [](tls_handshake*, tls_direction_t) -> return_t { return errorcode_t::success; }, minver, maxver);
        _test_case.test(ret, function_name, description);
        _test_case.assert(nullptr != client_hello, function_name, "construct a ClientHello for the version-gate case");
        if ((errorcode_t::success == ret) && (nullptr != client_hello)) {
            const bool offered = (nullptr != client_hello->get_extensions().get(tls_extension_type_t::post_handshake_auth));
            _test_case.assert(expected_offer == offered, function_name, description);

            tls_record_handshake record(&client);
            record << client_hello;
            binary_t wire;
            ret = record.write(from_client, wire);
            _test_case.test(ret, function_name, "serialize the version-gated ClientHello");
        }
    };

    verify_case(tls1_2, tls1_2, false, "omit post_handshake_auth from a TLS 1.2-only ClientHello");
    verify_case(tls1_3, tls1_3, true, "include post_handshake_auth in a TLS 1.3 ClientHello when enabled");
}

static void test_tls13_full_handshake_new_session_ticket_over_loopback_tcp() {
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

    client_connect_thread.join();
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

        ret = server_socket.issue_new_session_ticket(server_context);
        _test_case.test(ret, function_name, "issue a protected NewSessionTicket through the production server socket API");
    }

    if (errorcode_t::success == ret) {
        ret = client.wait_for_ticket(5000);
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
        return_t resumed_server_ret = listener.accept(&resumed_accepted_socket, listen_context->fd, (sockaddr*)&resumed_accepted_address, &resumed_accepted_address_size);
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

        resumed_client_connect_thread.join();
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
                return_t response_ret = read_exact(header, sizeof(header));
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
                if (errorcode_t::success == response_ret) {
                    _test_case.assert(static_cast<byte_t>(tls_content_type_t::application_data) == response_wire[0], function_name,
                                      "protect each ticket-resumed PHA response as application_data");
                    size_t available = response_wire.size();
                    response_ret = server_socket.read(resumed_server_context, read_bio_write, (char*)response_wire.data(), response_wire.size(), &available);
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
            const bool identity_ready = test_install_tls13_client_identity(*resumed_client_session);
            _test_case.assert(identity_ready, function_name, "install a client identity before explicitly declining the first PHA request");
            return_t pha_ret = errorcode_t::internal_error;
            if (identity_ready) {
                pha_ret = server_socket.request_post_handshake_auth(resumed_server_context, decline_context, [](tls_handshake_certificate_request* request) -> return_t {
                    auto algorithms = new tls_extension_signature_algorithms(request);
                    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                    request->get_extensions().add(algorithms);
                    return errorcode_t::success;
                });
            }
            _test_case.test(pha_ret, function_name, "send an initial PHA CertificateRequest for the empty-Certificate decline path");

            if (errorcode_t::success == pha_ret) {
                pha_ret = resumed_client.wait_for_pha_request(5000);
                _test_case.test(pha_ret, function_name, "receive the decline-path PHA CertificateRequest on the ticket-resumed client socket");
            }

            _test_case.assert(resumed_client_session->has_pending_certificate_request_context(decline_context), function_name,
                              "retain the decline-path request context on the ticket-resumed client");
            _test_case.assert(resumed_server_session->has_pending_certificate_request_context(decline_context), function_name,
                              "register the decline-path request context on the ticket-resumed server");

            if (errorcode_t::success == pha_ret) {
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
                pha_ret = server_socket.request_post_handshake_auth(resumed_server_context, request_context, [](tls_handshake_certificate_request* request) -> return_t {
                    auto algorithms = new tls_extension_signature_algorithms(request);
                    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                    request->get_extensions().add(algorithms);
                    return errorcode_t::success;
                });
                _test_case.test(pha_ret, function_name, "send a second PHA CertificateRequest after the client declined the first");
            }

            if (errorcode_t::success == pha_ret) {
                pha_ret = resumed_client.wait_for_pha_request(5000);
                _test_case.test(pha_ret, function_name, "receive the authenticated PHA CertificateRequest on the same resumed client socket");
            }

            _test_case.assert(resumed_client_session->has_pending_certificate_request_context(request_context), function_name,
                              "retain the authenticated PHA request context on the ticket-resumed client");
            _test_case.assert(resumed_server_session->has_pending_certificate_request_context(request_context), function_name,
                              "register the authenticated PHA request context on the ticket-resumed server");

            if (errorcode_t::success == pha_ret) {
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
                pha_ret = server_socket.request_post_handshake_auth(resumed_server_context, rejected_context, [](tls_handshake_certificate_request* request) -> return_t {
                    auto algorithms = new tls_extension_signature_algorithms(request);
                    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                    request->get_extensions().add(algorithms);
                    return errorcode_t::success;
                });
                _test_case.test(pha_ret, function_name, "send a third PHA request for the fatal protocol-error path");
                if (errorcode_t::success == pha_ret) {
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
            resumed_client.close();
        }
        if (resumed_server_context_open) {
            server_socket.close(resumed_server_context);
            resumed_server_context = nullptr;
        }
    }

    if (errorcode_t::success == client_ret) {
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

    // clear_return_t_assignment_hook();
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

static void test_tls13_pha_request_composer_psk_provenance_gate() {
    // Scenario under test: the TLS 1.3 PHA request composer requires ticket-backed PSK provenance and a client PHA offer.
    // Action: vary offered PSK count, selected identity, resumption provenance, and the client's post_handshake_auth offer.
    // Expected: emit CertificateRequest only for an eligible ticket-resumed session whose ClientHello offered PHA.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.3 PHA request composer requires ticket-backed PSK provenance");

    auto verify_case = [&](const char* description, uint16 offered_psk_count, uint16 selected_psk_identity, uint16 resumption_marker, bool client_offered_pha,
                           return_t expected) {
        tls_session session;
        return_t ret = test_configure_tls13_pha_socket_session(session);
        _test_case.assert(errorcode_t::success == ret, function_name, "configure the established TLS 1.3 PHA session");
        if (errorcode_t::success != ret) {
            return;
        }

        auto& values = session.get_keyvalue();
        values.set(session_client_psk_identity_count, offered_psk_count);
        values.set(session_server_psk_selected_identity, selected_psk_identity);
        values.set(session_server_psk_is_resumption, resumption_marker);
        values.set(session_client_post_handshake_auth, client_offered_pha ? 1 : 0);

        const binary_t request_context{0x70, 0x68, 0x61, 0x50};
        bool send_called = false;
        ret = session.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t&) -> return_t {
                send_called = true;
                return errorcode_t::success;
            });

        _test_case.assert(expected == ret, function_name, description);
        const bool expected_success = (errorcode_t::success == expected);
        _test_case.assert(expected_success == send_called, function_name, "invoke the transport callback only for an eligible PHA request");
        _test_case.assert(expected_success == session.has_pending_certificate_request_context(request_context), function_name,
                          "register a PHA request context only for an eligible PSK state");
        _test_case.assert(false == session.is_terminal(), function_name, "keep the session active after an eligibility decision");
        _test_case.assert(expected_success ? (1 == session.get_recordno(from_server)) : (0 == session.get_recordno(from_server)), function_name,
                          "advance the server record number only when the PHA request is composed");
    };

    verify_case("allow a selected ticket-backed resumption PSK when PHA was offered", 1, 0, 1, true, errorcode_t::success);
    verify_case("require the client post_handshake_auth offer for a ticket-backed resumption PSK", 1, 0, 1, false, errorcode_t::bad_request);
    verify_case("reject a selected PSK without ticket-resumption provenance", 1, 0, 0, true, errorcode_t::not_supported);
    verify_case("reject a resumption marker without a selected PSK identity", 0, 0xffff, 1, true, errorcode_t::not_supported);
    verify_case("preserve the certificate-authenticated full-handshake path", 0, 0xffff, 0, true, errorcode_t::success);
}

static void test_tls13_authenticated_pha_client_response_over_socket_loopback_tcp() {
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

static void test_tls13_client_flushes_unoffered_pha_alert_over_loopback_tcp() {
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

static void test_tls13_declined_pha_client_response_over_socket_loopback_tcp() {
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

static void test_tls13_pha_server_request_over_socket_loopback_tcp() {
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

    return_t ret = listener.open(&listen_context, AF_INET, 0);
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

        ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the TLS client with an established TLS 1.3 test session");
        if (errorcode_t::success != ret) {
            break;
        }
        client_connected = true;

        socket_t accepted_socket = INVALID_SOCKET;
        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the raw loopback TCP peer");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_context, accepted_socket);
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
        ret = test_configure_tls13_pha_socket_session(*server_session);
        _test_case.test(ret, function_name, "configure the accepted server session with established TLS 1.3 state");
        if (errorcode_t::success != ret) {
            break;
        }

        const binary_t request_context{0x70, 0x68, 0x61, 0x53};
        ret = server_socket.request_post_handshake_auth(server_context, request_context, [](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        });
        _test_case.test(ret, function_name, "send the protected PHA CertificateRequest through the production server socket API");

        if (errorcode_t::success == ret) {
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

void testcase_gpt_loopback_tcp() {
    test_tls13_post_handshake_auth_clienthello_version_gate();
    test_tls13_full_handshake_new_session_ticket_over_loopback_tcp();
    test_tls13_pha_request_composer_psk_provenance_gate();
    test_tls13_pha_server_request_over_socket_loopback_tcp();
    test_tls13_authenticated_pha_client_response_over_socket_loopback_tcp();
    test_tls13_client_flushes_unoffered_pha_alert_over_loopback_tcp();
    test_tls13_declined_pha_client_response_over_socket_loopback_tcp();
    test_tls13_pha_certificate_verify_failure_sends_protected_alert_loopback_tcp();
    test_tls13_pha_finished_failure_sends_protected_alert_loopback_tcp();
    test_tls13_server_finished_failure_retires_network_session_loopback_tcp();
    test_tls13_client_finished_failure_sends_protected_alert_loopback_tcp();
    test_tls12_socket_hello_request_loopback_tcp();
    test_tls12_renegotiation_cipher_suite_offer_replacement();
    test_tls12_client_initiated_renegotiation_loopback_tcp();
    test_tls12_server_concurrent_application_sends_loopback_tcp();
    test_tls12_server_initiated_renegotiation_loopback_tcp();
    test_tls12_server_send_retires_after_peer_fatal_alert_loopback_tcp();
    test_tls12_server_send_retires_after_peer_response_timeout_loopback_tcp();
    test_tls12_server_send_retires_after_malformed_peer_client_hello_loopback_tcp();
    test_tls12_server_send_retires_after_server_flight_callback_failure_loopback_tcp();
    test_tls12_server_send_retires_after_server_flight_os_send_failure_loopback_tcp();
    test_tls12_server_send_retires_after_server_flight_short_tcp_write_loopback_tcp();
    test_tls12_server_send_retires_through_network_event_loop_loopback_tcp();
}
