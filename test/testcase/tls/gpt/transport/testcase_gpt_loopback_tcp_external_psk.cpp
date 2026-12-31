/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_external_psk.cpp
 * @author GPT
 * @desc   TLS 1.3 external-PSK loopback negotiation, SNI/ALPN scope, RFC 9973 type-33, HRR, and binder-failure scenarios.
 */

#include <atomic>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "testcase_gpt_common.hpp"
#include "testcase_gpt_loopback_tcp_tls13_client.hpp"

void test_tls13_external_psk_bad_binder_loopback_tcp();

static return_t test_tls13_send_loopback_close_notify(trial_tls_server_socket& server_socket, socket_context_t* server_context, tls_session* session,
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

static bool test_tls13_wire_is_hello_retry_request(const binary_t& wire) {
    // TLS record header (5), Handshake header (4), ServerHello legacy_version (2).
    constexpr size_t hrr_random_offset = 5 + 4 + 2;
    static const byte_t hrr_random[32] = {
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
        0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
    };
    if ((wire.size() < hrr_random_offset + sizeof(hrr_random)) || (0x16 != wire[0]) || (0x02 != wire[5])) {
        return false;
    }
    for (size_t i = 0; i < sizeof(hrr_random); ++i) {
        if (hrr_random[i] != wire[hrr_random_offset + i]) {
            return false;
        }
    }
    return true;
}

#if defined DEBUG
static void tls13_loopback_return_t_assignment_hook(const return_t* target, uint32 previous, uint32 assigned) {
    std::fprintf(stderr, "[return_t-assignment] target=%p previous=%08x assigned=%08x\n", static_cast<const void*>(target), static_cast<unsigned>(previous),
                 static_cast<unsigned>(assigned));
}

class tls13_loopback_return_t_assignment_hook_guard {
   public:
    explicit tls13_loopback_return_t_assignment_hook_guard(bool enabled) : _enabled(enabled) {
        if (_enabled) {
            std::vector<return_t> watched;
            watched.push_back(errorcode_t::timeout);
            watched.push_back(errorcode_t::unexpected);
            set_return_t_assignment_hook(watched, tls13_loopback_return_t_assignment_hook);
        }
    }

    ~tls13_loopback_return_t_assignment_hook_guard() {
        if (_enabled) {
            clear_return_t_assignment_hook();
        }
    }

   private:
    bool _enabled;
};
#endif

class test_tls13_scoped_external_psk_client_socket : public test_tls13_ticket_client_socket {
   public:
    explicit test_tls13_scoped_external_psk_client_socket(std::function<return_t(tls_handshake*, tls_direction_t)> configure)
        : _client_hello_configure(std::move(configure)) {}

   protected:
    virtual return_t do_handshake() override {
        tls_composer composer(get_session());
        composer.set_minver(tls1_3);
        composer.set_maxver(tls1_3);
        return_t ret = composer.set_client_hello_configure(_client_hello_configure);
        if (errorcode_t::success != ret) {
            return ret;
        }
        return composer.handshake(from_client, get_wto(), [this](tls_session*, binary_t& wire) -> return_t { return do_send(wire); });
    }

   private:
    std::function<return_t(tls_handshake*, tls_direction_t)> _client_hello_configure;
};

struct tls13_loopback_trace_entry_t {
    const char* name;
    uint32 code;
    size_t detail;
    byte_t bytes[8];
    size_t byte_count;
};

class tls13_loopback_trace_t {
   public:
    void add(const char* name, uint32 code = 0, size_t detail = 0) {
        const uint32 index = _count.fetch_add(1, std::memory_order_relaxed);
        if (index < (sizeof(_entries) / sizeof(_entries[0]))) {
            _entries[index].name = name;
            _entries[index].code = code;
            _entries[index].detail = detail;
        }
    }

    void add_bytes(const char* name, const byte_t* bytes, size_t size) {
        const uint32 index = _count.fetch_add(1, std::memory_order_relaxed);
        if ((index < (sizeof(_entries) / sizeof(_entries[0]))) && (nullptr != bytes)) {
            auto& entry = _entries[index];
            entry.name = name;
            entry.code = 0;
            entry.detail = size;
            entry.byte_count = (size < sizeof(entry.bytes)) ? size : sizeof(entry.bytes);
            std::memcpy(entry.bytes, bytes, entry.byte_count);
        }
    }

    void dump() const {
        uint32 count = _count.load(std::memory_order_relaxed);
        if (count > (sizeof(_entries) / sizeof(_entries[0]))) {
            count = sizeof(_entries) / sizeof(_entries[0]);
        }
        for (uint32 i = 0; i < count; ++i) {
            const auto& entry = _entries[i];
            std::printf("[tls-loopback-trace] %02lu %-24s code=%lu detail=%zu", static_cast<unsigned long>(i), entry.name, static_cast<unsigned long>(entry.code),
                        entry.detail);
            if (0 != entry.byte_count) {
                std::printf(" bytes=");
                for (size_t j = 0; j < entry.byte_count; ++j) {
                    std::printf("%02x", entry.bytes[j]);
                }
            }
            std::printf("\n");
        }
        std::fflush(stdout);
    }

   private:
    std::atomic<uint32> _count{0};
    tls13_loopback_trace_entry_t _entries[128] = {};
};

class test_tls13_hrr_external_psk_client_socket : public test_tls13_ticket_client_socket {
   public:
    explicit test_tls13_hrr_external_psk_client_socket(tls13_loopback_trace_t* trace = nullptr) : _trace(trace) {}
    size_t client_hello_count() const { return _client_hello_count; }
    size_t type33_count() const { return _type33_count; }
    size_t psk_count() const { return _psk_count; }
    size_t server_hello_count() const { return _server_hello_count; }
    size_t hrr_received_count() const { return _hrr_received_count; }
    size_t encrypted_extensions_count() const { return _encrypted_extensions_count; }
    size_t server_finished_count() const { return _server_finished_count; }
    size_t client_finished_count() const { return _client_finished_count; }

   protected:
    virtual return_t do_consume(basic_stream& stream, sockaddr_storage_t& addr) override {
        return_t ret = client_socket_prosumer::do_consume(stream, addr);
        if ((errorcode_t::success == ret) && _trace && (0 != stream.size())) {
            // Observe queued TCP bytes immediately before TLS record parsing.
            _trace->add_bytes("client.tcp.receive", stream.data(), stream.size());
        }
        return ret;
    }

    virtual return_t do_secure() override {
        return_t ret = test_tls13_ticket_client_socket::do_secure();
        if (_trace) {
            auto session = get_session();
            _trace->add("client.tls.dispatch", static_cast<uint32>(ret), session->get_session_status());
            _trace->add("client.recordno", static_cast<uint32>(session->get_recordno(from_client)), static_cast<size_t>(session->get_recordno(from_server)));
        }
        return ret;
    }

    virtual return_t do_handshake() override {
        auto session = get_session();
        if (_trace) {
            // Observe the client-side publication of HRR and the final ServerHello
            // without pausing either loopback worker or replacing protocol behavior.
            session->set_hook_change_session_status([this](tls_session* current, uint32 status) -> return_t {
                if (_trace && current) {
                    auto& protection = current->get_tls_protection();
                    const uint32 current_status = current->get_session_status();
                    _trace->add("client.status", status, current_status);
                    _trace->add("client.flow", static_cast<uint32>(protection.get_flow()), status);
                    _trace->add("client.recordno", static_cast<uint32>(current->get_recordno(from_client)), static_cast<size_t>(current->get_recordno(from_server)));
                    if (0 != (status & session_status_server_hello)) {
                        ++_server_hello_count;
                        if (tls_flow_t::hello_retry_request == protection.get_flow()) {
                            ++_hrr_received_count;
                        }
                        _trace->add("client.server_hello.parsed", static_cast<uint32>(protection.get_flow()), _server_hello_count);
                        _trace->add("client.sh.cursor", static_cast<uint32>(current->get_session_info(from_client).get_status()),
                                    static_cast<uint32>(current->get_session_info(from_server).get_status()));
                    }
                    if (0 != (status & session_status_encrypted_extensions)) {
                        ++_encrypted_extensions_count;
                        _trace->add("client.encrypted_extensions.parsed", 0, _encrypted_extensions_count);
                    }
                    if (0 != (status & session_status_server_finished)) {
                        ++_server_finished_count;
                        _trace->add("client.server_finished.verified", 0, _server_finished_count);
                    }
                    if (0 != (status & session_status_client_finished)) {
                        ++_client_finished_count;
                        _trace->add("client.client_finished.sent", 0, _client_finished_count);
                    }
                }
                return errorcode_t::success;
            });
        }
        tls_composer composer(session);
        composer.set_minver(tls1_3);
        composer.set_maxver(tls1_3);
        return composer.handshake(from_client, get_wto(), [this](tls_session* current_session, binary_t& wire) -> return_t {
            size_t body_pos = 0;
            size_t body_size = 0;
            uint32 hello_flags = 0;
            if (test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::supported_versions), body_pos, body_size)) {
                ++_client_hello_count;
                hello_flags |= 0x01;
            }
            if (test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::cert_with_extern_psk), body_pos, body_size)) {
                ++_type33_count;
                hello_flags |= 0x02;
            }
            if (test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::pre_shared_key), body_pos, body_size)) {
                ++_psk_count;
                hello_flags |= 0x04;
            }
            if (_trace) {
                _trace->add("client.hello", hello_flags, wire.size());
            }
            return_t send_ret = do_send(wire);
            if (_trace) {
                _trace->add("client.send", static_cast<uint32>(send_ret), wire.size());
                _trace->add("client.recordno.tx", static_cast<uint32>(current_session->get_recordno(from_client)),
                            static_cast<size_t>(current_session->get_recordno(from_server)));
            }
            return send_ret;
        });
    }

   private:
    tls13_loopback_trace_t* _trace = nullptr;
    size_t _client_hello_count = 0;
    size_t _type33_count = 0;
    size_t _psk_count = 0;
    size_t _server_hello_count = 0;
    size_t _hrr_received_count = 0;
    size_t _encrypted_extensions_count = 0;
    size_t _server_finished_count = 0;
    size_t _client_finished_count = 0;
};

enum class tls_external_psk_scope_test_case {
    unscoped,
    matching,
    client_sni_mismatch,
    client_alpn_mismatch,
    server_sni_mismatch,
    server_alpn_mismatch,
};

// static void test_return_t_assignment_hook(const return_t* target, uint32 previous, uint32 assigned) { int debug_here = 1; }

static void test_tls13_external_psk_handshake_over_loopback_tcp(bool cert_with_extern_psk, bool unknown_identity = false,
                                                                tls_external_psk_scope_test_case scope_case = tls_external_psk_scope_test_case::unscoped,
                                                                bool force_hrr = false) {
    // Scenario under test: an application-provisioned external PSK is negotiated over a real loopback TCP connection.
    // Action: vary credential identity, SNI/ALPN scope, certificate-authentication profile, and HRR while using fresh peers.
    // Expected: matching credentials complete Finished; unknown or out-of-scope credentials fall back to certificates; type 33 adds client authentication.
    const char* function_name = __FUNCTION__;
    const bool scoped = (tls_external_psk_scope_test_case::unscoped != scope_case);
    const bool client_scope_mismatch =
        (tls_external_psk_scope_test_case::client_sni_mismatch == scope_case) || (tls_external_psk_scope_test_case::client_alpn_mismatch == scope_case);
    const bool server_scope_mismatch =
        (tls_external_psk_scope_test_case::server_sni_mismatch == scope_case) || (tls_external_psk_scope_test_case::server_alpn_mismatch == scope_case);
    const bool full_handshake_fallback = unknown_identity || client_scope_mismatch || server_scope_mismatch;
    const bool type33_negotiated = cert_with_extern_psk && (false == full_handshake_fallback);
    const char* scenario =
        force_hrr ? "TLS 1.3 RFC 9973 external PSK handshake completes after HelloRetryRequest over loopback TCP"
                  : (unknown_identity
                         ? (cert_with_extern_psk ? "TLS 1.3 RFC 9973 type-33 offer with unknown identity falls back to a certificate handshake over loopback TCP"
                                                 : "TLS 1.3 unknown external PSK identity falls back to a certificate handshake over loopback TCP")
                         : (cert_with_extern_psk
                                ? "TLS 1.3 RFC 9973 type-33 external PSK handshake completes over loopback TCP"
                                : (tls_external_psk_scope_test_case::matching == scope_case
                                       ? "TLS 1.3 SNI/ALPN-scoped external PSK matches over loopback TCP"
                                       : (client_scope_mismatch
                                              ? "TLS 1.3 client declines an external PSK outside its SNI/ALPN scope over loopback TCP"
                                              : (server_scope_mismatch
                                                     ? (cert_with_extern_psk ? "TLS 1.3 RFC 9973 type-33 offer with server scope mismatch falls back to a certificate "
                                                                               "handshake over loopback TCP"
                                                                             : "TLS 1.3 server declines an external PSK outside its SNI/ALPN scope over loopback TCP")
                                                     : "TLS 1.3 ordinary external PSK handshake completes over loopback TCP")))));
    _test_case.begin(scenario);

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    trial_tls_server_socket server_socket(tls1_3, tls1_3);
    socket_context_t* server_context = nullptr;
    tls13_loopback_trace_t trace;

    auto configure_client_hello = [](tls_handshake* handshake, tls_direction_t dir) -> return_t {
        if ((nullptr == handshake) || (from_client != dir)) {
            return errorcode_t::invalid_parameter;
        }
        auto& extensions = handshake->get_extensions();
        extensions.add(tls_extension_type_t::server_name, dir, handshake, [](tls_extension* extension) -> return_t {
            static_cast<tls_extension_sni*>(extension)->set_hostname("scope.example.test");
            return errorcode_t::success;
        });
        extensions.add(tls_extension_type_t::application_layer_protocol_negotiation, dir, handshake, [](tls_extension* extension) -> return_t {
            static_cast<tls_extension_alpn*>(extension)->set_protocols(binary_t{2, static_cast<byte_t>('h'), static_cast<byte_t>('2')});
            return errorcode_t::success;
        });
        return extensions.get_returncode();
    };

    std::unique_ptr<test_tls13_ticket_client_socket> client_owner;
    if (force_hrr) {
        client_owner.reset(new test_tls13_hrr_external_psk_client_socket(&trace));
    } else if (scoped) {
        client_owner.reset(new test_tls13_scoped_external_psk_client_socket(configure_client_hello));
    } else {
        client_owner.reset(new test_tls13_ticket_client_socket());
    }
    auto& client = *client_owner;
    client.set_wto(5000);
    bool listener_open = false;
    bool server_context_open = false;
    bool client_thread_started = false;
    std::atomic<uint32> client_connect_result(static_cast<uint32>(errorcode_t::unexpected));
    std::atomic<bool> client_connect_done(false);
    std::thread client_connect_thread;

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x6c, 0x6f, 0x6f, 0x70, 0x62, 0x61, 0x63, 0x6b};
    external_psk.psk = binary_t(32, 0x6d);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;

    const std::string expected_server_name = "scope.example.test";
    const std::string mismatched_server_name = "other.example.test";
    const binary_t expected_alpn{2, static_cast<byte_t>('h'), static_cast<byte_t>('2')};
    const binary_t mismatched_alpn{2, static_cast<byte_t>('h'), static_cast<byte_t>('3')};
    if ((tls_external_psk_scope_test_case::matching == scope_case) || client_scope_mismatch) {
        external_psk.server_name.assign(expected_server_name.begin(), expected_server_name.end());
        external_psk.alpn = expected_alpn;
    }
    if (tls_external_psk_scope_test_case::client_sni_mismatch == scope_case) {
        external_psk.server_name.assign(mismatched_server_name.begin(), mismatched_server_name.end());
    } else if (tls_external_psk_scope_test_case::client_alpn_mismatch == scope_case) {
        external_psk.alpn = mismatched_alpn;
    }

    return_t ret = client.get_session()->store_external_psk(external_psk);
    _test_case.test(ret, function_name, "provision the client external PSK before connect");
    if (errorcode_t::success != ret) {
        return;
    }
    if (cert_with_extern_psk) {
        client.get_session()->get_keyvalue().set(session_conf_enable_cert_with_extern_psk, 1);
        const bool client_identity_ready = test_install_tls13_client_identity(*client.get_session());
        _test_case.assert(client_identity_ready, function_name, "install the client certificate and private key for main-handshake authentication");
        if (false == client_identity_ready) {
            return;
        }
    }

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

#if defined DEBUG
    // Capture the first assignment sites for timeout/unexpected while the HRR
    // loopback client and server workers are active. Break on the callback to
    // inspect the assigning thread's stack in the debugger.
    tls13_loopback_return_t_assignment_hook_guard return_assignment_hook(force_hrr);
#endif

    client_connect_thread = std::thread([&]() {
        // Keep the worker's timing row attached to the same scenario as the server thread.
        _test_case.begin(scenario);
        trace.add("client.connect.begin");
        return_t client_ret = errorcode_t::unexpected;
        {
            timescope elapsed(_test_case, "scope.clnt");
            client_ret = client.connect("127.0.0.1", port, 5);
        }
        client_connect_result.store(static_cast<uint32>(client_ret), std::memory_order_release);
        client_connect_done.store(true, std::memory_order_release);
        trace.add("client.connect.end", static_cast<uint32>(client_ret));
    });
    client_thread_started = true;

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    trace.add("server.accept.begin");
    {
        timescope elapsed(_test_case, "scope.accpt");
        server_ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    }
    trace.add("server.accept.end", static_cast<uint32>(server_ret));
    _test_case.test(server_ret, function_name, "accept the production TLS client connection");
    if (errorcode_t::success == server_ret) {
        trace.add("server.tls_accept.begin");
        {
            timescope elapsed(_test_case, "scope.tlsac");
            server_ret = server_socket.tls_accept(&server_context, accepted_socket);
        }
        trace.add("server.tls_accept.end", static_cast<uint32>(server_ret));
        _test_case.test(server_ret, function_name, "create the production TLS server socket context");
        server_context_open = (errorcode_t::success == server_ret) && (nullptr != server_context);
        if (false == server_context_open) {
            close_socket(accepted_socket, true, 0);
        }
    }

    if (server_context_open) {
        auto server_session = server_context->handle.session;
        // This fixture exercises external-PSK identity and SNI/ALPN scope,
        // not server ALPN protocol selection. Keep those policies independent.
        server_session->get_keyvalue().set(session_conf_no_strict_alpn, 1);
        tls_external_psk server_external_psk = external_psk;
        if (unknown_identity) {
            server_external_psk.identity.push_back(0xff);
        }
        if (client_scope_mismatch) {
            server_external_psk.server_name.assign(expected_server_name.begin(), expected_server_name.end());
            server_external_psk.alpn = expected_alpn;
        } else if (tls_external_psk_scope_test_case::server_sni_mismatch == scope_case) {
            server_external_psk.server_name.assign(mismatched_server_name.begin(), mismatched_server_name.end());
            server_external_psk.alpn = expected_alpn;
        } else if (tls_external_psk_scope_test_case::server_alpn_mismatch == scope_case) {
            server_external_psk.server_name.assign(expected_server_name.begin(), expected_server_name.end());
            server_external_psk.alpn = mismatched_alpn;
        }
        ret = server_session->store_external_psk(server_external_psk);
        _test_case.test(ret, function_name,
                        unknown_identity ? "provision a different server PSK identity so the client's identity is unknown"
                                         : "provision the matching server external PSK before ClientHello parsing");
        if (errorcode_t::success != ret) {
            server_ret = ret;
        }
        // Keep the server certificate loaded for every branch. Ordinary external
        // PSK must omit Certificate/CertificateVerify because PSK was selected,
        // not because the server has no certificate configured.
        const bool server_identity_ready = test_install_tls13_server_identity(*server_session);
        _test_case.assert(server_identity_ready, function_name, "load the server certificate and private key before PSK selection is evaluated");
        if (false == server_identity_ready) {
            server_ret = errorcode_t::internal_error;
        }
        _test_case.assert(nullptr != tls_advisor::get_instance()->get_cert(server_session, KID_TLS_SERVER_CERTIFICATE_PUBLIC), function_name,
                          "keep the server certificate available in the session before handshake");
        _test_case.assert(nullptr != tls_advisor::get_instance()->get_key(server_session, KID_TLS_SERVER_CERTIFICATE_PRIVATE), function_name,
                          "keep the server private key available in the session before handshake");
        if ((errorcode_t::success == server_ret) && type33_negotiated) {
            ret = server_session->get_tls_composer()->set_main_handshake_certificate_request([](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                auto certificate_algorithms = new tls_extension_signature_algorithms_cert(request);
                certificate_algorithms->add(tls_sigscheme_t::rsa_pkcs1_sha256);
                request->get_extensions().add(certificate_algorithms);
                return errorcode_t::success;
            });
            _test_case.test(ret, function_name, "configure the main-handshake CertificateRequest for negotiated type 33");
            if (errorcode_t::success != ret) {
                server_ret = ret;
            }
        }
    }

    bool hrr_retry_group_enforced = false;
    bool hrr_sent = false;
    size_t hrr_count = 0;
    size_t final_server_hello_sent_count = 0;
    size_t server_client_hello_parsed_count = 0;
    size_t server_encrypted_extensions_count = 0;
    size_t server_finished_count = 0;
    size_t server_client_finished_count = 0;
    tls_group_t hrr_retry_group = tls_group_t::unknown;
    if (force_hrr && server_context_open && (errorcode_t::success == server_ret)) {
        auto server_session = server_context->handle.session;
        server_session->set_hook_change_session_status([&](tls_session* session, uint32 status) -> return_t {
            trace.add("server.status.enter", status, session->get_session_status());
            trace.add("server.flow", static_cast<uint32>(session->get_tls_protection().get_flow()), status);
            trace.add("server.recordno", static_cast<uint32>(session->get_recordno(from_client)), static_cast<size_t>(session->get_recordno(from_server)));
            if (0 != (status & session_status_client_hello)) {
                ++server_client_hello_parsed_count;
                auto& protection = session->get_tls_protection();
                trace.add("server.client_hello.parsed", static_cast<uint32>(protection.get_flow()), server_client_hello_parsed_count);
                trace.add("server.ch.cursor", static_cast<uint32>(session->get_session_info(from_client).get_status()),
                          static_cast<uint32>(session->get_session_info(from_server).get_status()));
            }
            if (0 != (status & session_status_encrypted_extensions)) {
                ++server_encrypted_extensions_count;
                trace.add("server.encrypted_extensions.sent", 0, server_encrypted_extensions_count);
            }
            if (0 != (status & session_status_server_finished)) {
                ++server_finished_count;
                trace.add("server.server_finished.sent", 0, server_finished_count);
            }
            if (0 != (status & session_status_client_finished)) {
                ++server_client_finished_count;
                trace.add("server.client_finished.verified", 0, server_client_finished_count);
            }
            if ((false == hrr_retry_group_enforced) && (0 != (status & session_status_client_hello))) {
                auto& protection_context = session->get_tls_protection().get_protection_context();
                protection_context.for_each_supported_groups([&](tls_group_t candidate, bool*) -> void {
                    if (tls_group_t::unknown != hrr_retry_group) {
                        return;
                    }
                    bool already_shared = false;
                    protection_context.for_each_keyshare_groups([&](tls_group_t offered, bool*) -> void {
                        if (candidate == offered) {
                            already_shared = true;
                        }
                    });
                    auto advisor = crypto_advisor::get_instance();
                    if ((false == already_shared) && (nullptr != advisor->hintof_tls_group(candidate))) {
                        hrr_retry_group = candidate;
                    }
                });
                if (tls_group_t::unknown == hrr_retry_group) {
                    return errorcode_t::not_supported;
                }
                session->get_keyvalue().set(session_conf_enforce_key_share_group, static_cast<uint16>(hrr_retry_group));
                hrr_retry_group_enforced = true;
            }

            return_t compose_ret =
                session->get_tls_composer()->session_status_changed(status, from_server, 1000, [&](tls_session* callback_session, binary_t& wire) -> return_t {
                    trace.add("server.send.begin", status, wire.size());
                    trace.add("server.send.record", wire.empty() ? 0 : wire[0], wire.size());
                    size_t sent = 0;
                    return_t send_ret = server_socket.naive_tcp_server_socket::send(server_context, reinterpret_cast<const char*>(wire.data()), wire.size(), &sent);
                    trace.add("server.send", static_cast<uint32>(send_ret), sent);
                    if (errorcode_t::success != send_ret) {
                        return send_ret;
                    }
                    if (sent != wire.size()) {
                        trace.add("server.send.partial", static_cast<uint32>(errorcode_t::send_failure), sent);
                        return errorcode_t::send_failure;
                    }
                    if (test_tls13_wire_is_hello_retry_request(wire)) {
                        hrr_sent = true;
                        ++hrr_count;
                        trace.add("server.hrr.sent", static_cast<uint32>(send_ret), wire.size());
                    } else if ((wire.size() > 6) && (0x16 == wire[0]) && (0x02 == wire[5])) {
                        ++final_server_hello_sent_count;
                        trace.add("server.final_server_hello.sent", static_cast<uint32>(send_ret), wire.size());
                    }
                    trace.add("server.recordno.tx", static_cast<uint32>(callback_session->get_recordno(from_server)),
                              static_cast<size_t>(callback_session->get_recordno(from_client)));
                    return errorcode_t::success;
                });
            trace.add("server.status.return", static_cast<uint32>(compose_ret), status);
            return compose_ret;
        });
    }

    // Drive the production server socket receive/parser path until it has
    // authenticated both Finished messages or the client reports a failure.
    {
        timescope elapsed(_test_case, "scope.inner");
        while ((errorcode_t::success == server_ret) && server_context_open) {
            auto server_session = server_context->handle.session;
            const uint32 finished_status = session_status_server_finished | session_status_client_finished;
            const uint32 current_status = server_session->get_session_status();
            trace.add("server.loop", static_cast<uint32>(server_ret), current_status);
            if (finished_status == (current_status & finished_status)) {
                trace.add("server.loop.finished", 0, current_status);
                break;
            }
            if (client_connect_done.load(std::memory_order_acquire)) {
                const return_t client_ret = static_cast<return_t>(client_connect_result.load(std::memory_order_acquire));
                trace.add("server.loop.client_done", static_cast<uint32>(client_ret));
                if (errorcode_t::success != client_ret) {
                    break;
                }
            }

            {
                timescope elapsed(_test_case, "scope.wait");
                server_ret = wait_socket(server_context->fd, 5000, SOCK_WAIT_READABLE);
            }
            trace.add("server.wait", static_cast<uint32>(server_ret));
            if (errorcode_t::success != server_ret) {
                break;
            }

            byte_t buffer[16384] = {};
            size_t received = 0;
            {
                timescope elapsed(_test_case, "scope.tcp");
                server_ret = listener.read(server_context, 0, (char*)buffer, sizeof(buffer), &received);
            }
            trace.add("server.tcp_read", static_cast<uint32>(server_ret), received);
            if (received) {
                trace.add_bytes("server.tcp_read.prefix", buffer, received);
            }
            if ((errorcode_t::success != server_ret) && (errorcode_t::more_data != server_ret)) {
                break;
            }
            if (0 == received) {
                server_ret = errorcode_t::closed;
                break;
            }
            size_t available = received;
            {
                timescope elapsed(_test_case, "scope.tls");
                server_ret = server_socket.read(server_context, read_bio_write, (char*)buffer, received, &available);
            }
            trace.add("server.tls_read", static_cast<uint32>(server_ret), available);
            trace.add("server.tls.dispatch", static_cast<uint32>(server_ret), server_session->get_session_status());
            trace.add("server.recordno.rx", static_cast<uint32>(server_session->get_recordno(from_client)),
                      static_cast<size_t>(server_session->get_recordno(from_server)));
            // The production ServerHello writer can return warn_retry after the
            // HRR record has been sent. Keep this connection alive for ClientHello2.
            if (force_hrr && (1 == hrr_count) && (errorcode_t::warn_retry == server_ret)) {
                server_ret = errorcode_t::success;
            }
        }
    }

    if (client_thread_started) {
        timescope elapsed(_test_case, "scope.join");
        client_connect_thread.join();
    }
    const return_t client_ret = static_cast<return_t>(client_connect_result.load(std::memory_order_acquire));
    auto server_session = server_context_open ? server_context->handle.session : nullptr;
    auto hrr_client = dynamic_cast<test_tls13_hrr_external_psk_client_socket*>(client_owner.get());
    trace.add("result.server", static_cast<uint32>(server_ret), nullptr == server_session ? 0 : server_session->get_session_status());
    trace.add("result.client", static_cast<uint32>(client_ret), nullptr == hrr_client ? 0 : hrr_client->client_hello_count());
    const uint32 hrr_flags = (hrr_sent ? 0x01 : 0) | (hrr_retry_group_enforced ? 0x02 : 0);
    trace.add("result.hrr", hrr_flags, static_cast<uint32>(hrr_retry_group));
    trace.add("result.hrr_count", 0, hrr_count);
    if ((errorcode_t::success != server_ret) || (errorcode_t::success != client_ret)) {
        trace.dump();
    }
    _test_case.test(server_ret, function_name, "drive the server-side TLS handshake from TCP records");
    _test_case.test(client_ret, function_name, "complete the production TLS client handshake over TCP");

    if ((errorcode_t::success == server_ret) && (errorcode_t::success == client_ret) && server_context_open) {
        auto server_session = server_context->handle.session;
        auto client_session = client.get_session();
        const uint32 finished_status = session_status_server_finished | session_status_client_finished;
        const uint32 required_handshake_status = session_status_client_hello | session_status_server_hello | session_status_encrypted_extensions |
                                                 session_status_server_finished | session_status_client_finished;
        _test_case.assert(required_handshake_status == (server_session->get_session_status() & required_handshake_status), function_name,
                          "record ClientHello, ServerHello, EncryptedExtensions, and both Finished states on the server");
        _test_case.assert(required_handshake_status == (client_session->get_session_status() & required_handshake_status), function_name,
                          "record ClientHello, ServerHello, EncryptedExtensions, and both Finished states on the client");
        _test_case.assert(finished_status == (server_session->get_session_status() & finished_status), function_name,
                          "authenticate both Finished messages on the server");
        _test_case.assert(finished_status == (client_session->get_session_status() & finished_status), function_name, "complete both Finished messages on the client");
        const bool external_psk_selected = (false == full_handshake_fallback);
        const uint16 expected_selected_identity = external_psk_selected ? 0 : 0xffff;
        const uint16 expected_offered_identity_count = client_scope_mismatch ? 0 : 1;
        _test_case.assert(expected_offered_identity_count == client_session->get_keyvalue().get(session_client_psk_identity_count), function_name,
                          "offer an external PSK only when the client-side SNI/ALPN scope matches");
        _test_case.assert(expected_offered_identity_count == server_session->get_keyvalue().get(session_client_psk_identity_count), function_name,
                          "parse the same scoped external-PSK identity count on the server");
        _test_case.assert(expected_selected_identity == server_session->get_keyvalue().get(session_server_psk_selected_identity), function_name,
                          unknown_identity ? "decline the unknown external PSK identity on the server"
                                           : (full_handshake_fallback ? "decline the external PSK because its SNI/ALPN scope does not match"
                                                                      : "select the offered external PSK identity on the server"));
        _test_case.assert(expected_selected_identity == client_session->get_keyvalue().get(session_server_psk_selected_identity), function_name,
                          full_handshake_fallback ? "accept the full-handshake ServerHello without selected_identity" : "validate selected_identity zero on the client");
        _test_case.assert(0 == server_session->get_keyvalue().get(session_server_psk_is_resumption), function_name,
                          "retain external-PSK rather than ticket-resumption provenance on the server");
        _test_case.assert(0 == client_session->get_keyvalue().get(session_server_psk_is_resumption), function_name,
                          "retain external-PSK rather than ticket-resumption provenance on the client");
        _test_case.assert(server_session->get_resumption_tickets().empty(), function_name, "do not create ticket-resumption state for an external PSK handshake");
        _test_case.assert(client_session->get_resumption_tickets().empty(), function_name, "do not cache a resumption ticket during the external PSK handshake");
        _test_case.assert(0 == server_session->get_session_info(from_server).get_keyvalue().get(session_early_data_offered), function_name,
                          "do not treat an external PSK ClientHello as an early-data offer");
        _test_case.assert(0 == server_session->get_session_info(from_server).get_keyvalue().get(session_early_data_limit), function_name,
                          "do not grant ticket-backed early-data eligibility to an external PSK");
        _test_case.assert(0 == server_session->get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), function_name,
                          "do not accept early data for an external PSK");
        if (external_psk_selected) {
            _test_case.assert(server_session->get_tls_protection().get_secrets().get(tls_secret_t::early_secret) ==
                                  client_session->get_tls_protection().get_secrets().get(tls_secret_t::early_secret),
                              function_name, "derive matching external-PSK Early Secrets on both endpoints");
        }
        _test_case.assert(tls_flow_t::one_rtt == server_session->get_tls_protection().get_flow(), function_name, "complete the server handshake in one-RTT");
        _test_case.assert(tls_flow_t::one_rtt == client_session->get_tls_protection().get_flow(), function_name, "complete the client handshake in one-RTT");
        _test_case.assert((cert_with_extern_psk ? 1u : 0u) == server_session->get_keyvalue().get(session_client_cert_with_extern_psk_offered), function_name,
                          "record the type-33 offer on the server even when its PSK is declined");
        _test_case.assert((cert_with_extern_psk ? 1u : 0u) == client_session->get_keyvalue().get(session_client_cert_with_extern_psk_offered), function_name,
                          "retain the type-33 offer state on the client independently of acknowledgement");
        _test_case.assert((type33_negotiated ? 1u : 0u) == server_session->get_keyvalue().get(session_client_cert_with_extern_psk_negotiated), function_name,
                          "commit the RFC 9973 negotiated marker only when the server accepts the type-33 offer");
        _test_case.assert((type33_negotiated ? 1u : 0u) == client_session->get_keyvalue().get(session_client_cert_with_extern_psk_negotiated), function_name,
                          "validate the RFC 9973 negotiated marker independently on the client");
        const bool certificate_handshake = type33_negotiated || full_handshake_fallback;
        _test_case.assert((certificate_handshake ? 1u : 0u) == (0 != (server_session->get_session_status() & session_status_server_cert)), function_name,
                          "send server Certificate for type 33 or certificate-authenticated fallback");
        _test_case.assert((certificate_handshake ? 1u : 0u) == (0 != (client_session->get_session_status() & session_status_server_cert)), function_name,
                          "receive server Certificate only for type 33 or certificate-authenticated fallback");
        _test_case.assert((certificate_handshake ? 1u : 0u) == (0 != (server_session->get_session_status() & session_status_server_cert_verified)), function_name,
                          "send server CertificateVerify for type 33 or certificate-authenticated fallback");
        _test_case.assert((certificate_handshake ? 1u : 0u) == (0 != (client_session->get_session_status() & session_status_server_cert_verified)), function_name,
                          "verify server CertificateVerify for type 33 or certificate-authenticated fallback");
        if (type33_negotiated) {
            _test_case.assert(1 == server_session->get_keyvalue().get(session_tls13_main_handshake_certificate_request), function_name,
                              "emit the main-handshake CertificateRequest on the type-33 server");
            _test_case.assert(1 == client_session->get_keyvalue().get(session_tls13_main_handshake_certificate_request), function_name,
                              "receive the main-handshake CertificateRequest on the type-33 client");
            _test_case.assert(0 != (server_session->get_session_status() & session_status_client_cert_verified), function_name,
                              "verify the client's CertificateVerify in the production socket handshake");
        } else if (full_handshake_fallback) {
            _test_case.assert(0 == (server_session->get_session_status() & session_status_client_cert), function_name,
                              "do not request or receive a client Certificate during full-handshake fallback");
            _test_case.assert(0 == server_session->get_keyvalue().get(session_tls13_main_handshake_certificate_request), function_name,
                              "do not emit a main-handshake CertificateRequest during PSK fallback");
            _test_case.assert(0 == (client_session->get_session_status() & session_status_client_cert), function_name,
                              "do not send a client Certificate when full-handshake fallback has no request");
        } else {
            _test_case.assert(0 == (server_session->get_session_status() & session_status_server_cert), function_name,
                              "keep the ordinary external-PSK server flight PSK-only");
            _test_case.assert(0 == (client_session->get_session_status() & session_status_server_cert), function_name,
                              "receive no server Certificate in the ordinary external-PSK flight");
            _test_case.assert(0 == server_session->get_keyvalue().get(session_tls13_main_handshake_certificate_request), function_name,
                              "do not emit CertificateRequest for ordinary external PSK");
        }
        _test_case.assert(0 == test_count_fatal_alerts(*server_session, from_client), function_name, "complete without a client fatal alert");
        _test_case.assert(0 == test_count_fatal_alerts(*server_session, from_server), function_name, "server session has no queued fatal Alert");
        _test_case.assert(0 == test_count_fatal_alerts(*client_session, from_client), function_name, "client session has no locally queued fatal Alert");
        if (force_hrr) {
            auto hrr_client = dynamic_cast<test_tls13_hrr_external_psk_client_socket*>(client_owner.get());
            _test_case.assert(hrr_retry_group_enforced, function_name, "select a supported group omitted from ClientHello1 key_share");
            _test_case.assert(tls_group_t::unknown != hrr_retry_group, function_name, "request a concrete supported group in HelloRetryRequest");
            _test_case.assert(hrr_sent, function_name, "send a real HelloRetryRequest through the production server socket");
            _test_case.assert(1 == hrr_count, function_name, "send exactly one HelloRetryRequest before ClientHello2");
            _test_case.assert(1 == final_server_hello_sent_count, function_name, "send exactly one final ServerHello after ClientHello2");
            _test_case.assert(2 == server_client_hello_parsed_count, function_name, "parse ClientHello1 and ClientHello2 on the server");
            _test_case.assert(1 == server_encrypted_extensions_count, function_name, "compose EncryptedExtensions once after the final ServerHello");
            _test_case.assert(1 == server_finished_count, function_name, "send Server Finished once");
            _test_case.assert(1 == server_client_finished_count, function_name, "verify Client Finished once on the server");
            _test_case.assert(nullptr != hrr_client, function_name, "use the HRR-observing production client fixture");
            if (hrr_client) {
                _test_case.assert(2 == hrr_client->client_hello_count(), function_name, "send ClientHello1 and ClientHello2 over the same TCP connection");
                _test_case.assert(2 == hrr_client->type33_count(), function_name, "preserve the RFC 9973 type-33 offer in both ClientHello messages");
                _test_case.assert(2 == hrr_client->psk_count(), function_name, "preserve the external pre_shared_key offer in both ClientHello messages");
                _test_case.assert(2 == hrr_client->server_hello_count(), function_name, "parse HRR and the final ServerHello on the client");
                _test_case.assert(1 == hrr_client->hrr_received_count(), function_name, "enter the HRR flow after parsing the peer HRR");
                _test_case.assert(1 == hrr_client->encrypted_extensions_count(), function_name, "parse EncryptedExtensions on the client");
                _test_case.assert(1 == hrr_client->server_finished_count(), function_name, "verify Server Finished on the client");
                _test_case.assert(1 == hrr_client->client_finished_count(), function_name, "send Client Finished once");
            }
            _test_case.assert(t_underlying(hrr_retry_group) == server_session->get_session_info(from_server).get_keyvalue().get(session_key_share_group), function_name,
                              "complete the final ServerHello with the group requested by HRR");
            const binary_t& server_binder_hash = server_session->get_tls_protection().get_secrets().get(tls_secret_t::resumption_binder_hash);
            const binary_t& client_binder_hash = client_session->get_tls_protection().get_secrets().get(tls_secret_t::resumption_binder_hash);
            _test_case.assert(false == server_binder_hash.empty(), function_name, "retain the server's successfully verified ClientHello2 binder transcript hash");
            _test_case.assert(server_binder_hash == client_binder_hash, function_name, "match the client and server ClientHello2 binder transcript hashes after HRR");
            _test_case.assert(server_session->get_recordno(from_server) == client_session->get_recordno(from_server), function_name,
                              "match server-to-client protected record sequence state at handshake completion");
            _test_case.assert(server_session->get_recordno(from_client) == client_session->get_recordno(from_client), function_name,
                              "match client-to-server protected record sequence state at handshake completion");
            _test_case.assert(false == server_session->is_terminal(), function_name, "keep the server TLS session nonterminal after successful HRR handshake");
            _test_case.assert(false == client_session->is_terminal(), function_name, "keep the client TLS session nonterminal after successful HRR handshake");
        }
        _test_case.assert(0 == test_count_fatal_alerts(*client_session, from_server), function_name, "complete without a server fatal alert");
    }

    {
        timescope elapsed(_test_case, "scope.close");
        if ((errorcode_t::success == client_ret) && server_context_open) {
            return_t close_notify_ret = test_tls13_send_loopback_close_notify(server_socket, server_context, server_context->handle.session, client.get_session(), 5000);
            _test_case.test(close_notify_ret, function_name, "send the peer close_notify before client shutdown");
        }
        if (errorcode_t::success == client_ret) {
            timescope elapsed(_test_case, "scope.ccls");
            client.close();
        }
        if (server_context_open) {
            {
                timescope elapsed(_test_case, "scope.scls");
                server_socket.close(server_context);
            }
            server_context = nullptr;
        }
        if (listener_open) {
            {
                timescope elapsed(_test_case, "scope.lcls");
                listener.close(listen_context);
            }
            listen_context = nullptr;
        }
    }
}

void testcase_gpt_loopback_tcp_external_psk() {
    // Start with the successful ordinary external-PSK baseline.
    _test_case.begin("gpt.loopback_tcp.pha.psk.ordinary");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(false);
    }
    // Add exact SNI/ALPN scope matching, then isolate client-side and server-side mismatches.
    _test_case.begin("gpt.loopback_tcp.pha.psk.scope_match");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(false, false, tls_external_psk_scope_test_case::matching);
    }
    _test_case.begin("gpt.loopback_tcp.pha.psk.client_sni");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(false, false, tls_external_psk_scope_test_case::client_sni_mismatch);
    }
    _test_case.begin("gpt.loopback_tcp.pha.psk.client_alpn");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(false, false, tls_external_psk_scope_test_case::client_alpn_mismatch);
    }
    _test_case.begin("gpt.loopback_tcp.pha.psk.server_sni");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(false, false, tls_external_psk_scope_test_case::server_sni_mismatch);
    }
    _test_case.begin("gpt.loopback_tcp.pha.psk.server_alpn");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(false, false, tls_external_psk_scope_test_case::server_alpn_mismatch);
    }
    // Exercise unknown identities and certificate-authenticated fallback before the type-33 profile.
    _test_case.begin("gpt.loopback_tcp.pha.psk.unknown");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(false, true);
    }
    _test_case.begin("gpt.loopback_tcp.pha.psk.type33_unknown");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(true, true);
    }
    // The RFC 9973 profile adds client authentication and preserves its marker across HRR.
    _test_case.begin("gpt.loopback_tcp.pha.psk.type33");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(true);
    }
    _test_case.begin("gpt.loopback_tcp.pha.psk.type33_sni");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(true, false, tls_external_psk_scope_test_case::server_sni_mismatch);
    }
    _test_case.begin("gpt.loopback_tcp.pha.psk.type33_alpn");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(true, false, tls_external_psk_scope_test_case::server_alpn_mismatch);
    }
    _test_case.begin("gpt.loopback_tcp.pha.psk.type33_hrr");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_handshake_over_loopback_tcp(true, false, tls_external_psk_scope_test_case::unscoped, true);
    }
    // Keep malformed-binder fatal-alert cases last, after the positive and fallback paths.
    _test_case.begin("gpt.loopback_tcp.pha.psk.bad_binder");
    {
        timescope elapsed(_test_case, "scope.outer");
        test_tls13_external_psk_bad_binder_loopback_tcp();
    }
}
