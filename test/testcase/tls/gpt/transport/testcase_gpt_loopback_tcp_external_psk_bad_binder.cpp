/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_external_psk_bad_binder.cpp
 * @author GPT
 * @desc   TLS 1.3 external-PSK bad-binder fatal Alert loopback scenarios.
 */

#include <atomic>
#include <thread>

#include "testcase_gpt_common.hpp"
#include "testcase_gpt_loopback_tcp_tls13_client.hpp"

static bool test_corrupt_first_client_hello_psk_binder(binary_t& wire) {
    size_t body_pos = 0;
    size_t body_size = 0;
    if (false == test_find_client_hello_extension(wire, static_cast<uint16>(tls_extension_type_t::pre_shared_key), body_pos, body_size)) {
        return false;
    }
    const size_t body_end = body_pos + body_size;
    size_t pos = body_pos;
    if (body_size < sizeof(uint16) * 2) {
        return false;
    }
    size_t identities_length = (static_cast<size_t>(wire[pos]) << 8) | wire[pos + 1];
    pos += sizeof(uint16);
    if (identities_length > body_end - pos) {
        return false;
    }
    pos += identities_length;
    if (body_end - pos < sizeof(uint16)) {
        return false;
    }
    size_t binders_length = (static_cast<size_t>(wire[pos]) << 8) | wire[pos + 1];
    pos += sizeof(uint16);
    if ((binders_length != body_end - pos) || (binders_length < 2)) {
        return false;
    }
    uint8 binder_length = wire[pos++];
    if ((0 == binder_length) || (binder_length != body_end - pos)) {
        return false;
    }
    wire[pos] ^= 0x01;
    return true;
}

class test_tls13_bad_binder_client_socket : public test_tls13_ticket_client_socket {
   public:
    explicit test_tls13_bad_binder_client_socket(bool& binder_corrupted, bool cert_with_extern_psk = false)
        : _binder_corrupted(binder_corrupted), _cert_with_extern_psk(cert_with_extern_psk) {}

   protected:
    virtual return_t do_handshake() override {
        tls_composer composer(get_session());
        composer.set_minver(tls1_3);
        composer.set_maxver(tls1_3);
        if (_cert_with_extern_psk) {
            return_t ret = composer.set_client_hello_configure([](tls_handshake* handshake, tls_direction_t dir) -> return_t {
                if ((nullptr == handshake) || (from_client != dir)) {
                    return errorcode_t::invalid_parameter;
                }
                auto& extensions = handshake->get_extensions();
                extensions.add(tls_extension_type_t::cert_with_extern_psk, dir, handshake, [](tls_extension*) -> return_t { return errorcode_t::success; });
                return extensions.get_returncode();
            });
            if (errorcode_t::success != ret) {
                return ret;
            }
        }
        return composer.handshake(from_client, get_wto(), [this](tls_session*, binary_t& wire) -> return_t {
            if (false == test_corrupt_first_client_hello_psk_binder(wire)) {
                return errorcode_t::bad_format;
            }
            _binder_corrupted = true;
            return do_send(wire);
        });
    }

   private:
    bool& _binder_corrupted;
    bool _cert_with_extern_psk;
};

void test_tls13_external_psk_bad_binder_alert_over_loopback_tcp(bool cert_with_extern_psk = false) {
    // Scenario under test: the server recognizes an external PSK identity but receives a deliberately corrupted binder.
    // Action: mutate one binder bit before transmission, with and without the RFC 9973 type-33 offer.
    // Expected: reject before selecting the PSK, deliver the profile-appropriate fatal alert, and leave negotiated state uncommitted.
    const char* function_name = __FUNCTION__;
    _test_case.begin(cert_with_extern_psk ? "TLS 1.3 RFC 9973 type-33 recognized external PSK with a corrupted binder delivers fatal illegal_parameter over loopback TCP"
                                          : "TLS 1.3 recognized external PSK with a corrupted binder delivers fatal decrypt_error over loopback TCP");

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    trial_tls_server_socket server_socket(tls1_3, tls1_3);
    socket_context_t* server_context = nullptr;
    bool binder_corrupted = false;
    test_tls13_bad_binder_client_socket client(binder_corrupted, cert_with_extern_psk);
    client.set_wto(5000);
    bool listener_open = false;
    bool server_context_open = false;
    std::atomic<uint32> client_connect_result(static_cast<uint32>(errorcode_t::unexpected));
    std::atomic<bool> client_connect_done(false);
    std::thread client_connect_thread;

    tls_external_psk external_psk;
    external_psk.identity = binary_t{0x62, 0x61, 0x64, 0x2d, 0x62, 0x69, 0x6e, 0x64, 0x65, 0x72};
    external_psk.psk = binary_t(32, 0x6d);
    external_psk.hash = crypto::hash_algorithm_t::sha2_256;
    return_t ret = client.get_session()->store_external_psk(external_psk);
    _test_case.test(ret, function_name, "provision the recognized client external PSK");
    if (errorcode_t::success != ret) {
        return;
    }
    if (cert_with_extern_psk) {
        const bool client_identity_ready = test_install_tls13_client_identity(*client.get_session());
        _test_case.assert(client_identity_ready, function_name, "install a client identity for the RFC 9973 type-33 offer");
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

    client_connect_thread = std::thread([&]() {
        const return_t client_ret = client.connect("127.0.0.1", port, 5);
        client_connect_result.store(static_cast<uint32>(client_ret), std::memory_order_release);
        client_connect_done.store(true, std::memory_order_release);
    });

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    server_ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(server_ret, function_name, "accept the production TLS client connection");
    if (errorcode_t::success == server_ret) {
        server_ret = server_socket.tls_accept(&server_context, accepted_socket);
        _test_case.test(server_ret, function_name, "create the production TLS server socket context");
        server_context_open = (errorcode_t::success == server_ret) && (nullptr != server_context);
        if (false == server_context_open) {
            close_socket(accepted_socket, true, 0);
        }
    }

    if (server_context_open) {
        auto server_session = server_context->handle.session;
        ret = server_session->store_external_psk(external_psk);
        _test_case.test(ret, function_name, "provision the same recognized external PSK on the server before ClientHello parsing");
        if (errorcode_t::success != ret) {
            server_ret = ret;
        }
    }

    while ((errorcode_t::success == server_ret) && server_context_open) {
        if (client_connect_done.load(std::memory_order_acquire)) {
            const return_t client_ret = static_cast<return_t>(client_connect_result.load(std::memory_order_acquire));
            if (errorcode_t::success != client_ret) {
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

    if (client_connect_thread.joinable()) {
        client_connect_thread.join();
    }
    const return_t client_ret = static_cast<return_t>(client_connect_result.load(std::memory_order_acquire));
    _test_case.assert(true == binder_corrupted, function_name, "corrupt exactly the emitted ClientHello PSK binder before TCP transmission");
    _test_case.assert(errorcode_t::handshake_failure == server_ret, function_name, "reject the recognized identity's invalid binder on the server");
    // The received fatal alert marks the client session terminal; the handshake waiter reports disconnect.
    // The alert descriptor and direction are asserted independently below.
    _test_case.assert(errorcode_t::disconnect == client_ret, function_name, "terminate the client handshake after processing the peer fatal alert");
    _test_case.test(client.wait_for_fatal_alert(1000), function_name, "signal receipt of the peer fatal alert");

    if (server_context_open) {
        auto server_session = server_context->handle.session;
        auto client_session = client.get_session();
        size_t fatal_alert_count = 0;
        size_t expected_alert_count = 0;
        const tls_alertdesc_t expected_alert = cert_with_extern_psk ? tls_alertdesc_t::illegal_parameter : tls_alertdesc_t::decrypt_error;
        client_session->get_alert(from_server, [&](tls_alertlevel_t level, tls_alertdesc_t desc) {
            if (tls_alertlevel_t::fatal == level) {
                ++fatal_alert_count;
                if (expected_alert == desc) {
                    ++expected_alert_count;
                }
            }
        });
        _test_case.assert(1 == fatal_alert_count, function_name, "receive exactly one fatal alert from the server");
        _test_case.assert(1 == expected_alert_count, function_name,
                          cert_with_extern_psk ? "receive fatal illegal_parameter for the invalid RFC 9973 external-PSK binder"
                                               : "receive fatal decrypt_error for the invalid ordinary external-PSK binder");
        _test_case.assert(true == server_session->is_terminal(), function_name, "retire the server TLS session after flushing the fatal alert");
        _test_case.assert(true == client_session->is_terminal(), function_name, "retire the client TLS session after receiving the fatal alert");
        _test_case.assert(0xffff == server_session->get_keyvalue().get(session_server_psk_selected_identity), function_name,
                          "do not retain a selected_identity after binder verification fails");
        _test_case.assert(0 == server_session->get_keyvalue().get(session_server_psk_is_resumption), function_name,
                          "do not mark the failed external PSK as ticket-backed resumption");
        if (cert_with_extern_psk) {
            _test_case.assert(1 == server_session->get_keyvalue().get(session_client_cert_with_extern_psk_offered), function_name,
                              "record the type-33 offer before validating its external-PSK binder");
            _test_case.assert(1 == client_session->get_keyvalue().get(session_client_cert_with_extern_psk_offered), function_name,
                              "retain the type-33 offer on the client");
            _test_case.assert(0 == server_session->get_keyvalue().get(session_client_cert_with_extern_psk_negotiated), function_name,
                              "do not mark type 33 negotiated when binder validation fails");
        }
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

void test_tls13_external_psk_bad_binder_loopback_tcp() {
    test_tls13_external_psk_bad_binder_alert_over_loopback_tcp();
    test_tls13_external_psk_bad_binder_alert_over_loopback_tcp(true);
}
