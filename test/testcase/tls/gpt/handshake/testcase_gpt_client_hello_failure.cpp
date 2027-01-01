/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_client_hello_failure.cpp
 * @author GPT
 * @desc   ClientHello extension serialization failure injection.
 */

#include "../../../net/gpt/network_server_loopback.hpp"
#include "testcase_gpt_common.hpp"

using namespace hotplace::net;

namespace {

class test_failing_client_hello_extension : public tls_extension {
   public:
    test_failing_client_hello_extension(tls_handshake* handshake, bool* write_called)
        : tls_extension(static_cast<tls_extension_type_t>(0xfffe), handshake), _write_called(write_called) {}

   protected:
    return_t do_write_body(tls_direction_t dir, binary_t& bin) override {
        (void)dir;
        (void)bin;
        if (_write_called) {
            *_write_called = true;
        }
        return errorcode_t::internal_error;
    }

   private:
    bool* _write_called;
};

class test_failing_client_hello_socket : public secure_client_socket {
   public:
    test_failing_client_hello_socket() : secure_client_socket(tls1_3), _send_count(0) { get_session()->set_type(session_type_t::tls); }

    uint32 send_count() const { return _send_count; }

   protected:
    int socket_type() const override { return SOCK_STREAM; }

    return_t do_handshake() override {
        tls_composer composer(get_session());
        composer.set_minver(tls1_3);
        composer.set_maxver(tls1_3);
        return_t ret = composer.set_client_hello_configure([&](tls_handshake* handshake, tls_direction_t dir) -> return_t {
            if ((nullptr == handshake) || (from_client != dir)) {
                return errorcode_t::invalid_parameter;
            }
            auto& key = handshake->get_session()->get_tls_protection().get_key();
            key.erase(KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE);
            return errorcode_t::success;
        });
        if (errorcode_t::success != ret) {
            return ret;
        }
        return composer.handshake(from_client, get_wto(), [&](tls_session*, binary_t&) -> return_t {
            ++_send_count;
            return errorcode_t::success;
        });
    }

   private:
    uint32 _send_count;
};

}  // namespace

// Scenario: an extension body writer fails during ClientHello serialization.
// Expected: propagate the error without invoking the transport callback or emitting partial bytes.
void test_tls_client_hello_extension_write_failure_stops_transport() {
    _test_case.begin("ClientHello extension writer failure prevents transport emission");

    tls_session session;
    session.set_type(session_type_t::tls);

    tls_composer composer(&session);
    composer.set_minver(tls1_2);
    composer.set_maxver(tls1_2);

    bool configure_called = false;
    bool extension_write_called = false;
    return_t ret = composer.set_client_hello_configure([&](tls_handshake* handshake, tls_direction_t dir) -> return_t {
        configure_called = true;
        if ((nullptr == handshake) || (from_client != dir)) {
            return errorcode_t::invalid_parameter;
        }
        auto extension = new test_failing_client_hello_extension(handshake, &extension_write_called);
        return handshake->get_extensions().add(extension);
    });
    _test_case.test(ret, __FUNCTION__, "install a ClientHello extension failure injector");

    uint32 send_count = 0;
    binary_t sent;
    if (errorcode_t::success == ret) {
        ret = composer.handshake(from_client, 100, [&](tls_session*, binary_t& wire) -> return_t {
            ++send_count;
            sent.insert(sent.end(), wire.begin(), wire.end());
            return errorcode_t::success;
        });
    }

    _test_case.assert(configure_called, __FUNCTION__, "run the caller ClientHello configuration hook");
    _test_case.assert(extension_write_called, __FUNCTION__, "reach the injected extension body writer");
    _test_case.assert(errorcode_t::internal_error == ret, __FUNCTION__, "propagate the injected extension serialization error unchanged");
    _test_case.assert(0 == send_count, __FUNCTION__, "do not invoke the transport callback for an incomplete ClientHello");
    _test_case.assert(sent.empty(), __FUNCTION__, "emit no partial ClientHello bytes to the transport callback");
}

// Scenario: generated ClientHello key-share private material is removed by the caller hook.
// Expected: fail serialization before transport emission; this is separate from extension-writer failure.
void test_tls_client_hello_keyshare_write_failure_stops_transport() {
    _test_case.begin("ClientHello key-share writer failure prevents transport emission");

    tls_session session;
    session.set_type(session_type_t::tls);

    tls_composer composer(&session);
    composer.set_minver(tls1_3);
    composer.set_maxver(tls1_3);

    bool configure_called = false;
    bool private_key_present = false;
    bool generated_key_material_consistent = false;
    size_t generated_group_count = 0;
    std::string generated_group_names;
    return_t ret = composer.set_client_hello_configure([&](tls_handshake* handshake, tls_direction_t dir) -> return_t {
        configure_called = true;
        if ((nullptr == handshake) || (from_client != dir)) {
            return errorcode_t::invalid_parameter;
        }
        auto& protection = handshake->get_session()->get_tls_protection();
        auto& key = protection.get_key();
        private_key_present = (nullptr != key.find(KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE));

        std::set<tls_group_t> generated_groups;
        protection.get_protection_context().for_each_keyshare_groups([&](tls_group_t group, bool*) { generated_groups.insert(group); });
        generated_group_count = generated_groups.size();
        generated_key_material_consistent = false == generated_groups.empty();
        auto tlsadvisor = tls_advisor::get_instance();
        for (const auto group : generated_groups) {
            if (false == generated_group_names.empty()) {
                generated_group_names += ", ";
            }
            generated_group_names += tlsadvisor->nameof_group(group);
            if (nullptr == key.find_group(KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE, group)) {
                generated_key_material_consistent = false;
                break;
            }
        }

        key.erase(KID_TLS_CLIENTHELLO_KEYSHARE_PRIVATE);
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "install a ClientHello key-share failure injector");

    uint32 send_count = 0;
    binary_t sent;
    if (errorcode_t::success == ret) {
        ret = composer.handshake(from_client, 100, [&](tls_session*, binary_t& wire) -> return_t {
            ++send_count;
            sent.insert(sent.end(), wire.begin(), wire.end());
            return errorcode_t::success;
        });
    }

    _test_case.assert(configure_called, __FUNCTION__, "run the caller hook after default key-share generation");
    _test_case.assert(private_key_present, __FUNCTION__, "generate the default ClientHello key-share before injection");
    _test_case.assert(generated_key_material_consistent, __FUNCTION__, "generated key-share groups [%s] each have matching private key material (%zi group(s))",
                      generated_group_names.c_str(), generated_group_count);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "fail ClientHello serialization when key-share private material is missing");
    _test_case.assert(0 == send_count, __FUNCTION__, "do not invoke the transport callback when key-share serialization fails");
    _test_case.assert(sent.empty(), __FUNCTION__, "emit no partial ClientHello bytes after key-share serialization failure");
}

// Scenario: ClientHello construction fails after a real loopback TCP connection is established.
// Expected: send no TLS bytes, close the client socket, and let the peer observe the disconnect.
void test_tls_client_hello_failure_closes_loopback_transport() {
    _test_case.begin("ClientHello key-share failure closes the connected TCP transport");

    test_network_server_loopback_state state;
    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    auto socket = new test_network_server_loopback_plain_socket(&state);
    return_t ret = server.open(&handle, AF_INET, 0, socket, nullptr, test_network_server_loopback_callback, &state);
    bool server_ready = (errorcode_t::success == ret) && (nullptr != handle) && (0 != state.port.load());
    _test_case.test(server_ready ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "start a loopback TCP listener");

    if (server_ready) {
        ret = server.consumer_loop_run(handle, 1);
        server_ready = (errorcode_t::success == ret);
        _test_case.test(ret, __FUNCTION__, "start the loopback consumer");
    }
    if (server_ready) {
        ret = server.event_loop_run(handle, 1);
        server_ready = (errorcode_t::success == ret);
        _test_case.test(ret, __FUNCTION__, "start the loopback event loop");
    }

    test_failing_client_hello_socket client;
    client.set_wto(1000);
    if (server_ready) {
        ret = client.connect("127.0.0.1", state.port.load(), 5);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "return the injected ClientHello key-share error from connect");
        _test_case.assert(0 == client.send_count(), __FUNCTION__, "do not send TLS bytes before ClientHello construction succeeds");
        _test_case.assert(INVALID_SOCKET == client.get_socket(), __FUNCTION__, "close the client TCP socket after handshake failure");

        const bool disconnected = state.wait_for([&]() { return state.disconnect_count.load() == 1; }, 3000);
        _test_case.assert(disconnected, __FUNCTION__, "peer observes TCP disconnect after ClientHello construction failure");
        _test_case.assert(0 == state.read_count.load(), __FUNCTION__, "peer receives no partial ClientHello bytes");
        bool peer_input_empty = false;
        {
            critical_section_guard guard(state.lock);
            peer_input_empty = state.received.empty();
        }
        _test_case.assert(peer_input_empty, __FUNCTION__, "peer input remains empty before disconnect");
    }
    if (handle) {
        return_t close_ret = server.close(handle);
        _test_case.test(close_ret, __FUNCTION__, "stop the loopback TCP listener");
    }
    socket->release();
}

void testcase_gpt_client_hello_failure() {
    test_tls_client_hello_extension_write_failure_stops_transport();
    test_tls_client_hello_keyshare_write_failure_stops_transport();
    test_tls_client_hello_failure_closes_loopback_transport();
}
