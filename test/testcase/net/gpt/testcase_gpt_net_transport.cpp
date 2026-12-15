/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_net_transport.cpp
 * @author GPT
 * @desc   Net adapter transport and session-send regressions.
 */

#include <atomic>
#include <hotplace/test/testcase/net/sample.hpp>

namespace {

struct gpt_net_transport_state_t {
    std::atomic<uint32> connected_count;
    gpt_net_transport_state_t() : connected_count(0) {}
};

class gpt_net_transport_partial_send_socket : public server_socket {
   public:
    return_t send(socket_context_t*, const char*, size_t size_data, size_t* cbsent) override {
        if (nullptr != cbsent) {
            *cbsent = (size_data > 0) ? (size_data - 1) : 0;
        }
        return errorcode_t::success;
    }

    return_t close(socket_context_t*) override { return errorcode_t::success; }
};

class gpt_net_transport_tls_server_socket : public trial_tls_server_socket {
   public:
    gpt_net_transport_tls_server_socket() : _port(0) {}

    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = trial_tls_server_socket::open(handle, family, port);
        if ((errorcode_t::success == ret) && (nullptr != handle) && (nullptr != *handle)) {
            sockaddr_in address = {};
            socklen_t address_size = sizeof(address);
            if (0 == ::getsockname((*handle)->fd, (sockaddr*)&address, &address_size)) {
                _port = ntohs(address.sin_port);
            }
        }
        return ret;
    }

    uint16 get_bound_port() const { return _port; }

   private:
    uint16 _port;
};

return_t gpt_net_transport_callback(uint32 type, uint32, void*[], CALLBACK_CONTROL*, void* user_context) {
    if (mux_connect == type) {
        gpt_net_transport_state_t* state = (gpt_net_transport_state_t*)user_context;
        if (nullptr != state) {
            state->connected_count.fetch_add(1);
        }
    }
    return errorcode_t::success;
}

void testcase_gpt_net_transport_partial_stream_send() {
    const char* name = "NET session reports a partial stream send instead of success";
    _test_case.begin(name);

    gpt_net_transport_partial_send_socket socket;
    socket_context_t socket_context = {};
    sockaddr_storage_t address = {};
    network_session session(&socket);
    return_t ret = session.connected(0, &address, &socket_context);
    _test_case.assert(errorcode_t::success == ret, name, "initialize the test session");
    const char payload[] = "partial stream payload";
    ret = session.send(payload, sizeof(payload) - 1);
    _test_case.assert(errorcode_t::send_failure == ret, name, "partial socket send is surfaced to the caller");
}

void testcase_gpt_net_transport_tls_idle_peer_shutdown() {
    const char* name = "NET TLS idle peer is closed during network_server shutdown";
    _test_case.begin(name);

    gpt_net_transport_state_t state;
    gpt_net_transport_tls_server_socket server_socket;
    network_server server;
    network_multiplexer_context_t* context = nullptr;
    naive_tcp_client_socket peer;
    peer.set_wto(5000);

    server_conf conf;
    conf.set(netserver_config_t::serverconf_concurrent_event, 16);
    conf.set(netserver_config_t::serverconf_concurrent_tls_accept, 1);
    conf.set(netserver_config_t::serverconf_concurrent_network, 1);
    conf.set(netserver_config_t::serverconf_concurrent_consume, 1);

    bool server_open = false;
    bool peer_connected = false;
    return_t ret = server.open(&context, AF_INET, 0, &server_socket, &conf, gpt_net_transport_callback, &state);
    _test_case.test(ret, name, "open a Trial TLS network_server on an ephemeral port");
    if (errorcode_t::success == ret) {
        server_open = true;
    }

    if (true == server_open) {
        ret = server.event_loop_run(context, 1);
        _test_case.test(ret, name, "start the TLS network event loop");
    }

    if ((true == server_open) && (errorcode_t::success == ret)) {
        ret = peer.connect("127.0.0.1", server_socket.get_bound_port(), 5000);
        _test_case.test(ret, name, "connect an idle TCP peer");
        peer_connected = (errorcode_t::success == ret);
    }

    bool session_accepted = false;
    for (uint32 i = 0; (true == peer_connected) && (i < 500); ++i) {
        if (0 != state.connected_count.load()) {
            session_accepted = true;
            break;
        }
        msleep(10);
    }
    _test_case.assert(true == session_accepted, name, "TLS adapter accepts and registers the idle peer");

    if (true == server_open) {
        return_t close_ret = server.close(context);
        _test_case.test(close_ret, name, "close the server and drain its accepted-session I/O");
        context = nullptr;
        server_open = false;
    }

    if (true == peer_connected) {
        char buffer[16] = {};
        size_t cbread = 0;
        return_t read_ret = peer.read(buffer, sizeof(buffer), &cbread);
        _test_case.assert(errorcode_t::closed == read_ret, name, "server shutdown closes the idle TLS transport");
        _test_case.assert(0 == cbread, name, "no application data is pending at shutdown");
        peer.close();
    }
}

void testcase_gpt_net_transport_dtls_listener_shutdown() {
    const char* name = "NET UDP/DTLS listener shutdown drains its pending receive";
    _test_case.begin(name);

    gpt_net_transport_state_t state;
    trial_dtls_server_socket server_socket;
    network_server server;
    network_multiplexer_context_t* context = nullptr;

    server_conf conf;
    conf.set(netserver_config_t::serverconf_concurrent_event, 16);
    conf.set(netserver_config_t::serverconf_concurrent_tls_accept, 1);
    conf.set(netserver_config_t::serverconf_concurrent_network, 1);
    conf.set(netserver_config_t::serverconf_concurrent_consume, 1);

    return_t ret = server.open(&context, AF_INET, 0, &server_socket, &conf, gpt_net_transport_callback, &state);
    _test_case.test(ret, name, "open a Trial DTLS UDP listener");
    if (errorcode_t::success == ret) {
        ret = server.event_loop_run(context, 1);
        _test_case.test(ret, name, "start the UDP/DTLS event loop and arm the listener receive");
        return_t close_ret = server.close(context);
        context = nullptr;
        _test_case.test(close_ret, name, "close the UDP/DTLS listener and drain its pending receive");
    }
}

}  // namespace

void testcase_gpt_net_transport() {
    testcase_gpt_net_transport_partial_stream_send();
    testcase_gpt_net_transport_tls_idle_peer_shutdown();
    testcase_gpt_net_transport_dtls_listener_shutdown();
}
