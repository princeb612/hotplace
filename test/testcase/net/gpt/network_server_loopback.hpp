/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file network_server_loopback.hpp
 * @desc TLS-neutral Network Server loopback harness shared by Network and TLS
 *       testcase groups. The helper provides loopback listener setup and
 *       callback observations; TLS identity and handshake fixtures remain
 *       owned by the TLS testcase group.
 */
#ifndef __HOTPLACE_TEST_TESTCASE_NET_GPT_NETWORKSERVERLOOPBACK__
#define __HOTPLACE_TEST_TESTCASE_NET_GPT_NETWORKSERVERLOOPBACK__

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <hotplace/test/test.hpp>
#include <mutex>
#include <string>

#if defined _WIN32 || defined _WIN64
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace hotplace {
namespace net {

/* TLS-neutral loopback client helpers shared by Network and TLS test groups. */
static inline socket_t network_server_shutdown_connect(uint16 port) {
    socket_t client = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (INVALID_SOCKET == client) {
        return INVALID_SOCKET;
    }

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);

    if (0 != ::connect(client, (sockaddr*)&address, sizeof(address))) {
#if defined _WIN32 || defined _WIN64
        closesocket(client);
#else
        ::close(client);
#endif
        return INVALID_SOCKET;
    }
    return client;
}

static inline void network_server_shutdown_close_client(socket_t client) {
    if (INVALID_SOCKET != client) {
#if defined _WIN32 || defined _WIN64
        closesocket(client);
#else
        ::close(client);
#endif
    }
}

/*
 * Plain Network Server path exercised by this Network testcase:
 *
 *   client
 *     -> socket / network_server Receive
 *     -> network_wire_stream Read Queue
 *     -> Plain Adapter
 *     -> network_stream Read Queue
 *     -> network_protocol_dispatcher
 *     -> protocol_stream Read Queue
 *     -> mux_read callback / network_session::send
 *     -> protocol_stream Send Queue
 *     -> network_stream Send Queue
 *     -> Adapter preparation
 *     -> network_wire_stream Send Queue
 *     -> network_server native Send
 *     -> client
 *
 * The Plain raw case also covers the no-Protocol callback path.
 */
struct test_network_server_loopback_state {
    critical_section lock;
    std::condition_variable_any changed;
    std::atomic<uint16> port;
    std::atomic<uint32> connect_count;
    std::atomic<uint32> read_count;
    std::atomic<uint32> disconnect_count;
    std::atomic<int32_t> send_result;
    std::atomic<uint32> send_failure_count;
    std::string received;

    test_network_server_loopback_state()
        : port(0), connect_count(0), read_count(0), disconnect_count(0), send_result((int32_t)errorcode_t::unexpected), send_failure_count(0) {}

    template <typename Predicate>
    bool wait_for(Predicate predicate, uint32 timeout_ms = 5000) {
        critical_section_guard critical_guard(lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        return changed.wait_for(guard, std::chrono::milliseconds(timeout_ms), predicate);
    }
};

static return_t test_network_server_loopback_capture_port(socket_context_t** handle, test_network_server_loopback_state* state) {
    if ((nullptr == handle) || (nullptr == *handle) || (nullptr == state)) {
        return errorcode_t::invalid_parameter;
    }
    sockaddr_in address = {};
#if defined _WIN32 || defined _WIN64
    int address_length = sizeof(address);
#else
    socklen_t address_length = sizeof(address);
#endif
    if (0 != getsockname((*handle)->fd, (sockaddr*)&address, &address_length)) {
        return get_lasterror(-1);
    }
    state->port.store(ntohs(address.sin_port));
    return errorcode_t::success;
}

class test_network_server_loopback_plain_socket : public naive_tcp_server_socket {
   public:
    explicit test_network_server_loopback_plain_socket(test_network_server_loopback_state* state) : _state(state) {}
    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if (errorcode_t::success == ret) {
            ret = test_network_server_loopback_capture_port(handle, _state);
        }
        return ret;
    }

   private:
    test_network_server_loopback_state* _state;
};

class test_network_server_loopback_protocol : public network_protocol {
   public:
    return_t is_kind_of(void* stream, size_t stream_size) const override { return (stream && stream_size) ? errorcode_t::success : errorcode_t::more_data; }
    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr) override {
        if ((nullptr == stream) || (nullptr == consumed_size) || (nullptr == state)) {
            return errorcode_t::invalid_parameter;
        }
        size_t available = stream->size();
        if (0 == available) {
            *consumed_size = 0;
            *state = protocol_state_t::data;
            return errorcode_t::more_data;
        }
        *consumed_size = available;
        *state = protocol_state_t::complete;
        if (priority) {
            *priority = 0;
        }
        return errorcode_t::success;
    }
    const char* protocol_id() const override { return "network-server-loopback-echo"; }
};

static return_t test_network_server_loopback_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)callback_control;
    test_network_server_loopback_state* state = reinterpret_cast<test_network_server_loopback_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    if (multiplexer_event_type_t::mux_connect == type) {
        state->connect_count.fetch_add(1);
        state->changed.notify_all();
        return errorcode_t::success;
    }
    if (multiplexer_event_type_t::mux_disconnect == type) {
        state->disconnect_count.fetch_add(1);
        state->changed.notify_all();
        return errorcode_t::success;
    }
    if (multiplexer_event_type_t::mux_read == type) {
        if ((nullptr == data_array) || (data_count < 4) || (nullptr == data_array[1]) || (nullptr == data_array[3])) {
            return errorcode_t::invalid_parameter;
        }
        const char* data = reinterpret_cast<const char*>(data_array[1]);
        size_t size = reinterpret_cast<size_t>(data_array[2]);
        network_session* session = reinterpret_cast<network_session*>(data_array[3]);
        if (0 == size) {
            return errorcode_t::success;
        }
        {
            critical_section_guard guard(state->lock);
            state->received.append(data, size);
            state->read_count.fetch_add(1);
        }
        return_t ret = session->send(data, size);
        state->send_result.store((int32_t)ret);
        if (errorcode_t::success != ret) {
            state->send_failure_count.fetch_add(1);
        }
        state->changed.notify_all();
        return ret;
    }
    return errorcode_t::success;
}

static inline return_t test_network_server_loopback_select_port(uint16* port) {
    if (nullptr == port) {
        return errorcode_t::invalid_parameter;
    }
    *port = 0;

    socket_t reservation = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (INVALID_SOCKET == reservation) {
        return get_lasterror(-1);
    }

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    return_t ret = errorcode_t::success;
    if (0 != ::bind(reservation, (sockaddr*)&address, sizeof(address))) {
        ret = get_lasterror(-1);
    } else {
        sockaddr_in bound_address = {};
#if defined _WIN32 || defined _WIN64
        int address_length = sizeof(bound_address);
#else
        socklen_t address_length = sizeof(bound_address);
#endif
        if (0 != getsockname(reservation, (sockaddr*)&bound_address, &address_length)) {
            ret = get_lasterror(-1);
        } else {
            *port = ntohs(bound_address.sin_port);
            if (0 == *port) {
                ret = errorcode_t::invalid_parameter;
            }
        }
    }

#if defined _WIN32 || defined _WIN64
    closesocket(reservation);
#else
    ::close(reservation);
#endif
    return ret;
}

template <typename Client>
static bool test_network_server_loopback_read_exact(Client& client, const std::string& expected) {
    std::string actual;
    char buffer[256] = {};
    return_t ret = errorcode_t::success;
    bool continue_buffered = false;
    bool valid = true;
    for (uint32 i = 0; (i < 16) && (actual.size() < expected.size()); ++i) {
        size_t received = 0;
        if (continue_buffered) {
            ret = client.more(buffer, sizeof(buffer), &received);
        } else {
            ret = client.read(buffer, sizeof(buffer), &received);
        }
        if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
            valid = false;
            break;
        }
        if (0 == received) {
            valid = false;
            break;
        }
        actual.append(buffer, received);
        continue_buffered = (errorcode_t::more_data == ret);
    }
    return valid && (actual == expected);
}

template <typename Client>
static bool test_network_server_loopback_run_case(const char* name, server_socket* socket, Client& client, bool register_protocol,
                                                  test_network_server_loopback_state* state, uint16 listen_port = 0) {
    _test_case.begin(name);
    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    network_protocol* protocol = nullptr;
    bool valid = (nullptr != socket) && (nullptr != state);
    bool client_connected = false;
    return_t ret = errorcode_t::invalid_parameter;
    if (valid) {
        if (listen_port) {
            state->port.store(listen_port);
        }
        ret = server.open(&handle, AF_INET, listen_port, socket, nullptr, test_network_server_loopback_callback, state);
    }
    valid = valid && (errorcode_t::success == ret) && (nullptr != handle) && (0 != state->port.load());
    _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback open / assigned port");

    if (valid && register_protocol) {
        protocol = new test_network_server_loopback_protocol();
        ret = server.add_protocol(handle, protocol);
        valid = (errorcode_t::success == ret);
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback Protocol registration");
    }
    if (valid) {
        ret = server.consumer_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback Consumer start");
    }
    if (valid) {
        ret = server.event_loop_run(handle, 1);
        valid = (errorcode_t::success == ret);
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback event loop start");
    }
    if (valid) {
        client.set_wto(5000);
        ret = client.connect("127.0.0.1", state->port.load(), 5);
        valid = (errorcode_t::success == ret);
        client_connected = valid;
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback client connect");
    }
    if (valid) {
        valid = state->wait_for([&]() { return state->connect_count.load() >= 1; });
        valid = valid && (1 == state->connect_count.load());
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback connect callback / exact count");
    }

    const std::string payload("network-server-loopback-echo");
    if (valid) {
        size_t sent_total = 0;
        while (sent_total < payload.size()) {
            size_t sent = 0;
            ret = client.send(payload.data() + sent_total, payload.size() - sent_total, &sent);
            if ((errorcode_t::success != ret) || (0 == sent)) {
                valid = false;
                break;
            }
            sent_total += sent;
        }
        valid = valid && (sent_total == payload.size());
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback client Send");
    }
    if (valid) {
        valid = state->wait_for([&]() { return state->received.size() >= payload.size(); });
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback Protocol/callback received all input");
    }
    if (valid) {
        critical_section_guard guard(state->lock);
        valid = (state->received == payload);
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback received Protocol bytes");
    }
    if (valid) {
        valid = test_network_server_loopback_read_exact(client, payload);
        _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback exact echo response");
    }
    if (valid) {
        bool send_succeeded = ((int32_t)errorcode_t::success == state->send_result.load()) && (0 == state->send_failure_count.load());
        valid = valid && send_succeeded;
        _test_case.test((send_succeeded) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_session::send accepted the callback response");
    }

    /* This testcase verifies server-side disconnect delivery, not the reciprocal TLS close_notify exchange. Keep the client's graceful-shutdown wait bounded; the default
     * 5-second wait is otherwise paid on every Trial TLS loopback run. */
    client.set_wto(100);
    client.close();
    if (handle) {
        bool disconnected = true;
        if (client_connected) {
            disconnected = state->wait_for([&]() { return state->disconnect_count.load() >= 1; });
        }
        valid = valid && disconnected && (1 == state->connect_count.load()) && (1 == state->disconnect_count.load());
        _test_case.test(
            (disconnected && (1 == state->connect_count.load()) && (1 == state->disconnect_count.load())) ? errorcode_t::success : errorcode_t::invalid_parameter,
            __FUNCTION__, "network_server loopback disconnect callback / exact lifecycle counts");
        return_t close_ret = server.close(handle);
        valid = valid && (errorcode_t::success == close_ret);
        _test_case.test((errorcode_t::success == close_ret) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback shutdown");
    }
    if (protocol) {
        protocol->release();
    }
    _test_case.test((valid) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "network_server loopback backend result");
    return valid;
}

static inline void testcase_network_server_loopback_plain() {
    _test_case.begin("network_server Plain TCP loopback backends");

    {
        test_network_server_loopback_state state;
        test_network_server_loopback_plain_socket* socket = new test_network_server_loopback_plain_socket(&state);
        naive_tcp_client_socket client;
        test_network_server_loopback_run_case("network_server Plain TCP raw loopback echo", socket, client, false, &state);
        socket->release();
    }
    {
        test_network_server_loopback_state state;
        test_network_server_loopback_plain_socket* socket = new test_network_server_loopback_plain_socket(&state);
        naive_tcp_client_socket client;
        test_network_server_loopback_run_case("network_server Plain TCP Protocol loopback echo", socket, client, true, &state);
        socket->release();
    }
}

}  // namespace net
}  // namespace hotplace

#endif
