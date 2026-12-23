/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file network_server_lifecycle_test_support.hpp
 * @desc Shared Network Server lifecycle fixtures used by focused testcase groups.
 *
 * Include the appropriate Network or TLS testcase umbrella before this header.
 */
#ifndef __HOTPLACE_TEST_TESTCASE_NET_GPT_NETWORKSERVERLIFECYCLETESTSUPPORT__
#define __HOTPLACE_TEST_TESTCASE_NET_GPT_NETWORKSERVERLIFECYCLETESTSUPPORT__

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include <hotplace/test/testcase/net/sample.hpp>

struct network_server_shutdown_test_state {
    critical_section lock;
    std::condition_variable_any changed;
    bool accept_control_entered;
    bool release_accept_control;
    bool listener_closed;
    bool block_listener_close;
    bool listener_close_entered;
    bool release_listener_close;
    bool block_accepted_context_close;
    bool accepted_context_close_entered;
    bool release_accepted_context_close;
    bool block_read_callback;
    bool capture_read_session;
    bool read_callback_entered;
    bool release_read_callback;
    bool block_connect_callback;
    bool connect_callback_entered;
    bool release_connect_callback;
    socket_t connect_event_socket;
    network_session* read_session;
    network_session* second_read_session;
    std::atomic<socket_t> listener_fd;
    std::atomic<uint16> port;
    std::atomic<uint32> listener_close_count;
    std::atomic<bool> listener_close_entered_atomic;
    std::atomic<bool> fail_listener_close_once;
    std::atomic<uint32> accepted_context_close_count;
    std::atomic<uint32> server_socket_destroy_count;
    std::atomic<uint32> accept_control_call_count;
    std::atomic<uint32> replacement_accept_control_count;
    std::atomic<uint32> connect_callback_count;
    std::atomic<uint32> disconnect_callback_count;
    std::atomic<uint32> read_callback_count;
    std::atomic<uint32> adapter_read_count;
    std::atomic<uint32> protocol_destroy_count;
    std::vector<void*> connected_session_keys;
    std::vector<void*> disconnected_session_keys;

    network_server_shutdown_test_state()
        : accept_control_entered(false),
          release_accept_control(false),
          listener_closed(false),
          block_listener_close(false),
          listener_close_entered(false),
          release_listener_close(false),
          block_accepted_context_close(false),
          accepted_context_close_entered(false),
          release_accepted_context_close(false),
          block_read_callback(false),
          capture_read_session(false),
          read_callback_entered(false),
          release_read_callback(false),
          block_connect_callback(false),
          connect_callback_entered(false),
          release_connect_callback(false),
          connect_event_socket(INVALID_SOCKET),
          read_session(nullptr),
          second_read_session(nullptr),
          listener_fd(INVALID_SOCKET),
          port(0),
          listener_close_count(0),
          listener_close_entered_atomic(false),
          fail_listener_close_once(false),
          accepted_context_close_count(0),
          server_socket_destroy_count(0),
          accept_control_call_count(0),
          replacement_accept_control_count(0),
          connect_callback_count(0),
          disconnect_callback_count(0),
          read_callback_count(0),
          adapter_read_count(0),
          protocol_destroy_count(0) {}
};

class network_server_shutdown_test_socket : public naive_tcp_server_socket {
   public:
    explicit network_server_shutdown_test_socket(network_server_shutdown_test_state* state) : _state(state) {}

    ~network_server_shutdown_test_socket() override {
        if (_state) {
            _state->server_socket_destroy_count.fetch_add(1);
        }
    }

    return_t open(socket_context_t** handle, unsigned int family, uint16 port) override {
        return_t ret = naive_tcp_server_socket::open(handle, family, port);
        if (errorcode_t::success == ret && handle && *handle) {
            sockaddr_in address = {};
#if defined _WIN32 || defined _WIN64
            int address_length = sizeof(address);
#else
            socklen_t address_length = sizeof(address);
#endif
            if (0 == getsockname((*handle)->fd, (sockaddr*)&address, &address_length)) {
                _state->listener_fd.store((*handle)->fd);
                _state->port.store(ntohs(address.sin_port));
            } else {
                ret = get_lasterror(-1);
            }
        }
        return ret;
    }

    return_t read(socket_context_t* handle, int mode, char* data, size_t size, size_t* received) override {
        (void)handle;
        (void)mode;
        (void)data;
        (void)size;
        (void)received;
        if (_state) {
            _state->adapter_read_count.fetch_add(1);
        }
        return errorcode_t::unexpected;
    }

    return_t close(socket_context_t* handle) override {
        if (handle && _state) {
            if (handle->fd == _state->listener_fd.load()) {
                _state->listener_close_entered_atomic.store(true);
                _state->listener_close_count.fetch_add(1);
                critical_section_guard critical_guard_0(_state->lock, false);
                std::unique_lock<critical_section_guard> guard(critical_guard_0);
                _state->listener_closed = true;
                _state->listener_close_entered = true;
                _state->changed.notify_all();
                if (_state->block_listener_close) {
                    _state->changed.wait(guard, [&]() { return _state->release_listener_close; });
                }
                if (_state->fail_listener_close_once.exchange(false)) {
                    return errorcode_t::unexpected;
                }
            } else {
                _state->accepted_context_close_count.fetch_add(1);
                critical_section_guard critical_guard_1(_state->lock, false);
                std::unique_lock<critical_section_guard> guard(critical_guard_1);
                if (_state->block_accepted_context_close && false == _state->accepted_context_close_entered) {
                    _state->accepted_context_close_entered = true;
                    _state->changed.notify_all();
                    _state->changed.wait(guard, [&]() { return _state->release_accepted_context_close; });
                }
            }
        }
        return server_socket::close(handle);
    }

    void detach_state() { _state = nullptr; }

   private:
    network_server_shutdown_test_state* _state;
};

static return_t network_server_shutdown_accept_control(socket_t client_socket, sockaddr_storage_t* client_addr, CALLBACK_CONTROL* control, void* parameter) {
    (void)client_socket;
    (void)client_addr;
    network_server_shutdown_test_state* state = static_cast<network_server_shutdown_test_state*>(parameter);
    if ((nullptr == state) || (nullptr == control)) {
        return errorcode_t::invalid_parameter;
    }

    state->accept_control_call_count.fetch_add(1);
    critical_section_guard critical_guard_2(state->lock, false);
    std::unique_lock<critical_section_guard> guard(critical_guard_2);
    state->accept_control_entered = true;
    *control = CONTINUE_CONTROL;
    state->changed.notify_all();
    state->changed.wait(guard, [&]() { return state->release_accept_control; });
    return errorcode_t::success;
}

static return_t network_server_shutdown_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)data_count;
    (void)callback_control;
    network_server_shutdown_test_state* state = static_cast<network_server_shutdown_test_state*>(parameter);
    if (nullptr != state) {
        if (multiplexer_event_type_t::mux_connect == type) {
            netsocket_t* socket_info = data_array ? static_cast<netsocket_t*>(data_array[0]) : nullptr;
            {
                critical_section_guard guard(state->lock);
                state->connect_event_socket = socket_info ? socket_info->get_event_socket() : INVALID_SOCKET;
                state->connect_callback_count.fetch_add(1);
            }
            state->changed.notify_all();
            if (state->block_connect_callback) {
                critical_section_guard critical_guard_3(state->lock, false);
                std::unique_lock<critical_section_guard> guard(critical_guard_3);
                state->connect_callback_entered = true;
                state->changed.notify_all();
                state->changed.wait(guard, [&]() { return state->release_connect_callback; });
            }
        } else if (multiplexer_event_type_t::mux_disconnect == type) {
            {
                critical_section_guard guard(state->lock);
                state->disconnect_callback_count.fetch_add(1);
            }
            state->changed.notify_all();
        } else if (multiplexer_event_type_t::mux_read == type) {
            uint32 callback_index = state->read_callback_count.fetch_add(1);
            network_session* session = (data_array ? static_cast<network_session*>(data_array[3]) : nullptr);
            if ((state->capture_read_session || state->block_read_callback) && (0 == callback_index)) {
                if (session) {
                    session->addref();
                }

                critical_section_guard critical_guard_4(state->lock, false);
                std::unique_lock<critical_section_guard> guard(critical_guard_4);
                state->read_session = session;
                state->read_callback_entered = true;
                state->changed.notify_all();
                if (state->block_read_callback) {
                    state->changed.wait(guard, [&]() { return state->release_read_callback; });
                }
            } else if (1 == callback_index) {
                critical_section_guard guard(state->lock);
                state->second_read_session = session;
                state->changed.notify_all();
            }
        }
    }
    return errorcode_t::success;
}

static return_t network_server_replacement_accept_control(socket_t client_socket, sockaddr_storage_t* client_addr, CALLBACK_CONTROL* control, void* parameter) {
    (void)client_socket;
    (void)client_addr;
    network_server_shutdown_test_state* state = static_cast<network_server_shutdown_test_state*>(parameter);
    if ((nullptr == state) || (nullptr == control)) {
        return errorcode_t::invalid_parameter;
    }

    {
        critical_section_guard guard(state->lock);
        state->replacement_accept_control_count.fetch_add(1);
    }
    state->changed.notify_all();
    *control = CONTINUE_CONTROL;
    return errorcode_t::success;
}

static return_t network_server_concurrent_connection_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)data_count;
    (void)callback_control;
    network_server_shutdown_test_state* state = static_cast<network_server_shutdown_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }

    if ((multiplexer_event_type_t::mux_connect == type) || (multiplexer_event_type_t::mux_disconnect == type)) {
        void* session_key = data_array ? data_array[0] : nullptr;
        critical_section_guard guard(state->lock);
        if (multiplexer_event_type_t::mux_connect == type) {
            state->connected_session_keys.push_back(session_key);
            state->connect_callback_count.fetch_add(1);
        } else {
            state->disconnected_session_keys.push_back(session_key);
            state->disconnect_callback_count.fetch_add(1);
        }
        state->changed.notify_all();
    }
    return errorcode_t::success;
}

class network_server_shutdown_test_server : public network_server {
   public:
    return_t retire_session(network_multiplexer_context_t* handle, handle_t client_socket) {
        return session_closed(handle, client_socket);
    }
};

#endif
