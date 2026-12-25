/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_common.hpp
 * @author GPT
 * @desc   Shared fixtures for TLS loopback TCP integration tests.
 */

#ifndef __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTLOOPBACKTCPCOMMON__
#define __HOTPLACE_TEST_TESTCASE_TLS_TESTCASEGPTLOOPBACKTCPCOMMON__

#include <atomic>

#include "testcase_gpt_common.hpp"

struct test_network_server_retirement_state {
    semaphore connected;
    semaphore disconnected;
    semaphore accepted_context_closed;
    semaphore tls_read_completed;
    std::atomic<uint32> tls_read_result;
    std::atomic<socket_context_t*> transport;
    std::atomic<tls_session*> session;
    std::atomic<network_session*> network;
    std::atomic<socket_t> accepted_fd;
    std::atomic<uint16> listen_port;
    std::atomic<uint32> disconnect_count;
    std::atomic<uint32> accepted_context_close_count;

    test_network_server_retirement_state()
        : tls_read_result(static_cast<uint32>(errorcode_t::unexpected)),
          transport(nullptr),
          session(nullptr),
          network(nullptr),
          accepted_fd(INVALID_SOCKET),
          listen_port(0),
          disconnect_count(0),
          accepted_context_close_count(0) {}
};

class test_network_server_socket : public trial_tls_server_socket {
   public:
    explicit test_network_server_socket(test_network_server_retirement_state* state) : _state(state) {}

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
        const bool accepted_context = (nullptr != handle) && (nullptr != _state) && (handle == _state->transport.load(std::memory_order_acquire));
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
    test_network_server_retirement_state* _state;
};

[[maybe_unused]] static return_t test_network_server_retirement_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control,
                                                                         void* user_context) {
    auto state = static_cast<test_network_server_retirement_state*>(user_context);
    if ((nullptr == state) || (nullptr == data_array) || (0 == data_count)) {
        return errorcode_t::invalid_parameter;
    }

    if (multiplexer_event_type_t::mux_connect == type) {
        auto socket_info = static_cast<netsocket_t*>(data_array[0]);
        if ((nullptr != socket_info) && (nullptr != socket_info->event_handle) && (nullptr != socket_info->event_handle->handle.session)) {
            auto session = socket_info->event_handle->handle.session;
            auto network = socket_info->event_handle->owner_session.load(std::memory_order_acquire);
            // The network_server retains the Network Session while the
            // event loop is active; the test uses this observation pointer
            // only before server.close() retires that Session.
            session->addref();
            state->accepted_fd.store(socket_info->event_handle->fd, std::memory_order_release);
            state->transport.store(socket_info->event_handle, std::memory_order_release);
            state->session.store(session, std::memory_order_release);
            state->network.store(network, std::memory_order_release);
            state->connected.signal();
        }
    } else if (multiplexer_event_type_t::mux_disconnect == type) {
        state->disconnect_count.fetch_add(1, std::memory_order_acq_rel);
        state->disconnected.signal();
    }

    return errorcode_t::success;
}

#endif
