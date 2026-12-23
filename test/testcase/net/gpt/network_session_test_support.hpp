/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file network_session_test_support.hpp
 * @desc Shared test-only fixtures used by the Network Session testcase groups.
 *
 * Keep these helpers limited to ownership probes and adapters intentionally
 * shared by more than one testcase translation unit.
 */
#ifndef __HOTPLACE_TEST_TESTCASE_NET_GPT_NETWORKSESSIONTESTSUPPORT__
#define __HOTPLACE_TEST_TESTCASE_NET_GPT_NETWORKSESSIONTESTSUPPORT__

#include <atomic>
#include <chrono>
#include <string>

#include <hotplace/test/test.hpp>

namespace hotplace {
class thread_test_access {
   public:
    static void set_start_test_hook(return_t (*hook)(void*), void* parameter) { thread::set_start_test_hook(hook, parameter); }
};
}  // namespace hotplace

struct thread_start_test_state {
    uint32 calls;
    uint32 fail_on_call;
    thread_start_test_state(uint32 fail_on) : calls(0), fail_on_call(fail_on) {}
};

inline return_t thread_start_test_hook(void* parameter) {
    thread_start_test_state* state = static_cast<thread_start_test_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }
    ++state->calls;
    if (state->calls == state->fail_on_call) {
        return errorcode_t::failed;
    }
    return errorcode_t::success;
}

namespace hotplace {
namespace net {
class network_server_test_access {
   public:
    static return_t flush_session_wire(network_session* session, bool* drained) { return network_server::flush_session_wire(session, drained); }
    static return_t acquire_close_test_operation_lease(void* context, io::multiplexer_operation_lease* lease) {
        return network_server::acquire_close_test_operation_lease(context, lease);
    }
    static return_t set_close_retirement_test_hook(void* context, return_t (*hook)(void*), void* parameter) {
        return network_server::set_close_retirement_test_hook(context, hook, parameter);
    }
    static return_t set_producer_signal_test_hook(void* context, return_t (*hook)(void*), void* parameter) {
        return network_server::set_producer_signal_test_hook(context, hook, parameter);
    }
    static return_t set_consumer_signal_test_hook(void* context, return_t (*hook)(void*), void* parameter) {
        return network_server::set_consumer_signal_test_hook(context, hook, parameter);
    }
    static return_t set_tls_accept_signal_test_hook(void* context, return_t (*hook)(void*), void* parameter) {
        return network_server::set_tls_accept_signal_test_hook(context, hook, parameter);
    }
    static return_t set_udp_session_acquire_test_hook(void* context, return_t (*hook)(void*), void* parameter) {
        return network_server::set_udp_session_acquire_test_hook(context, hook, parameter);
    }
    static return_t set_udp_listener_bind_test_hook(void* context, return_t (*hook)(void*), void* parameter) {
        return network_server::set_udp_listener_bind_test_hook(context, hook, parameter);
    }
#if defined _WIN32 || defined _WIN64
    static return_t set_iocp_udp_receive_submit_test_hook(void* context, return_t (*hook)(void*), void* parameter) {
        return network_server::set_iocp_udp_receive_submit_test_hook(context, hook, parameter);
    }
#endif
#if defined __linux__
    static void pin_session_operation_context(network_multiplexer_context_t* context) {
        network_server::pin_session_operation_context(context);
    }
    static void release_session_operation_context(network_multiplexer_context_t* context) {
        network_server::release_session_operation_context(context);
    }
#endif
};
class network_session_lifecycle_test_access {
   public:
    static bool operation_admission_closed(network_session* session) {
        if (nullptr == session) {
            return false;
        }
        critical_section_guard guard(session->_lock);
        return session->_operation_admission_closed;
    }
    static bool retiring(network_session* session) {
        if (nullptr == session) {
            return false;
        }
        critical_section_guard guard(session->_lock);
        return session->_retiring;
    }
#if defined __linux__
    static void* server_context(network_session* session) {
        if (nullptr == session) {
            return nullptr;
        }
        critical_section_guard guard(session->_lock);
        return session->_server_context;
    }
#endif
    class callback_dispatch_guard {
       public:
        explicit callback_dispatch_guard(critical_section& lock) : _lock(&lock) { _lock->enter(); }
        callback_dispatch_guard(const callback_dispatch_guard&) = delete;
        callback_dispatch_guard& operator=(const callback_dispatch_guard&) = delete;
        callback_dispatch_guard(callback_dispatch_guard&& other) noexcept : _lock(other._lock) { other._lock = nullptr; }
        callback_dispatch_guard& operator=(callback_dispatch_guard&&) = delete;
        ~callback_dispatch_guard() { unlock(); }

        void unlock() {
            if (_lock) {
                _lock->leave();
                _lock = nullptr;
            }
        }

       private:
        critical_section* _lock;
    };

    static void pin_io_operation(network_session* session) {
        critical_section_guard guard(session->_lock);
        session->addref();
        ++session->_io_pending_count;
    }
    static void complete_io_operation(network_session* session) { session->complete_io_operation(); }
    static bool begin_retirement(network_session* session) { return session->begin_retirement(); }
    static void retire_socket_context(network_session* session) { session->retire_socket_context(); }
    /* Advance peer idle timestamps without sleeping in lifecycle tests. Call only when no producer updates last_activity; an in-flight parser may remain pinned while the map lock protects peer lookup. */
    static void age_datagram_peers(network_session* session) {
        if (nullptr == session) {
            return;
        }
        critical_section_guard guard(session->_dgram_peer_lock);
        const auto now = std::chrono::steady_clock::now();
        const auto idle_age = std::chrono::seconds(session->_datagram_peer_options.peer_idle_timeout_seconds) + std::chrono::milliseconds(1);
        for (auto& item : session->_dgram_peer_states) {
            item.second->last_activity = now - idle_age;
        }
    }
    static callback_dispatch_guard lock_callback_dispatch(network_session* session) {
        return callback_dispatch_guard(session->_callback_dispatch_lock);
    }
};
#if defined _WIN32 || defined _WIN64
class network_session_iocp_test_access {
   public:
    static return_t prepare(network_session* session, const char** data, size_t* size, bool* close_session) {
        if (nullptr == session) {
            return errorcode_t::invalid_parameter;
        }
        socket_context_t* socket_handle = nullptr;
        {
            critical_section_guard guard(session->_lock);
            socket_handle = session->_session.netsock.event_handle;
        }
        return session->begin_async_send(socket_handle, data, size, close_session);
    }
};
#endif

}  // namespace net
}  // namespace hotplace

class network_session_lifetime_test_socket : public server_socket {
   public:
    network_session_lifetime_test_socket(bool& closed, bool& destroyed, int socket_type = SOCK_STREAM, uint32* close_count = nullptr)
        : _closed(closed), _destroyed(destroyed), _socket_type(socket_type), _close_count(close_count) {}

    ~network_session_lifetime_test_socket() override { _destroyed = true; }

    return_t close(socket_context_t* handle) override {
        _closed = true;
        if (_close_count) {
            ++(*_close_count);
        }
        if (handle) {
            delete handle;
        }
        return errorcode_t::success;
    }

    int socket_type() const override { return _socket_type; }

   private:
    bool& _closed;
    bool& _destroyed;
    int _socket_type;
    uint32* _close_count;
};


class network_server_shutdown_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    explicit network_server_shutdown_protocol(std::atomic<uint32>* destroyed) : _destroyed(destroyed) {}

    ~network_server_shutdown_protocol() override {
        if (_destroyed) {
            _destroyed->fetch_add(1);
        }
    }

    return_t is_kind_of(void* stream, size_t stream_size) const override { return (stream && stream_size) ? errorcode_t::success : errorcode_t::more_data; }

    return_t read_stream(basic_stream* stream, size_t* request_size, protocol_state_t* state, int* priority) override {
        (void)stream;
        if (nullptr == request_size || nullptr == state) {
            return errorcode_t::invalid_parameter;
        }
        *request_size = 1;
        *state = protocol_state_t::complete;
        if (priority) {
            *priority = 0;
        }
        return errorcode_t::success;
    }

    const char* protocol_id() const override { return "shutdown-probe"; }

   private:
    std::atomic<uint32>* _destroyed;
};

#endif
