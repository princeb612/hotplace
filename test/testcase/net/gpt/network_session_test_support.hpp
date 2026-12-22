/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file network_session_test_support.hpp
 * @desc Shared test-only fixtures used by the Network Session testcase groups.
 *
 * Keep these helpers limited to ownership probes and adapters intentionally
 * shared by more than one testcase translation unit.
 */
#ifndef __HOTPLACE_TEST_NETWORK_SESSION_TEST_SUPPORT__
#define __HOTPLACE_TEST_NETWORK_SESSION_TEST_SUPPORT__

#include <atomic>
#include <hotplace/test/testcase/net/sample.hpp>
#include <string>

namespace hotplace {
namespace net {
class network_server_test_access {
   public:
    static return_t flush_session_wire(network_session* session, bool* drained) { return network_server::flush_session_wire(session, drained); }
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

class network_session_tls_output_test_socket : public server_socket {
   public:
    network_session_tls_output_test_socket(bool& closed, bool& destroyed)
        : _closed(closed), _destroyed(destroyed), _flush_count(0), _session(nullptr), _session_lock_reentry_completed(false) {}

    void set_session(network_session* session) { _session = session; }
    bool session_lock_reentry_completed() const { return _session_lock_reentry_completed; }

    ~network_session_tls_output_test_socket() override { _destroyed = true; }

    return_t close(socket_context_t* handle) override {
        _closed = true;
        if (handle) {
            delete handle;
        }
        return errorcode_t::success;
    }

    return_t send(socket_context_t* handle, const char* data, size_t size, size_t* sent) override {
        if ((nullptr == handle) || (nullptr == data) || (nullptr == sent)) {
            return errorcode_t::invalid_parameter;
        }
        _plaintext.append(data, size);
        *sent = size;
        return errorcode_t::success;
    }

    return_t prepare_send(socket_context_t* handle, const char* data, size_t size, size_t* prepared) override {
        if ((nullptr == handle) || (nullptr == data) || (nullptr == prepared)) {
            return errorcode_t::invalid_parameter;
        }
        _plaintext.append(data, size);
        /*
         * get_http2_session() takes the Session lock. This callback must be able
         * to complete while outbound Adapter preparation is in progress.
         */
        if (_session) {
            (void)_session->get_http2_session();
            _session_lock_reentry_completed = true;
        }
        *prepared = size;
        return errorcode_t::success;
    }

    return_t flush_send(socket_context_t* handle, bool* drained) override {
        if ((nullptr == handle) || (nullptr == drained)) {
            return errorcode_t::invalid_parameter;
        }
        ++_flush_count;
        *drained = (2 <= _flush_count);
        return errorcode_t::success;
    }

    bool support_tls() const override { return true; }
    int socket_type() const override { return SOCK_STREAM; }
    const std::string& plaintext() const { return _plaintext; }
    int flush_count() const { return _flush_count; }

   private:
    bool& _closed;
    bool& _destroyed;
    std::string _plaintext;
    int _flush_count;
    network_session* _session;
    bool _session_lock_reentry_completed;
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
