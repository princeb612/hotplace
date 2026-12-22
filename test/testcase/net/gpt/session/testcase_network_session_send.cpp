/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_network_session_send.cpp
 * @desc Network Stream and Session Send FIFO, partial progress, and adapter preparation.
 *
 * These scenarios use fresh local fixtures unless a multi-step sequence is
 * itself the behavior under test. No test relies on a preceding testcase.
 */
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <hotplace/test/testcase/net/sample.hpp>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined __linux__
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#elif defined _WIN32 || defined _WIN64
#include <ws2tcpip.h>
#endif

#include "../network_session_test_support.hpp"

class network_session_partial_write_test_socket : public server_socket {
   public:
    network_session_partial_write_test_socket(bool& closed, bool& destroyed) : _closed(closed), _destroyed(destroyed), _send_index(0), _result_index(0) {}

    ~network_session_partial_write_test_socket() override { _destroyed = true; }

    return_t close(socket_context_t* handle) override {
        _closed = true;
        if (handle) {
            delete handle;
        }
        return errorcode_t::success;
    }

    return_t send(socket_context_t* handle, const char* data, size_t size, size_t* sent) override {
        if (nullptr == handle || nullptr == data || nullptr == sent) {
            return errorcode_t::invalid_parameter;
        }

        _attempts.emplace_back(data, size);
        if (_result_index < _send_results.size()) {
            return_t result = _send_results[_result_index++];
            if (errorcode_t::success != result) {
                *sent = 0;
                return result;
            }
        }
        size_t limit = size;
        if (_send_index < _send_limits.size()) {
            limit = _send_limits[_send_index++];
        }
        size_t transferred = (limit < size) ? limit : size;
        _wire.append(data, transferred);
        *sent = transferred;
        return errorcode_t::success;
    }

    return_t flush_send(socket_context_t* handle, bool* drained) override {
        if ((nullptr == handle) || (nullptr == drained)) {
            return errorcode_t::invalid_parameter;
        }
        if (nullptr == handle->wire_stream) {
            *drained = true;
            return errorcode_t::success;
        }
        return handle->wire_stream->flush_send([this, handle](const char* data, size_t size, size_t* sent) -> return_t { return send(handle, data, size, sent); },
                                               drained);
    }

    int socket_type() const override { return SOCK_STREAM; }
    void push_send_limit(size_t limit) { _send_limits.push_back(limit); }
    void push_send_result(return_t result) { _send_results.push_back(result); }
    const std::string& wire() const { return _wire; }
    const std::vector<std::string>& attempts() const { return _attempts; }

   private:
    bool& _closed;
    bool& _destroyed;
    size_t _send_index;
    size_t _result_index;
    std::vector<return_t> _send_results;
    std::vector<size_t> _send_limits;
    std::vector<std::string> _attempts;
    std::string _wire;
};

class network_stream_prepare_lease_test_socket : public server_socket {
   public:
    enum action_t { append_during_prepare, abort_during_prepare, clear_during_prepare };

    network_stream_prepare_lease_test_socket(network_stream& stream, action_t action) : _stream(stream), _action(action), _triggered(false) {}

    return_t close(socket_context_t* handle) override {
        if (handle) {
            delete handle;
        }
        return errorcode_t::success;
    }

    return_t send(socket_context_t* handle, const char* data, size_t size, size_t* sent) override {
        if ((nullptr == handle) || (nullptr == data) || (nullptr == sent)) {
            return errorcode_t::invalid_parameter;
        }
        *sent = size;
        return errorcode_t::success;
    }

    return_t prepare_send(socket_context_t* handle, const char* data, size_t size, size_t* prepared) override {
        if ((nullptr == handle) || (nullptr == data) || (nullptr == prepared)) {
            return errorcode_t::invalid_parameter;
        }
        if (false == _triggered) {
            _triggered = true;
            if (append_during_prepare == _action) {
                const byte_t appended[] = {'F', 'G'};
                return_t ret = _stream.enqueue_send(appended, RTL_NUMBER_OF(appended));
                if (errorcode_t::success != ret) {
                    return ret;
                }
            } else if (abort_during_prepare == _action) {
                send_queue<network_protocol_send_t> staged;
                network_protocol_send_t marker;
                marker.kind = protocol_send_abort;
                staged.append(std::move(marker));
                return_t ret = _stream.enqueue_send_queue(&staged);
                if (errorcode_t::success != ret) {
                    return ret;
                }
            } else {
                return_t ret = _stream.clear_send();
                if (errorcode_t::success != ret) {
                    return ret;
                }
                const byte_t appended[] = {'X', 'Y'};
                ret = _stream.enqueue_send(appended, RTL_NUMBER_OF(appended));
                if (errorcode_t::success != ret) {
                    return ret;
                }
            }
        }
        _prepared.append(data, size);
        *prepared = size;
        return errorcode_t::success;
    }

    int socket_type() const override { return SOCK_STREAM; }
    const std::string& prepared() const { return _prepared; }

   private:
    network_stream& _stream;
    action_t _action;
    bool _triggered;
    std::string _prepared;
};

class network_session_tls_input_error_test_socket : public server_socket {
   public:
    network_session_tls_input_error_test_socket(bool& closed, bool& destroyed)
        : _closed(closed), _destroyed(destroyed), _cleartext_reads(0), _cleartext_buffer(nullptr), _session(nullptr), _session_lock_reentry_completed(false) {}

    void set_session(network_session* session) { _session = session; }
    bool session_lock_reentry_completed() const { return _session_lock_reentry_completed; }

    ~network_session_tls_input_error_test_socket() override { _destroyed = true; }

    return_t close(socket_context_t* handle) override {
        _closed = true;
        delete handle;
        return errorcode_t::success;
    }

    return_t read(socket_context_t* handle, int mode, char* data, size_t size, size_t* cbread) override {
        if ((nullptr == handle) || (nullptr == data) || (nullptr == cbread)) {
            return errorcode_t::invalid_parameter;
        }
        *cbread = 0;
        (void)mode;
        (void)size;
#if defined __linux__
        if (0 != (mode & tls_io_flag_t::read_socket_recv)) {
            if (0 == size) {
                return errorcode_t::invalid_parameter;
            }
            data[0] = 'W';
            *cbread = 1;
        }
#endif
        return errorcode_t::success;
    }

    return_t read_wire(socket_context_t* handle, char* wire_data, size_t wire_size) override {
        if ((nullptr == handle) || (nullptr == wire_data && 0 != wire_size)) {
            return errorcode_t::invalid_parameter;
        }
        return errorcode_t::success;
    }

    return_t read_cleartext(socket_context_t* handle, char* data, size_t size, size_t* cbread) override {
        if ((nullptr == handle) || (nullptr == data) || (0 == size) || (nullptr == cbread)) {
            return errorcode_t::invalid_parameter;
        }
        ++_cleartext_reads;
        _cleartext_buffer = data;
        /*
         * This lookup takes the Session lock. Adapter processing must not hold
         * that lock: a TLS callback can wait for Send completion while the
         * completion path needs the same Session lock.
         */
        if (_session) {
            _session_lock_reentry_completed = (nullptr != _session->get_http2_session());
        }
        *cbread = 0;
        return errorcode_t::disconnect;
    }

    bool support_tls() const override { return true; }
    int socket_type() const override { return SOCK_STREAM; }
    int cleartext_reads() const { return _cleartext_reads; }
    char* cleartext_buffer() const { return _cleartext_buffer; }

   private:
    bool& _closed;
    bool& _destroyed;
    int _cleartext_reads;
    char* _cleartext_buffer;
    network_session* _session;
    bool _session_lock_reentry_completed;
};

static return_t test_network_session_plain_tcp_partial_write_continuation() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_partial_write_test_socket* socket = new network_session_partial_write_test_socket(socket_closed, socket_destroyed);
    socket->push_send_limit(2);
    socket->push_send_limit(1);
    socket->push_send_limit(1);
    socket->push_send_limit(10);
    socket->push_send_limit(10);
#if defined __linux__
    socket->push_send_result(errorcode_t::success);
    socket->push_send_result(errorcode_t::ewouldblock);
#elif defined _WIN32 || defined _WIN64
    socket->push_send_result(errorcode_t::success);
    socket->push_send_result((uint32)WSAEWOULDBLOCK);
#endif

    network_session* session = new network_session(socket);
    socket->release();

    sockaddr_storage_t address = {};
    return_t ret = session->connected((handle_t)1, &address, new socket_context_t((socket_t)1, 0));
    bool valid = (errorcode_t::success == ret);

    const byte_t first[] = {'a', 'b', 'c', 'd', 'e'};
    const byte_t second[] = {'F', 'G'};
    ret = session->queue_send(first, RTL_NUMBER_OF(first));
    valid = valid && (errorcode_t::success == ret);
    ret = session->queue_send(second, RTL_NUMBER_OF(second));
    valid = valid && (errorcode_t::success == ret);

    ret = session->send("!", 1);
    valid = valid && (errorcode_t::success == ret) && ("ab" == socket->wire()) && session->getprotocol_stream()->get_send_queue().empty() &&
            session->getnetwork_stream()->get_send_queue().empty() && (3 == session->getwire_stream()->get_send_queue().size());
    ret = session->flush_send();
    valid = valid && (errorcode_t::success == ret) && ("abcdeFG!" == socket->wire());

    const std::vector<std::string>& attempts = socket->attempts();
    valid = valid && (7 == attempts.size());
    if (7 == attempts.size()) {
        valid = valid && ("abcde" == attempts[0]) && ("cde" == attempts[1]) && ("cde" == attempts[2]) && ("de" == attempts[3]) && ("e" == attempts[4]) &&
                ("FG" == attempts[5]) && ("!" == attempts[6]);
    }

    int session_release = session->release();
    valid = valid && (0 == session_release) && socket_closed && socket_destroyed;

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Protocol Send transfers without copying and plain TCP resumes exact short-write suffixes in FIFO order");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#if defined __linux__
static return_t test_network_server_native_wire_flush() {
    int sockets[2] = {-1, -1};
    int opened = ::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets);
    bool socket_closed = false;
    bool socket_destroyed = false;
    bool valid = (0 == opened);

    network_session_lifetime_test_socket* adapter = new network_session_lifetime_test_socket(socket_closed, socket_destroyed);
    network_session* session = new network_session(adapter);
    adapter->release();

    sockaddr_storage_t address = {};
    return_t ret = session->connected((handle_t)sockets[0], &address, new socket_context_t((socket_t)sockets[0], 0));
    valid = valid && (errorcode_t::success == ret);

    const byte_t first_bytes[] = {'w', 'i', 'r', 'e', '-'};
    const byte_t second_bytes[] = {'s', 'e', 'n', 'd'};
    binary_t first(first_bytes, first_bytes + RTL_NUMBER_OF(first_bytes));
    binary_t second(second_bytes, second_bytes + RTL_NUMBER_OF(second_bytes));
    ret = session->getwire_stream()->enqueue_send(std::move(first));
    valid = valid && (errorcode_t::success == ret);
    ret = session->getwire_stream()->enqueue_send(std::move(second));
    valid = valid && (errorcode_t::success == ret);

    bool drained = false;
    ret = network_server_test_access::flush_session_wire(session, &drained);
    valid = valid && (errorcode_t::success == ret) && drained;

    char received[9] = {};
    int received_size = (0 == opened) ? (int)::recv(sockets[1], received, sizeof(received), MSG_WAITALL) : -1;
    valid = valid && (9 == received_size) && (0 == std::memcmp(received, "wire-send", 9));

    int session_release = session->release();
    valid = valid && (0 == session_release) && socket_closed && socket_destroyed;
    if (0 == opened) {
        ::close(sockets[0]);
        ::close(sockets[1]);
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Network Server drains Session-owned Wire FIFO through native socket Send in FIFO order");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_control_wire_managed_progression() {
    int sockets[2] = {-1, -1};
    int opened = ::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets);
    bool socket_closed = false;
    bool socket_destroyed = false;
    bool valid = (0 == opened);

    network_session_lifetime_test_socket* adapter = new network_session_lifetime_test_socket(socket_closed, socket_destroyed);
    network_session* session = new network_session(adapter);
    adapter->release();

    io::multiplexer_epoll mplexer;
    io::multiplexer_context_t* mplexer_handle = nullptr;
    return_t ret = mplexer.open(&mplexer_handle, 1);
    valid = valid && (errorcode_t::success == ret) && (nullptr != mplexer_handle);

    sockaddr_storage_t address = {};
    if (valid) {
        ret = session->connected((handle_t)sockets[0], &address, new socket_context_t((socket_t)sockets[0], 0));
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        session->set_multiplexer(mplexer_handle);
        ret = mplexer.bind(mplexer_handle, (handle_t)sockets[0], session);
        valid = valid && (errorcode_t::success == ret);
    }

    const byte_t alert_wire[] = {'T', 'L', 'S', '-', 'A', 'L', 'E', 'R', 'T'};
    binary_t wire(alert_wire, alert_wire + RTL_NUMBER_OF(alert_wire));
    if (valid) {
        ret = session->queue_control_wire(wire);
        valid = valid && (errorcode_t::success == ret);
    }
    if (valid) {
        ret = session->wait_control_wire();
        valid = valid && (errorcode_t::success == ret);
    }

    char received[RTL_NUMBER_OF(alert_wire)] = {};
    int received_size = (0 == opened) ? (int)::recv(sockets[1], received, sizeof(received), MSG_WAITALL) : -1;
    valid = valid && (RTL_NUMBER_OF(alert_wire) == received_size) && (0 == std::memcmp(received, alert_wire, RTL_NUMBER_OF(alert_wire))) &&
            session->getwire_stream()->get_send_queue().empty();

    if (mplexer_handle) {
        mplexer.unbind(mplexer_handle, (handle_t)sockets[0], session);
        mplexer.close(mplexer_handle);
    }
    int session_release = session->release();
    valid = valid && (0 == session_release) && socket_closed && socket_destroyed;
    if (0 == opened) {
        ::close(sockets[0]);
        ::close(sockets[1]);
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Trial control ciphertext is queued on the Session Wire FIFO, sent by Network Server, and acknowledged only after drain");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

static return_t test_network_session_send_disposition_settlement() {
    bool close_socket_closed = false;
    bool close_socket_destroyed = false;
    network_session_partial_write_test_socket* close_socket = new network_session_partial_write_test_socket(close_socket_closed, close_socket_destroyed);
    close_socket->push_send_limit(1);
    network_session* close_session = new network_session(close_socket);
    close_socket->release();

    sockaddr_storage_t address = {};
    return_t ret = close_session->connected((handle_t)1, &address, new socket_context_t((socket_t)1, 0));
    bool valid = (errorcode_t::success == ret);
    const byte_t close_bytes[] = {'b', 'y', 'e'};
    ret = close_session->queue_send(close_bytes, RTL_NUMBER_OF(close_bytes));
    valid = valid && (errorcode_t::success == ret);
    ret = close_session->queue_close_after_flush();
    valid = valid && (errorcode_t::success == ret);
    ret = close_session->queue_close_after_flush();
    valid = valid && (errorcode_t::success == ret);
    ret = close_session->queue_send(close_bytes, RTL_NUMBER_OF(close_bytes));
    valid = valid && (errorcode_t::invalid_context == ret);

    /* send() transfers the marker but leaves final settlement to the Send pump. */
    ret = close_session->send("", 0);
    valid = valid && (errorcode_t::success == ret) && ("bye" == close_socket->wire());
    bool drained = false;
    ret = close_session->flush_send(&drained);
    valid = valid && (errorcode_t::disconnect == ret) && drained && ("bye" == close_socket->wire());
    valid = valid && (0 == close_session->release()) && close_socket_closed && close_socket_destroyed;

    bool abort_socket_closed = false;
    bool abort_socket_destroyed = false;
    network_session_tls_output_test_socket* abort_socket = new network_session_tls_output_test_socket(abort_socket_closed, abort_socket_destroyed);
    socket_context_t* abort_context = new socket_context_t((socket_t)1, 0);
    network_wire_stream* pending_wire = nullptr;
    ret = abort_context->ensure_wire_stream(&pending_wire);
    valid = valid && (errorcode_t::success == ret) && (nullptr != pending_wire);
    binary_t pending_ciphertext;
    pending_ciphertext.push_back('C');
    if (pending_wire) {
        ret = pending_wire->enqueue_send(std::move(pending_ciphertext));
        valid = valid && (errorcode_t::success == ret);
    }
    network_session* abort_session = new network_session(abort_socket);
    abort_socket->release();

    ret = abort_session->connected((handle_t)1, &address, abort_context);
    valid = valid && (errorcode_t::success == ret);
    pending_wire = abort_session->getwire_stream();
    network_wire_stream* attached_wire = nullptr;
    ret = abort_context->ensure_wire_stream(&attached_wire);
    valid = valid && (errorcode_t::success == ret) && (attached_wire == pending_wire);
    const byte_t discard_bytes[] = {'d', 'r', 'o', 'p'};
    ret = abort_session->queue_send(discard_bytes, RTL_NUMBER_OF(discard_bytes));
    valid = valid && (errorcode_t::success == ret);
    ret = abort_session->queue_abort();
    valid = valid && (errorcode_t::success == ret);
    ret = abort_session->queue_abort();
    valid = valid && (errorcode_t::success == ret);
    ret = abort_session->queue_send(discard_bytes, RTL_NUMBER_OF(discard_bytes));
    valid = valid && (errorcode_t::invalid_context == ret);

    ret = abort_session->send("", 0);
    valid = valid && (errorcode_t::success == ret) && abort_socket->plaintext().empty() && (0 == abort_socket->flush_count());
    drained = false;
    ret = abort_session->flush_send(&drained);
    valid = valid && (errorcode_t::disconnect == ret) && (false == drained) && abort_socket->plaintext().empty() && (0 == abort_socket->flush_count());
    const char* wire_data = nullptr;
    size_t wire_size = 0;
    if (pending_wire) {
        ret = pending_wire->begin_async(&wire_data, &wire_size);
        valid = valid && (errorcode_t::empty == ret) && (nullptr == wire_data) && (0 == wire_size);
    } else {
        valid = false;
    }
    valid = valid && (0 == abort_session->release()) && abort_socket_closed && abort_socket_destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Network Session closes only after ordered output drains and abort discards unsent plaintext");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_wire_stream_send_fifo_partial_flush() {
    network_wire_stream output;
    const byte_t first_bytes[] = {'a', 'b', 'c', 'd', 'e'};
    const byte_t second_bytes[] = {'F', 'G'};
    binary_t first(first_bytes, first_bytes + RTL_NUMBER_OF(first_bytes));
    binary_t second(second_bytes, second_bytes + RTL_NUMBER_OF(second_bytes));
    return_t ret = output.enqueue_send(std::move(first));
    bool valid = (errorcode_t::success == ret);
    ret = output.enqueue_send(std::move(second));
    valid = valid && (errorcode_t::success == ret);

    std::string wire;
    std::vector<std::string> attempts;
    size_t call_index = 0;
    const size_t limits[] = {2, 0, 1, 10, 10};
    auto sender = [&](const char* data, size_t size, size_t* sent) -> return_t {
        if (nullptr == sent) {
            return errorcode_t::invalid_parameter;
        }
        attempts.emplace_back(data, size);
        if (1 == call_index) {
            ++call_index;
            *sent = 0;
#if defined __linux__
            return errorcode_t::ewouldblock;
#elif defined _WIN32 || defined _WIN64
            return (uint32)WSAEWOULDBLOCK;
#else
            return errorcode_t::unexpected;
#endif
        }
        if (call_index >= RTL_NUMBER_OF(limits)) {
            *sent = 0;
            return errorcode_t::unexpected;
        }
        size_t limit = limits[call_index];
        ++call_index;
        size_t transferred = (limit < size) ? limit : size;
        wire.append(data, transferred);
        *sent = transferred;
        return errorcode_t::success;
    };

    bool drained = true;
    ret = output.flush_send(sender, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained) && ("ab" == wire);
    ret = output.flush_send(sender, &drained);
    valid = valid && (errorcode_t::success == ret) && drained && ("abcdeFG" == wire);

    valid = valid && (5 == attempts.size());
    if (5 == attempts.size()) {
        valid = valid && ("abcde" == attempts[0]) && ("cde" == attempts[1]) && ("cde" == attempts[2]) && ("de" == attempts[3]) && ("FG" == attempts[4]);
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Network Wire Stream preserves exact ciphertext suffixes across short writes and would-block");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_wire_stream_send_async_buffer_lease() {
    network_wire_stream output;
    const byte_t first_bytes[] = {'a', 'b', 'c', 'd', 'e'};
    const byte_t second_bytes[] = {'F', 'G'};
    binary_t first(first_bytes, first_bytes + RTL_NUMBER_OF(first_bytes));
    binary_t second(second_bytes, second_bytes + RTL_NUMBER_OF(second_bytes));
    return_t ret = output.enqueue_send(std::move(first));
    bool valid = (errorcode_t::success == ret);
    ret = output.enqueue_send(std::move(second));
    valid = valid && (errorcode_t::success == ret);

    const char* data = nullptr;
    size_t size = 0;
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (5 == size) && (0 == memcmp(data, "abcde", size));

    const byte_t third_bytes[] = {'H', 'I'};
    binary_t third(third_bytes, third_bytes + RTL_NUMBER_OF(third_bytes));
    ret = output.enqueue_send(std::move(third));
    valid = valid && (errorcode_t::success == ret);

    bool drained = true;
    size_t sender_calls = 0;
    ret = output.flush_send(
        [&](const char*, size_t, size_t*) -> return_t {
            ++sender_calls;
            return errorcode_t::unexpected;
        },
        &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained) && (0 == sender_calls);

    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::invalid_context == ret);
    ret = output.complete_async(2, true, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained);

    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (3 == size) && (0 == memcmp(data, "cde", size));
    ret = output.complete_async(3, true, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained);

    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (2 == size) && (0 == memcmp(data, "FG", size));
    ret = output.complete_async(2, true, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained);

    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (2 == size) && (0 == memcmp(data, "HI", size));
    ret = output.complete_async(0, false, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained);

    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (2 == size) && (0 == memcmp(data, "HI", size));
    ret = output.complete_async(2, true, &drained);
    valid = valid && (errorcode_t::success == ret) && drained;

    const byte_t zero_byte_completion[] = {'J'};
    binary_t zero_byte_output(zero_byte_completion, zero_byte_completion + RTL_NUMBER_OF(zero_byte_completion));
    ret = output.enqueue_send(std::move(zero_byte_output));
    valid = valid && (errorcode_t::success == ret);
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (1 == size) && ('J' == data[0]);
    ret = output.complete_async(0, true, &drained);
    valid = valid && (errorcode_t::unexpected == ret) && (false == drained);
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (1 == size) && ('J' == data[0]);
    ret = output.complete_async(1, true, &drained);
    valid = valid && (errorcode_t::success == ret) && drained;

    const byte_t pending_bytes[] = {'x', 'y'};
    binary_t pending(pending_bytes, pending_bytes + RTL_NUMBER_OF(pending_bytes));
    ret = output.enqueue_send(std::move(pending));
    valid = valid && (errorcode_t::success == ret);
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (2 == size);
    output.clear_send();  // defer destructive clear until the outstanding send releases its lease
    ret = output.complete_async(0, false, &drained);
    valid = valid && (errorcode_t::success == ret) && drained;

    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::empty == ret) && (nullptr == data) && (0 == size);

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "adapter wire FIFO pins the exact head buffer through asynchronous partial, failed, and deferred-clear completions");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_stream_async_buffer_lease() {
    network_stream output;
    const byte_t first[] = {'a', 'b', 'c', 'd', 'e'};
    const byte_t second[] = {'F', 'G'};
    const byte_t third[] = {'H', 'I'};
    return_t ret = output.enqueue_send(first, RTL_NUMBER_OF(first));
    bool valid = (errorcode_t::success == ret);

    const char* data = nullptr;
    size_t size = 0;
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (5 == size) && (0 == std::memcmp(data, "abcde", size));
    ret = output.enqueue_send(second, RTL_NUMBER_OF(second));
    valid = valid && (errorcode_t::success == ret) && (5 == size) && (0 == std::memcmp(data, "abcde", size));

    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_partial_write_test_socket* adapter = new network_session_partial_write_test_socket(socket_closed, socket_destroyed);
    socket_context_t* context = new socket_context_t((socket_t)1, 0);
    bool drained = true;
    ret = output.flush_send(adapter, context, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained) && adapter->attempts().empty();

    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::invalid_context == ret);
    ret = output.complete_async(2, true, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained);

    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (3 == size) && (0 == std::memcmp(data, "cde", size));
    ret = output.complete_async(3, true, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained);

    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (2 == size) && (0 == std::memcmp(data, "FG", size));
    ret = output.complete_async(2, true, &drained);
    valid = valid && (errorcode_t::success == ret) && drained;

    ret = output.enqueue_send(third, RTL_NUMBER_OF(third));
    valid = valid && (errorcode_t::success == ret);
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (2 == size) && (0 == std::memcmp(data, "HI", size));
    ret = output.complete_async(0, false, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained);
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (2 == size) && (0 == std::memcmp(data, "HI", size));
    ret = output.complete_async(2, true, &drained);
    valid = valid && (errorcode_t::success == ret) && drained;

    const byte_t zero_byte_completion[] = {'J'};
    ret = output.enqueue_send(zero_byte_completion, RTL_NUMBER_OF(zero_byte_completion));
    valid = valid && (errorcode_t::success == ret);
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (1 == size) && ('J' == data[0]);
    ret = output.complete_async(0, true, &drained);
    valid = valid && (errorcode_t::unexpected == ret) && (false == drained);
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (1 == size) && ('J' == data[0]);
    ret = output.complete_async(1, true, &drained);
    valid = valid && (errorcode_t::success == ret) && drained;

    ret = output.enqueue_send(first, RTL_NUMBER_OF(first));
    valid = valid && (errorcode_t::success == ret);
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::success == ret) && (5 == size);
    send_queue<network_protocol_send_t> abort_queue;
    network_protocol_send_t abort_marker;
    abort_marker.kind = protocol_send_abort;
    abort_queue.append(std::move(abort_marker));
    ret = output.enqueue_send_queue(&abort_queue);
    valid = valid && (errorcode_t::success == ret) && abort_queue.empty();
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::invalid_context == ret);
    ret = output.complete_async(1, true, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained);
    ret = output.begin_async(&data, &size);
    valid = valid && (errorcode_t::empty == ret) && (nullptr == data) && (0 == size);
    ret = output.enqueue_send(second, RTL_NUMBER_OF(second));
    valid = valid && (errorcode_t::invalid_context == ret);
    ret = output.flush_send(adapter, context, &drained);
    valid = valid && (errorcode_t::success == ret) && (false == drained) && adapter->attempts().empty();

    delete context;
    adapter->release();
    valid = valid && socket_destroyed;

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Network Session plaintext FIFO leases stable buffers through partial/failure completion and preserves abort ordering");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_stream_prepare_lease_reentrancy() {
    bool valid = true;
    socket_context_t* context = nullptr;
    return_t ret = errorcode_t::success;

    {
        network_stream output;
        const byte_t first[] = {'a', 'b', 'c', 'd', 'e'};
        ret = output.enqueue_send(first, RTL_NUMBER_OF(first));
        valid = valid && (errorcode_t::success == ret);
        network_stream_prepare_lease_test_socket* adapter =
            new network_stream_prepare_lease_test_socket(output, network_stream_prepare_lease_test_socket::append_during_prepare);
        context = new socket_context_t((socket_t)1, 0);
        bool drained = true;
        ret = output.flush_send(adapter, context, &drained);
        valid = valid && (errorcode_t::success == ret) && (false == drained) && ("abcde" == adapter->prepared()) && (1 == output.get_send_queue().size());
        ret = output.flush_send(adapter, context, &drained);
        valid = valid && (errorcode_t::success == ret) && drained && ("abcdeFG" == adapter->prepared()) && output.get_send_queue().empty();
        adapter->release();
        delete context;
        context = nullptr;
    }

    {
        network_stream output;
        const byte_t first[] = {'h', 'i'};
        ret = output.enqueue_send(first, RTL_NUMBER_OF(first));
        valid = valid && (errorcode_t::success == ret);
        network_stream_prepare_lease_test_socket* adapter =
            new network_stream_prepare_lease_test_socket(output, network_stream_prepare_lease_test_socket::abort_during_prepare);
        context = new socket_context_t((socket_t)1, 0);
        bool drained = true;
        ret = output.flush_send(adapter, context, &drained);
        network_protocol_send_kind_t disposition = protocol_send_data;
        return_t peek_ret = output.peek_disposition(&disposition);
        valid = valid && (errorcode_t::success == ret) && (false == drained) && ("hi" == adapter->prepared()) && (errorcode_t::success == peek_ret) &&
                (protocol_send_abort == disposition);
        ret = output.take_disposition(&disposition);
        valid = valid && (errorcode_t::success == ret) && (protocol_send_abort == disposition) && output.get_send_queue().empty();
        adapter->release();
        delete context;
        context = nullptr;
    }

    {
        network_stream output;
        const byte_t first[] = {'j', 'k'};
        ret = output.enqueue_send(first, RTL_NUMBER_OF(first));
        valid = valid && (errorcode_t::success == ret);
        network_stream_prepare_lease_test_socket* adapter =
            new network_stream_prepare_lease_test_socket(output, network_stream_prepare_lease_test_socket::clear_during_prepare);
        context = new socket_context_t((socket_t)1, 0);
        bool drained = false;
        ret = output.flush_send(adapter, context, &drained);
        const char* data = nullptr;
        size_t size = 0;
        return_t lease_ret = output.begin_async(&data, &size);
        valid = valid && (errorcode_t::success == ret) && drained && ("jk" == adapter->prepared()) && output.get_send_queue().empty() &&
                (errorcode_t::empty == lease_ret) && (nullptr == data) && (0 == size);
        adapter->release();
        delete context;
        context = nullptr;
    }

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Network preparation leases keep the FIFO head stable while producers append or abort/clear during Adapter execution");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

/*
 * The Network Session advances plaintext ownership independently from adapter
 * wire delivery. The selected TLS adapter retains ciphertext and reports the
 * pending state through flush_send(); a later continuation drains it.
 *
 *   Protocol FIFO [A] [B] + application send [!]
 *                    |
 *                    v
 *       network_stream
 *                    |
 *                    v
 *          TLS adapter accepts A, B, !
 *                    |
 *                    v
 *       adapter ciphertext remains pending
 *                    |
 *        flush_send() -> drained
 */
#if defined _WIN32 || defined _WIN64
static return_t test_network_session_iocp_send_operation_storage() {
    socket_context_t context((socket_t)INVALID_SOCKET, 0);
    netbuffer_t receive_buffer;

    bool valid = (socket_send_source_none == context.send_source) && (false == context.send_inflight) && (nullptr == context.send_wsabuf.buf) &&
                 (0 == context.send_wsabuf.len) && (nullptr == context.send_overlapped.hEvent) && (&context.send_overlapped != &receive_buffer.overlapped);

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "socket context initializes a distinct Send OVERLAPPED and WSABUF beside the Receive operation");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

static return_t test_network_session_prepare_output_default_contract() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_tls_output_test_socket* socket = new network_session_tls_output_test_socket(socket_closed, socket_destroyed);
    socket_context_t* context = new socket_context_t((socket_t)1, 0);
    size_t prepared = 99;

    return_t ret = socket->server_socket::prepare_send(context, "x", 1, &prepared);
    bool valid = (errorcode_t::success == ret) && (1 == prepared);

    network_wire_stream* wire_stream = nullptr;
    ret = context->ensure_wire_stream(&wire_stream);
    valid = valid && (errorcode_t::success == ret) && (nullptr != wire_stream);

    const char* wire_data = nullptr;
    size_t wire_size = 0;
    if (wire_stream) {
        ret = wire_stream->begin_async(&wire_data, &wire_size);
        valid = valid && (errorcode_t::success == ret) && (nullptr != wire_data) && (1 == wire_size) && ('x' == wire_data[0]);
        bool drained = true;
        ret = wire_stream->complete_async(0, false, &drained);
        valid = valid && (errorcode_t::success == ret) && (false == drained);
    } else {
        valid = false;
    }

    prepared = 99;
    ret = socket->server_socket::prepare_send(context, nullptr, 1, &prepared);
    valid = valid && (errorcode_t::invalid_parameter == ret) && (0 == prepared);

    delete context;
    socket->release();
    valid = valid && socket_destroyed && (false == socket_closed);

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "base server socket queues unchanged plain TCP bytes in the wire FIFO and rejects invalid input");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_tls_adapter_output_continuation() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_tls_output_test_socket* socket = new network_session_tls_output_test_socket(socket_closed, socket_destroyed);
    network_session* session = new network_session(socket);
    socket->release();

    sockaddr_storage_t address = {};
    return_t ret = session->connected((handle_t)1, &address, new socket_context_t((socket_t)1, 0));
    bool valid = (errorcode_t::success == ret);

    const byte_t first[] = {'A'};
    const byte_t second[] = {'B'};
    ret = session->queue_send(first, RTL_NUMBER_OF(first));
    valid = valid && (errorcode_t::success == ret);
    ret = session->queue_send(second, RTL_NUMBER_OF(second));
    valid = valid && (errorcode_t::success == ret);

    ret = session->send("!", 1);
    valid = valid && (errorcode_t::success == ret) && ("AB!" == socket->plaintext()) && (1 == socket->flush_count());

    bool drained = false;
    ret = session->flush_send(&drained);
    valid = valid && (errorcode_t::success == ret) && drained && (2 == socket->flush_count());

    int session_release = session->release();
    valid = valid && (0 == session_release) && socket_closed && socket_destroyed;

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "TLS adapter accepts plaintext in FIFO order and exposes retained ciphertext through explicit flush continuation");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#if defined _WIN32 || defined _WIN64
static return_t test_network_session_iocp_adapter_prepare_without_session_lock() {
    bool closed = false;
    bool destroyed = false;
    network_session_tls_output_test_socket* socket = new network_session_tls_output_test_socket(closed, destroyed);
    network_session* session = new network_session(socket);
    socket->release();

    sockaddr_storage_t address = {};
    return_t ret = session->connected((handle_t)1, &address, new socket_context_t((socket_t)1, 0));
    bool valid = (errorcode_t::success == ret);
    socket->set_session(session);

    const byte_t plaintext[] = {'i', 'o', 'c', 'p'};
    if (valid) {
        ret = session->getnetwork_stream()->enqueue_send(plaintext, RTL_NUMBER_OF(plaintext));
        valid = (errorcode_t::success == ret);
    }

    const char* wire_data = nullptr;
    size_t wire_size = 0;
    bool close_session = false;
    if (valid) {
        ret = network_session_iocp_test_access::prepare(session, &wire_data, &wire_size, &close_session);
        valid = (errorcode_t::empty == ret) && (nullptr == wire_data) && (0 == wire_size) && (false == close_session) && socket->session_lock_reentry_completed() &&
                ("iocp" == socket->plaintext());
    }

    int session_release = session->release();
    valid = valid && (0 == session_release) && closed && destroyed;

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "IOCP Adapter preparation runs after the Session reservation lock is released and permits reentrant Session lookup");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

#if defined __linux__
static return_t test_network_session_adapter_prepare_without_session_lock() {
    bool closed = false;
    bool destroyed = false;
    network_session_tls_output_test_socket* socket = new network_session_tls_output_test_socket(closed, destroyed);
    network_session_manager manager;
    sockaddr_storage_t address = {};
    network_session* session = nullptr;

    return_t connected = manager.connected((handle_t)42, &address, socket, new socket_context_t((socket_t)42), &session);
    bool valid = (errorcode_t::success == connected) && (nullptr != session);
    if (valid) {
        socket->set_session(session);
        return_t sent = session->send("lock", 4);
        valid = (errorcode_t::success == sent) && socket->session_lock_reentry_completed() && ("lock" == socket->plaintext());
    }

    network_session* manager_reference = nullptr;
    if (session) {
        return_t removed = manager.ready_to_close((handle_t)42, &manager_reference);
        valid = valid && (errorcode_t::success == removed) && (session == manager_reference);
    }
    if (manager_reference) {
        manager_reference->release();
    }
    valid = valid && closed;
    socket->release();
    valid = valid && destroyed;

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "outbound Adapter preparation can re-enter a Session-owned lookup without holding the Session lock");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

static return_t test_network_session_tls_input_error_propagation() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_tls_input_error_test_socket* socket = new network_session_tls_input_error_test_socket(socket_closed, socket_destroyed);
    network_session* session = new network_session(socket);
    socket->release();

    sockaddr_storage_t address = {};
    return_t ret = session->connected((handle_t)1, &address, new socket_context_t((socket_t)1, 0));
    bool valid = (errorcode_t::success == ret);
    socket->set_session(session);

    t_mlfq<network_session> queue;
    byte_t wire[] = {'W'};
    ret = session->produce(&queue, wire, RTL_NUMBER_OF(wire));
    valid = valid && (errorcode_t::success == ret) && session->getwire_stream()->ready();

    netstream_data* output = nullptr;
    ret = session->consume(nullptr, &output);
    while (output) {
        netstream_data* temp = output;
        output = output->next();
        temp->release();
    }
    valid = valid && (errorcode_t::disconnect == ret) && (1 == socket->cleartext_reads()) && socket->session_lock_reentry_completed() &&
            (nullptr != socket->cleartext_buffer()) && (socket->cleartext_buffer() != session->get_buffer()->bin.data()) &&
            (false == session->getwire_stream()->ready()) && (false == session->getnetwork_stream()->ready());

    /*
     * produce() transfers a Session work reference to the queue. This test
     * consumes the work synchronously, so retire the queued reference too.
     */
    int priority = 0;
    network_session* queued_session = nullptr;
    return_t queue_ret = queue.pop(&priority, &queued_session, 0);
    valid = valid && (errorcode_t::success == queue_ret) && (session == queued_session);
    if (queued_session) {
        queued_session->release();
    }

    int session_release = session->release();
    valid = valid && (0 == session_release) && socket_closed && socket_destroyed;

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "deferred TLS cleartext uses storage separate from the re-armed socket Receive buffer and propagates adapter errors");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_tls_close_after_flush() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_tls_output_test_socket* socket = new network_session_tls_output_test_socket(socket_closed, socket_destroyed);
    network_session* session = new network_session(socket);
    socket->release();

    sockaddr_storage_t address = {};
    return_t ret = session->connected((handle_t)1, &address, new socket_context_t((socket_t)1, 0));
    bool valid = (errorcode_t::success == ret);
    const byte_t first[] = {'A'};
    const byte_t second[] = {'B'};
    ret = session->queue_send(first, RTL_NUMBER_OF(first));
    valid = valid && (errorcode_t::success == ret);
    ret = session->queue_send(second, RTL_NUMBER_OF(second));
    valid = valid && (errorcode_t::success == ret);
    ret = session->queue_close_after_flush();
    valid = valid && (errorcode_t::success == ret);

    ret = session->send("", 0);
    valid = valid && (errorcode_t::success == ret) && ("AB" == socket->plaintext()) && (1 == socket->flush_count());
    bool drained = true;
    ret = session->flush_send(&drained);
    valid = valid && (errorcode_t::disconnect == ret) && drained && (2 == socket->flush_count());
    valid = valid && (0 == session->release()) && socket_closed && socket_destroyed;

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "TLS close-after-flush waits for the adapter-owned ciphertext queue to drain");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

void testcase_network_session_send() {
    _test_case.begin("network session output");
    test_network_session_plain_tcp_partial_write_continuation();
#if defined __linux__
    test_network_server_native_wire_flush();
    test_network_session_control_wire_managed_progression();
#endif
    test_network_session_send_disposition_settlement();
    test_network_wire_stream_send_fifo_partial_flush();
    test_network_wire_stream_send_async_buffer_lease();
    test_network_stream_async_buffer_lease();
    test_network_stream_prepare_lease_reentrancy();
#if defined _WIN32 || defined _WIN64
    test_network_session_iocp_send_operation_storage();
#endif
    test_network_session_prepare_output_default_contract();
    test_network_session_tls_adapter_output_continuation();
#if defined _WIN32 || defined _WIN64
    test_network_session_iocp_adapter_prepare_without_session_lock();
#endif
#if defined __linux__
    test_network_session_adapter_prepare_without_session_lock();
#endif
    test_network_session_tls_input_error_propagation();
    test_network_session_tls_close_after_flush();
}
