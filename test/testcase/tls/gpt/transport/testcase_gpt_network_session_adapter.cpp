/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_gpt_network_session_adapter.cpp
 * @desc TLS-owned Network Session Adapter send, input, and close-after-flush scenarios.
 *
 * Study sequence:
 * 1. Plaintext-to-Adapter FIFO and explicit flush continuation.
 * 2. Platform Adapter preparation after the Session reservation lock is released.
 * 3. TLS cleartext input error propagation and Receive-buffer ownership.
 * 4. Close-after-flush waits for Adapter-owned ciphertext to drain.
 */
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>

#if defined __linux__
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "../../../net/gpt/network_session_test_support.hpp"
#include "testcase_gpt_common.hpp"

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
         * is_server_managed() takes the Session lock. This callback must be able
         * to complete while outbound Adapter preparation is in progress.
         */
        if (_session) {
            (void)_session->is_server_managed();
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
         * is_server_managed() takes the Session lock. Adapter processing must not
         * hold that lock: a TLS callback can wait for Send completion while the
         * completion path needs the same Session lock.
         */
        if (_session) {
            (void)_session->is_server_managed();
            _session_lock_reentry_completed = true;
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

#if defined __linux__
static return_t test_network_session_tls_control_wire_managed_progression() {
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
    int received_size = -1;
    if (valid) {
        received_size = (int)::recv(sockets[1], received, sizeof(received), MSG_WAITALL);
    }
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
                    "TLS control ciphertext is queued on the Session Wire FIFO, sent by Network Server, and acknowledged only after drain");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}
#endif

void testcase_gpt_network_session_adapter() {
    _test_case.begin("TLS Network Session Adapter");
    test_network_session_tls_adapter_output_continuation();
#if defined _WIN32 || defined _WIN64
    test_network_session_iocp_adapter_prepare_without_session_lock();
#endif
#if defined __linux__
    test_network_session_adapter_prepare_without_session_lock();
#endif
    test_network_session_tls_input_error_propagation();
#if defined __linux__
    test_network_session_tls_control_wire_managed_progression();
#endif
    test_network_session_tls_close_after_flush();
}
