/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_network_session_lifetime.cpp
 * @desc Session manager references, retirement, and UDP/DTLS peer lifecycle.
 *
 * Scenario progression:
 *   1. Establish lookup/callback reference leases and rollback failed adoption.
 *   2. Retire manager-owned Sessions while completion callbacks still hold leases.
 *   3. Exercise DTLS peer unregister, failed-handshake rollback, and concurrent
 *      handshakes for independent peers.
 *   4. Exercise shared UDP peer configuration, isolation, capacity, and failure.
 *   5. Expire or replace peers while work is in flight; verify concurrent
 *      consumer ordering and capacity admission.
 *
 * The lifetime diagram below distinguishes object-memory retention from the
 * permission to continue using a retired Session. A retained reference keeps
 * the object alive; it does not reopen manager admission.
 */
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <hotplace/test/testcase/net/sample.hpp>
#include <mutex>
#include <string>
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

/*
 * Session lifetime model:
 *
 *   manager registration -> lookup/callback references -> retirement
 *        |                         |                       |
 *        +-------------------------+-----------------------+
 *                                  v
 *                       outstanding work drains
 *                                  |
 *                       final reference release
 *                                  v
 *                    adapter context / Session cleanup
 *
 * A retained Session reference protects object memory; it does not permit
 * new producer or Send work after retirement.
 */
class network_session_peer_isolation_test_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    network_session_peer_isolation_test_protocol() = default;

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        return (nullptr != stream && 0 != stream_size) ? errorcode_t::success : errorcode_t::more_data;
    }

    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr) override {
        if (nullptr == stream || nullptr == consumed_size || nullptr == state) {
            return errorcode_t::invalid_parameter;
        }
        *consumed_size = 0;
        *state = protocol_state_t::data;
        if (priority) {
            *priority = 0;
        }
        if (stream->size() < 2) {
            return errorcode_t::more_data;
        }
        *consumed_size = 2;
        *state = protocol_state_t::complete;
        return errorcode_t::success;
    }

    const char* protocol_id() const override { return "network-session-peer-isolation"; }
};

class network_session_concurrent_udp_test_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    explicit network_session_concurrent_udp_test_protocol(std::atomic<uint32>* parser_calls = nullptr)
        : _parser_calls(parser_calls), _entered(false), _released(false), _blocked_once(false) {}

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        return (nullptr != stream && 0 != stream_size) ? errorcode_t::success : errorcode_t::more_data;
    }

    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr) override {
        if (nullptr == stream || nullptr == consumed_size || nullptr == state) {
            return errorcode_t::invalid_parameter;
        }
        if (_parser_calls) {
            _parser_calls->fetch_add(1);
        }
        {
            critical_section_guard critical_guard(_lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            if (false == _blocked_once) {
                _blocked_once = true;
                _entered = true;
                _changed.notify_all();
                _changed.wait(guard, [&]() { return _released; });
            }
        }
        *consumed_size = 0;
        *state = protocol_state_t::data;
        if (priority) {
            *priority = 0;
        }
        if (stream->size() < 2) {
            return errorcode_t::more_data;
        }
        *consumed_size = 2;
        *state = protocol_state_t::complete;
        return errorcode_t::success;
    }

    bool wait_until_entered() {
        critical_section_guard critical_guard(_lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        return _changed.wait_for(guard, std::chrono::seconds(5), [&]() { return _entered; });
    }

    void release_parser() {
        critical_section_guard guard(_lock);
        _released = true;
        _changed.notify_all();
    }

    const char* protocol_id() const override { return "network-session-concurrent-udp"; }

   private:
    std::atomic<uint32>* _parser_calls;
    critical_section _lock;
    std::condition_variable_any _changed;
    bool _entered;
    bool _released;
    bool _blocked_once;
};

class network_session_peer_retirement_test_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    explicit network_session_peer_retirement_test_protocol(std::atomic<uint32>* parser_calls)
        : _parser_calls(parser_calls), _entered(false), _released(false), _blocked_once(false) {}

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        return (nullptr != stream && 0 != stream_size) ? errorcode_t::success : errorcode_t::more_data;
    }

    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr) override {
        if (nullptr == stream || nullptr == consumed_size || nullptr == state) {
            return errorcode_t::invalid_parameter;
        }
        if (_parser_calls) {
            _parser_calls->fetch_add(1);
        }
        *consumed_size = 0;
        *state = protocol_state_t::data;
        if (priority) {
            *priority = 0;
        }
        if (stream->size() < 2) {
            return errorcode_t::more_data;
        }

        if ('X' == stream->data()[0]) {
            critical_section_guard critical_guard(_lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            if (false == _blocked_once) {
                _blocked_once = true;
                _entered = true;
                _changed.notify_all();
                _changed.wait(guard, [&]() { return _released; });
            }
            return errorcode_t::invalid_parameter;
        }

        *consumed_size = 2;
        *state = protocol_state_t::complete;
        return errorcode_t::success;
    }

    bool wait_until_entered() {
        critical_section_guard critical_guard(_lock, false);
        std::unique_lock<critical_section_guard> guard(critical_guard);
        return _changed.wait_for(guard, std::chrono::seconds(5), [&]() { return _entered; });
    }

    void release_parser() {
        critical_section_guard guard(_lock);
        _released = true;
        _changed.notify_all();
    }

    const char* protocol_id() const override { return "network-session-peer-retirement"; }

   private:
    std::atomic<uint32>* _parser_calls;
    critical_section _lock;
    std::condition_variable_any _changed;
    bool _entered;
    bool _released;
    bool _blocked_once;
};

struct network_session_dtls_test_state {
    critical_section lock;
    std::condition_variable_any changed;
    int active{0};
    int entered{0};
    int max_active{0};
    bool wait_for_pair{false};
    bool pair_reached{false};
};

class network_session_lifetime_test_dtls_socket : public network_session_lifetime_test_socket {
   public:
    network_session_lifetime_test_dtls_socket(bool& closed, bool& destroyed, uint32* close_count, network_session_dtls_test_state* state = nullptr)
        : network_session_lifetime_test_socket(closed, destroyed, SOCK_DGRAM, close_count), _state(state), _handshake_result(errorcode_t::success) {}

    bool support_tls() const override { return true; }

    return_t dtls_open(socket_context_t** handle, socket_t listen_sock) override {
        if (nullptr == handle) {
            return errorcode_t::invalid_parameter;
        }
        *handle = new socket_context_t(listen_sock, tls_using_openssl);
        return errorcode_t::success;
    }

    return_t dtls_handshake(netsession_t* session) override {
        if (nullptr == session) {
            return errorcode_t::invalid_parameter;
        }
        if (_state) {
            critical_section_guard critical_guard(_state->lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            ++_state->active;
            ++_state->entered;
            if (_state->max_active < _state->active) {
                _state->max_active = _state->active;
            }
            _state->changed.notify_all();
            if (_state->wait_for_pair) {
                /*
                 * Hold the first peer in its handshake until the second peer
                 * enters, so max_active measures manager concurrency rather
                 * than scheduler timing. Keep the rendezvous bounded to avoid
                 * hanging the testcase if admission/handshake is serialized.
                 */
                _state->pair_reached = _state->changed.wait_for(guard, std::chrono::seconds(5), [&]() { return 2 <= _state->entered; });
                _state->changed.notify_all();
            }
            --_state->active;
            _state->changed.notify_all();
        }
        return _handshake_result;
    }

    void set_handshake_result(return_t result) { _handshake_result = result; }

   private:
    network_session_dtls_test_state* _state;
    return_t _handshake_result;
};

struct network_session_lifetime_thread_gate {
    critical_section lock;
    std::condition_variable_any changed;
    bool released{false};
};

struct network_session_lifetime_worker_state {
    enum operation_t { find_session, create_dtls_peer, consume_session, produce_and_consume, complete_operation } operation;
    network_session_manager* manager{nullptr};
    network_session* session{nullptr};
    network_protocol_group* group{nullptr};
    network_session** session_output{nullptr};
    netstream_data** message_output{nullptr};
    sockaddr_storage_t* peer{nullptr};
    server_socket* socket{nullptr};
    byte_t* data{nullptr};
    handle_t handle{0};
    network_session_lifetime_thread_gate* gate{nullptr};
    return_t result{errorcode_t::unexpected};
};

static return_t network_session_lifetime_worker(void* parameter) {
    network_session_lifetime_worker_state* state = static_cast<network_session_lifetime_worker_state*>(parameter);
    if (nullptr == state) {
        return errorcode_t::invalid_parameter;
    }

    switch (state->operation) {
        case network_session_lifetime_worker_state::find_session: {
            if ((nullptr == state->manager) || (nullptr == state->session_output) || (nullptr == state->gate)) {
                return errorcode_t::invalid_parameter;
            }
            critical_section_guard critical_guard(state->gate->lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            state->gate->changed.wait(guard, [state]() { return state->gate->released; });
            state->result = state->manager->find(state->handle, state->session_output);
            break;
        }
        case network_session_lifetime_worker_state::create_dtls_peer:
            if ((nullptr == state->manager) || (nullptr == state->session_output) || (nullptr == state->peer) || (nullptr == state->socket)) {
                return errorcode_t::invalid_parameter;
            }
            state->result = state->manager->get_dgram_cookie_session(state->session_output, state->handle, state->peer, state->socket, nullptr);
            break;
        case network_session_lifetime_worker_state::consume_session:
            if ((nullptr == state->session) || (nullptr == state->group) || (nullptr == state->message_output)) {
                return errorcode_t::invalid_parameter;
            }
            state->result = state->session->consume(state->group, state->message_output);
            break;
        case network_session_lifetime_worker_state::produce_and_consume:
            if ((nullptr == state->session) || (nullptr == state->group) || (nullptr == state->message_output) || (nullptr == state->peer) || (nullptr == state->data) ||
                (nullptr == state->gate)) {
                return errorcode_t::invalid_parameter;
            }
            {
                critical_section_guard critical_guard(state->gate->lock, false);
                std::unique_lock<critical_section_guard> guard(critical_guard);
                state->gate->changed.wait(guard, [state]() { return state->gate->released; });
            }
            state->result = state->session->getnetwork_stream()->get_read_queue().produce(state->data, 2, state->peer);
            if (errorcode_t::success == state->result) {
                state->result = state->session->consume(state->group, state->message_output);
            }
            break;
        case network_session_lifetime_worker_state::complete_operation:
            if (nullptr == state->session) {
                return errorcode_t::invalid_parameter;
            }
            network_session_lifecycle_test_access::complete_io_operation(state->session);
            state->result = errorcode_t::success;
            break;
        default:
            return errorcode_t::invalid_parameter;
    }
    return state->result;
}

static return_t run_network_session_lifetime_worker(hotplace::thread& worker, network_session_lifetime_worker_state& state) {
    return_t ret = worker.start();
    if (errorcode_t::success == ret) {
        ret = worker.join();
    }
    return (errorcode_t::success == ret) ? state.result : ret;
}

static return_t test_network_session_manager_lookup_lease() {
    return_t ret = errorcode_t::success;
    bool closed = false;
    bool destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(closed, destroyed);
    bool valid = true;

    {
        network_session_manager manager;
        sockaddr_storage_t address = {};
        network_session* registered = nullptr;
        return_t connected = manager.connected((handle_t)1, &address, socket, new socket_context_t(INVALID_SOCKET), &registered);
        valid = valid && (errorcode_t::success == connected) && (nullptr != registered);
        if (registered) {
            network_wire_stream* wire_stream = registered->getwire_stream();
            protocol_stream* composed_stream = registered->getprotocol_stream();
            valid = valid && (nullptr != wire_stream) && (nullptr != composed_stream) && (static_cast<netstream_base*>(wire_stream) == registered->getstream()) &&
                    (static_cast<netstream_base*>(composed_stream) == registered->getrequest()) &&
                    (static_cast<netstream_base*>(wire_stream) != static_cast<netstream_base*>(composed_stream));
        }

        network_session* lookup = nullptr;
        return_t find = manager.find((handle_t)1, &lookup);
        valid = valid && (errorcode_t::success == find) && (registered == lookup);

        network_session* manager_reference = nullptr;
        return_t remove = manager.ready_to_close((handle_t)1, &manager_reference);
        valid = valid && (errorcode_t::success == remove) && (registered == manager_reference);

        t_mlfq<network_session> queue;
        return_t late_produce = lookup->produce(&queue, nullptr, 0);
        return_t late_send = lookup->send("x", 1);
        network_session* late_lookup = nullptr;
        return_t late_find = manager.find((handle_t)1, &late_lookup);
        network_session* duplicate_close = nullptr;
        return_t duplicate_retire = manager.ready_to_close((handle_t)1, &duplicate_close);
        valid = valid && (errorcode_t::invalid_context == late_produce) && (errorcode_t::invalid_context == late_send) && (errorcode_t::not_found == late_find) &&
                (errorcode_t::not_found == duplicate_retire) && (nullptr == late_lookup) && (nullptr == duplicate_close);

        // ready_to_close transfers the manager's reference to this caller.
        if (manager_reference) {
            manager_reference->release();
        }
        // The independent find() reference must keep the Session alive.
        valid = valid && (false == closed);

        if (lookup) {
            lookup->release();
        }
        // Releasing the last Session reference closes its socket context.
        valid = valid && closed;
    }

    socket->release();
    valid = valid && destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "lookup lease survives manager deregistration");
    if (false == valid) {
        ret = errorcode_t::invalid_parameter;
    }
    return ret;
}

static return_t test_network_session_manager_connected_failure_rollback() {
    bool closed = false;
    bool destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(closed, destroyed);
    network_wire_stream existing_wire;
    socket_context_t* socket_handle = new socket_context_t(INVALID_SOCKET);
    return_t attach = existing_wire.attach_send(socket_handle);
    bool valid = (errorcode_t::success == attach);

    {
        network_session_manager manager;
        sockaddr_storage_t address = {};
        network_session* registered = nullptr;
        return_t connected = manager.connected((handle_t)0x31, &address, socket, socket_handle, &registered);
        valid = valid && (errorcode_t::invalid_context == connected) && (nullptr == registered);

        network_session* lookup = nullptr;
        return_t find = manager.find((handle_t)0x31, &lookup);
        valid = valid && (errorcode_t::not_found == find) && (nullptr == lookup);

        network_session* manager_reference = nullptr;
        return_t remove = manager.ready_to_close((handle_t)0x31, &manager_reference);
        valid = valid && (errorcode_t::not_found == remove) && (nullptr == manager_reference);
        valid = valid && (false == closed);
    }

    /* Failed Session initialization leaves the accepted context with its caller. */
    socket->close(socket_handle);
    socket->release();
    valid = valid && closed && destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "failed Wire attachment is propagated and the unadopted socket context remains caller-owned");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_callback_lease() {
    return_t ret = errorcode_t::success;
    bool closed = false;
    bool destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(closed, destroyed);
    bool valid = true;

    {
        network_session_manager manager;
        t_mlfq<network_session> queue;
        sockaddr_storage_t address = {};
        network_session* registered = nullptr;
        return_t connected = manager.connected((handle_t)2, &address, socket, new socket_context_t(INVALID_SOCKET), &registered);
        valid = valid && (errorcode_t::success == connected) && (nullptr != registered);

        return_t post = queue.post(0, registered);
        valid = valid && (errorcode_t::success == post);

        network_session* manager_reference = nullptr;
        return_t remove = manager.ready_to_close((handle_t)2, &manager_reference);
        valid = valid && (errorcode_t::success == remove) && (registered == manager_reference);
        if (manager_reference) {
            manager_reference->release();
        }

        // The queued reference must keep the Session alive after map removal.
        valid = valid && (false == closed);

        int priority = 0;
        network_session* delivered = nullptr;
        return_t pop = queue.pop(&priority, &delivered, 0);
        valid = valid && (errorcode_t::success == pop) && (registered == delivered);

        if (delivered) {
            // The callback receives a borrowed reference. Retaining beyond callback
            // return requires an explicit addref/release pair.
            delivered->addref();
            delivered->release();  // consumer releases the queue-transferred reference
        }
        valid = valid && (false == closed);

        if (delivered) {
            delivered->release();  // simulated asynchronous callback completion
        }
        valid = valid && closed;
    }

    socket->release();
    valid = valid && destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "callback retention uses an independent reference");
    if (false == valid) {
        ret = errorcode_t::invalid_parameter;
    }
    return ret;
}

#if defined __linux__
static return_t test_network_session_find_retirement_race() {
    bool closed = false;
    bool destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(closed, destroyed);
    bool valid = true;

    {
        network_session_manager manager;
        sockaddr_storage_t address = {};
        network_session* registered = nullptr;
        return_t connected = manager.connected((handle_t)3, &address, socket, new socket_context_t(INVALID_SOCKET), &registered);
        valid = valid && (errorcode_t::success == connected) && (nullptr != registered);

        network_session* lookup = nullptr;
        network_session_lifetime_thread_gate gate;
        network_session_lifetime_worker_state finder_state = {};
        finder_state.operation = network_session_lifetime_worker_state::find_session;
        finder_state.manager = &manager;
        finder_state.session_output = &lookup;
        finder_state.handle = (handle_t)3;
        finder_state.gate = &gate;
        hotplace::thread finder(network_session_lifetime_worker, &finder_state);
        return_t finder_start = finder.start();
        {
            critical_section_guard guard(gate.lock);
            gate.released = true;
        }
        gate.changed.notify_all();

        network_session* manager_reference = nullptr;
        return_t retire_result = manager.ready_to_close((handle_t)3, &manager_reference);
        return_t finder_join = (errorcode_t::success == finder_start) ? finder.join() : finder_start;
        return_t find_result = (errorcode_t::success == finder_join) ? finder_state.result : finder_join;

        valid = valid && (errorcode_t::success == retire_result) && (registered == manager_reference);
        if (errorcode_t::success == find_result) {
            valid = valid && (registered == lookup);
            t_mlfq<network_session> queue;
            return_t late_produce = lookup->produce(&queue, nullptr, 0);
            valid = valid && (errorcode_t::invalid_context == late_produce);
            lookup->release();
        } else {
            valid = valid && (errorcode_t::not_found == find_result) && (nullptr == lookup);
        }

        if (manager_reference) {
            manager_reference->release();
        }
        valid = valid && closed;
    }

    socket->release();
    valid = valid && destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "manager lookup and retirement serialize admission while preserving acquired references");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

#endif  // defined __linux__

/*
 * Server-wide managed Session retirement:
 *
 *   primary manager map                 peer-keyed DTLS map
 *   stream OR shared UDP                per-peer adapter sessions
 *            |                                  |
 *            +---------------+------------------+
 *                            |
 *                  take_all_for_retirement()
 *                   mark RETIRING + transfer
 *                            |
 *             +--------------+----------------+
 *             |                               |
 *        stream Sessions                datagram Sessions
 *     unbind + mux_disconnect         no per-peer disconnect
 *     close accepted descriptor       release adapter state only
 *             |                               |
 *             +---------------+---------------+
 *                             |
 *                    release manager refs
 *
 * The shared UDP/DTLS wrappers borrow the listener descriptor; only accepted
 * stream Sessions own native client descriptors that retirement force-closes.
 */
static return_t test_network_session_manager_dtls_peer_unregister() {
    bool closed = false;
    bool destroyed = false;
    uint32 close_count = 0;
    network_session_lifetime_test_dtls_socket* socket = new network_session_lifetime_test_dtls_socket(closed, destroyed, &close_count);
    bool valid = true;

    sockaddr_storage_t peer = {};
    sockaddr_in* peer4 = (sockaddr_in*)&peer;
    peer4->sin_family = AF_INET;
    peer4->sin_port = htons(12001);
    peer4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    {
        network_session_manager manager;
        network_session* original = nullptr;
        return_t first_lookup = manager.get_dgram_cookie_session(&original, (handle_t)77, &peer, socket, nullptr);
        valid = valid && (errorcode_t::success == first_lookup) && (nullptr != original);

        network_session* original_manager_reference = nullptr;
        return_t first_remove = manager.ready_to_close_dgram(&peer, original, &original_manager_reference);
        valid = valid && (errorcode_t::success == first_remove) && (original == original_manager_reference);

        network_session* replacement = nullptr;
        return_t replacement_lookup = manager.get_dgram_cookie_session(&replacement, (handle_t)77, &peer, socket, nullptr);
        valid = valid && (errorcode_t::success == replacement_lookup) && (nullptr != replacement) && (replacement != original);

        network_session* stale_manager_reference = nullptr;
        return_t stale_remove = manager.ready_to_close_dgram(&peer, original, &stale_manager_reference);
        valid = valid && (errorcode_t::invalid_context == stale_remove) && (nullptr == stale_manager_reference);

        network_session* current = nullptr;
        return_t current_lookup = manager.get_dgram_cookie_session(&current, (handle_t)77, &peer, socket, nullptr);
        valid = valid && (errorcode_t::success == current_lookup) && (replacement == current);

        network_session* replacement_manager_reference = nullptr;
        return_t replacement_remove = manager.ready_to_close_dgram(&peer, replacement, &replacement_manager_reference);
        valid = valid && (errorcode_t::success == replacement_remove) && (replacement == replacement_manager_reference);

        if (original_manager_reference) original_manager_reference->release();
        if (replacement_manager_reference) replacement_manager_reference->release();
        if (original) original->release();
        if (replacement) replacement->release();
        if (current) current->release();
    }

    socket->release();
    valid = valid && closed && destroyed && (2 == close_count);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "DTLS peer unregister removes only the expected Session and preserves a replacement");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_manager_dtls_handshake_failure_rollback() {
    bool closed = false;
    bool destroyed = false;
    uint32 close_count = 0;
    network_session_lifetime_test_dtls_socket* socket = new network_session_lifetime_test_dtls_socket(closed, destroyed, &close_count);
    bool valid = true;

    sockaddr_storage_t peer = {};
    sockaddr_in* peer4 = (sockaddr_in*)&peer;
    peer4->sin_family = AF_INET;
    peer4->sin_port = htons(12002);
    peer4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    {
        network_session_manager manager;
        socket->set_handshake_result(errorcode_t::disconnect);
        network_session* failed = nullptr;
        return_t failed_lookup = manager.get_dgram_cookie_session(&failed, (handle_t)78, &peer, socket, nullptr);
        valid = valid && (errorcode_t::disconnect == failed_lookup) && (nullptr == failed);

        socket->set_handshake_result(errorcode_t::success);
        network_session* recovered = nullptr;
        return_t recovered_lookup = manager.get_dgram_cookie_session(&recovered, (handle_t)78, &peer, socket, nullptr);
        valid = valid && (errorcode_t::success == recovered_lookup) && (nullptr != recovered);
        if (recovered) {
            network_session* manager_reference = nullptr;
            return_t remove = manager.ready_to_close_dgram(&peer, recovered, &manager_reference);
            valid = valid && (errorcode_t::success == remove) && (recovered == manager_reference);
            if (manager_reference) manager_reference->release();
            recovered->release();
        }
    }

    socket->release();
    valid = valid && closed && destroyed && (2 == close_count);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "failed DTLS handshake retires and removes the peer entry so a later lookup can recreate it");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_manager_dtls_handshakes_are_peer_concurrent() {
    bool closed = false;
    bool destroyed = false;
    uint32 close_count = 0;
    network_session_dtls_test_state state;
    state.wait_for_pair = true;
    network_session_lifetime_test_dtls_socket* socket = new network_session_lifetime_test_dtls_socket(closed, destroyed, &close_count, &state);

    sockaddr_storage_t first_peer = {};
    sockaddr_storage_t second_peer = {};
    sockaddr_in* first4 = (sockaddr_in*)&first_peer;
    sockaddr_in* second4 = (sockaddr_in*)&second_peer;
    first4->sin_family = AF_INET;
    first4->sin_port = htons(12003);
    first4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    second4->sin_family = AF_INET;
    second4->sin_port = htons(12004);
    second4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    bool first_success = false;
    bool second_success = false;
    bool distinct_sessions = false;
    bool pair_reached = false;
    bool concurrent_handshakes = false;
    bool retired_two_sessions = false;
    bool late_creation_rejected = false;
    bool sockets_closed = false;

    {
        network_session_manager manager;
        network_session* first = nullptr;
        network_session* second = nullptr;
        network_session_lifetime_worker_state first_state = {};
        first_state.operation = network_session_lifetime_worker_state::create_dtls_peer;
        first_state.manager = &manager;
        first_state.session_output = &first;
        first_state.handle = (handle_t)79;
        first_state.peer = &first_peer;
        first_state.socket = socket;
        network_session_lifetime_worker_state second_state = first_state;
        second_state.session_output = &second;
        second_state.peer = &second_peer;
        hotplace::thread first_thread(network_session_lifetime_worker, &first_state);
        hotplace::thread second_thread(network_session_lifetime_worker, &second_state);
        return_t first_start = first_thread.start();
        return_t second_start = second_thread.start();
        return_t first_join = (errorcode_t::success == first_start) ? first_thread.join() : first_start;
        return_t second_join = (errorcode_t::success == second_start) ? second_thread.join() : second_start;
        return_t first_result = (errorcode_t::success == first_join) ? first_state.result : first_join;
        return_t second_result = (errorcode_t::success == second_join) ? second_state.result : second_join;

        first_success = (errorcode_t::success == first_result) && (nullptr != first);
        second_success = (errorcode_t::success == second_result) && (nullptr != second);
        distinct_sessions = (nullptr != first) && (nullptr != second) && (first != second);
        {
            critical_section_guard guard(state.lock);
            pair_reached = state.pair_reached;
            concurrent_handshakes = (2 == state.max_active);
        }

        network_session_manager::retirement_batch_t batch;
        manager.take_all_for_retirement(batch);
        retired_two_sessions = (2 == batch.datagram_sessions.size());

        sockaddr_storage_t late_peer = {};
        sockaddr_in* late4 = (sockaddr_in*)&late_peer;
        late4->sin_family = AF_INET;
        late4->sin_port = htons(12005);
        late4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        network_session* late_session = nullptr;
        return_t late_lookup = manager.get_dgram_cookie_session(&late_session, (handle_t)79, &late_peer, socket, nullptr);
        late_creation_rejected = (errorcode_t::invalid_context == late_lookup) && (nullptr == late_session);

        for (auto& item : batch.datagram_sessions) {
            item.second->release();
        }
        if (first) first->release();
        if (second) second->release();
    }

    socket->release();
    sockets_closed = closed && destroyed && (2 == close_count);

    std::string description = "DTLS peer handshakes run independently and manager shutdown rejects later peer creation";
    if (false == first_success) description += " [first-handshake]";
    if (false == second_success) description += " [second-handshake]";
    if (false == distinct_sessions) description += " [distinct-sessions]";
    if (false == pair_reached) description += " [two-peer-rendezvous-timeout]";
    if (false == concurrent_handshakes) description += " [max-active-not-two]";
    if (false == retired_two_sessions) description += " [retired-session-count]";
    if (false == late_creation_rejected) description += " [late-peer-admission]";
    if (false == sockets_closed) description += " [socket-close-lifecycle]";

    bool valid =
        first_success && second_success && distinct_sessions && pair_reached && concurrent_handshakes && retired_two_sessions && late_creation_rejected && sockets_closed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, description.c_str());
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_manager_shutdown_retirement() {
    bool stream_closed = false;
    bool stream_destroyed = false;
    uint32 stream_close_count = 0;
    network_session_lifetime_test_socket* stream_socket = new network_session_lifetime_test_socket(stream_closed, stream_destroyed, SOCK_STREAM, &stream_close_count);
    bool stream_valid = true;

    {
        network_session_manager manager;
        sockaddr_storage_t address = {};
        network_session* registered = nullptr;
        return_t connected = manager.connected((handle_t)4, &address, stream_socket, new socket_context_t(INVALID_SOCKET), &registered);
        stream_valid = stream_valid && (errorcode_t::success == connected) && (nullptr != registered);

        network_session_manager::retirement_batch_t batch;
        manager.take_all_for_retirement(batch);
        manager.begin_retirement(batch);
        stream_valid = stream_valid && (1 == batch.sessions.size()) && batch.datagram_sessions.empty();

        network_session* retiring = batch.sessions.empty() ? nullptr : batch.sessions.begin()->second;
        if (retiring) {
            t_mlfq<network_session> queue;
            return_t late_produce = retiring->produce(&queue, nullptr, 0);
            return_t late_send = retiring->send("x", 1);
            network_session* late_lookup = nullptr;
            return_t find_after_retirement = manager.find((handle_t)4, &late_lookup);
            stream_valid = stream_valid && (errorcode_t::invalid_context == late_produce) && (errorcode_t::invalid_context == late_send) &&
                           (errorcode_t::invalid_context == find_after_retirement) && (nullptr == late_lookup);

            /* The batch owns the former manager reference. */
            retiring->release();
        }
        batch.sessions.clear();
        stream_valid = stream_valid && stream_closed && (1 == stream_close_count);
    }

    stream_socket->release();
    stream_valid = stream_valid && stream_destroyed;

    socket_t datagram_fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    bool datagram_valid = (INVALID_SOCKET != datagram_fd);
    bool dtls_valid = true;
    bool listener_fd_valid = true;
    bool datagram_closed = false;
    bool datagram_destroyed = false;
    uint32 datagram_close_count = 0;
    network_session_lifetime_test_socket* datagram_socket =
        new network_session_lifetime_test_socket(datagram_closed, datagram_destroyed, SOCK_DGRAM, &datagram_close_count);
    datagram_valid = datagram_valid && (INVALID_SOCKET != datagram_fd);

    if (INVALID_SOCKET != datagram_fd) {
        {
            network_session_manager manager;
            network_session* shared_datagram = nullptr;
            return_t lookup = manager.get_dgram_session(&shared_datagram, (handle_t)datagram_fd, datagram_socket, nullptr);
            datagram_valid = datagram_valid && (errorcode_t::success == lookup) && (nullptr != shared_datagram);
            if (shared_datagram) {
                shared_datagram->release();  // release the lookup reference; manager retains the map reference
            }

            network_session_manager::retirement_batch_t batch;
            manager.take_all_for_retirement(batch);
            manager.begin_retirement(batch);
            datagram_valid = datagram_valid && (1 == batch.sessions.size()) && batch.datagram_sessions.empty();

            network_session* retiring = batch.sessions.empty() ? nullptr : batch.sessions.begin()->second;
            if (retiring) {
                t_mlfq<network_session> queue;
                return_t late_produce = retiring->produce(&queue, nullptr, 0);
                bool borrowed_fd_invalid = (nullptr != retiring->socket_info()->event_handle) && (INVALID_SOCKET == retiring->socket_info()->event_handle->fd);
                datagram_valid = datagram_valid && (errorcode_t::invalid_context == late_produce) && borrowed_fd_invalid;
                retiring->release();
            }
            batch.sessions.clear();
            datagram_valid = datagram_valid && datagram_closed && (1 == datagram_close_count);

            int actual_type = 0;
#if defined _WIN32 || defined _WIN64
            int actual_type_length = sizeof(actual_type);
#else
            socklen_t actual_type_length = sizeof(actual_type);
#endif
            int socket_status = ::getsockopt(datagram_fd, SOL_SOCKET, SO_TYPE, (char*)&actual_type, &actual_type_length);
            datagram_valid = datagram_valid && (0 == socket_status) && (SOCK_DGRAM == actual_type);
        }

        datagram_socket->release();
        datagram_valid = datagram_valid && datagram_destroyed;

        bool dtls_closed = false;
        bool dtls_destroyed = false;
        uint32 dtls_close_count = 0;
        network_session_lifetime_test_dtls_socket* dtls_socket = new network_session_lifetime_test_dtls_socket(dtls_closed, dtls_destroyed, &dtls_close_count);
        {
            network_session_manager manager;
            sockaddr_storage_t peer = {};
            network_session* peer_session = nullptr;
            return_t lookup = manager.get_dgram_cookie_session(&peer_session, (handle_t)datagram_fd, &peer, dtls_socket, nullptr);
            dtls_valid = dtls_valid && (errorcode_t::success == lookup) && (nullptr != peer_session);
            if (peer_session) {
                peer_session->release();
            }

            network_session_manager::retirement_batch_t batch;
            manager.take_all_for_retirement(batch);
            manager.begin_retirement(batch);
            dtls_valid = dtls_valid && batch.sessions.empty() && (1 == batch.datagram_sessions.size());

            network_session* retiring = batch.datagram_sessions.empty() ? nullptr : batch.datagram_sessions.begin()->second;
            if (retiring) {
                t_mlfq<network_session> queue;
                return_t late_produce = retiring->produce(&queue, nullptr, 0);
                bool borrowed_fd_invalid = (nullptr != retiring->socket_info()->event_handle) && (INVALID_SOCKET == retiring->socket_info()->event_handle->fd);
                dtls_valid = dtls_valid && (errorcode_t::invalid_context == late_produce) && borrowed_fd_invalid;
                retiring->release();
            }
            batch.datagram_sessions.clear();
            dtls_valid = dtls_valid && dtls_closed && (1 == dtls_close_count);
        }
        dtls_socket->release();
        dtls_valid = dtls_valid && dtls_destroyed;

        int actual_type = 0;
#if defined _WIN32 || defined _WIN64
        int actual_type_length = sizeof(actual_type);
#else
        socklen_t actual_type_length = sizeof(actual_type);
#endif
        int socket_status = ::getsockopt(datagram_fd, SOL_SOCKET, SO_TYPE, (char*)&actual_type, &actual_type_length);
        listener_fd_valid = listener_fd_valid && (0 == socket_status) && (SOCK_DGRAM == actual_type);
#if defined _WIN32 || defined _WIN64
        closesocket(datagram_fd);
#else
        ::close(datagram_fd);
#endif
    } else {
        datagram_socket->release();
    }

    bool valid = stream_valid && datagram_valid && dtls_valid && listener_fd_valid;
    std::string description = "shutdown transfers and retires stream, shared UDP, and peer DTLS manager references exactly once";
    if (false == stream_valid) description += " [stream-retirement]";
    if (false == datagram_valid) description += " [shared-udp-retirement]";
    if (false == dtls_valid) description += " [dtls-peer-retirement]";
    if (false == listener_fd_valid) description += " [listener-fd-preservation]";
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, description.c_str());
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_plain_udp_peer_isolation_and_capacity() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(socket_closed, socket_destroyed, SOCK_DGRAM);
    network_session_peer_isolation_test_protocol protocol;
    network_protocol_group group;
    server_conf conf;
    conf.set(netserver_config_t::serverconf_peer_state_idle_timeout, 1).set(netserver_config_t::serverconf_peer_state_max_entries, 2);

    bool valid = (errorcode_t::success == group.add(&protocol));
    network_session* session = nullptr;
    {
        network_session_manager manager;
        manager.set_server_conf(&conf);
        return_t ret = manager.get_dgram_session(&session, (handle_t)0x2345, socket, nullptr);
        valid = valid && (errorcode_t::success == ret) && (nullptr != session);

        sockaddr_storage_t peer_a = {};
        sockaddr_storage_t peer_a_padding_variant;
        memset(&peer_a_padding_variant, 0xa5, sizeof(peer_a_padding_variant));
        sockaddr_storage_t peer_b = {};
        sockaddr_storage_t peer_c = {};
        sockaddr_in address_a = {};
        sockaddr_in address_b = {};
        sockaddr_in address_c = {};
        address_a.sin_family = AF_INET;
        address_a.sin_port = htons(10001);
        address_a.sin_addr.s_addr = htonl(0x7f000001);
        address_b.sin_family = AF_INET;
        address_b.sin_port = htons(10002);
        address_b.sin_addr.s_addr = htonl(0x7f000001);
        address_c.sin_family = AF_INET;
        address_c.sin_port = htons(10003);
        address_c.sin_addr.s_addr = htonl(0x7f000001);
        memcpy(&peer_a, &address_a, sizeof(address_a));
        memcpy(&peer_a_padding_variant, &address_a, sizeof(address_a));
        memcpy(&peer_b, &address_b, sizeof(address_b));
        memcpy(&peer_c, &address_c, sizeof(address_c));

        /* Compare semantic IPv4 endpoint fields, never sockaddr_storage padding. */
        auto same_ipv4_peer = [](const sockaddr_storage_t& actual, const sockaddr_storage_t& expected) -> bool {
            const sockaddr_in* actual_address = (const sockaddr_in*)&actual;
            const sockaddr_in* expected_address = (const sockaddr_in*)&expected;
            return (AF_INET == actual_address->sin_family) && (AF_INET == expected_address->sin_family) && (actual_address->sin_port == expected_address->sin_port) &&
                   (actual_address->sin_addr.s_addr == expected_address->sin_addr.s_addr);
        };

        auto receive = [&](const sockaddr_storage_t& peer, byte_t value, netstream_data** output) -> return_t {
            return_t produced = session->getnetwork_stream()->get_read_queue().produce(&value, 1, &peer);
            if (errorcode_t::success != produced) {
                return produced;
            }
            return session->consume(&group, output);
        };

        netstream_data* output = nullptr;
        ret = receive(peer_a, 'A', &output);
        valid = valid && (errorcode_t::empty == ret) && (nullptr == output);
        ret = receive(peer_b, 'B', &output);
        valid = valid && (errorcode_t::empty == ret) && (nullptr == output);

        /* A third peer is rejected at capacity, without disturbing A or B. */
        ret = receive(peer_c, 'C', &output);
        valid = valid && (errorcode_t::empty == ret) && (nullptr == output);

        ret = receive(peer_a_padding_variant, '1', &output);
        valid = valid && (errorcode_t::success == ret) && (nullptr != output);
        if (output) {
            sockaddr_storage_t output_addr = {};
            output->get_sockaddr(&output_addr);
            valid = valid && (2 == output->size()) && ('A' == output->content()[0]) && ('1' == output->content()[1]) && same_ipv4_peer(output_addr, peer_a);
            output->release();
            output = nullptr;
        }

        ret = receive(peer_b, '2', &output);
        valid = valid && (errorcode_t::success == ret) && (nullptr != output);
        if (output) {
            sockaddr_storage_t output_addr = {};
            output->get_sockaddr(&output_addr);
            valid = valid && (2 == output->size()) && ('B' == output->content()[0]) && ('2' == output->content()[1]) && same_ipv4_peer(output_addr, peer_b);
            output->release();
            output = nullptr;
        }
        /* After the idle deadline, safe expiry frees capacity for a new peer. */
        network_session_lifecycle_test_access::age_datagram_peers(session);
        ret = receive(peer_c, 'C', &output);
        valid = valid && (errorcode_t::empty == ret) && (nullptr == output);
        ret = receive(peer_c, '3', &output);
        valid = valid && (errorcode_t::success == ret) && (nullptr != output);
        if (output) {
            valid = valid && (2 == output->size()) && ('C' == output->content()[0]) && ('3' == output->content()[1]);
            output->release();
            output = nullptr;
        }
        if (session) {
            session->release();
            session = nullptr;
        }
    }

    valid = valid && (errorcode_t::success == group.remove(&protocol));
    socket->release();
    valid = valid && socket_closed && socket_destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "Plain UDP keeps accumulated input peer-scoped, rejects a third peer at capacity, and preserves active peers");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_plain_udp_expiry_preserves_inflight_peer() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(socket_closed, socket_destroyed, SOCK_DGRAM);
    std::atomic<uint32> parser_calls(0);
    network_session_concurrent_udp_test_protocol protocol(&parser_calls);
    network_protocol_group group;
    server_conf conf;
    conf.set(netserver_config_t::serverconf_peer_state_idle_timeout, 1).set(netserver_config_t::serverconf_peer_state_max_entries, 4);
    bool valid = (errorcode_t::success == group.add(&protocol));

    network_session* session = nullptr;
    {
        network_session_manager manager;
        manager.set_server_conf(&conf);
        return_t ret = manager.get_dgram_session(&session, (handle_t)0x2348, socket, nullptr);
        valid = valid && (errorcode_t::success == ret) && (nullptr != session);

        sockaddr_storage_t peer = {};
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_port = htons(10013);
        address.sin_addr.s_addr = htonl(0x7f000001);
        memcpy(&peer, &address, sizeof(address));

        byte_t first[] = {'A', '0'};
        byte_t second[] = {'A', '1'};
        ret = session->getnetwork_stream()->get_read_queue().produce(first, RTL_NUMBER_OF(first), &peer);
        valid = valid && (errorcode_t::success == ret);

        netstream_data* first_output = nullptr;
        netstream_data* second_output = nullptr;
        return_t first_ret = errorcode_t::unexpected;
        return_t second_ret = errorcode_t::unexpected;
        network_session_lifetime_worker_state first_consumer_state = {};
        first_consumer_state.operation = network_session_lifetime_worker_state::consume_session;
        first_consumer_state.session = session;
        first_consumer_state.group = &group;
        first_consumer_state.message_output = &first_output;
        hotplace::thread first_consumer(network_session_lifetime_worker, &first_consumer_state);
        return_t first_consumer_start = first_consumer.start();
        bool parser_entered = protocol.wait_until_entered();
        valid = valid && parser_entered;

        if (parser_entered) {
            /* Mark the peer idle while the first parser is blocked; its active generation must remain pinned. */
            network_session_lifecycle_test_access::age_datagram_peers(session);
            ret = session->getnetwork_stream()->get_read_queue().produce(second, RTL_NUMBER_OF(second), &peer);
            valid = valid && (errorcode_t::success == ret);
            network_session_lifetime_worker_state second_consumer_state = {};
            second_consumer_state.operation = network_session_lifetime_worker_state::consume_session;
            second_consumer_state.session = session;
            second_consumer_state.group = &group;
            second_consumer_state.message_output = &second_output;
            hotplace::thread second_consumer(network_session_lifetime_worker, &second_consumer_state);
            return_t second_consumer_start = second_consumer.start();
            return_t second_consumer_join = (errorcode_t::success == second_consumer_start) ? second_consumer.join() : second_consumer_start;
            second_ret = (errorcode_t::success == second_consumer_join) ? second_consumer_state.result : second_consumer_join;
            valid = valid && (errorcode_t::empty == second_ret) && (nullptr == second_output) && (1 == parser_calls.load());
        }

        protocol.release_parser();
        return_t first_consumer_join = (errorcode_t::success == first_consumer_start) ? first_consumer.join() : first_consumer_start;
        first_ret = (errorcode_t::success == first_consumer_join) ? first_consumer_state.result : first_consumer_join;
        valid = valid && (errorcode_t::success == first_ret) && (nullptr == second_output) && (2 == parser_calls.load());
        if (first_output) {
            netstream_data* first_unit = first_output;
            netstream_data* second_unit = first_unit->next();
            valid = valid && (nullptr != second_unit) && (nullptr == second_unit->next()) && (2 == first_unit->size()) && ('A' == first_unit->content()[0]) &&
                    ('0' == first_unit->content()[1]) && (2 == second_unit->size()) && ('A' == second_unit->content()[0]) && ('1' == second_unit->content()[1]);
            while (first_output) {
                netstream_data* next = first_output->next();
                first_output->release();
                first_output = next;
            }
        } else {
            valid = false;
        }

        /* After the active generation becomes idle, concurrent admissions must publish only one replacement. */
        network_session_lifecycle_test_access::age_datagram_peers(session);
        byte_t concurrent_a[] = {'A', '2'};
        byte_t concurrent_b[] = {'A', '3'};
        netstream_data* concurrent_output_a = nullptr;
        netstream_data* concurrent_output_b = nullptr;
        return_t concurrent_ret_a = errorcode_t::unexpected;
        return_t concurrent_ret_b = errorcode_t::unexpected;
        network_session_lifetime_thread_gate concurrent_gate;
        network_session_lifetime_worker_state concurrent_state_a = {};
        concurrent_state_a.operation = network_session_lifetime_worker_state::produce_and_consume;
        concurrent_state_a.session = session;
        concurrent_state_a.group = &group;
        concurrent_state_a.message_output = &concurrent_output_a;
        concurrent_state_a.peer = &peer;
        concurrent_state_a.data = concurrent_a;
        concurrent_state_a.gate = &concurrent_gate;
        network_session_lifetime_worker_state concurrent_state_b = concurrent_state_a;
        concurrent_state_b.message_output = &concurrent_output_b;
        concurrent_state_b.data = concurrent_b;
        hotplace::thread concurrent_consumer_a(network_session_lifetime_worker, &concurrent_state_a);
        hotplace::thread concurrent_consumer_b(network_session_lifetime_worker, &concurrent_state_b);
        return_t concurrent_start_a = concurrent_consumer_a.start();
        return_t concurrent_start_b = concurrent_consumer_b.start();
        {
            critical_section_guard guard(concurrent_gate.lock);
            concurrent_gate.released = true;
        }
        concurrent_gate.changed.notify_all();
        return_t concurrent_join_a = (errorcode_t::success == concurrent_start_a) ? concurrent_consumer_a.join() : concurrent_start_a;
        return_t concurrent_join_b = (errorcode_t::success == concurrent_start_b) ? concurrent_consumer_b.join() : concurrent_start_b;
        concurrent_ret_a = (errorcode_t::success == concurrent_join_a) ? concurrent_state_a.result : concurrent_join_a;
        concurrent_ret_b = (errorcode_t::success == concurrent_join_b) ? concurrent_state_b.result : concurrent_join_b;

        valid = valid && (errorcode_t::success == concurrent_ret_a || errorcode_t::empty == concurrent_ret_a) &&
                (errorcode_t::success == concurrent_ret_b || errorcode_t::empty == concurrent_ret_b) && (4 == parser_calls.load());
        size_t concurrent_units = 0;
        bool saw_a2 = false;
        bool saw_a3 = false;
        auto inspect_output = [&](netstream_data* output) {
            while (output) {
                valid = valid && (2 == output->size()) && ('A' == output->content()[0]);
                if (2 == output->size()) {
                    saw_a2 = saw_a2 || ('2' == output->content()[1]);
                    saw_a3 = saw_a3 || ('3' == output->content()[1]);
                }
                ++concurrent_units;
                netstream_data* next = output->next();
                output->release();
                output = next;
            }
        };
        inspect_output(concurrent_output_a);
        inspect_output(concurrent_output_b);
        valid = valid && (2 == concurrent_units) && saw_a2 && saw_a3;

        if (session) {
            session->release();
            session = nullptr;
        }
    }

    valid = valid && (errorcode_t::success == group.remove(&protocol));
    socket->release();
    valid = valid && socket_closed && socket_destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "idle expiry preserves an in-flight peer, then concurrent same-peer admissions publish one replacement generation and deliver both datagrams");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_plain_udp_peer_unregister_inflight_replacement() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(socket_closed, socket_destroyed, SOCK_DGRAM);
    std::atomic<uint32> parser_calls(0);
    network_session_peer_retirement_test_protocol protocol(&parser_calls);
    network_protocol_group group;
    bool valid = (errorcode_t::success == group.add(&protocol));

    network_session* session = nullptr;
    {
        network_session_manager manager;
        return_t ret = manager.get_dgram_session(&session, (handle_t)0x2347, socket, nullptr);
        valid = valid && (errorcode_t::success == ret) && (nullptr != session);

        sockaddr_storage_t peer = {};
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_port = htons(10012);
        address.sin_addr.s_addr = htonl(0x7f000001);
        memcpy(&peer, &address, sizeof(address));

        byte_t failing[] = {'X', '0'};
        byte_t queued[] = {'A', '1'};
        byte_t replacement[] = {'B', '2'};
        ret = session->getnetwork_stream()->get_read_queue().produce(failing, RTL_NUMBER_OF(failing), &peer);
        valid = valid && (errorcode_t::success == ret);

        netstream_data* failed_output = nullptr;
        return_t first_ret = errorcode_t::unexpected;
        network_session_lifetime_worker_state first_consumer_state = {};
        first_consumer_state.operation = network_session_lifetime_worker_state::consume_session;
        first_consumer_state.session = session;
        first_consumer_state.group = &group;
        first_consumer_state.message_output = &failed_output;
        hotplace::thread first_consumer(network_session_lifetime_worker, &first_consumer_state);
        return_t first_consumer_start = first_consumer.start();
        bool parser_entered = protocol.wait_until_entered();
        valid = valid && parser_entered;

        return_t queued_ret = errorcode_t::unexpected;
        if (parser_entered) {
            ret = session->getnetwork_stream()->get_read_queue().produce(queued, RTL_NUMBER_OF(queued), &peer);
            valid = valid && (errorcode_t::success == ret);
            netstream_data* queued_output = nullptr;
            queued_ret = session->consume(&group, &queued_output);
            valid = valid && (errorcode_t::empty == queued_ret) && (nullptr == queued_output);
        }

        protocol.release_parser();
        return_t first_consumer_join = (errorcode_t::success == first_consumer_start) ? first_consumer.join() : first_consumer_start;
        first_ret = (errorcode_t::success == first_consumer_join) ? first_consumer_state.result : first_consumer_join;
        valid = valid && (errorcode_t::empty == first_ret) && (nullptr == failed_output) && (1 == parser_calls.load());

        ret = session->getnetwork_stream()->get_read_queue().produce(replacement, RTL_NUMBER_OF(replacement), &peer);
        valid = valid && (errorcode_t::success == ret);
        netstream_data* replacement_output = nullptr;
        ret = session->consume(&group, &replacement_output);
        valid = valid && (errorcode_t::success == ret) && (nullptr != replacement_output) && (2 == parser_calls.load());
        if (replacement_output) {
            valid = valid && (2 == replacement_output->size()) && ('B' == replacement_output->content()[0]) && ('2' == replacement_output->content()[1]);
            replacement_output->release();
        }

        if (session) {
            session->release();
            session = nullptr;
        }
    }

    valid = valid && (errorcode_t::success == group.remove(&protocol));
    socket->release();
    valid = valid && socket_closed && socket_destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "fatal peer parser failure unregisters only its active generation, drops queued work, and allows a fresh generation for the same peer");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_plain_udp_concurrent_consumer_order() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(socket_closed, socket_destroyed, SOCK_DGRAM);
    network_session_concurrent_udp_test_protocol protocol;
    network_protocol_group group;
    bool valid = (errorcode_t::success == group.add(&protocol));

    network_session* session = nullptr;
    {
        network_session_manager manager;
        return_t ret = manager.get_dgram_session(&session, (handle_t)0x2346, socket, nullptr);
        valid = valid && (errorcode_t::success == ret) && (nullptr != session);

        sockaddr_storage_t peer = {};
        sockaddr_in address = {};
        address.sin_family = AF_INET;
        address.sin_port = htons(10011);
        address.sin_addr.s_addr = htonl(0x7f000001);
        memcpy(&peer, &address, sizeof(address));

        byte_t first[] = {'A', '0'};
        byte_t second[] = {'A', '1'};
        ret = session->getnetwork_stream()->get_read_queue().produce(first, RTL_NUMBER_OF(first), &peer);
        valid = valid && (errorcode_t::success == ret);

        netstream_data* first_output = nullptr;
        netstream_data* second_output = nullptr;
        return_t first_ret = errorcode_t::unexpected;
        return_t second_ret = errorcode_t::unexpected;
        network_session_lifetime_worker_state first_consumer_state = {};
        first_consumer_state.operation = network_session_lifetime_worker_state::consume_session;
        first_consumer_state.session = session;
        first_consumer_state.group = &group;
        first_consumer_state.message_output = &first_output;
        hotplace::thread first_consumer(network_session_lifetime_worker, &first_consumer_state);
        return_t first_consumer_start = first_consumer.start();
        bool parser_entered = protocol.wait_until_entered();
        valid = valid && parser_entered;
        if (parser_entered) {
            ret = session->getnetwork_stream()->get_read_queue().produce(second, RTL_NUMBER_OF(second), &peer);
            valid = valid && (errorcode_t::success == ret);
            network_session_lifetime_worker_state second_consumer_state = {};
            second_consumer_state.operation = network_session_lifetime_worker_state::consume_session;
            second_consumer_state.session = session;
            second_consumer_state.group = &group;
            second_consumer_state.message_output = &second_output;
            hotplace::thread second_consumer(network_session_lifetime_worker, &second_consumer_state);
            return_t second_consumer_start = second_consumer.start();
            return_t second_consumer_join = (errorcode_t::success == second_consumer_start) ? second_consumer.join() : second_consumer_start;
            second_ret = (errorcode_t::success == second_consumer_join) ? second_consumer_state.result : second_consumer_join;
        }

        protocol.release_parser();
        return_t first_consumer_join = (errorcode_t::success == first_consumer_start) ? first_consumer.join() : first_consumer_start;
        first_ret = (errorcode_t::success == first_consumer_join) ? first_consumer_state.result : first_consumer_join;

        valid = valid && (errorcode_t::success == first_ret) && (errorcode_t::empty == second_ret) && (nullptr == second_output);
        if (first_output) {
            netstream_data* first_unit = first_output;
            netstream_data* second_unit = first_unit->next();
            valid = valid && (nullptr != second_unit) && (nullptr == second_unit->next()) && (2 == first_unit->size()) && ('A' == first_unit->content()[0]) &&
                    ('0' == first_unit->content()[1]) && (2 == second_unit->size()) && ('A' == second_unit->content()[0]) && ('1' == second_unit->content()[1]);
            while (first_output) {
                netstream_data* next = first_output->next();
                first_output->release();
                first_output = next;
            }
        } else {
            valid = false;
        }

        if (session) {
            session->release();
            session = nullptr;
        }
    }

    valid = valid && (errorcode_t::success == group.remove(&protocol));
    socket->release();
    valid = valid && socket_closed && socket_destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "concurrent Consumers admit a later same-peer batch while the active parser is blocked, then drain both datagrams in FIFO order");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_plain_udp_concurrent_capacity_admission() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(socket_closed, socket_destroyed, SOCK_DGRAM);
    std::atomic<uint32> parser_calls(0);
    network_session_concurrent_udp_test_protocol protocol(&parser_calls);
    network_protocol_group group;
    server_conf conf;
    conf.set(netserver_config_t::serverconf_peer_state_idle_timeout, 0).set(netserver_config_t::serverconf_peer_state_max_entries, 1);
    bool valid = (errorcode_t::success == group.add(&protocol));

    network_session* session = nullptr;
    {
        network_session_manager manager;
        manager.set_server_conf(&conf);
        return_t ret = manager.get_dgram_session(&session, (handle_t)0x2349, socket, nullptr);
        valid = valid && (errorcode_t::success == ret) && (nullptr != session);

        sockaddr_storage_t peer_a = {};
        sockaddr_storage_t peer_b = {};
        sockaddr_in address_a = {};
        sockaddr_in address_b = {};
        address_a.sin_family = AF_INET;
        address_a.sin_port = htons(10014);
        address_a.sin_addr.s_addr = htonl(0x7f000001);
        address_b.sin_family = AF_INET;
        address_b.sin_port = htons(10015);
        address_b.sin_addr.s_addr = htonl(0x7f000001);
        memcpy(&peer_a, &address_a, sizeof(address_a));
        memcpy(&peer_b, &address_b, sizeof(address_b));

        byte_t first[] = {'A', '0'};
        byte_t second[] = {'B', '0'};
        ret = session->getnetwork_stream()->get_read_queue().produce(first, RTL_NUMBER_OF(first), &peer_a);
        valid = valid && (errorcode_t::success == ret);

        netstream_data* first_output = nullptr;
        return_t first_ret = errorcode_t::unexpected;
        network_session_lifetime_worker_state first_consumer_state = {};
        first_consumer_state.operation = network_session_lifetime_worker_state::consume_session;
        first_consumer_state.session = session;
        first_consumer_state.group = &group;
        first_consumer_state.message_output = &first_output;
        hotplace::thread first_consumer(network_session_lifetime_worker, &first_consumer_state);
        return_t first_consumer_start = first_consumer.start();
        bool parser_entered = protocol.wait_until_entered();
        valid = valid && parser_entered;

        if (parser_entered) {
            /* The first peer is pinned in its parser while a distinct peer races admission. */
            ret = session->getnetwork_stream()->get_read_queue().produce(second, RTL_NUMBER_OF(second), &peer_b);
            valid = valid && (errorcode_t::success == ret);
            netstream_data* second_output = nullptr;
            return_t second_ret = session->consume(&group, &second_output);
            valid = valid && (errorcode_t::empty == second_ret) && (nullptr == second_output) && (1 == parser_calls.load());
        }

        protocol.release_parser();
        return_t first_consumer_join = (errorcode_t::success == first_consumer_start) ? first_consumer.join() : first_consumer_start;
        first_ret = (errorcode_t::success == first_consumer_join) ? first_consumer_state.result : first_consumer_join;
        valid = valid && (errorcode_t::success == first_ret) && (1 == parser_calls.load()) && (nullptr != first_output) && (nullptr == first_output->next());
        if (first_output) {
            sockaddr_storage_t actual_peer = {};
            first_output->get_sockaddr(&actual_peer);
            const sockaddr_in* actual = reinterpret_cast<const sockaddr_in*>(&actual_peer);
            valid = valid && (2 == first_output->size()) && ('A' == first_output->content()[0]) && ('0' == first_output->content()[1]) &&
                    (AF_INET == actual->sin_family) && (address_a.sin_port == actual->sin_port) && (address_a.sin_addr.s_addr == actual->sin_addr.s_addr);
            first_output->release();
        }

        if (session) {
            session->release();
            session = nullptr;
        }
    }

    valid = valid && (errorcode_t::success == group.remove(&protocol));
    socket->release();
    valid = valid && socket_closed && socket_destroyed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a distinct peer is rejected at capacity while another peer is pinned in its parser, without disturbing the active peer");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

class network_datagram_peer_failure_test_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        return (nullptr != stream && 0 != stream_size) ? errorcode_t::success : errorcode_t::more_data;
    }

    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr) override {
        if (nullptr == stream || nullptr == consumed_size || nullptr == state) {
            return errorcode_t::invalid_parameter;
        }
        *consumed_size = 0;
        *state = protocol_state_t::forged;
        if (priority) {
            *priority = 0;
        }
        if (0 == stream->size()) {
            *state = protocol_state_t::data;
            return errorcode_t::more_data;
        }
        if ('A' == reinterpret_cast<const char*>(stream->data())[0]) {
            return errorcode_t::bad_data;
        }
        *consumed_size = 1;
        *state = protocol_state_t::complete;
        return errorcode_t::success;
    }

    const char* protocol_id() const override { return "datagram-peer-failure-probe"; }
};

static return_t test_network_session_datagram_peer_failure_isolation() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(socket_closed, socket_destroyed, SOCK_DGRAM);
    network_session* session = new network_session(socket);
    socket->release();

    network_datagram_peer_failure_test_protocol* protocol = new network_datagram_peer_failure_test_protocol();
    network_protocol_group group;
    return_t ret = group.add(protocol);
    bool valid = (errorcode_t::success == ret);

    sockaddr_storage_t peer_a = {};
    sockaddr_storage_t peer_b = {};
    sockaddr_in* ipv4_a = reinterpret_cast<sockaddr_in*>(&peer_a);
    sockaddr_in* ipv4_b = reinterpret_cast<sockaddr_in*>(&peer_b);
    ipv4_a->sin_family = AF_INET;
    ipv4_a->sin_port = htons(12001);
    ipv4_a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ipv4_b->sin_family = AF_INET;
    ipv4_b->sin_port = htons(12002);
    ipv4_b->sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    byte_t malformed[] = {'A'};
    byte_t valid_message[] = {'B'};
    ret = session->getnetwork_stream()->produce(malformed, RTL_NUMBER_OF(malformed), &peer_a);
    valid = valid && (errorcode_t::success == ret);
    ret = session->getnetwork_stream()->produce(valid_message, RTL_NUMBER_OF(valid_message), &peer_b);
    valid = valid && (errorcode_t::success == ret);

    netstream_data* completed = nullptr;
    ret = session->consume(&group, &completed);
    valid = valid && (errorcode_t::success == ret) && (nullptr != completed);
    size_t completed_count = 0;
    while (completed) {
        netstream_data* current = completed;
        completed = completed->next();
        current->set_next(nullptr);
        valid = valid && (1 == current->size()) && ('B' == current->content()[0]);
        const sockaddr_storage_t* actual_peer = current->get_sockaddr();
        valid = valid && (nullptr != actual_peer) && (reinterpret_cast<const sockaddr_in*>(actual_peer)->sin_port == ipv4_b->sin_port);
        ++completed_count;
        current->release();
    }
    valid = valid && (1 == completed_count);

    /* A malformed datagram from one peer must not turn into a listener-level error. */
    ret = session->getnetwork_stream()->produce(malformed, RTL_NUMBER_OF(malformed), &peer_a);
    valid = valid && (errorcode_t::success == ret);
    completed = nullptr;
    ret = session->consume(&group, &completed);
    valid = valid && (errorcode_t::empty == ret) && (nullptr == completed);

    ret = group.remove(protocol);
    valid = valid && (errorcode_t::success == ret);
    int protocol_release = protocol->release();
    valid = valid && (0 == protocol_release);

    int session_release = session->release();
    valid = valid && (0 == session_release) && socket_destroyed && (false == socket_closed);

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a malformed Datagram Peer is retired locally while valid peers and the shared UDP listener continue");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_datagram_peer_options_propagation() {
    bool closed = false;
    bool destroyed = false;
    network_session_lifetime_test_socket* server_socket = new network_session_lifetime_test_socket(closed, destroyed, SOCK_DGRAM);
    server_conf conf;
    bool valid = (300 == conf.get(netserver_config_t::serverconf_peer_state_idle_timeout));
    valid = valid && (4096 == conf.get(netserver_config_t::serverconf_peer_state_max_entries));

    conf.set(netserver_config_t::serverconf_peer_state_idle_timeout, 1).set(netserver_config_t::serverconf_peer_state_max_entries, 1);

    {
        network_session_manager manager;
        manager.set_server_conf(&conf);
        network_session* session = nullptr;
        return_t ret = manager.get_dgram_session(&session, (handle_t)0x1234, server_socket, nullptr);
        valid = valid && (errorcode_t::success == ret) && (nullptr != session);

        if (session) {
            sockaddr_storage_t peer_a = {};
            sockaddr_storage_t peer_b = {};
            sockaddr_in* ipv4_a = reinterpret_cast<sockaddr_in*>(&peer_a);
            sockaddr_in* ipv4_b = reinterpret_cast<sockaddr_in*>(&peer_b);
            ipv4_a->sin_family = AF_INET;
            ipv4_a->sin_port = htons(11001);
            ipv4_a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            ipv4_b->sin_family = AF_INET;
            ipv4_b->sin_port = htons(11002);
            ipv4_b->sin_addr.s_addr = htonl(INADDR_LOOPBACK);

            network_server_shutdown_protocol* protocol = new network_server_shutdown_protocol(nullptr);
            network_protocol_group group;
            ret = group.add(protocol);
            valid = valid && (errorcode_t::success == ret);

            byte_t first[] = {'A'};
            byte_t second[] = {'B'};
            ret = session->getnetwork_stream()->produce(first, RTL_NUMBER_OF(first), &peer_a);
            valid = valid && (errorcode_t::success == ret);
            ret = session->getnetwork_stream()->produce(second, RTL_NUMBER_OF(second), &peer_b);
            valid = valid && (errorcode_t::success == ret);

            netstream_data* completed = nullptr;
            ret = session->consume(&group, &completed);
            valid = valid && (errorcode_t::success == ret) && (nullptr != completed);
            size_t completed_count = 0;
            if (completed) {
                netstream_data* current = completed;
                completed = nullptr;
                while (current) {
                    netstream_data* next = current->next();
                    current->set_next(nullptr);
                    valid = valid && (1 == current->size()) && ('A' == current->content()[0]);
                    const sockaddr_storage_t* actual_peer = current->get_sockaddr();
                    valid = valid && (nullptr != actual_peer) && (reinterpret_cast<const sockaddr_in*>(actual_peer)->sin_port == ipv4_a->sin_port);
                    ++completed_count;
                    current->release();
                    current = next;
                }
            }
            valid = valid && (1 == completed_count);

            /* The configured one-second idle timeout retires peer A before peer B is admitted. */
            network_session_lifecycle_test_access::age_datagram_peers(session);
            ret = session->getnetwork_stream()->produce(second, RTL_NUMBER_OF(second), &peer_b);
            valid = valid && (errorcode_t::success == ret);
            completed = nullptr;
            ret = session->consume(&group, &completed);
            valid = valid && (errorcode_t::success == ret) && (nullptr != completed);
            if (completed) {
                valid = valid && (1 == completed->size()) && ('B' == completed->content()[0]);
                const sockaddr_storage_t* actual_peer = completed->get_sockaddr();
                valid = valid && (nullptr != actual_peer) && (reinterpret_cast<const sockaddr_in*>(actual_peer)->sin_port == ipv4_b->sin_port);
                completed->release();
            }

            group.clear();
            protocol->release();
            session->release();
        }
    }

    server_socket->release();
    /* Session retirement closes the invalidated borrowed socket-context wrapper; it must not close the listener descriptor. */
    valid = valid && destroyed && closed;
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "server_conf peer capacity rejects a second active peer, idle expiry permits later admission, and retirement releases the borrowed wrapper");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_completion_defers_context_retirement() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    uint32 close_count = 0;
    network_session_lifetime_test_socket* server_socket = new network_session_lifetime_test_socket(socket_closed, socket_destroyed, SOCK_STREAM, &close_count);
    network_session* session = new network_session(server_socket);
    sockaddr_storage_t address = {};
    return_t connected = session->connected((handle_t)0x44, &address, new socket_context_t(INVALID_SOCKET));
    bool valid = (errorcode_t::success == connected);

    if (valid) {
        /*
         * Model an outstanding operation completion racing an active callback.
         * The callback gate remains held until the completion has released its
         * operation pin; Adapter context cleanup must wait for the explicit
         * callback-ordered retirement request.
         */
        network_session_lifecycle_test_access::pin_io_operation(session);
        auto callback_guard = network_session_lifecycle_test_access::lock_callback_dispatch(session);
        valid = network_session_lifecycle_test_access::begin_retirement(session);

        network_session_lifetime_worker_state completion_state = {};
        completion_state.operation = network_session_lifetime_worker_state::complete_operation;
        completion_state.session = session;
        hotplace::thread completion(network_session_lifetime_worker, &completion_state);
        return_t completion_result = run_network_session_lifetime_worker(completion, completion_state);
        valid = valid && (errorcode_t::success == completion_result);

        valid = valid && (false == socket_closed) && (0 == close_count);
        callback_guard.unlock();

        network_session_lifecycle_test_access::retire_socket_context(session);
        valid = valid && socket_closed && (1 == close_count);
    }

    int session_release = session->release();
    int socket_release = server_socket->release();
    valid = valid && (0 == session_release) && (0 == socket_release) && socket_destroyed && (1 == close_count);

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "an I/O completion cannot release the Adapter context before callback-ordered retirement requests cleanup");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

void testcase_network_session_lifetime() {
    _test_case.begin("network session lifetime");
    // Begin with Session registration, failed-adoption rollback, and independent reference leases.
    test_network_session_manager_lookup_lease();
    test_network_session_manager_connected_failure_rollback();
    test_network_session_callback_lease();

    // Advance to manager-wide retirement and completion/callback ordering.
    test_network_session_manager_shutdown_retirement();
    test_network_session_completion_defers_context_retirement();
#if defined __linux__
    test_network_session_find_retirement_race();
#endif

    // DTLS peer lifecycle: unregister, failed-handshake rollback, then concurrent peer handshakes.
    test_network_session_manager_dtls_peer_unregister();
    test_network_session_manager_dtls_handshake_failure_rollback();
    test_network_session_manager_dtls_handshakes_are_peer_concurrent();

    // Shared UDP peer state: configuration, isolation/capacity, failure, expiry, replacement, concurrency.
    test_network_session_datagram_peer_options_propagation();
    test_network_session_plain_udp_peer_isolation_and_capacity();
    test_network_session_datagram_peer_failure_isolation();
    test_network_session_plain_udp_expiry_preserves_inflight_peer();
    test_network_session_plain_udp_peer_unregister_inflight_replacement();
    test_network_session_plain_udp_concurrent_consumer_order();
    test_network_session_plain_udp_concurrent_capacity_admission();
}
