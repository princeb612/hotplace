/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_network_session_protocol.cpp
 * @desc Stateless Protocol dispatch, parser progress, and registration ownership.
 *
 * Scenario progression:
 *   1. Check the input queue's node-transfer and empty-input contract.
 *   2. Separate shared Protocol definitions from per-Session protocol state.
 *   3. Reclassify a Session stream when newly accumulated bytes identify a
 *      different protocol, and preserve parser progress across partial input.
 *   4. Verify candidate/registered Protocol references survive concurrent use
 *      and registration changes.
 *   5. Verify a failed target can be retried from the original input, while a
 *      successful target consumes only its prefix and preserves the suffix.
 *
 * Protocol definitions are shared and stateless; parser/session state belongs
 *   to the Session stream. The cases use production dispatch rather than a
 *   parallel test-only parser implementation.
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

class network_stream_dispatch_failure_test_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    explicit network_stream_dispatch_failure_test_protocol(int& calls) : _calls(calls) {}

    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority = nullptr) override {
        if ((nullptr == stream) || (nullptr == consumed_size) || (nullptr == state)) {
            return errorcode_t::invalid_parameter;
        }
        ++_calls;
        if (stream->size() < 4) {
            *consumed_size = 0;
            *state = protocol_state_t::data;
            return errorcode_t::more_data;
        }
        *consumed_size = 4;
        *state = protocol_state_t::complete;
        if (priority) {
            *priority = 7;
        }
        return errorcode_t::success;
    }

    const char* protocol_id() const override { return "stream-dispatch-failure"; }

   private:
    int& _calls;
};

class network_stream_dispatch_failure_test_target : public protocol_stream {
   public:
    network_stream_dispatch_failure_test_target() : _fail(true), _calls(0) {}

    return_t produce(byte_t* buf_read, size_t size_buf_read, const sockaddr_storage_t* addr = nullptr) override {
        (void)buf_read;
        (void)size_buf_read;
        (void)addr;
        ++_calls;
        if (_fail) {
            return errorcode_t::invalid_context;
        }
        _received.append((const char*)buf_read, size_buf_read);
        return errorcode_t::success;
    }

    void allow_produce() { _fail = false; }
    int calls() const { return _calls; }
    const std::string& received() const { return _received; }

   private:
    bool _fail;
    int _calls;
    std::string _received;
};

class network_protocol_progress_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    network_protocol_progress_protocol(std::atomic<uint32>* destroyed, std::atomic<uint32>* parser_calls) : _destroyed(destroyed), _parser_calls(parser_calls) {}
    ~network_protocol_progress_protocol() override {
        if (_destroyed) {
            _destroyed->fetch_add(1);
        }
    }

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        return (nullptr != stream && 0 != stream_size) ? errorcode_t::success : errorcode_t::more_data;
    }

    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority) override {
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
        if (stream->size() >= 2) {
            *consumed_size = 2;
            *state = protocol_state_t::complete;
            return errorcode_t::success;
        }
        return errorcode_t::more_data;
    }

    const char* protocol_id() const override { return "protocol-progress-probe"; }

   private:
    std::atomic<uint32>* _destroyed;
    std::atomic<uint32>* _parser_calls;
};

class network_protocol_group_candidate_test_protocol : public network_protocol {
   public:
    network_protocol_group_candidate_test_protocol(const char* id, bool defer_one_byte, std::atomic<uint32>* destroyed)
        : _id(id), _defer_one_byte(defer_one_byte), _destroyed(destroyed) {}

    ~network_protocol_group_candidate_test_protocol() override {
        if (_destroyed) {
            _destroyed->fetch_add(1);
        }
    }

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        if (nullptr == stream || 0 == stream_size) {
            return errorcode_t::more_data;
        }
        if (_defer_one_byte && 1 == stream_size) {
            return errorcode_t::more_data;
        }
        return _defer_one_byte ? static_cast<return_t>(errorcode_t::not_supported) : static_cast<return_t>(errorcode_t::success);
    }

    const char* protocol_id() const override { return _id; }

   private:
    const char* _id;
    bool _defer_one_byte;
    std::atomic<uint32>* _destroyed;
};

/*
 * Standalone Protocol Session child-data ownership:
 *
 *   network_protocol_session
 *       └─ zero or more network_session_data children
 *
 * The collection is independent of Protocol parser progress and Network Session
 * Protocol selection. Transport output/control records are owned by network_session.
 */
class network_protocol_session_test_data : public network_session_data {
   public:
    explicit network_protocol_session_test_data(std::atomic<uint32>* destroyed) : _destroyed(destroyed) {}
    ~network_protocol_session_test_data() override {
        if (_destroyed) {
            _destroyed->fetch_add(1);
        }
    }

   private:
    std::atomic<uint32>* _destroyed;
};

static return_t test_network_protocol_session_object_model() {
    std::atomic<uint32> session_data_destroyed(0);
    bool valid = true;
    {
        network_protocol_session session;
        network_protocol_session_test_data* first = new network_protocol_session_test_data(&session_data_destroyed);
        network_protocol_session_test_data* second = new network_protocol_session_test_data(&session_data_destroyed);

        return_t ret = session.add_session_data(first);
        valid = valid && (errorcode_t::success == ret);
        ret = session.add_session_data(first);
        valid = valid && (errorcode_t::already_exist == ret);
        ret = session.add_session_data(second);
        valid = valid && (errorcode_t::success == ret);
        valid = valid && (0 == session_data_destroyed.load());

        ret = session.remove_session_data(first);
        valid = valid && (errorcode_t::success == ret) && (1 == session_data_destroyed.load());
        ret = session.clear_session_data();
        valid = valid && (errorcode_t::success == ret) && (2 == session_data_destroyed.load());
        ret = session.clear_session_data();
        valid = valid && (errorcode_t::success == ret) && (2 == session_data_destroyed.load());

        network_protocol_session_test_data* final_data = new network_protocol_session_test_data(&session_data_destroyed);
        ret = session.add_session_data(final_data);
        valid = valid && (errorcode_t::success == ret) && (2 == session_data_destroyed.load());
    }

    valid = valid && (3 == session_data_destroyed.load());
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "standalone Protocol Session preserves child-data add, duplicate, remove, clear, repeated-clear, and add-after-clear lifetime behavior");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_session_stream_protocol_reclassification() {
    bool socket_closed = false;
    bool socket_destroyed = false;
    std::atomic<uint32> protocol_destroyed(0);

    network_session_lifetime_test_socket* socket = new network_session_lifetime_test_socket(socket_closed, socket_destroyed);
    network_server_shutdown_protocol* protocol = new network_server_shutdown_protocol(&protocol_destroyed);
    network_session* session = new network_session(socket);
    socket->release();

    network_protocol_group group;
    bool valid = (errorcode_t::success == group.add(protocol));

    /*
     * Exercise the complete inbound queue chain rather than injecting directly
     * into the cleartext stage:
     *
     *   Session::produce -> wire_stream.read_queue
     *     -> selected server_socket adapter -> network_stream.read_queue
     *     -> Protocol dispatcher -> protocol_stream.read_queue
     *     -> completed message returned to the consumer
     */
    t_mlfq<network_session> work_queue;
    netstream_data* message = nullptr;
    int queue_priority = 0;
    network_session* queued_session = nullptr;

    const byte_t first_data[] = {'A'};
    return_t ret = session->produce(&work_queue, (byte_t*)first_data, RTL_NUMBER_OF(first_data));
    valid = valid && (errorcode_t::success == ret) && session->getwire_stream()->ready();
    ret = session->consume(&group, &message);
    valid = valid && (errorcode_t::success == ret) && (nullptr != message);
    if (message) {
        valid = valid && (1 == message->size()) && ('A' == message->content()[0]);
        message->release();
        message = nullptr;
    }
    valid = valid && (false == session->getwire_stream()->ready()) && (false == session->getnetwork_stream()->ready());
    return_t queue_ret = work_queue.pop(&queue_priority, &queued_session, 0);
    valid = valid && (errorcode_t::success == queue_ret) && (session == queued_session);
    if (queued_session) {
        queued_session->release();
        queued_session = nullptr;
    }

    ret = group.remove(protocol);
    valid = valid && (errorcode_t::success == ret);
    int caller_protocol_release = protocol->release();
    valid = valid && (0 == caller_protocol_release) && (1 == protocol_destroyed.load());

    const byte_t second_data[] = {'B'};
    ret = session->produce(&work_queue, (byte_t*)second_data, RTL_NUMBER_OF(second_data));
    valid = valid && (errorcode_t::success == ret) && session->getwire_stream()->ready();
    ret = session->consume(&group, &message);
    valid = valid && (errorcode_t::success == ret) && (nullptr != message);
    if (message) {
        valid = valid && (1 == message->size()) && ('B' == message->content()[0]);
        message->release();
        message = nullptr;
    }
    valid = valid && (false == session->getwire_stream()->ready()) && (false == session->getnetwork_stream()->ready());
    queue_ret = work_queue.pop(&queue_priority, &queued_session, 0);
    valid = valid && (errorcode_t::success == queue_ret) && (session == queued_session);
    if (queued_session) {
        queued_session->release();
    }

    int session_release = session->release();
    valid = valid && (0 == session_release) && (1 == protocol_destroyed.load());
    valid = valid && (true == socket_destroyed) && (false == socket_closed);

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "stream input is classified against the current registry on each parse call; no Protocol reference is retained by Network Session");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_protocol_accumulated_input_progress() {
    std::atomic<uint32> protocol_destroyed(0);
    std::atomic<uint32> parser_calls(0);
    network_protocol_progress_protocol* protocol = new network_protocol_progress_protocol(&protocol_destroyed, &parser_calls);
    network_protocol_group group;
    bool valid = (errorcode_t::success == group.add(protocol));

    network_stream source;
    protocol_stream target;
    network_protocol_dispatcher dispatcher;

    const byte_t first_data[] = {'A'};
    return_t ret = source.produce((byte_t*)first_data, RTL_NUMBER_OF(first_data));
    valid = valid && (errorcode_t::success == ret);
    ret = dispatcher.read(&group, &source, &target);
    /* The parser reports more_data internally; dispatch success means the input was accepted and retained. */
    valid = valid && (errorcode_t::success == ret) && source.ready() && (1 == parser_calls.load());

    const byte_t second_data[] = {'B', 'C'};
    ret = source.produce((byte_t*)second_data, RTL_NUMBER_OF(second_data));
    valid = valid && (errorcode_t::success == ret);
    ret = dispatcher.read(&group, &source, &target);
    /* The parser reports more_data internally; dispatch success means the input was accepted and retained. */
    valid = valid && (errorcode_t::success == ret) && source.ready() && (3 == parser_calls.load());

    netstream_data* message = nullptr;
    ret = target.consume(&message);
    valid = valid && (errorcode_t::success == ret) && (nullptr != message);
    if (message) {
        valid = valid && (2 == message->size()) && ('A' == message->content()[0]) && ('B' == message->content()[1]);
        message->release();
        message = nullptr;
    }

    const byte_t fourth_data[] = {'D'};
    ret = source.produce((byte_t*)fourth_data, RTL_NUMBER_OF(fourth_data));
    valid = valid && (errorcode_t::success == ret);
    ret = dispatcher.read(&group, &source, &target);
    valid = valid && (errorcode_t::success == ret) && (false == source.ready()) && (4 == parser_calls.load());

    ret = target.consume(&message);
    valid = valid && (errorcode_t::success == ret) && (nullptr != message);
    if (message) {
        valid = valid && (2 == message->size()) && ('C' == message->content()[0]) && ('D' == message->content()[1]);
        message->release();
    }

    ret = group.remove(protocol);
    valid = valid && (errorcode_t::success == ret);
    int caller_protocol_release = protocol->release();
    valid = valid && (0 == caller_protocol_release) && (1 == protocol_destroyed.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "shared stateless Protocol parses accumulated input and preserves the exact suffix without per-Session parser state");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_protocol_group_candidate_reference_lifetime() {
    std::atomic<uint32> deferred_destroyed(0);
    std::atomic<uint32> definite_destroyed(0);
    network_protocol_group group;
    network_protocol_group_candidate_test_protocol* deferred = new network_protocol_group_candidate_test_protocol("a-deferred", true, &deferred_destroyed);
    network_protocol_group_candidate_test_protocol* definite = new network_protocol_group_candidate_test_protocol("b-definite", false, &definite_destroyed);

    bool valid = (errorcode_t::success == group.add(deferred)) && (errorcode_t::success == group.add(definite));
    byte_t partial[] = {'B'};
    network_protocol* found = nullptr;
    return_t ret = group.is_kind_of(partial, RTL_NUMBER_OF(partial), &found);
    valid = valid && (errorcode_t::more_data == ret) && (nullptr == found);

    byte_t complete[] = {'B', '!'};
    ret = group.is_kind_of(complete, RTL_NUMBER_OF(complete), &found);
    valid = valid && (errorcode_t::success == ret) && (definite == found);
    if (found) {
        found->release();
        found = nullptr;
    }

    ret = group.remove(deferred);
    valid = valid && (errorcode_t::success == ret);
    int deferred_release = deferred->release();
    valid = valid && (0 == deferred_release) && (1 == deferred_destroyed.load());

    ret = group.remove(definite);
    valid = valid && (errorcode_t::success == ret);
    int definite_release = definite->release();
    valid = valid && (0 == definite_release) && (1 == definite_destroyed.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "a later definite Protocol match is not retained when an earlier candidate needs more data; only a returned match owns a caller reference");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_protocol_group_registration_lifecycle() {
    std::atomic<uint32> first_destroyed(0);
    std::atomic<uint32> conflicting_destroyed(0);
    network_protocol_group group;
    network_server_shutdown_protocol* first = new network_server_shutdown_protocol(&first_destroyed);
    network_server_shutdown_protocol* conflicting = new network_server_shutdown_protocol(&conflicting_destroyed);
    network_protocol* found = first;
    return_t ret = group.add(first);
    bool valid = (errorcode_t::success == ret);

    ret = group.add(first);
    valid = valid && (errorcode_t::success == ret);

    ret = group.add(conflicting);
    valid = valid && (errorcode_t::already_exist == ret);

    ret = group.remove(conflicting);
    valid = valid && (errorcode_t::not_found == ret);

    ret = group.find("shutdown-probe", &found);
    valid = valid && (errorcode_t::success == ret) && (first == found);
    if (found) {
        found->release();
    }

    ret = group.remove(first);
    valid = valid && (errorcode_t::success == ret) && group.empty();

    found = first;
    ret = group.find("shutdown-probe", &found);
    valid = valid && (errorcode_t::not_found == ret) && (nullptr == found);

    ret = group.add(first);
    valid = valid && (errorcode_t::success == ret);
    ret = group.clear();
    valid = valid && (errorcode_t::success == ret) && group.empty();
    ret = group.clear();
    valid = valid && (errorcode_t::success == ret) && group.empty();

    found = first;
    ret = group.is_kind_of(nullptr, 0, &found);
    valid = valid && (errorcode_t::not_supported == ret) && (nullptr == found);

    int first_release = first->release();
    int conflicting_release = conflicting->release();
    valid = valid && (0 == first_release) && (0 == conflicting_release);
    valid = valid && (1 == first_destroyed.load()) && (1 == conflicting_destroyed.load());

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "protocol registration rejects ID collisions, removes only the exact object, and releases each registry reference once");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

class network_protocol_concurrent_test_protocol : public network_protocol {
   public:
    network_protocol_concurrent_test_protocol(std::atomic<uint32>* active, std::atomic<uint32>* max_active, std::atomic<uint32>* timeouts,
                                              critical_section* rendezvous_lock, std::condition_variable_any* rendezvous, uint32* entered, std::atomic<uint32>* destroyed)
        : _active(active),
          _max_active(max_active),
          _timeouts(timeouts),
          _rendezvous_lock(rendezvous_lock),
          _rendezvous(rendezvous),
          _entered(entered),
          _destroyed(destroyed) {}

    ~network_protocol_concurrent_test_protocol() override {
        if (_destroyed) {
            _destroyed->fetch_add(1);
        }
    }

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        return (nullptr != stream && 0 != stream_size) ? errorcode_t::success : errorcode_t::more_data;
    }

    return_t read_stream(basic_stream* stream, size_t* consumed_size, protocol_state_t* state, int* priority) override {
        if (nullptr == stream || nullptr == consumed_size || nullptr == state) {
            return errorcode_t::invalid_parameter;
        }

        uint32 active = _active->fetch_add(1) + 1;
        uint32 observed = _max_active->load();
        while (observed < active) {
            if (_max_active->compare_exchange_weak(observed, active)) {
                break;
            }
        }

        bool rendezvous_complete = false;
        {
            critical_section_guard critical_guard(*_rendezvous_lock, false);
            std::unique_lock<critical_section_guard> guard(critical_guard);
            ++(*_entered);
            _rendezvous->notify_all();
            rendezvous_complete = _rendezvous->wait_for(guard, std::chrono::seconds(5), [this]() { return 2 <= *_entered; });
        }
        if (false == rendezvous_complete) {
            _timeouts->fetch_add(1);
        }

        _active->fetch_sub(1);
        *consumed_size = stream->size();
        *state = protocol_state_t::complete;
        if (priority) {
            *priority = 0;
        }
        return errorcode_t::success;
    }

    const char* protocol_id() const override { return "shared-protocol-concurrent"; }

   private:
    std::atomic<uint32>* _active;
    std::atomic<uint32>* _max_active;
    std::atomic<uint32>* _timeouts;
    critical_section* _rendezvous_lock;
    std::condition_variable_any* _rendezvous;
    uint32* _entered;
    std::atomic<uint32>* _destroyed;
};

static return_t test_network_protocol_shared_definition_parses_concurrently() {
    bool socket_a_closed = false;
    bool socket_a_destroyed = false;
    bool socket_b_closed = false;
    bool socket_b_destroyed = false;
    std::atomic<uint32> protocol_destroyed(0);
    std::atomic<uint32> active(0);
    std::atomic<uint32> max_active(0);
    std::atomic<uint32> timeouts(0);
    critical_section rendezvous_lock;
    std::condition_variable_any rendezvous;
    uint32 entered = 0;

    network_protocol_concurrent_test_protocol* protocol =
        new network_protocol_concurrent_test_protocol(&active, &max_active, &timeouts, &rendezvous_lock, &rendezvous, &entered, &protocol_destroyed);
    network_session_lifetime_test_socket* socket_a = new network_session_lifetime_test_socket(socket_a_closed, socket_a_destroyed);
    network_session_lifetime_test_socket* socket_b = new network_session_lifetime_test_socket(socket_b_closed, socket_b_destroyed);
    network_session* session_a = new network_session(socket_a);
    network_session* session_b = new network_session(socket_b);
    socket_a->release();
    socket_b->release();

    network_protocol_group group;
    bool registered = (errorcode_t::success == group.add(protocol));
    byte_t input_a = 'A';
    byte_t input_b = 'B';
    bool input_ready = registered && (errorcode_t::success == session_a->getnetwork_stream()->produce(&input_a, 1)) &&
                       (errorcode_t::success == session_b->getnetwork_stream()->produce(&input_b, 1));

    netstream_data* message_a = nullptr;
    netstream_data* message_b = nullptr;
    return_t result_a = errorcode_t::invalid_context;
    return_t result_b = errorcode_t::invalid_context;
    if (input_ready) {
        struct consume_worker_state {
            network_session* session;
            network_protocol_group* group;
            netstream_data** output;
            return_t result;
        };
        auto consume_worker = [](void* parameter) -> return_t {
            consume_worker_state* state = static_cast<consume_worker_state*>(parameter);
            if ((nullptr == state) || (nullptr == state->session) || (nullptr == state->group) || (nullptr == state->output)) {
                return errorcode_t::invalid_parameter;
            }
            state->result = state->session->consume(state->group, state->output);
            return state->result;
        };
        consume_worker_state state_a = {session_a, &group, &message_a, errorcode_t::invalid_context};
        consume_worker_state state_b = {session_b, &group, &message_b, errorcode_t::invalid_context};
        hotplace::thread consumer_a(consume_worker, &state_a);
        hotplace::thread consumer_b(consume_worker, &state_b);
        const return_t start_a = consumer_a.start();
        const return_t start_b = (errorcode_t::success == start_a) ? consumer_b.start() : start_a;
        const return_t join_a = (errorcode_t::success == start_a) ? consumer_a.join() : start_a;
        const return_t join_b = (errorcode_t::success == start_b) ? consumer_b.join() : start_b;
        result_a = (errorcode_t::success == start_a && errorcode_t::success == join_a) ? state_a.result : start_a;
        result_b = (errorcode_t::success == start_b && errorcode_t::success == join_b) ? state_b.result : start_b;
    }

    bool messages_valid = (errorcode_t::success == result_a) && (errorcode_t::success == result_b) && (nullptr != message_a) && (nullptr != message_b) &&
                          (1 == message_a->size()) && (1 == message_b->size()) && ('A' == message_a->content()[0]) && ('B' == message_b->content()[0]);
    if (message_a) {
        message_a->release();
    }
    if (message_b) {
        message_b->release();
    }

    bool removed = registered && (errorcode_t::success == group.remove(protocol));
    int protocol_release = protocol->release();
    int session_a_release = session_a->release();
    int session_b_release = session_b->release();

    bool valid = input_ready && messages_valid && removed && (0 == protocol_release) && (1 == protocol_destroyed.load()) && (2 == max_active.load()) &&
                 (0 == timeouts.load()) && (0 == active.load()) && (0 == session_a_release) && (0 == session_b_release) && socket_a_destroyed && socket_b_destroyed &&
                 (false == socket_a_closed) && (false == socket_b_closed);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "one registered stateless Protocol parses two independent Network Sessions concurrently without per-Session parser state");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

class network_protocol_boundary_test_protocol : public network_protocol {
   public:
    using network_protocol::read_stream;

    network_protocol_boundary_test_protocol(char prefix, const char* id, std::atomic<uint32>* parser_calls, std::atomic<uint32>* destroyed)
        : _prefix(prefix), _id(id), _parser_calls(parser_calls), _destroyed(destroyed) {}

    ~network_protocol_boundary_test_protocol() override {
        if (_destroyed) {
            _destroyed->fetch_add(1);
        }
    }

    return_t is_kind_of(void* stream, size_t stream_size) const override {
        if ((nullptr == stream) || (0 == stream_size)) {
            return errorcode_t::more_data;
        }
        return (_prefix == *(const byte_t*)stream) ? static_cast<return_t>(errorcode_t::success) : static_cast<return_t>(errorcode_t::not_supported);
    }

    return_t read_stream(basic_stream* stream, network_protocol_parse_result_t* result) override {
        if (nullptr == stream || nullptr == result) {
            return errorcode_t::invalid_parameter;
        }
        *result = network_protocol_parse_result_t();
        if (0 == stream->size()) {
            result->state = protocol_state_t::data;
            return errorcode_t::more_data;
        }
        if (_parser_calls) {
            _parser_calls->fetch_add(1);
        }
        result->consumed_size = 1;
        result->state = protocol_state_t::complete;
        return errorcode_t::success;
    }

    const char* protocol_id() const override { return _id; }

   private:
    char _prefix;
    const char* _id;
    std::atomic<uint32>* _parser_calls;
    std::atomic<uint32>* _destroyed;
};

static return_t test_network_protocol_definitions_are_shared_and_stateless() {
    bool socket_a1_closed = false;
    bool socket_a1_destroyed = false;
    bool socket_a2_closed = false;
    bool socket_a2_destroyed = false;
    bool socket_b_closed = false;
    bool socket_b_destroyed = false;
    std::atomic<uint32> alpha_destroyed(0);
    std::atomic<uint32> beta_destroyed(0);
    std::atomic<uint32> alpha_parser_calls(0);
    std::atomic<uint32> beta_parser_calls(0);

    network_protocol_boundary_test_protocol* alpha = new network_protocol_boundary_test_protocol('A', "stateless-alpha", &alpha_parser_calls, &alpha_destroyed);
    network_protocol_boundary_test_protocol* beta = new network_protocol_boundary_test_protocol('B', "stateless-beta", &beta_parser_calls, &beta_destroyed);
    network_session_lifetime_test_socket* socket_a1 = new network_session_lifetime_test_socket(socket_a1_closed, socket_a1_destroyed);
    network_session_lifetime_test_socket* socket_a2 = new network_session_lifetime_test_socket(socket_a2_closed, socket_a2_destroyed);
    network_session_lifetime_test_socket* socket_b = new network_session_lifetime_test_socket(socket_b_closed, socket_b_destroyed);
    network_session* session_a1 = new network_session(socket_a1);
    network_session* session_a2 = new network_session(socket_a2);
    network_session* session_b = new network_session(socket_b);
    socket_a1->release();
    socket_a2->release();
    socket_b->release();

    network_protocol_group group;
    bool valid = (errorcode_t::success == group.add(alpha)) && (errorcode_t::success == group.add(beta));

    auto consume_one = [&](network_session* session, byte_t value) -> bool {
        return_t result = session->getnetwork_stream()->produce(&value, 1);
        netstream_data* message = nullptr;
        if (errorcode_t::success == result) {
            result = session->consume(&group, &message);
        }
        bool consumed = (errorcode_t::success == result) && (nullptr != message) && (1 == message->size()) && (value == message->content()[0]);
        if (message) {
            message->release();
        }
        return consumed;
    };

    valid = valid && consume_one(session_a1, 'A');
    valid = valid && consume_one(session_a2, 'A');
    valid = valid && consume_one(session_b, 'B');
    valid = valid && (2 == alpha_parser_calls.load()) && (1 == beta_parser_calls.load());

    /* The next parse on an existing Network Session must reclassify its current input. */
    return_t ret = group.remove(alpha);
    valid = valid && (errorcode_t::success == ret);
    int alpha_release = alpha->release();
    valid = valid && (0 == alpha_release) && (1 == alpha_destroyed.load());

    valid = valid && consume_one(session_a1, 'B');
    valid = valid && (2 == beta_parser_calls.load()) && (2 == alpha_parser_calls.load());

    ret = group.remove(beta);
    valid = valid && (errorcode_t::success == ret);
    int beta_release = beta->release();
    valid = valid && (0 == beta_release) && (1 == beta_destroyed.load());

    int release_a1 = session_a1->release();
    int release_a2 = session_a2->release();
    int release_b = session_b->release();
    valid = valid && (0 == release_a1) && (0 == release_a2) && (0 == release_b);
    valid = valid && socket_a1_destroyed && socket_a2_destroyed && socket_b_destroyed;
    valid = valid && (false == socket_a1_closed) && (false == socket_a2_closed) && (false == socket_b_closed);

    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "shared Protocol definitions classify every accumulated input independently; Network Sessions retain no Protocol or parser state");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_stream_dispatch_reparses_input_after_target_failure() {
    network_stream source;
    network_stream_dispatcher dispatcher;
    network_stream_dispatch_failure_test_target target;
    int parser_calls = 0;
    network_stream_dispatch_failure_test_protocol protocol(parser_calls);

    const byte_t first[] = {'d', 'a'};
    const byte_t second[] = {'t', 'a', 'N', 'E', 'X', 'T'};
    bool input_valid = (errorcode_t::success == source.produce((byte_t*)first, RTL_NUMBER_OF(first)));
    input_valid = input_valid && (errorcode_t::success == source.produce((byte_t*)second, RTL_NUMBER_OF(second)));
    _test_case.test(input_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "stateless retry: fragmented input is queued");

    return_t first_ret = dispatcher.read_protocol(&protocol, &source, &target);
    bool first_valid = (errorcode_t::invalid_context == first_ret) && source.ready() && (1 == target.calls()) && (1 == parser_calls);
    _test_case.test(first_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "stateless retry: failed delivery leaves the complete accumulated input queued");

    target.allow_produce();
    return_t retry_ret = dispatcher.read_protocol(&protocol, &source, &target);
    bool retry_valid = (errorcode_t::success == retry_ret) && (false == source.ready()) && (3 == target.calls()) && (3 == parser_calls);
    _test_case.test(retry_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "stateless retry: reparse the retained input, publish its prefix, then drain the trailing unit once");

    return_t suffix_ret = dispatcher.read_protocol(&protocol, &source, &target);
    bool suffix_valid = (errorcode_t::empty == suffix_ret) && (false == source.ready()) && (3 == target.calls()) && (3 == parser_calls);
    _test_case.test(suffix_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "stateless retry: a later dispatch finds no duplicate or unconsumed bytes");

    bool data_valid = ("dataNEXT" == target.received());
    _test_case.test(data_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "stateless retry: downstream receives the exact ordered byte sequence");

    return (input_valid && first_valid && retry_valid && suffix_valid && data_valid) ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_stream_dispatch_consumes_prefix_and_preserves_success_suffix() {
    network_stream source;
    network_stream_dispatcher dispatcher;
    network_stream_dispatch_failure_test_target target;
    target.allow_produce();
    int parser_calls = 0;
    network_stream_dispatch_failure_test_protocol protocol(parser_calls);

    const byte_t first[] = {'d', 'a'};
    const byte_t second[] = {'t', 'a', 'N', 'E', 'X', 'T'};
    bool input_valid = (errorcode_t::success == source.produce((byte_t*)first, RTL_NUMBER_OF(first)));
    input_valid = input_valid && (errorcode_t::success == source.produce((byte_t*)second, RTL_NUMBER_OF(second)));
    _test_case.test(input_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "successful delivery: fragmented input and trailing unit are queued");

    return_t first_ret = dispatcher.read_protocol(&protocol, &source, &target);
    bool first_valid = (errorcode_t::success == first_ret) && (false == source.ready()) && (2 == target.calls()) && (2 == parser_calls);
    _test_case.test(first_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "successful delivery: one dispatch publishes the exact first prefix and then the trailing unit");

    return_t second_ret = dispatcher.read_protocol(&protocol, &source, &target);
    bool second_valid = (errorcode_t::empty == second_ret) && (false == source.ready()) && (2 == target.calls()) && (2 == parser_calls);
    _test_case.test(second_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "successful delivery: a later dispatch finds no duplicate or unconsumed bytes");

    bool data_valid = ("dataNEXT" == target.received());
    _test_case.test(data_valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "successful delivery: downstream receives the exact ordered byte sequence without duplicate prefix");

    return (input_valid && first_valid && second_valid && data_valid) ? errorcode_t::success : errorcode_t::invalid_parameter;
}

static return_t test_network_stream_input_queue_contract() {
    network_stream stream;
    bool valid = true;

    return_t ret = stream.produce(nullptr, 1);
    valid = valid && (errorcode_t::invalid_parameter == ret) && (false == stream.ready());

    ret = stream.produce(nullptr, 0);
    valid = valid && (errorcode_t::success == ret) && (false == stream.ready());

    byte_t input[] = {'w', 'i', 'r', 'e'};
    ret = stream.produce(input, RTL_NUMBER_OF(input));
    valid = valid && (errorcode_t::success == ret) && stream.ready();

    netstream_data* node = nullptr;
    ret = stream.consume(&node);
    valid = valid && (errorcode_t::success == ret) && (nullptr != node);
    if (node) {
        valid = valid && (RTL_NUMBER_OF(input) == node->size()) && (0 == memcmp(input, node->content(), RTL_NUMBER_OF(input)));
        node->release();
    }

    valid = valid && (false == stream.ready());
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__,
                    "stream queue rejects null non-empty input and transfers accepted nodes with ownership intact");
    return valid ? errorcode_t::success : errorcode_t::invalid_parameter;
}

void testcase_network_session_protocol() {
    _test_case.begin("network protocol session");
    test_network_stream_input_queue_contract();
    test_network_protocol_session_object_model();
    test_network_session_stream_protocol_reclassification();
    test_network_protocol_accumulated_input_progress();
    test_network_protocol_group_candidate_reference_lifetime();
    test_network_protocol_group_registration_lifecycle();
    test_network_protocol_definitions_are_shared_and_stateless();
    test_network_protocol_shared_definition_parses_concurrently();
    test_network_stream_dispatch_reparses_input_after_target_failure();
    test_network_stream_dispatch_consumes_prefix_and_preserves_success_suffix();
}
