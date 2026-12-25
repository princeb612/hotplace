/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_http1_message_framing.cpp
 * @desc   HTTP/1.1 message-framing regression scenarios.
 *
 * Study sequence:
 *   1. Content-Length and Transfer-Encoding message boundaries.
 *   2. Incomplete bodies and trailers.
 *   3. Conflicting or malformed framing metadata.
 *   4. Chunk extensions and transfer-coding list syntax.
 *   5. Pipelined messages and first-message boundary preservation.
 *   6. Response-specific no-body, fixed/chunked, and EOF-delimited framing.
 *
 * Request vectors reuse one shared Protocol definition; response vectors use
 * the call-local response-framing helper without constructing a Protocol.
 */

#include <chrono>
#include <condition_variable>
#include <hotplace/test/testcase/net/sample.hpp>
#include <mutex>
#include <vector>

namespace {

http_protocol& test_http_gpt_shared_protocol() {
    static http_protocol protocol;
    return protocol;
}

void test_http_gpt_stream(const char* name, const std::string& request, protocol_state_t expected_state, size_t expected_size) {
    _test_case.begin(name);

    http_protocol& protocol = test_http_gpt_shared_protocol();
    basic_stream stream;
    stream << request;

    size_t request_size = 0;
    protocol_state_t state = protocol_state_t::invalid;
    return_t ret = protocol.read_stream(&stream, &request_size, &state);

    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "read_stream");
    _test_case.assert(expected_state == state, __FUNCTION__, "protocol state");
    _test_case.assert(expected_size == request_size, __FUNCTION__, "request size");
}

void test_http_gpt_response_stream(const char* name, const std::string& response, const std::string& request_method, bool eof, protocol_state_t expected_state,
                                   size_t expected_size) {
    _test_case.begin(name);

    basic_stream stream;
    stream << response;

    network_protocol_parse_result_t result;
    return_t ret = http_protocol::read_response_stream(&stream, request_method, eof, &result);

    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "read_response_stream");
    _test_case.assert(expected_state == result.state, __FUNCTION__, "protocol state");
    _test_case.assert(expected_size == result.consumed_size, __FUNCTION__, "response size");
}

void test_http_gpt_dispatch_handoff(const char* name, const std::string& wire, const std::string& request_method, const std::string& expected_tail,
                                    size_t expected_messages, size_t expected_handoff_size = 0) {
    _test_case.begin(name);

    std::string pending = wire;
    size_t message_count = 0;
    size_t handoff_size = 0;
    return_t ret = errorcode_t::success;

    while (false == pending.empty()) {
        basic_stream stream;
        stream.write(pending.data(), pending.size());
        network_protocol_parse_result_t result;
        ret = http_protocol::read_response_stream(&stream, request_method, false, &result);
        if (errorcode_t::success != ret || protocol_state_t::complete != result.state || 0 == result.consumed_size || result.consumed_size > pending.size()) {
            break;
        }
        pending.erase(0, result.consumed_size);
        ++message_count;
        if (result.stop_after_message) {
            handoff_size = result.consumed_size;
            break;
        }
    }

    const bool tail_valid = expected_tail == pending;
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "response parser stops cleanly at the handoff boundary");
    _test_case.assert(tail_valid, __FUNCTION__, "unconsumed bytes remain after the exact response prefix");
    _test_case.assert(expected_messages == message_count, __FUNCTION__, "all HTTP responses before handoff are framed");
    _test_case.assert(0 == expected_handoff_size || expected_handoff_size == handoff_size, __FUNCTION__,
                      "protocol handoff consumes exactly the expected response prefix");
}

bool test_http_gpt_stateless_input_equals(network_stream& input, const std::string& expected) {
    basic_stream pending;
    const bool ready = input.get_read_queue().ready();
    if (expected.empty()) {
        return (false == ready) || (errorcode_t::success == input.get_read_queue().copy_to(&pending) && 0 == pending.size());
    }
    return ready && errorcode_t::success == input.get_read_queue().copy_to(&pending) &&
           expected == std::string(reinterpret_cast<const char*>(pending.data()), static_cast<size_t>(pending.size()));
}

bool test_http_gpt_stateless_output_equals(protocol_stream& output, const std::vector<std::string>& expected) {
    netstream_data* messages = nullptr;
    const return_t ret = output.get_read_queue().consume(&messages);
    bool valid = expected.empty() ? (errorcode_t::empty == ret && nullptr == messages) : (errorcode_t::success == ret);
    size_t index = 0;
    while (messages) {
        netstream_data* current = messages;
        messages = messages->next();
        const std::string actual(reinterpret_cast<const char*>(current->content()), current->size());
        if (index >= expected.size() || actual != expected[index]) {
            valid = false;
        }
        ++index;
        current->release();
    }
    return valid && expected.size() == index;
}

class http_protocol_concurrent_dispatch_test : public http_protocol {
   public:
    using http_protocol::read_stream;

    return_t read_stream(basic_stream* stream, network_protocol_parse_result_t* result) override {
        critical_section_guard lock(_lock, false);
        std::unique_lock<critical_section_guard> guard(lock);
        ++_entered;
        if (2 == _entered) {
            _released = true;
            _changed.notify_all();
        } else if (false == _changed.wait_for(guard, std::chrono::seconds(5), [this]() { return _released; })) {
            _timed_out = true;
        }
        guard.unlock();

        return http_protocol::read_stream(stream, result);
    }

    bool concurrent_entry_reached() {
        critical_section_guard guard(_lock);
        return (2 == _entered) && _released && (false == _timed_out);
    }

   private:
    critical_section _lock;
    std::condition_variable_any _changed;
    size_t _entered = 0;
    bool _released = false;
    bool _timed_out = false;
};

struct http_protocol_dispatch_worker_state {
    http_protocol* protocol;
    network_protocol_dispatcher* dispatcher;
    network_stream* input;
    protocol_stream* output;
    return_t result;
};

static return_t http_protocol_dispatch_worker(void* parameter) {
    http_protocol_dispatch_worker_state* state = static_cast<http_protocol_dispatch_worker_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->protocol) || (nullptr == state->dispatcher) || (nullptr == state->input) || (nullptr == state->output)) {
        return errorcode_t::invalid_parameter;
    }
    state->result = state->dispatcher->read_protocol(state->protocol, state->input, state->output);
    return state->result;
}

void test_http_gpt_stateless_dispatch_concurrent_streams() {
    _test_case.begin("HTTP/1.1 shared stateless Protocol is entered concurrently by independent streams");

    const std::string first = "POST /parallel-one HTTP/1.1\r\nContent-Length: 4\r\n\r\nDATA";
    const std::string second = "POST /parallel-two HTTP/1.1\r\nContent-Length: 3\r\n\r\nXYZ";

    http_protocol_concurrent_dispatch_test shared_protocol;
    network_stream first_input;
    network_stream second_input;
    protocol_stream first_output;
    protocol_stream second_output;
    network_protocol_dispatcher first_dispatcher;
    network_protocol_dispatcher second_dispatcher;

    return_t first_ret = first_input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(first.data())), first.size());
    return_t second_ret = second_input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(second.data())), second.size());

    if (errorcode_t::success == first_ret && errorcode_t::success == second_ret) {
        http_protocol_dispatch_worker_state first_state = {&shared_protocol, &first_dispatcher, &first_input, &first_output, errorcode_t::unexpected};
        http_protocol_dispatch_worker_state second_state = {&shared_protocol, &second_dispatcher, &second_input, &second_output, errorcode_t::unexpected};
        hotplace::thread first_worker(http_protocol_dispatch_worker, &first_state);
        hotplace::thread second_worker(http_protocol_dispatch_worker, &second_state);
        const return_t first_start = first_worker.start();
        const return_t second_start = (errorcode_t::success == first_start) ? second_worker.start() : first_start;
        const return_t first_join = (errorcode_t::success == first_start) ? first_worker.join() : first_start;
        const return_t second_join = (errorcode_t::success == second_start) ? second_worker.join() : second_start;
        first_ret = (errorcode_t::success == first_start && errorcode_t::success == first_join) ? first_state.result : first_start;
        second_ret = (errorcode_t::success == second_start && errorcode_t::success == second_join) ? second_state.result : second_start;
    }

    _test_case.assert(shared_protocol.concurrent_entry_reached(), __FUNCTION__, "both independent stream parses enter the shared Protocol concurrently");
    _test_case.assert(errorcode_t::success == first_ret && errorcode_t::success == second_ret, __FUNCTION__,
                      "both concurrent stateless dispatch calls complete successfully");
    _test_case.assert(test_http_gpt_stateless_output_equals(first_output, {first}), __FUNCTION__, "first stream emits only its exact HTTP request");
    _test_case.assert(test_http_gpt_stateless_output_equals(second_output, {second}), __FUNCTION__, "second stream emits only its exact HTTP request");
    _test_case.assert(test_http_gpt_stateless_input_equals(first_input, ""), __FUNCTION__, "first stream retires only its completed input");
    _test_case.assert(test_http_gpt_stateless_input_equals(second_input, ""), __FUNCTION__, "second stream retires only its completed input");
}

void test_http_gpt_stateless_dispatch_every_split_point() {
    _test_case.begin("HTTP/1.1 stateless Protocol dispatch is invariant at every two-fragment byte boundary");

    auto verify_splits = [&](const std::string& first, const std::string& second, const char* description) {
        const std::string wire = first + second;
        for (size_t split = 1; split < wire.size(); ++split) {
            http_protocol& protocol = test_http_gpt_shared_protocol();
            network_stream input;
            protocol_stream output;
            network_protocol_dispatcher dispatcher;

            const std::string prefix = wire.substr(0, split);
            return_t ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(prefix.data())), prefix.size());
            if (errorcode_t::success == ret) {
                ret = dispatcher.read_protocol(&protocol, &input, &output);
            }

            const bool first_message_complete = split >= first.size();
            const std::string expected_pending = first_message_complete ? second.substr(0, split - first.size()) : prefix;
            const bool prefix_output_valid =
                first_message_complete ? test_http_gpt_stateless_output_equals(output, {first}) : test_http_gpt_stateless_output_equals(output, {});
            const bool prefix_state_valid = (errorcode_t::success == ret) && prefix_output_valid && test_http_gpt_stateless_input_equals(input, expected_pending);
            _test_case.assert(prefix_state_valid, __FUNCTION__, description);

            const std::string suffix = wire.substr(split);
            ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(suffix.data())), suffix.size());
            if (errorcode_t::success == ret) {
                ret = dispatcher.read_protocol(&protocol, &input, &output);
            }

            const std::vector<std::string> expected_output = first_message_complete ? std::vector<std::string>{second} : std::vector<std::string>{first, second};
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "remaining fragment completes the pending HTTP messages");
            _test_case.assert(test_http_gpt_stateless_output_equals(output, expected_output), __FUNCTION__, "messages are emitted exactly once and in wire order");
            _test_case.assert(test_http_gpt_stateless_input_equals(input, ""), __FUNCTION__, "all and only completed message bytes are retired");
        }
    };

    const std::string content_length_request = "POST /split HTTP/1.1\r\nContent-Length: 4\r\n\r\nDATA";
    const std::string chunked_request = "POST /chunked-split HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;name=value\r\nWiki\r\n0\r\nX-Trailer: value\r\n\r\n";
    const std::string pipelined_request = "GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n";

    verify_splits(content_length_request, pipelined_request, "Content-Length framing retains the exact prefix at each split point");
    verify_splits(chunked_request, pipelined_request, "chunked framing retains the exact prefix at each split point");
}

void test_http_gpt_stateless_dispatch_fragmented_pipeline() {
    _test_case.begin("HTTP/1.1 stateless Protocol dispatch retains fragmented input and emits pipelined messages");

    const std::string first = "POST /first HTTP/1.1\r\nContent-Length: 4\r\n\r\nDATA";
    const std::string second = "GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n";
    const std::string first_fragment = first.substr(0, first.size() - 2);
    const std::string second_fragment = first.substr(first.size() - 2) + second;

    http_protocol& protocol = test_http_gpt_shared_protocol();
    network_stream input;
    protocol_stream output;
    network_protocol_dispatcher dispatcher;

    return_t ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(first_fragment.data())), first_fragment.size());
    if (errorcode_t::success == ret) {
        ret = dispatcher.read_protocol(&protocol, &input, &output);
    }

    basic_stream retained;
    const bool retained_ok = input.get_read_queue().ready() && errorcode_t::success == input.get_read_queue().copy_to(&retained) &&
                             first_fragment == std::string(reinterpret_cast<const char*>(retained.data()), static_cast<size_t>(retained.size()));
    netstream_data* interpreted = nullptr;
    const return_t first_output_ret = output.get_read_queue().consume(&interpreted);
    const bool no_early_output = (errorcode_t::empty == first_output_ret) && (nullptr == interpreted);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "incomplete first fragment is retained without a parser error");
    _test_case.assert(retained_ok, __FUNCTION__, "incomplete HTTP bytes remain queued for the next read");
    _test_case.assert(no_early_output, __FUNCTION__, "incomplete HTTP message is not emitted");

    const return_t append_ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(second_fragment.data())), second_fragment.size());
    ret = (errorcode_t::success == append_ret) ? dispatcher.read_protocol(&protocol, &input, &output) : append_ret;

    interpreted = nullptr;
    const return_t output_ret = output.get_read_queue().consume(&interpreted);
    bool messages_valid = (errorcode_t::success == output_ret);
    size_t message_count = 0;
    while (interpreted) {
        netstream_data* current = interpreted;
        interpreted = interpreted->next();
        const std::string actual(reinterpret_cast<const char*>(current->content()), current->size());
        const std::string& expected = (0 == message_count) ? first : second;
        messages_valid = messages_valid && (message_count < 2) && (actual == expected);
        ++message_count;
        current->release();
    }

    basic_stream remaining;
    const bool input_empty = false == input.get_read_queue().ready() || (errorcode_t::success == input.get_read_queue().copy_to(&remaining) && 0 == remaining.size());
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "stateless HTTP Protocol dispatch completes after the remaining bytes arrive");
    _test_case.assert(messages_valid && (2 == message_count), __FUNCTION__, "exactly two pipelined HTTP messages are emitted in order");
    _test_case.assert(input_empty, __FUNCTION__, "only the two complete HTTP message prefixes are retired");
}

void test_http_gpt_stateless_dispatch_fragmented_state_transitions() {
    _test_case.begin("HTTP/1.1 stateless Protocol dispatch retains fragmented headers, body, and a partial pipelined request");

    const std::string first = "POST /first HTTP/1.1\r\nContent-Length: 4\r\n\r\nDATA";
    const std::string second = "GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n";
    const size_t header_end = first.find("\r\n\r\n");
    const size_t header_fragment_size = header_end + 2;
    const size_t first_body_fragment_size = first.size() - 2;
    const std::string header_fragment = first.substr(0, header_fragment_size);
    const std::string body_fragment = first.substr(header_fragment_size, first_body_fragment_size - header_fragment_size);
    const std::string second_prefix = second.substr(0, second.size() / 2);
    const std::string final_body_and_second_prefix = first.substr(first_body_fragment_size) + second_prefix;

    http_protocol& protocol = test_http_gpt_shared_protocol();
    network_stream input;
    protocol_stream output;
    network_protocol_dispatcher dispatcher;

    return_t ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(header_fragment.data())), header_fragment.size());
    if (errorcode_t::success == ret) {
        ret = dispatcher.read_protocol(&protocol, &input, &output);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "incomplete header remains a non-fatal parser state");
    _test_case.assert(test_http_gpt_stateless_input_equals(input, header_fragment), __FUNCTION__, "incomplete header bytes remain queued");
    _test_case.assert(test_http_gpt_stateless_output_equals(output, {}), __FUNCTION__, "incomplete header emits no Protocol message");

    ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(body_fragment.data())), body_fragment.size());
    if (errorcode_t::success == ret) {
        ret = dispatcher.read_protocol(&protocol, &input, &output);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "complete header with a short Content-Length body remains incomplete");
    _test_case.assert(test_http_gpt_stateless_input_equals(input, first.substr(0, first_body_fragment_size)), __FUNCTION__,
                      "header and partial body remain queued without byte retirement");
    _test_case.assert(test_http_gpt_stateless_output_equals(output, {}), __FUNCTION__, "partial Content-Length body emits no Protocol message");

    ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(final_body_and_second_prefix.data())), final_body_and_second_prefix.size());
    if (errorcode_t::success == ret) {
        ret = dispatcher.read_protocol(&protocol, &input, &output);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "first message completes while the pipelined successor remains incomplete");
    _test_case.assert(test_http_gpt_stateless_output_equals(output, {first}), __FUNCTION__, "only the complete first request is emitted");
    _test_case.assert(test_http_gpt_stateless_input_equals(input, second_prefix), __FUNCTION__, "partial second request remains queued exactly");

    const std::string second_suffix = second.substr(second_prefix.size());
    ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(second_suffix.data())), second_suffix.size());
    if (errorcode_t::success == ret) {
        ret = dispatcher.read_protocol(&protocol, &input, &output);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "pipelined successor completes after its final fragment");
    _test_case.assert(test_http_gpt_stateless_output_equals(output, {second}), __FUNCTION__, "the second request is emitted exactly once");
    _test_case.assert(test_http_gpt_stateless_input_equals(input, ""), __FUNCTION__, "all and only completed message bytes are retired");
}

void test_http_gpt_stateless_dispatch_chunked_fragments() {
    _test_case.begin("HTTP/1.1 stateless Protocol dispatch retains fragmented chunk data and trailers before pipelined delivery");

    const std::string first = "POST /chunked HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;name=value\r\nWiki\r\n0\r\nX-Trailer: value\r\n\r\n";
    const std::string second = "GET /after HTTP/1.1\r\nHost: example.test\r\n\r\n";
    const size_t body_begin = first.find("\r\n\r\n") + 4;
    const size_t chunk_line_end = first.find("\r\n", body_begin);
    const size_t chunk_data_begin = chunk_line_end + 2;
    const size_t trailer_begin = first.find("X-Trailer:");
    const size_t first_fragment_end = body_begin + 2;
    const size_t second_fragment_end = chunk_data_begin + 2;
    const size_t third_fragment_end = trailer_begin + 5;

    const std::string first_fragment = first.substr(0, first_fragment_end);
    const std::string second_fragment = first.substr(first_fragment_end, second_fragment_end - first_fragment_end);
    const std::string third_fragment = first.substr(second_fragment_end, third_fragment_end - second_fragment_end);
    const std::string final_fragment = first.substr(third_fragment_end) + second;

    http_protocol& protocol = test_http_gpt_shared_protocol();
    network_stream input;
    protocol_stream output;
    network_protocol_dispatcher dispatcher;

    return_t ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(first_fragment.data())), first_fragment.size());
    if (errorcode_t::success == ret) {
        ret = dispatcher.read_protocol(&protocol, &input, &output);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "partial chunk-size line remains incomplete");
    _test_case.assert(test_http_gpt_stateless_input_equals(input, first_fragment), __FUNCTION__, "partial chunk-size bytes remain queued");
    _test_case.assert(test_http_gpt_stateless_output_equals(output, {}), __FUNCTION__, "partial chunk-size line emits no message");

    ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(second_fragment.data())), second_fragment.size());
    if (errorcode_t::success == ret) {
        ret = dispatcher.read_protocol(&protocol, &input, &output);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "partial chunk data remains incomplete after its size line");
    _test_case.assert(test_http_gpt_stateless_input_equals(input, first.substr(0, second_fragment_end)), __FUNCTION__, "chunk header and short chunk data remain queued");
    _test_case.assert(test_http_gpt_stateless_output_equals(output, {}), __FUNCTION__, "short chunk data emits no message");

    ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(third_fragment.data())), third_fragment.size());
    if (errorcode_t::success == ret) {
        ret = dispatcher.read_protocol(&protocol, &input, &output);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "incomplete trailer line remains buffered after the zero chunk");
    _test_case.assert(test_http_gpt_stateless_input_equals(input, first.substr(0, third_fragment_end)), __FUNCTION__, "chunk data and partial trailer remain queued");
    _test_case.assert(test_http_gpt_stateless_output_equals(output, {}), __FUNCTION__, "incomplete trailer emits no message");

    ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(final_fragment.data())), final_fragment.size());
    if (errorcode_t::success == ret) {
        ret = dispatcher.read_protocol(&protocol, &input, &output);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "complete chunked message and pipelined request are dispatched");
    _test_case.assert(test_http_gpt_stateless_output_equals(output, {first, second}), __FUNCTION__, "chunked request and successor are emitted in order");
    _test_case.assert(test_http_gpt_stateless_input_equals(input, ""), __FUNCTION__, "completed chunked and pipelined bytes are retired");
}

void test_http_gpt_stateless_dispatch_stream_isolation() {
    _test_case.begin("HTTP/1.1 shared stateless Protocol keeps fragmented input isolated across independent streams");

    const std::string first = "POST /one HTTP/1.1\r\nContent-Length: 4\r\n\r\nDATA";
    const std::string second = "POST /two HTTP/1.1\r\nContent-Length: 3\r\n\r\nXYZ";
    const std::string first_prefix = first.substr(0, first.size() - 2);
    const std::string second_prefix = second.substr(0, second.size() - 1);

    http_protocol& shared_protocol = test_http_gpt_shared_protocol();
    network_stream first_input;
    network_stream second_input;
    protocol_stream first_output;
    protocol_stream second_output;
    network_protocol_dispatcher dispatcher;

    return_t first_ret = first_input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(first_prefix.data())), first_prefix.size());
    if (errorcode_t::success == first_ret) {
        first_ret = dispatcher.read_protocol(&shared_protocol, &first_input, &first_output);
    }
    return_t second_ret = second_input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(second_prefix.data())), second_prefix.size());
    if (errorcode_t::success == second_ret) {
        second_ret = dispatcher.read_protocol(&shared_protocol, &second_input, &second_output);
    }

    _test_case.assert(errorcode_t::success == first_ret && errorcode_t::success == second_ret, __FUNCTION__,
                      "both streams retain their independent incomplete parser input");
    _test_case.assert(test_http_gpt_stateless_input_equals(first_input, first_prefix), __FUNCTION__, "first stream retains only its own bytes");
    _test_case.assert(test_http_gpt_stateless_input_equals(second_input, second_prefix), __FUNCTION__, "second stream retains only its own bytes");
    _test_case.assert(test_http_gpt_stateless_output_equals(first_output, {}), __FUNCTION__, "first incomplete request emits nothing");
    _test_case.assert(test_http_gpt_stateless_output_equals(second_output, {}), __FUNCTION__, "second incomplete request emits nothing");

    const std::string second_suffix = second.substr(second_prefix.size());
    second_ret = second_input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(second_suffix.data())), second_suffix.size());
    if (errorcode_t::success == second_ret) {
        second_ret = dispatcher.read_protocol(&shared_protocol, &second_input, &second_output);
    }
    _test_case.assert(errorcode_t::success == second_ret, __FUNCTION__, "second stream completes independently");
    _test_case.assert(test_http_gpt_stateless_output_equals(second_output, {second}), __FUNCTION__, "second stream emits its exact request");
    _test_case.assert(test_http_gpt_stateless_input_equals(second_input, ""), __FUNCTION__, "second stream retires its own completed bytes");

    const std::string first_suffix = first.substr(first_prefix.size());
    first_ret = first_input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(first_suffix.data())), first_suffix.size());
    if (errorcode_t::success == first_ret) {
        first_ret = dispatcher.read_protocol(&shared_protocol, &first_input, &first_output);
    }
    _test_case.assert(errorcode_t::success == first_ret, __FUNCTION__, "first stream completes after the second stream");
    _test_case.assert(test_http_gpt_stateless_output_equals(first_output, {first}), __FUNCTION__, "first stream emits its exact request");
    _test_case.assert(test_http_gpt_stateless_input_equals(first_input, ""), __FUNCTION__, "first stream retires its own completed bytes");
}

}  // namespace

void test_http_gpt_expect_continue_header_ready() {
    _test_case.begin("HTTP/1.1 Expect 100-continue exposes a stateless header-ready parse event");

    http_protocol& protocol = test_http_gpt_shared_protocol();
    const std::string fixed_header =
        "POST /expect HTTP/1.1\r\n"
        "Expect: 100-continue\r\n"
        "Content-Length: 8\r\n"
        "\r\n";

    auto parse = [&](const std::string& wire, protocol_state_t expected_state, bool expected_header_ready, size_t expected_size, const char* description) {
        basic_stream stream;
        stream << wire;
        network_protocol_parse_result_t result;
        return_t ret = protocol.read_stream(&stream, &result);
        _test_case.test(ret, __FUNCTION__, description);
        _test_case.assert(expected_state == result.state && expected_header_ready == result.header_ready, __FUNCTION__,
                          "parse result reports the expected framing state and header event");
        _test_case.assert(expected_size == result.consumed_size, __FUNCTION__, "parser consumes only a complete request prefix");
    };

    parse(fixed_header.substr(0, fixed_header.size() - 2), protocol_state_t::data, false, 0, "fragmented request header remains incomplete");
    parse(fixed_header, protocol_state_t::header, true, 0, "complete Expect headers emit a header-ready event");
    parse(fixed_header + "con", protocol_state_t::header, true, 0, "subsequent incomplete body input remains header-ready without parser state");
    parse(fixed_header + "continue", protocol_state_t::complete, false, fixed_header.size() + 8, "complete fixed-length body produces a complete-message result");
    parse(fixed_header + "continue", protocol_state_t::complete, false, fixed_header.size() + 8, "a fully buffered body suppresses the header-ready event");

    const std::string chunked_header =
        "POST /expect-chunked HTTP/1.1\r\n"
        "Expect: 100-continue\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    parse(chunked_header, protocol_state_t::header, true, 0, "incomplete chunked body emits a header-ready event");
    const std::string chunked_request = chunked_header + "8\r\ncontinue\r\n0\r\n\r\n";
    parse(chunked_request, protocol_state_t::complete, false, chunked_request.size(), "complete chunked body produces a complete-message result");

    const std::string zero_length =
        "POST /expect-empty HTTP/1.1\r\n"
        "Expect: 100-continue\r\n"
        "Content-Length: 0\r\n"
        "\r\n";
    parse(zero_length, protocol_state_t::complete, false, zero_length.size(), "zero-length body does not emit a header-ready event");

    const std::string unsupported =
        "POST /expect-unsupported HTTP/1.1\r\n"
        "Expect: extension-token\r\n"
        "Content-Length: 8\r\n"
        "\r\n";
    parse(unsupported, protocol_state_t::header, true, 0, "unsupported expectation emits a header-ready event for an immediate 417 rejection");

    const std::string malformed_expectation =
        "POST /expect-malformed HTTP/1.1\r\n"
        "Expect: 100-continue,\r\n"
        "Content-Length: 8\r\n"
        "\r\n";
    parse(malformed_expectation, protocol_state_t::header, true, 0, "malformed expectation reaches HTTP callback for a 400 rejection");

    const std::string http10 =
        "POST /expect-http10 HTTP/1.0\r\n"
        "Expect: 100-continue\r\n"
        "Content-Length: 8\r\n"
        "\r\n";
    parse(http10, protocol_state_t::data, false, 0, "HTTP/1.0 does not emit the HTTP/1.1 header-ready event");

    {
        network_stream input;
        protocol_stream output;
        const std::string buffered_body = "continue";
        input.produce(reinterpret_cast<byte_t*>(const_cast<char*>(fixed_header.data())), fixed_header.size());
        input.produce(reinterpret_cast<byte_t*>(const_cast<char*>(buffered_body.data())), buffered_body.size());
        network_protocol_dispatcher dispatcher;
        return_t dispatch_ret = dispatcher.read_protocol(&protocol, &input, &output);
        _test_case.assert(errorcode_t::success == dispatch_ret, __FUNCTION__, "dispatcher parses all currently queued input nodes together");
        _test_case.assert(test_http_gpt_stateless_output_equals(output, {fixed_header + buffered_body}), __FUNCTION__,
                          "buffered request is emitted as one exact complete message");
        _test_case.assert(test_http_gpt_stateless_input_equals(input, ""), __FUNCTION__, "all buffered request bytes are retired");
    }
}

class http_expect_marker_test_adapter : public server_socket_adapter {
   public:
    http_expect_marker_test_adapter() : server_socket_adapter() {}
};

class http_expect_marker_test_socket : public server_socket {
   public:
    http_expect_marker_test_socket() : server_socket() {}
    int socket_type() const override { return SOCK_STREAM; }
};

class http_expect_marker_test_server : public http_server {
   public:
    explicit http_expect_marker_test_server(server_socket_adapter* adapter) : http_server(adapter) {}

    return_t dispatch(uint32 type, uint32 data_count, void* data_array[]) { return consume(type, data_count, data_array, nullptr, nullptr); }
};

void test_http_gpt_expect_marker_cleared_after_rejected_complete_request() {
    _test_case.begin(__FUNCTION__);

    http_expect_marker_test_adapter adapter;
    http_expect_marker_test_server server(&adapter);
    http_expect_marker_test_socket socket;
    network_session session(&socket);

    const std::string malformed = "POST /unsupported HTTP/1.1\r\nExpect: 100-continue\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
    basic_stream framed;
    framed << malformed;
    network_protocol_parse_result_t parse_result;
    return_t parse_ret = server.get_http_protocol().read_stream(&framed, &parse_result);
    _test_case.assert(errorcode_t::success == parse_ret && protocol_state_t::complete == parse_result.state && malformed.size() == parse_result.consumed_size,
                      __FUNCTION__, "unsupported transfer-coding request is framing-complete");

    static const char expect_marker[] = "http1.expect_continue.pending";
    return_t marker_ret = session.get_session_data()->set(expect_marker, "1", key_value_mode_t::kv_keep);
    _test_case.assert(errorcode_t::success == marker_ret, __FUNCTION__, "model the already-sent interim response marker");

    void* read_data[4] = {session.socket_info(), const_cast<char*>(malformed.data()), (void*)malformed.size(), &session};
    return_t read_ret = server.dispatch(multiplexer_event_type_t::mux_read, RTL_NUMBER_OF(read_data), read_data);
    _test_case.assert(errorcode_t::not_supported == read_ret, __FUNCTION__, "completed request reaches semantic HTTP parsing and is rejected");

    const std::string next_header =
        "POST /next HTTP/1.1\r\n"
        "Expect: 100-continue\r\n"
        "Content-Length: 8\r\n"
        "\r\n";
    return_t produce_ret = session.getnetwork_stream()->produce(reinterpret_cast<byte_t*>(const_cast<char*>(next_header.data())), next_header.size());
    _test_case.assert(errorcode_t::success == produce_ret, __FUNCTION__, "queue the next request header after clearing the prior marker");

    void* header_data[4] = {session.socket_info(), nullptr, nullptr, &session};
    return_t header_ret = server.dispatch(multiplexer_event_type_t::mux_protocol_header, RTL_NUMBER_OF(header_data), header_data);
    _test_case.assert(errorcode_t::invalid_context == header_ret, __FUNCTION__,
                      "next header-ready event is not suppressed by the completed request's stale Expect marker");
}

void test_http_gpt_response_stream_bytewise_fragments() {
    _test_case.begin("HTTP/1.1 response framing is invariant when every input byte arrives separately");

    auto verify = [&](const std::string& response, bool eof_delimited, const char* description) {
        basic_stream stream;
        network_protocol_parse_result_t result;
        return_t ret = errorcode_t::success;
        bool incomplete_prefixes_retained = true;

        for (size_t offset = 0; offset < response.size(); ++offset) {
            stream << response.substr(offset, 1);
            ret = http_protocol::read_response_stream(&stream, "GET", false, &result);
            if (offset + 1 < response.size()) {
                incomplete_prefixes_retained = incomplete_prefixes_retained && (protocol_state_t::complete != result.state) && (0 == result.consumed_size);
            }
        }

        bool complete = false;
        if (eof_delimited) {
            const bool waits_for_eof = (errorcode_t::success == ret) && (protocol_state_t::data == result.state) && (0 == result.consumed_size);
            ret = http_protocol::read_response_stream(&stream, "GET", true, &result);
            complete = waits_for_eof && (errorcode_t::success == ret) && (protocol_state_t::complete == result.state) && (response.size() == result.consumed_size);
        } else {
            complete = (errorcode_t::success == ret) && (protocol_state_t::complete == result.state) && (response.size() == result.consumed_size);
        }

        _test_case.assert(incomplete_prefixes_retained && complete, __FUNCTION__, description);
    };

    verify("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false, "bytewise status line, headers, separator, and Content-Length body complete exactly once");
    verify("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;name=value\r\nWiki\r\n0\r\nX-Trailer: done\r\n\r\n", false,
           "bytewise chunk-size, extension, data, delimiters, final chunk, and trailer preserve the exact message boundary");
    verify("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-delimited", true, "bytewise close-delimited response remains incomplete until transport EOF");
}

void test_http_gpt_response_stream_every_split_point() {
    _test_case.begin("HTTP/1.1 response framing preserves exact boundaries at every two-fragment split point");

    auto verify_framed = [&](const std::string& response, const char* description) {
        const std::string next_response = "HTTP/1.1 204 No Content\r\n\r\n";
        const std::string wire = response + next_response;
        bool valid = true;

        for (size_t split = 1; split < wire.size(); ++split) {
            basic_stream stream;
            network_protocol_parse_result_t result;
            const std::string prefix = wire.substr(0, split);
            stream.write(prefix.data(), prefix.size());

            return_t ret = http_protocol::read_response_stream(&stream, "GET", false, &result);
            if (split < response.size()) {
                valid = valid && (errorcode_t::success == ret) && (protocol_state_t::complete != result.state) && (0 == result.consumed_size);
            } else {
                valid = valid && (errorcode_t::success == ret) && (protocol_state_t::complete == result.state) && (response.size() == result.consumed_size);
            }

            const std::string suffix = wire.substr(split);
            stream.write(suffix.data(), suffix.size());
            ret = http_protocol::read_response_stream(&stream, "GET", false, &result);
            valid = valid && (errorcode_t::success == ret) && (protocol_state_t::complete == result.state) && (response.size() == result.consumed_size);

            basic_stream next_stream;
            next_stream.write(next_response.data(), next_response.size());
            ret = http_protocol::read_response_stream(&next_stream, "GET", false, &result);
            valid = valid && (errorcode_t::success == ret) && (protocol_state_t::complete == result.state) && (next_response.size() == result.consumed_size);
        }

        _test_case.assert(valid, __FUNCTION__, description);
    };

    verify_framed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", "Content-Length response completes at every split and leaves the next response boundary intact");
    verify_framed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;name=value\r\nWiki\r\n0\r\nX-Trailer: done\r\n\r\n",
                  "chunked response completes at every split and leaves the next response boundary intact");

    const std::string close_delimited = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-delimited";
    bool close_valid = true;
    for (size_t split = 1; split < close_delimited.size(); ++split) {
        basic_stream stream;
        network_protocol_parse_result_t result;
        const std::string prefix = close_delimited.substr(0, split);
        stream.write(prefix.data(), prefix.size());
        return_t ret = http_protocol::read_response_stream(&stream, "GET", false, &result);
        close_valid = close_valid && (errorcode_t::success == ret) && (protocol_state_t::data == result.state) && (0 == result.consumed_size);

        const std::string suffix = close_delimited.substr(split);
        stream.write(suffix.data(), suffix.size());
        ret = http_protocol::read_response_stream(&stream, "GET", false, &result);
        close_valid = close_valid && (errorcode_t::success == ret) && (protocol_state_t::data == result.state) && (0 == result.consumed_size);
        ret = http_protocol::read_response_stream(&stream, "GET", true, &result);
        close_valid = close_valid && (errorcode_t::success == ret) && (protocol_state_t::complete == result.state) && (close_delimited.size() == result.consumed_size);
    }
    _test_case.assert(close_valid, __FUNCTION__, "close-delimited response completes only after EOF for every two-fragment split point");
}

void test_http_gpt_request_dispatch_bytewise_fragments() {
    _test_case.begin("HTTP/1.1 request dispatch is invariant when every input byte arrives separately");

    auto verify = [&](const std::string& request, const char* description) {
        http_protocol& protocol = test_http_gpt_shared_protocol();
        network_stream input;
        protocol_stream output;
        network_protocol_dispatcher dispatcher;
        return_t ret = errorcode_t::success;
        bool incomplete_prefixes_retained = true;

        for (size_t offset = 0; offset < request.size(); ++offset) {
            const std::string fragment(1, request[offset]);
            ret = input.get_read_queue().produce(reinterpret_cast<byte_t*>(const_cast<char*>(fragment.data())), fragment.size());
            if (errorcode_t::success == ret) {
                ret = dispatcher.read_protocol(&protocol, &input, &output);
            }
            if (offset + 1 < request.size()) {
                incomplete_prefixes_retained = incomplete_prefixes_retained && (errorcode_t::success == ret) &&
                                               test_http_gpt_stateless_input_equals(input, request.substr(0, offset + 1)) &&
                                               test_http_gpt_stateless_output_equals(output, {});
            }
        }

        const bool complete =
            (errorcode_t::success == ret) && test_http_gpt_stateless_output_equals(output, {request}) && test_http_gpt_stateless_input_equals(input, "");
        _test_case.assert(incomplete_prefixes_retained && complete, __FUNCTION__, description);
    };

    verify("POST /bytewise HTTP/1.1\r\nContent-Length: 4\r\n\r\nDATA", "bytewise request line, headers, separator, and Content-Length body are retained until complete");
    verify("POST /bytewise-chunked HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;name=value\r\nWiki\r\n0\r\nX-Trailer: done\r\n\r\n",
           "bytewise chunk-size, extension, data, delimiters, final chunk, and trailer emit one exact request");
}

void testcase_http1_message_framing() {
    {
        const std::string request = "POST / HTTP/1.1\r\ncontent-length: 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9110 §5.1 Content-Length field name is case-insensitive", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi";
        test_http_gpt_stream("RFC 9112 §7.1 incomplete chunked body is not complete", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1 complete chunked body consumes the full message", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi";
        test_http_gpt_stream("RFC 9112 §6.3 request with Transfer-Encoding and Content-Length surfaces a header-ready rejection event", request, protocol_state_t::header,
                             0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n4;name=value\r\nWiki\r\n0\r\nX-Trailer: value\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.1/§7.1.2 chunk extensions and trailers are included in framing", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: value\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.2 incomplete chunk trailers are not complete", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "GET / HTTP/1.1\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.3 request without framing headers completes at header boundary", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nDA";
        test_http_gpt_stream("RFC 9112 §6.3 incomplete Content-Length body is not complete", request, protocol_state_t::data, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.2 conflicting Content-Length fields are rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 chunked transfer coding must be final", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nContent-Length: 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.1 unsupported final transfer coding is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length : 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §2.2 whitespace before field colon is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 chunked transfer coding cannot be applied twice", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked;level=1\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1 chunked transfer coding parameters are rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;=invalid\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.1 malformed chunk extension is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad Field: value\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.2 malformed trailer field name is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n 4\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1 leading whitespace in chunk size is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string first = "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nDATA";
        const std::string second = "GET /next HTTP/1.1\r\n\r\n";
        const std::string request = first + second;
        test_http_gpt_stream("HTTP/1.1 pipelining reports only the first message boundary", request, protocol_state_t::complete, first.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4 ; note = \"quoted value\";flag\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.1 valid quoted chunk extension is accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;note=\"unterminated\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §7.1.1 unterminated quoted chunk extension is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;level=1, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 transfer coding token parameters are accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;note=\"a,b\", chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 quoted comma in transfer coding parameter is preserved", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;level, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 transfer coding parameter requires a value", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;=1, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 transfer coding parameter requires a name", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip,,chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 empty transfer coding list member is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip;note=\"unterminated, chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 unterminated transfer coding parameter quote is rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 repeated Transfer-Encoding fields preserve coding order", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n0\r\n\r\n";
        test_http_gpt_stream("RFC 9112 §6.1 repeated Transfer-Encoding fields reject non-final chunked", request, protocol_state_t::forged, 0);
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.2 identical repeated Content-Length fields are accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4, 4\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.2 identical comma-list Content-Length values are accepted", request, protocol_state_t::complete, request.size());
    }

    {
        const std::string request = "POST / HTTP/1.1\r\nContent-Length: 4, 5\r\n\r\nDATA";
        test_http_gpt_stream("RFC 9112 §6.2 conflicting comma-list Content-Length values are rejected", request, protocol_state_t::forged, 0);
    }

    {
        const std::string first = "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n";
        const std::string second = "GET /next HTTP/1.1\r\n\r\n";
        const std::string request = first + second;
        test_http_gpt_stream("RFC 9112 §6.3 request with both framing fields is rejected before pipelined dispatch", request, protocol_state_t::header, 0);
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nclose-delimited-body";
        test_http_gpt_response_stream("RFC 9112 §6.3 response without framing fields remains incomplete before EOF", response, "GET", false, protocol_state_t::data, 0);
        test_http_gpt_response_stream("RFC 9112 §6.3 response without framing fields completes at EOF", response, "GET", true, protocol_state_t::complete,
                                      response.size());

        http_response parsed;
        return_t ret = parsed.open(response.data(), response.size());
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "close-delimited response parses");
        _test_case.assert("close-delimited-body" == std::string(parsed.content(), parsed.content_size()), __FUNCTION__, "close-delimited body retained");
    }

    {
        const std::string first = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfirst-";
        const std::string second = "second";
        basic_stream stream;
        stream << first;

        network_protocol_parse_result_t result;
        return_t ret = http_protocol::read_response_stream(&stream, "GET", false, &result);
        _test_case.assert(errorcode_t::success == ret && protocol_state_t::data == result.state && 0 == result.consumed_size, __FUNCTION__,
                          "fragmented close-delimited response waits for EOF");
        stream << second;
        ret = http_protocol::read_response_stream(&stream, "GET", true, &result);
        _test_case.assert(errorcode_t::success == ret && protocol_state_t::complete == result.state && first.size() + second.size() == result.consumed_size, __FUNCTION__,
                          "fragmented close-delimited response completes with all bytes at EOF");
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 8";
        test_http_gpt_response_stream("RFC 9112 §6.3 EOF does not complete an incomplete response header", response, "GET", true, protocol_state_t::data, 0);
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\ndata";
        test_http_gpt_response_stream("RFC 9112 §6.3 EOF does not complete a truncated Content-Length response", response, "GET", true, protocol_state_t::data, 0);
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi";
        test_http_gpt_response_stream("RFC 9112 §6.3 EOF does not complete a truncated chunked response", response, "GET", true, protocol_state_t::data, 0);
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nDATA";
        test_http_gpt_response_stream("RFC 9112 §6.3 Content-Length response completes without EOF", response, "GET", false, protocol_state_t::complete, response.size());
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_response_stream("RFC 9112 §6.3 chunked response completes without EOF", response, "GET", false, protocol_state_t::complete, response.size());
    }

    {
        const std::string response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 999\r\n\r\n4\r\nWiki\r\n0\r\n\r\n";
        test_http_gpt_response_stream("RFC 9112 §6.3 response Transfer-Encoding overrides Content-Length", response, "GET", false, protocol_state_t::complete,
                                      response.size());
    }

    {
        const std::string identical = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nDATA";
        const std::string conflicting = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nDATA";
        test_http_gpt_response_stream("RFC 9112 §6.2 identical repeated response Content-Length fields are accepted", identical, "GET", false, protocol_state_t::complete,
                                      identical.size());
        test_http_gpt_response_stream("RFC 9112 §6.2 conflicting repeated response Content-Length fields are rejected", conflicting, "GET", false,
                                      protocol_state_t::forged, 0);
    }

    {
        const std::string head_response = "HTTP/1.1 200 OK\r\nContent-Length: 128\r\n\r\n";
        const std::string no_content_response = "HTTP/1.1 204 No Content\r\n\r\n";
        const std::string not_modified_response = "HTTP/1.1 304 Not Modified\r\nContent-Length: 128\r\n\r\n";
        const std::string interim_response = "HTTP/1.1 103 Early Hints\r\n\r\n";
        const std::string reset_response = "HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n";
        const std::string reset_chunked_response = "HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        const std::string switching_response = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
        const std::string connect_response = "HTTP/1.1 200 Connection Established\r\n\r\n";
        test_http_gpt_response_stream("RFC 9110 HEAD response ends at the header boundary", head_response, "HEAD", false, protocol_state_t::complete,
                                      head_response.size());
        test_http_gpt_response_stream("RFC 9110 204 response ends at the header boundary", no_content_response, "GET", false, protocol_state_t::complete,
                                      no_content_response.size());
        test_http_gpt_response_stream("RFC 9110 205 response ends at the header boundary", reset_response, "GET", false, protocol_state_t::complete,
                                      reset_response.size());
        test_http_gpt_response_stream("RFC 9110 205 chunked response uses its zero-chunk boundary", reset_chunked_response, "GET", false, protocol_state_t::complete,
                                      reset_chunked_response.size());
        test_http_gpt_response_stream("RFC 9110 304 response ends at the header boundary", not_modified_response, "GET", false, protocol_state_t::complete,
                                      not_modified_response.size());
        test_http_gpt_response_stream("RFC 9110 informational response ends at the header boundary", interim_response, "GET", false, protocol_state_t::complete,
                                      interim_response.size());
        test_http_gpt_response_stream("RFC 9110 101 response ends at the header boundary before raw handoff", switching_response, "GET", false,
                                      protocol_state_t::complete, switching_response.size());
        test_http_gpt_response_stream("RFC 9110 successful CONNECT response ends at the header boundary", connect_response, "CONNECT", false, protocol_state_t::complete,
                                      connect_response.size());

        http_protocol& header_ready_protocol = test_http_gpt_shared_protocol();
        basic_stream header_ready_stream;
        header_ready_stream << "POST /expect HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 8\r\n\r\n";
        network_protocol_parse_result_t header_ready_result;
        return_t header_ready_ret = header_ready_protocol.read_stream(&header_ready_stream, &header_ready_result);
        _test_case.assert(errorcode_t::success == header_ready_ret && protocol_state_t::header == header_ready_result.state && header_ready_result.header_ready &&
                              false == header_ready_result.stop_after_message && 0 == header_ready_result.consumed_size,
                          __FUNCTION__, "complete Expect headers surface a call-local header-ready event without Session parser state");

        basic_stream ambiguous_stream;
        ambiguous_stream << "POST /ambiguous HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n";
        network_protocol_parse_result_t ambiguous_result;
        return_t ambiguous_ret = header_ready_protocol.read_stream(&ambiguous_stream, &ambiguous_result);
        _test_case.assert(errorcode_t::success == ambiguous_ret && protocol_state_t::header == ambiguous_result.state && ambiguous_result.header_ready &&
                              0 == ambiguous_result.consumed_size,
                          __FUNCTION__, "TE plus CL is surfaced before the server waits for the chunked body");

        basic_stream switching_stream;
        switching_stream << switching_response << "raw";
        network_protocol_parse_result_t switching_result;
        return_t switching_ret = http_protocol::read_response_stream(&switching_stream, "GET", false, &switching_result);
        _test_case.assert(errorcode_t::success == switching_ret && protocol_state_t::complete == switching_result.state &&
                              switching_response.size() == switching_result.consumed_size && switching_result.stop_after_message,
                          __FUNCTION__, "101 marks the exact HTTP-to-raw handoff boundary in its parse result");

        basic_stream interim_stream;
        interim_stream << interim_response;
        network_protocol_parse_result_t interim_result;
        http_protocol::read_response_stream(&interim_stream, "GET", false, &interim_result);
        _test_case.assert(false == interim_result.stop_after_message, __FUNCTION__, "interim 1xx does not trigger raw handoff");

        basic_stream rejected_connect_stream;
        const std::string rejected_connect = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 4\r\n\r\nnope";
        rejected_connect_stream << rejected_connect;
        network_protocol_parse_result_t rejected_connect_result;
        http_protocol::read_response_stream(&rejected_connect_stream, "CONNECT", false, &rejected_connect_result);
        _test_case.assert(protocol_state_t::complete == rejected_connect_result.state && false == rejected_connect_result.stop_after_message, __FUNCTION__,
                          "non-2xx CONNECT response remains ordinary HTTP");
    }

    {
        const std::string interim = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n";
        const std::string switching = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
        test_http_gpt_dispatch_handoff("HTTP dispatcher emits interim responses then stops at 101 and preserves raw tail", interim + switching + "raw-frame", "GET",
                                       "raw-frame", 3);

        const std::string switching_with_tail = switching + "next-node-raw";
        test_http_gpt_dispatch_handoff("HTTP response parser preserves coalesced bytes after the 101 boundary", switching_with_tail, "GET", "next-node-raw", 1,
                                       switching.size());

        const std::string connect = "HTTP/1.1 200 Connection Established\r\n\r\n";
        test_http_gpt_dispatch_handoff("HTTP dispatcher stops at successful CONNECT and preserves tunnel bytes", connect + "tunnel-data", "CONNECT", "tunnel-data", 1);

        const std::string rejected_connect = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 4\r\n\r\nnope";
        test_http_gpt_dispatch_handoff("HTTP dispatcher consumes a rejected CONNECT response as ordinary HTTP", rejected_connect, "CONNECT", "", 1);
    }

    test_http_gpt_stateless_dispatch_fragmented_pipeline();
    test_http_gpt_stateless_dispatch_fragmented_state_transitions();
    test_http_gpt_stateless_dispatch_chunked_fragments();
    test_http_gpt_stateless_dispatch_stream_isolation();
    test_http_gpt_stateless_dispatch_concurrent_streams();
    test_http_gpt_stateless_dispatch_every_split_point();
    test_http_gpt_response_stream_bytewise_fragments();
    test_http_gpt_response_stream_every_split_point();
    test_http_gpt_request_dispatch_bytewise_fragments();
    test_http_gpt_expect_continue_header_ready();
    test_http_gpt_expect_marker_cleared_after_rejected_complete_request();
}
