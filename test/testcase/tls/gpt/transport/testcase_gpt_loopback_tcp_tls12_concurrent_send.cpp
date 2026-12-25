/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12_concurrent_send.cpp
 * @author GPT
 * @desc   TLS 1.2 live loopback TCP concurrent application-data send integration tests.
 */

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

#include "testcase_gpt_loopback_tcp_common.hpp"
#include "testcase_gpt_loopback_tcp_tls12_helpers.hpp"

struct test_tls12_concurrent_send_gate {
    critical_section lock;
    std::condition_variable_any changed;
    unsigned ready;
    bool start;

    test_tls12_concurrent_send_gate() : ready(0), start(false) {}
};

struct test_tls12_concurrent_send_worker_state {
    trial_tls_server_socket* server_socket;
    socket_context_t* server_transport;
    const binary_t* payload;
    test_tls12_concurrent_send_gate* gate;
    return_t send_result;
    size_t sent;

    test_tls12_concurrent_send_worker_state(trial_tls_server_socket* socket, socket_context_t* transport, const binary_t* data,
                                            test_tls12_concurrent_send_gate* shared_gate)
        : server_socket(socket), server_transport(transport), payload(data), gate(shared_gate), send_result(errorcode_t::internal_error), sent(99) {}
};

static return_t test_tls12_concurrent_send_worker(void* parameter) {
    test_tls12_concurrent_send_worker_state* state = static_cast<test_tls12_concurrent_send_worker_state*>(parameter);
    if ((nullptr == state) || (nullptr == state->server_socket) || (nullptr == state->server_transport) || (nullptr == state->payload) || (nullptr == state->gate)) {
        return errorcode_t::invalid_parameter;
    }

    {
        critical_section_guard lock(state->gate->lock, false);
        std::unique_lock<critical_section_guard> guard(lock);
        ++state->gate->ready;
        state->gate->changed.notify_all();
        const bool released = state->gate->changed.wait_for(guard, std::chrono::seconds(5), [&]() { return state->gate->start; });
        if (false == released) {
            return errorcode_t::timeout;
        }
    }

    state->send_result = state->server_socket->send(state->server_transport, (const char*)state->payload->data(), state->payload->size(), &state->sent);
    return state->send_result;
}

static void test_tls12_server_concurrent_application_sends_loopback_tcp() {
    // Scenario: an established TLS 1.2 server sends application data to a
    // connected peer while two application threads call send() concurrently.
    // Action: serialize both protected records through trial_tls_server_socket,
    // receive the actual TCP byte stream, and decrypt both records in wire order.
    // Expected: both calls succeed exactly once, both plaintexts arrive intact,
    // and the sender/receiver directional record counters advance twice.
    // The established TLS state is seeded; this is a live TCP record-delivery
    // test, not a full TLS handshake or renegotiation interoperability test.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 concurrent server application sends deliver two protected records over loopback TCP");

    tls_session server_session;
    tls_session peer_session;
    return_t ret = test_configure_tls12_live_peer_session(server_session);
    _test_case.test(ret, function_name, "prepare the established TLS 1.2 server session");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = test_configure_tls12_live_peer_session(peer_session);
    _test_case.test(ret, function_name, "prepare the matching TLS 1.2 peer read state");
    if (errorcode_t::success != ret) {
        return;
    }

    trial_tls_server_socket server_socket(tls1_2, tls1_2);
    socket_context_t* listen_context = nullptr;
    ret = server_socket.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open an ephemeral loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
        return;
    }

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        server_socket.close(listen_context);
        return;
    }

    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);
    ret = peer_transport.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
    _test_case.test(ret, function_name, "connect the raw TCP peer");
    if (errorcode_t::success != ret) {
        server_socket.close(listen_context);
        return;
    }

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the peer TCP connection");
    if (errorcode_t::success != ret) {
        peer_transport.close();
        server_socket.close(listen_context);
        return;
    }

    socket_context_t server_transport(accepted_socket, closesocket_ondestroy);
    // socket_context_t releases its TLS session on destruction. Keep the
    // stack-owned session's initial self-reference alive across that release.
    server_session.addref();
    server_transport.handle.session = &server_session;

    const binary_t payload_a{'s', 'e', 'n', 'd', 'e', 'r', '-', 'a'};
    const binary_t payload_b{'s', 'e', 'n', 'd', 'e', 'r', '-', 'b'};
    test_tls12_concurrent_send_gate gate;
    test_tls12_concurrent_send_worker_state sender_a_state(&server_socket, &server_transport, &payload_a, &gate);
    test_tls12_concurrent_send_worker_state sender_b_state(&server_socket, &server_transport, &payload_b, &gate);
    hotplace::thread sender_a(test_tls12_concurrent_send_worker, &sender_a_state);
    hotplace::thread sender_b(test_tls12_concurrent_send_worker, &sender_b_state);

    const return_t sender_a_start = sender_a.start();
    const return_t sender_b_start = (errorcode_t::success == sender_a_start) ? sender_b.start() : static_cast<return_t>(errorcode_t::invalid_context);
    const unsigned expected_senders = (errorcode_t::success == sender_a_start ? 1U : 0U) + (errorcode_t::success == sender_b_start ? 1U : 0U);
    bool senders_ready = false;
    {
        critical_section_guard lock(gate.lock, false);
        std::unique_lock<critical_section_guard> guard(lock);
        senders_ready = gate.changed.wait_for(guard, std::chrono::seconds(3), [&]() { return gate.ready == expected_senders; });
        gate.start = true;
    }
    gate.changed.notify_all();

    return_t sender_a_join = errorcode_t::success;
    return_t sender_b_join = errorcode_t::success;
    if (errorcode_t::success == sender_a_start) {
        sender_a_join = sender_a.join();
    }
    if (errorcode_t::success == sender_b_start) {
        sender_b_join = sender_b.join();
    }

    const return_t send_ret_a = sender_a_state.send_result;
    const return_t send_ret_b = sender_b_state.send_result;
    const size_t sent_a = sender_a_state.sent;
    const size_t sent_b = sender_b_state.sent;
    _test_case.assert((errorcode_t::success == sender_a_start) && (errorcode_t::success == sender_a_join), function_name,
                      "start and join concurrent sender A (start 0x%08x, join 0x%08x)", static_cast<uint32>(sender_a_start), static_cast<uint32>(sender_a_join));
    _test_case.assert((errorcode_t::success == sender_b_start) && (errorcode_t::success == sender_b_join), function_name,
                      "start and join concurrent sender B (start 0x%08x, join 0x%08x)", static_cast<uint32>(sender_b_start), static_cast<uint32>(sender_b_join));
    _test_case.assert(senders_ready && (2 == expected_senders), function_name, "release both senders after the concurrent-entry barrier");
    _test_case.assert(errorcode_t::success == send_ret_a, function_name, "complete concurrent sender A (actual return 0x%08x)", static_cast<uint32>(send_ret_a));
    _test_case.assert(errorcode_t::success == send_ret_b, function_name, "complete concurrent sender B (actual return 0x%08x)", static_cast<uint32>(send_ret_b));
    _test_case.assert(payload_a.size() == sent_a, function_name, "report the full sender A plaintext length");
    _test_case.assert(payload_b.size() == sent_b, function_name, "report the full sender B plaintext length");
    _test_case.assert(2 == server_session.get_recordno(from_server), function_name, "serialize exactly two server-direction application records");

    auto read_exact = [&](char* output, size_t size) -> bool {
        size_t offset = 0;
        while (offset < size) {
            size_t received = 0;
            return_t read_ret = peer_transport.read(output + offset, size - offset, &received);
            if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                return false;
            }
            if (0 == received) {
                return false;
            }
            offset += received;
        }
        return true;
    };

    bool received_a = false;
    bool received_b = false;
    tls_record_application_data reader(&peer_session);
    for (size_t i = 0; i < 2; ++i) {
        byte_t header[5] = {};
        const bool header_read = read_exact((char*)header, sizeof(header));
        _test_case.assert(header_read, function_name, "receive a complete TLS record header from TCP");
        if (false == header_read) {
            break;
        }

        const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | static_cast<size_t>(header[4]);
        _test_case.assert((0x17 == header[0]) && (0x03 == header[1]) && (0x03 == header[2]) && (0 != fragment_size), function_name,
                          "receive a TLS 1.2 application-data record with a non-empty fragment");
        if ((0x17 != header[0]) || (0x03 != header[1]) || (0x03 != header[2]) || (0 == fragment_size)) {
            break;
        }

        binary_t wire(sizeof(header) + fragment_size);
        memcpy(wire.data(), header, sizeof(header));
        const bool body_read = read_exact((char*)wire.data() + sizeof(header), fragment_size);
        _test_case.assert(body_read, function_name, "receive the complete protected record fragment");
        if (false == body_read) {
            break;
        }

        size_t pos = 0;
        ret = reader.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, function_name, "authenticate and decrypt the received application-data record");
        if ((errorcode_t::success != ret) || (wire.size() != pos)) {
            break;
        }

        const binary_t& plaintext = reader.get_binary();
        if ((payload_a == plaintext) && (false == received_a)) {
            received_a = true;
        } else if ((payload_b == plaintext) && (false == received_b)) {
            received_b = true;
        } else {
            _test_case.assert(false, function_name, "deliver each expected sender payload exactly once");
        }
    }

    _test_case.assert(received_a && received_b, function_name, "decrypt both concurrent sender payloads independent of wire order");
    _test_case.assert(2 == peer_session.get_recordno(from_server), function_name, "advance the peer read sequence exactly twice");
    _test_case.assert(2 == server_session.get_recordno(from_server), function_name, "keep the server write sequence aligned with the two delivered records");

    peer_transport.close();
    server_socket.close(listen_context);
}

static void test_tls12_server_prepare_application_output_loopback_tcp() {
    // Preparation-only output must commit one protected TLS record to the
    // adapter FIFO without writing to the native socket. The explicit flush
    // continuation then delivers the same record to the peer.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 preparation-only output queues protected bytes before native socket flush");

    tls_session server_session;
    tls_session peer_session;
    return_t ret = test_configure_tls12_live_peer_session(server_session);
    _test_case.test(ret, function_name, "prepare the established TLS 1.2 server session");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = test_configure_tls12_live_peer_session(peer_session);
    _test_case.test(ret, function_name, "prepare the matching TLS 1.2 peer read state");
    if (errorcode_t::success != ret) {
        return;
    }

    trial_tls_server_socket server_socket(tls1_2, tls1_2);
    socket_context_t* listen_context = nullptr;
    ret = server_socket.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open an ephemeral loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
        return;
    }

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        server_socket.close(listen_context);
        return;
    }

    naive_tcp_client_socket peer_transport;
    peer_transport.set_wto(3000);
    ret = peer_transport.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
    _test_case.test(ret, function_name, "connect the raw TCP peer");
    if (errorcode_t::success != ret) {
        server_socket.close(listen_context);
        return;
    }

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the peer TCP connection");
    if (errorcode_t::success != ret) {
        peer_transport.close();
        server_socket.close(listen_context);
        return;
    }

    socket_context_t server_transport(accepted_socket, closesocket_ondestroy);
    server_session.addref();
    server_transport.handle.session = &server_session;

    const binary_t payload{'p', 'r', 'e', 'p', 'a', 'r', 'e'};
    size_t prepared = 0;
    ret = server_socket.prepare_send(&server_transport, (const char*)payload.data(), payload.size(), &prepared);
    _test_case.test(ret, function_name, "protect application data without native socket I/O");
    _test_case.assert((errorcode_t::success == ret) && (payload.size() == prepared), function_name, "accept the complete plaintext payload during preparation");

    const char* leased_data = nullptr;
    size_t leased_size = 0;
    bool drained = false;
    if ((errorcode_t::success == ret) && server_transport.wire_stream) {
        ret = server_transport.wire_stream->begin_async(&leased_data, &leased_size);
    } else {
        ret = errorcode_t::invalid_context;
    }
    _test_case.test(ret, function_name, "find the protected record retained in the adapter wire FIFO");
    _test_case.assert((errorcode_t::success == ret) && (nullptr != leased_data) && (leased_size > 5), function_name,
                      "lease a non-empty TLS record from the adapter FIFO");

    if (errorcode_t::success == ret) {
        ret = server_transport.wire_stream->complete_async(0, false, &drained);
    }
    _test_case.test(ret, function_name, "release the inspection lease without consuming queued ciphertext");
    _test_case.assert((errorcode_t::success == ret) && (false == drained), function_name,
                      "failed completion preserves the protected record for the real transport continuation");

    drained = false;
    ret = server_socket.flush_send(&server_transport, &drained);
    _test_case.test(ret, function_name, "flush the retained ciphertext through the synchronous continuation");
    for (uint32 i = 0; (errorcode_t::success == ret) && (false == drained) && (i < 10); ++i) {
        ret = wait_socket(server_transport.fd, 3000, SOCK_WAIT_WRITABLE);
        if (errorcode_t::success == ret) {
            ret = server_socket.flush_send(&server_transport, &drained);
        }
    }
    _test_case.assert((errorcode_t::success == ret) && drained, function_name, "drain the queued TLS ciphertext");

    auto read_exact = [&](char* output, size_t size) -> bool {
        size_t offset = 0;
        while (offset < size) {
            size_t received = 0;
            return_t read_ret = peer_transport.read(output + offset, size - offset, &received);
            if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                return false;
            }
            if (0 == received) {
                return false;
            }
            offset += received;
        }
        return true;
    };

    byte_t header[5] = {};
    const bool header_read = read_exact((char*)header, sizeof(header));
    _test_case.assert(header_read, function_name, "receive a complete TLS record header from TCP");
    if (header_read) {
        const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | static_cast<size_t>(header[4]);
        _test_case.assert((0x17 == header[0]) && (0x03 == header[1]) && (0x03 == header[2]) && (0 != fragment_size), function_name,
                          "receive a TLS 1.2 application-data record");
        if ((0x17 == header[0]) && (0x03 == header[1]) && (0x03 == header[2]) && (0 != fragment_size)) {
            binary_t wire(sizeof(header) + fragment_size);
            memcpy(wire.data(), header, sizeof(header));
            const bool body_read = read_exact((char*)wire.data() + sizeof(header), fragment_size);
            _test_case.assert(body_read, function_name, "receive the complete protected record fragment");
            if (body_read) {
                tls_record_application_data reader(&peer_session);
                size_t pos = 0;
                ret = reader.read(from_server, wire.data(), wire.size(), pos);
                _test_case.test(ret, function_name, "authenticate and decrypt the prepared application-data record");
                _test_case.assert((errorcode_t::success == ret) && (wire.size() == pos) && (payload == reader.get_binary()), function_name,
                                  "deliver the original plaintext after explicit ciphertext flush");
            }
        }
    }

    _test_case.assert(1 == server_session.get_recordno(from_server), function_name, "commit exactly one server-direction TLS record");
    _test_case.assert(1 == peer_session.get_recordno(from_server), function_name, "consume exactly one peer-side TLS record");

    peer_transport.close();
    server_socket.close(listen_context);
}

void testcase_gpt_loopback_tcp_tls12_concurrent_send() {
    test_tls12_server_concurrent_application_sends_loopback_tcp();
    test_tls12_server_prepare_application_output_loopback_tcp();
}
