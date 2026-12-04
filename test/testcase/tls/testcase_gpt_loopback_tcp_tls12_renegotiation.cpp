/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_loopback_tcp_tls12_renegotiation.cpp
 * @author GPT
 * @desc   TLS 1.2 live loopback TCP renegotiation and concurrent-application-send integration tests.
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include "testcase_gpt_loopback_tcp_common.hpp"

static return_t test_configure_tls12_loopback_renegotiation_session(tls_session& session) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);
    protection.set_flow(tls_flow_t::renegotiation);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_session_info(from_client).begin_protection();
    session.get_session_info(from_server).begin_protection();
    session.get_session_info(from_client).set_active_cipher_suite(0xc02f);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02f);
    session.update_session_status(session_status_server_key_exchange);
    session.update_session_status(session_status_client_key_exchange);

    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::client_key, binary_t(16, 0x11));
    secrets.assign(tls_secret_t::client_iv, binary_t(4, 0x21));
    secrets.assign(tls_secret_t::server_key, binary_t(16, 0x12));
    secrets.assign(tls_secret_t::server_iv, binary_t(4, 0x22));

    // Exercise the production TLS 1.2 key-block derivation. The resulting
    // renegotiation keys must remain staged until each direction's CCS.
    const binary_t master_secret(48, 0x31);
    const binary_t client_random(32, 0x41);
    const binary_t server_random(32, 0x42);
    secrets.assign(tls_secret_t::master, master_secret);
    secrets.assign(tls_secret_t::client_hello_random, client_random);
    secrets.assign(tls_secret_t::server_hello_random, server_random);
    return protection.calc_keyblock(hash_algorithm_t::sha2_256, master_secret, client_random, server_random, 0xc02f);
}

static return_t test_configure_tls12_live_peer_session(tls_session& session) {
    session.set_type(session_type_t::tls);
    return_t ret = test_configure_tls12_loopback_renegotiation_session(session);
    if (errorcode_t::success != ret) {
        return ret;
    }

    auto& protection = session.get_tls_protection();
    protection.set_flow(tls_flow_t::one_rtt);
    session.reset_session_status();
    session.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
    session.update_session_status(session_status_client_finished);
    session.update_session_status(session_status_server_finished);
    session.get_session_info(from_client).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::finished);
    session.get_session_info(from_client).set_active_cipher_suite(0xc02f);
    session.get_session_info(from_server).set_active_cipher_suite(0xc02f);
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.get_keyvalue().set(session_conf_enable_tls12_renegotiation, 1);
    session.get_keyvalue().set(session_tls12_secure_renegotiation, 1);
    protection.get_secrets().assign(tls_secret_t::client_verifydata, binary_t(12, 0x31));
    protection.get_secrets().assign(tls_secret_t::server_verifydata, binary_t(12, 0x42));
    session.set_recordno(from_client, 0);
    session.set_recordno(from_server, 0);
    return errorcode_t::success;
}

class test_live_tls12_client_socket : public trial_tls_client_socket {
   public:
    test_live_tls12_client_socket() : trial_tls_client_socket(tls1_2) {}

    return_t wait_for_hello_request(unsigned wto = 3000) { return _hello_request_processed.wait(wto); }

   protected:
    virtual return_t do_handshake() override { return test_configure_tls12_live_peer_session(*get_session()); }

    virtual return_t do_secure() override {
        return_t ret = secure_client_socket::do_secure();
        if (tls_flow_t::renegotiation == get_session()->get_tls_protection().get_flow()) {
            _hello_request_processed.signal();
        }
        return ret;
    }

   private:
    semaphore _hello_request_processed;
};

static void test_tls12_socket_hello_request_loopback_tcp() {
    // Scenario: a client and peer have an established, securely renegotiable
    // TLS 1.2 session. The peer sends a protected HelloRequest over loopback TCP.
    // Action: the real socket consumer processes it; client send() initiates
    // renegotiation; the peer captures and parses the protected ClientHello,
    // then sends a protected no_renegotiation warning.
    // Expected: the ClientHello crosses the TCP connection before the refusal;
    // the client returns negotiation_failure and retires the connection.
    // This is a live TCP/record/handshake-message test, not a complete peer
    // handshake or interoperability test: the peer flight is deliberately
    // limited to HelloRequest and no_renegotiation.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 peer HelloRequest and client ClientHello traverse a loopback TCP connection");

    tls_session peer_session;
    return_t ret = test_configure_tls12_live_peer_session(peer_session);
    _test_case.test(ret, function_name, "prepare the loopback peer's established TLS 1.2 record state");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t hello_request_wire;
    {
        tls_record_builder builder;
        tls_record* record = builder.set(&peer_session).set(tls_content_type_t::handshake).set(from_server).construct().build();
        _test_case.assert(nullptr != record, function_name, "construct the protected server handshake record");
        if (nullptr == record) {
            return;
        }
        record->add(tls_handshake_type_t::hello_request, &peer_session);
        ret = record->write(from_server, hello_request_wire);
        record->release();
        _test_case.test(ret, function_name, "serialize the protected HelloRequest record");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    binary_t refusal_wire;
    {
        tls_record_alert refusal(&peer_session, tls_alertlevel_t::warning, tls_alertdesc_t::no_renegotiation);
        ret = refusal.write(from_server, refusal_wire);
        _test_case.test(ret, function_name, "serialize the protected peer no_renegotiation warning");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    naive_tcp_server_socket listener;
    socket_context_t* listen_context = nullptr;
    ret = listener.open(&listen_context, AF_INET, 0);
    _test_case.test(ret, function_name, "open an ephemeral loopback TCP listener");
    if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
        return;
    }

    sockaddr_in listen_address = {};
    socklen_t listen_address_size = sizeof(listen_address);
    int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
    _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
    if (0 != name_ret) {
        listener.close(listen_context);
        return;
    }
    const uint16 port = ntohs(listen_address.sin_port);

    test_live_tls12_client_socket client;
    client.set_wto(3000);
    ret = client.connect("127.0.0.1", port, 3);
    _test_case.test(ret, function_name, "connect the TLS client socket to the loopback peer");
    if (errorcode_t::success != ret) {
        listener.close(listen_context);
        return;
    }

    socket_t accepted_socket = INVALID_SOCKET;
    sockaddr_storage_t accepted_address = {};
    socklen_t accepted_address_size = sizeof(accepted_address);
    ret = listener.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
    _test_case.test(ret, function_name, "accept the actual client TCP connection");
    if (errorcode_t::success != ret) {
        client.close();
        listener.close(listen_context);
        return;
    }
    socket_context_t peer_transport(accepted_socket, closesocket_ondestroy);

    std::atomic<bool> peer_hello_sent(false);
    std::atomic<bool> peer_client_hello_parsed(false);
    std::atomic<bool> peer_refusal_sent(false);
    std::atomic<bool> client_send_finished(false);
    std::atomic<bool> refusal_status_hook_entered(false);
    std::atomic<bool> release_refusal_status_hook(false);
    constexpr uint32 completed_status = session_status_client_finished | session_status_server_finished;
    client.get_session()->set_hook_change_session_status([&](tls_session*, uint32 status) -> return_t {
        if (completed_status == status) {
            refusal_status_hook_entered.store(true, std::memory_order_release);
            while (false == release_refusal_status_hook.load(std::memory_order_acquire)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
        return errorcode_t::success;
    });
    binary_t captured_client_hello;

    std::thread peer([&]() {
        auto send_all = [&](const binary_t& wire) -> bool {
            size_t offset = 0;
            while (offset < wire.size()) {
                size_t sent = 0;
                return_t send_ret = listener.send(&peer_transport, (const char*)wire.data() + offset, wire.size() - offset, &sent);
                if ((errorcode_t::success != send_ret) || (0 == sent)) {
                    return false;
                }
                offset += sent;
            }
            return true;
        };

        auto read_exact = [&](char* output, size_t size) -> bool {
            size_t offset = 0;
            while (offset < size) {
                size_t received = 0;
                return_t read_ret = listener.read(&peer_transport, 0, output + offset, size - offset, &received);
                if ((errorcode_t::success != read_ret) || (0 == received)) {
                    return false;
                }
                offset += received;
            }
            return true;
        };

        if (false == send_all(hello_request_wire)) {
            return;
        }
        peer_hello_sent.store(true);

        char header[5] = {};
        if (false == read_exact(header, sizeof(header))) {
            return;
        }
        const size_t fragment_size = (static_cast<size_t>(static_cast<byte_t>(header[3])) << 8) | static_cast<size_t>(static_cast<byte_t>(header[4]));
        captured_client_hello.resize(sizeof(header) + fragment_size);
        memcpy(captured_client_hello.data(), header, sizeof(header));
        if ((0 == fragment_size) || (false == read_exact((char*)captured_client_hello.data() + sizeof(header), fragment_size))) {
            captured_client_hello.clear();
            return;
        }
        if ((0x16 != static_cast<byte_t>(header[0])) || (0x03 != static_cast<byte_t>(header[1])) || (0x03 != static_cast<byte_t>(header[2]))) {
            captured_client_hello.clear();
            return;
        }
        tls_record_builder parser;
        tls_record* client_record = parser.set(&peer_session).set(static_cast<tls_content_type_t>(captured_client_hello[0])).set(from_client).construct().build();
        if (nullptr == client_record) {
            captured_client_hello.clear();
            return;
        }
        size_t client_hello_pos = 0;
        return_t parse_ret = client_record->read(from_client, captured_client_hello.data(), captured_client_hello.size(), client_hello_pos);
        auto* handshake_record = static_cast<tls_record_handshake*>(client_record);
        tls_handshake* first_handshake = (nullptr != handshake_record) ? handshake_record->get_handshakes().getat(0) : nullptr;
        const bool parsed_client_hello = (nullptr != first_handshake) && (tls_handshake_type_t::client_hello == first_handshake->get_type());
        client_record->release();
        if ((errorcode_t::success != parse_ret) || (captured_client_hello.size() != client_hello_pos) || (false == parsed_client_hello)) {
            captured_client_hello.clear();
            return;
        }
        peer_client_hello_parsed.store(true);
        if (true == send_all(refusal_wire)) {
            peer_refusal_sent.store(true);
            const auto close_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while ((false == client_send_finished.load()) && (std::chrono::steady_clock::now() < close_deadline)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
    });

    return_t hello_request_ret = client.wait_for_hello_request(5000);
    _test_case.test(hello_request_ret, function_name, "process the peer HelloRequest through the real socket consumer");

    const binary_t application_data{'l', 'i', 'v', 'e'};
    size_t sent = 99;
    return_t send_ret = errorcode_t::internal_error;
    std::thread sender([&]() {
        send_ret = client.send((const char*)application_data.data(), application_data.size(), &sent);
        client_send_finished.store(true);
    });

    const auto hook_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while ((false == refusal_status_hook_entered.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < hook_deadline)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const bool hook_entered = refusal_status_hook_entered.load(std::memory_order_acquire);
    _test_case.assert(hook_entered, function_name, "reach the status hook after the refusal state has been published");
    if (hook_entered) {
        const uint32 status = client.get_session()->get_session_status();
        const tls_flow_t flow = client.get_session()->get_tls_protection().get_flow();
        const tls_handshake_type_t client_handshake = client.get_session()->get_session_info(from_client).get_status();
        const tls_handshake_type_t server_handshake = client.get_session()->get_session_info(from_server).get_status();
        _test_case.assert(completed_status == status, function_name, "publish only the completed Finished status before notifying the composer");
        _test_case.assert(tls_flow_t::one_rtt == flow, function_name, "restore the TLS flow before notifying the composer");
        _test_case.assert(tls_handshake_type_t::finished == client_handshake, function_name, "restore the client handshake cursor before notifying the composer");
        _test_case.assert(tls_handshake_type_t::finished == server_handshake, function_name, "restore the server handshake cursor before notifying the composer");
    }
    release_refusal_status_hook.store(true, std::memory_order_release);
    sender.join();

    _test_case.assert(errorcode_t::negotiation_failure == send_ret, function_name, "surface the peer refusal after the real ClientHello write (actual return 0x%08x)",
                      static_cast<uint32>(send_ret));
    _test_case.assert(0 == sent, function_name, "do not report application data sent after peer refusal");

    peer.join();

    _test_case.assert(peer_hello_sent.load(), function_name, "send HelloRequest through the accepted TCP connection");
    _test_case.assert(peer_client_hello_parsed.load(), function_name, "decrypt and parse the ClientHello received over TCP before refusing renegotiation");
    _test_case.assert(peer_refusal_sent.load(), function_name, "send the protected no_renegotiation warning after ClientHello");
    _test_case.assert(client.get_session()->is_terminal(), function_name, "retire the session after the peer refuses renegotiation");

    client.close();
    listener.close(listen_context);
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
    return_t send_ret_a = errorcode_t::internal_error;
    return_t send_ret_b = errorcode_t::internal_error;
    size_t sent_a = 99;
    size_t sent_b = 99;
    std::atomic<unsigned> ready(0);
    std::atomic<bool> start(false);

    std::thread sender_a([&]() {
        ready.fetch_add(1, std::memory_order_release);
        while (false == start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        send_ret_a = server_socket.send(&server_transport, (const char*)payload_a.data(), payload_a.size(), &sent_a);
    });
    std::thread sender_b([&]() {
        ready.fetch_add(1, std::memory_order_release);
        while (false == start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        send_ret_b = server_socket.send(&server_transport, (const char*)payload_b.data(), payload_b.size(), &sent_b);
    });

    while (2 != ready.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }
    start.store(true, std::memory_order_release);
    sender_a.join();
    sender_b.join();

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

static return_t test_write_tls12_renegotiation_client_hello_record(tls_session& session, binary_t& wire, uint16 selected_cipher_suite = 0xc02f) {
    tls_record_builder builder;
    tls_record* record = builder.set(&session).set(tls_content_type_t::handshake).set(from_client).construct().build();
    if (nullptr == record) {
        return errorcode_t::internal_error;
    }

    record->add(tls_handshake_type_t::client_hello, &session, [selected_cipher_suite](tls_handshake* handshake) -> return_t {
        auto hello = static_cast<tls_handshake_client_hello*>(handshake);
        return_t ret = hello->add_ciphersuite(selected_cipher_suite);
        if (errorcode_t::success != ret) {
            return ret;
        }

        // RFC 5746 requires the renegotiation_info extension on a
        // renegotiating ClientHello; its writer uses the session's
        // client_verifydata for the verify_connection binding.
        hello->get_extensions().add(new tls_extension_renegotiation_info(hello));

        // Advertise the P-256 group used by this TLS 1.2 ECDHE_RSA fixture.
        auto supported_groups = new tls_extension_supported_groups(hello);
        supported_groups->add(tls_group_t::secp256r1);
        hello->get_extensions().add(supported_groups);

        // Advertise RSA/SHA-256 for the TLS 1.2 ECDHE_RSA ServerKeyExchange.
        auto signature_algorithms = new tls_extension_signature_algorithms(hello);
        signature_algorithms->add(tls_sigscheme_t::rsa_pkcs1_sha256);
        hello->get_extensions().add(signature_algorithms);

        auto supported_versions = new tls_extension_client_supported_versions(hello);
        supported_versions->add(tls1_2);
        hello->get_extensions().add(supported_versions);
        return errorcode_t::success;
    });

    return_t ret = record->write(from_client, wire);
    record->release();
    return ret;
}

static void test_tls12_renegotiation_cipher_suite_offer_replacement() {
    // Scenario: an established TLS 1.2 connection accepts a renegotiation ClientHello.
    // Action: seed the prior handshake's suite offer, then send a new ClientHello
    //         offering only a different suite through the protected record path.
    // Expected: both endpoints replace the old offer and reject selection of its suite.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 renegotiation replaces the prior ClientHello cipher-suite offer");

    tls_session client_session;
    return_t ret = test_configure_tls12_live_peer_session(client_session);
    _test_case.test(ret, function_name, "prepare the established TLS 1.2 client session");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session server_session;
    ret = test_configure_tls12_live_peer_session(server_session);
    _test_case.test(ret, function_name, "prepare the established TLS 1.2 server session");
    if (errorcode_t::success != ret) {
        return;
    }

    // Model stale cipher-suite and extension offers retained from the completed handshake.
    // The next renegotiation ClientHello must replace both with its current wire offer.
    auto& client_offer_context = client_session.get_tls_protection().get_protection_context();
    auto& server_offer_context = server_session.get_tls_protection().get_protection_context();
    client_offer_context.add_cipher_suite(0xc02f);
    server_offer_context.add_cipher_suite(0xc02f);
    client_offer_context.begin_client_hello_extension_offer();
    client_offer_context.add_client_hello_extension_type(0xfafa);
    server_offer_context.begin_client_hello_extension_offer();
    server_offer_context.add_client_hello_extension_type(0xfafa);

    binary_t client_hello_wire;
    ret = test_write_tls12_renegotiation_client_hello_record(client_session, client_hello_wire, 0xc030);
    _test_case.test(ret, function_name, "write a protected renegotiation ClientHello offering only the new cipher suite");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(client_offer_context.has_client_hello_extension_offer(), function_name, "retain the observed outgoing renegotiation extension offer");
    _test_case.assert(false == client_offer_context.is_client_hello_extension_type_offered(0xfafa), function_name,
                      "replace the prior outgoing extension offer with the current ClientHello wire vector");
    _test_case.assert(client_offer_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::renegotiation_info)) &&
                          client_offer_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::supported_groups)) &&
                          client_offer_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::signature_algorithms)) &&
                          client_offer_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::supported_versions)),
                      function_name, "record every extension actually serialized in the renegotiation ClientHello");

    tls_records incoming;
    ret = incoming.read(&server_session, from_client, client_hello_wire);
    _test_case.test(ret, function_name, "accept the protected renegotiation ClientHello on the server");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(server_offer_context.has_client_hello_extension_offer(), function_name, "retain the observed received renegotiation extension offer");
    _test_case.assert(false == server_offer_context.is_client_hello_extension_type_offered(0xfafa), function_name,
                      "replace the server's prior extension offer with the received ClientHello");
    _test_case.assert(server_offer_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::renegotiation_info)) &&
                          server_offer_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::supported_groups)) &&
                          server_offer_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::signature_algorithms)) &&
                          server_offer_context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::supported_versions)),
                      function_name, "record the received ClientHello's actual extension vector");

    tls_handshake_server_hello client_selection(&client_session);
    ret = client_selection.set_cipher_suite(0xc02f);
    _test_case.assert(errorcode_t::bad_request == ret, function_name, "client rejects a ServerHello suite that appeared only in the prior handshake offer");
    ret = client_selection.set_cipher_suite(0xc030);
    _test_case.assert(errorcode_t::success == ret, function_name, "client accepts a ServerHello suite from the current renegotiation offer");

    tls_handshake_server_hello server_selection(&server_session);
    ret = server_selection.set_cipher_suite(0xc02f);
    _test_case.assert(errorcode_t::bad_request == ret, function_name, "server rejects selecting a suite that appeared only in the prior handshake offer");
    ret = server_selection.set_cipher_suite(0xc030);
    _test_case.assert(errorcode_t::success == ret, function_name, "server accepts selecting the suite from the current renegotiation offer");
}

static void test_tls12_server_initiated_renegotiation_loopback_tcp_case() {
    // Scenario under test: a TLS 1.2 server initiates and completes a full renegotiation with a live loopback TCP client.
    // Action: exchange the renegotiation handshake and protected application data through the production server socket.
    // Expected: both peers complete the new handshake and deliver application data under the renegotiated traffic keys.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 server full renegotiation completes over loopback TCP");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);

    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    test_live_tls12_client_socket client;
    client.set_wto(5000);
    bool client_connected = false;

    std::thread reader;
    std::thread server_sender;
    tls_session* server_session = nullptr;
    tls_session* client_session = nullptr;
    return_t client_send_ret = errorcode_t::internal_error;
    return_t server_send_ret = errorcode_t::internal_error;
    return_t reader_ret = errorcode_t::success;
    size_t client_sent = 0;
    size_t server_sent = 0;
    const binary_t client_payload{'c', 'l', 'i', 'e', 'n', 't'};
    const binary_t server_payload{'s', 'e', 'r', 'v', 'e', 'r'};
    std::atomic<bool> server_sender_finished(false);
    std::atomic<bool> peer_application_record_processed(false);
    auto close_client = [&]() -> void {
        if (client_connected) {
            client.close();
            client_connected = false;
            client_session = nullptr;
        }
    };

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the TLS 1.2 loopback listener");
        if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
            break;
        }

        sockaddr_in listen_address = {};
        socklen_t listen_address_size = sizeof(listen_address);
        int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
        _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
        if (0 != name_ret) {
            break;
        }

        ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the TLS client with a seeded established TLS 1.2 session");
        if (errorcode_t::success != ret) {
            break;
        }
        client_connected = true;
        client_session = client.get_session();

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the client TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server session");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;
        server_session = server_transport->handle.session;

        // Suppress the production callback while the fixture publishes the
        // established Finished state, then restore the real server composer.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 state");
        if (errorcode_t::success != ret) {
            break;
        }

        // This is a full renegotiation, not a new-connection RFC 5077
        // ticket resumption. The shared live-session fixture defaults this
        // flag for other tests, so explicitly clear it at both endpoints.
        server_session->get_keyvalue().set(session_tls1_2_ticket_resumed, 0);
        client_session->get_keyvalue().set(session_tls1_2_ticket_resumed, 0);

        auto server_send_wire = [&server_socket, server_transport](tls_session*, binary_t& wire) -> return_t {
            size_t sent = 0;
            return_t send_ret = server_socket.naive_tcp_server_socket::send(server_transport, (const char*)wire.data(), wire.size(), &sent);
            if (errorcode_t::success != send_ret) {
                return send_ret;
            }
            return (sent == wire.size()) ? errorcode_t::success : errorcode_t::send_failure;
        };
        server_session->set_hook_param(server_transport);
        server_session->set_hook_change_session_status([server_send_wire](tls_session* current, uint32 status) -> return_t {
            return current->get_tls_composer()->session_status_changed(status, from_server, 1000, server_send_wire);
        });

        constexpr uint64 sequence_max = ~static_cast<uint64>(0);
        constexpr uint64 sequence_reserve = 65535;
        constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
        server_session->set_recordno(from_server, sequence_reserve_start);
        client_session->set_recordno(from_server, sequence_reserve_start);

        reader = std::thread([&]() {
            auto read_exact = [&](char* output, size_t size) -> bool {
                size_t offset = 0;
                while (offset < size) {
                    size_t received = 0;
                    return_t read_ret = server_socket.naive_tcp_server_socket::read(server_transport, 0, output + offset, size - offset, &received);
                    if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                        reader_ret = read_ret;
                        return false;
                    }
                    if (0 == received) {
                        reader_ret = errorcode_t::closed;
                        return false;
                    }
                    offset += received;
                }
                return true;
            };

            while (false == peer_application_record_processed.load(std::memory_order_acquire)) {
                byte_t header[5] = {};
                if (false == read_exact((char*)header, sizeof(header))) {
                    break;
                }

                const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | static_cast<size_t>(header[4]);
                if (0 == fragment_size) {
                    reader_ret = errorcode_t::bad_format;
                    break;
                }

                binary_t wire(sizeof(header) + fragment_size);
                memcpy(wire.data(), header, sizeof(header));
                if (false == read_exact((char*)wire.data() + sizeof(header), fragment_size)) {
                    break;
                }

                size_t input_size = wire.size();
                reader_ret = server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)wire.data(), wire.size(), &input_size);
                if (errorcode_t::success != reader_ret) {
                    break;
                }
                if (0x17 == header[0]) {
                    peer_application_record_processed.store(true, std::memory_order_release);
                }
            }
        });

        server_sender = std::thread([&]() {
            server_send_ret = server_socket.send(server_transport, (const char*)server_payload.data(), server_payload.size(), &server_sent);
            server_sender_finished.store(true, std::memory_order_release);
        });

        ret = client.wait_for_hello_request();
        _test_case.test(ret, function_name, "receive the real server HelloRequest through the client socket consumer");
        if (errorcode_t::success != ret) {
            close_client();
            break;
        }
        _test_case.assert(tls_flow_t::renegotiation == client_session->get_tls_protection().get_flow(), function_name,
                          "move the client into TLS 1.2 renegotiation after HelloRequest");
        _test_case.assert(false == server_sender_finished.load(std::memory_order_acquire), function_name,
                          "keep the server application sender pending until the renegotiation completes");

        client_send_ret = client.send((const char*)client_payload.data(), client_payload.size(), &client_sent);
        _test_case.test(client_send_ret, function_name, "complete the client side of the live renegotiation and send its application payload");
        if (errorcode_t::success != client_send_ret) {
            close_client();
        }
    } while (false);

    if (server_sender.joinable()) {
        server_sender.join();
    }

    if ((errorcode_t::success == client_send_ret) && (errorcode_t::success == server_send_ret)) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while ((false == peer_application_record_processed.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < deadline)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    if ((false == peer_application_record_processed.load(std::memory_order_acquire)) && client_connected) {
        close_client();
    }
    if (reader.joinable()) {
        reader.join();
    }

    if ((nullptr != server_session) && (nullptr != client_session)) {
        const uint32 completed_status = session_status_client_finished | session_status_server_finished;
        _test_case.assert(completed_status == (server_session->get_session_status() & completed_status), function_name,
                          "publish both Finished messages on the server session");
        _test_case.assert(completed_status == (client_session->get_session_status() & completed_status), function_name,
                          "publish both Finished messages on the client session");
    }

    _test_case.assert(errorcode_t::success == server_send_ret, function_name,
                      "retry and send the original server application payload exactly once (actual return 0x%08x)", static_cast<uint32>(server_send_ret));
    _test_case.assert(server_payload.size() == server_sent, function_name, "report the complete server application payload length");
    _test_case.assert(errorcode_t::success == client_send_ret, function_name, "send the client application payload after renegotiation (actual return 0x%08x)",
                      static_cast<uint32>(client_send_ret));
    _test_case.assert(client_payload.size() == client_sent, function_name, "report the complete client application payload length");
    _test_case.assert(true == peer_application_record_processed.load(std::memory_order_acquire), function_name,
                      "receive the client application record over TCP after the handshake");
    if (true == peer_application_record_processed.load(std::memory_order_acquire)) {
        _test_case.assert(errorcode_t::success == reader_ret, function_name, "process the client application record through the production TLS read path");
    }

    if ((errorcode_t::success == server_send_ret) && client_connected) {
        char received[32] = {};
        size_t received_size = 0;
        return_t read_ret = client.read(received, sizeof(received), &received_size);
        _test_case.test(read_ret, function_name, "read and decrypt the server application payload at the client");
        _test_case.assert((server_payload.size() == received_size) && (0 == memcmp(received, server_payload.data(), server_payload.size())), function_name,
                          "deliver the original server application payload exactly once");
    }

    if ((errorcode_t::success == client_send_ret) && (true == peer_application_record_processed.load(std::memory_order_acquire)) && (nullptr != server_transport)) {
        char received[32] = {};
        size_t received_size = 0;
        return_t read_ret = server_socket.read(server_transport, tls_io_flag_t::read_ssl_read, received, sizeof(received), &received_size);
        _test_case.test(read_ret, function_name, "consume and decrypt the client application payload at the server");
        _test_case.assert((client_payload.size() == received_size) && (0 == memcmp(received, client_payload.data(), client_payload.size())), function_name,
                          "deliver the client application payload exactly once");
    }

    if ((errorcode_t::success == server_send_ret) && (errorcode_t::success == client_send_ret) &&
        (true == peer_application_record_processed.load(std::memory_order_acquire))) {
        _test_case.assert(2 == server_session->get_recordno(from_server), function_name, "use one new-key Finished record and exactly one server application record");
        _test_case.assert(2 == client_session->get_recordno(from_server), function_name,
                          "keep the client read sequence aligned with the server Finished and application records");
        _test_case.assert(2 == client_session->get_recordno(from_client), function_name, "use one new-key Finished record and exactly one client application record");
        _test_case.assert(2 == server_session->get_recordno(from_client), function_name,
                          "keep the server read sequence aligned with the client Finished and application records");
    }

    close_client();
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    } else if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

static void test_tls12_server_initiated_renegotiation_loopback_tcp() { test_tls12_server_initiated_renegotiation_loopback_tcp_case(); }

static void test_tls12_client_initiated_renegotiation_loopback_tcp() {
    // Scenario under test: a TLS 1.2 client reaches its outbound record reserve and initiates full renegotiation over loopback TCP.
    // Action: send application data through the production client socket and complete the peer handshake on the live connection.
    // Expected: renegotiation completes before the application payload is retried and delivered.
    const char* function_name = __FUNCTION__;
    _test_case.begin("TLS 1.2 client full renegotiation starts at the application-data reserve over loopback TCP");

    trial_tls_server_socket server_socket(tls1_2, tls1_2);

    socket_context_t* listen_context = nullptr;
    socket_context_t* server_transport = nullptr;
    socket_t accepted_socket = INVALID_SOCKET;
    test_live_tls12_client_socket client;
    client.set_wto(5000);

    std::thread reader;
    tls_session* server_session = nullptr;
    tls_session* client_session = nullptr;
    bool client_connected = false;
    return_t client_send_ret = errorcode_t::internal_error;
    return_t reader_ret = errorcode_t::success;
    size_t client_sent = 0;
    const binary_t client_payload{'c', 'l', 'i', '-', 'f', 'u', 'l', 'l'};
    std::atomic<bool> peer_application_record_processed(false);
    auto close_client = [&]() -> void {
        if (client_connected) {
            client.close();
            client_connected = false;
            client_session = nullptr;
        }
    };

    do {
        return_t ret = server_socket.open(&listen_context, AF_INET, 0);
        _test_case.test(ret, function_name, "open the TLS 1.2 loopback listener");
        if ((errorcode_t::success != ret) || (nullptr == listen_context)) {
            break;
        }

        sockaddr_in listen_address = {};
        socklen_t listen_address_size = sizeof(listen_address);
        int name_ret = getsockname(listen_context->fd, (sockaddr*)&listen_address, &listen_address_size);
        _test_case.assert(0 == name_ret, function_name, "retrieve the ephemeral listener port");
        if (0 != name_ret) {
            break;
        }

        ret = client.connect("127.0.0.1", ntohs(listen_address.sin_port), 3);
        _test_case.test(ret, function_name, "connect the TLS client with a seeded established TLS 1.2 session");
        if (errorcode_t::success != ret) {
            break;
        }
        client_connected = true;
        client_session = client.get_session();

        sockaddr_storage_t accepted_address = {};
        socklen_t accepted_address_size = sizeof(accepted_address);
        ret = server_socket.accept(&accepted_socket, listen_context->fd, (sockaddr*)&accepted_address, &accepted_address_size);
        _test_case.test(ret, function_name, "accept the client TCP connection");
        if (errorcode_t::success != ret) {
            break;
        }

        ret = server_socket.tls_accept(&server_transport, accepted_socket);
        _test_case.test(ret, function_name, "create the production TLS server session");
        if (errorcode_t::success != ret) {
            server_socket.tls_accept_fails(accepted_socket);
            accepted_socket = INVALID_SOCKET;
            break;
        }
        accepted_socket = INVALID_SOCKET;
        server_session = server_transport->handle.session;

        // Suppress the production callback while the fixture publishes the
        // established Finished state, then restore the real server composer.
        server_session->set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::success; });
        ret = test_configure_tls12_live_peer_session(*server_session);
        _test_case.test(ret, function_name, "seed the server's established TLS 1.2 state");
        if (errorcode_t::success != ret) {
            break;
        }

        // Force a full renegotiation; this is not RFC 5077 ticket resumption.
        server_session->get_keyvalue().set(session_tls1_2_ticket_resumed, 0);
        client_session->get_keyvalue().set(session_tls1_2_ticket_resumed, 0);

        auto server_send_wire = [&server_socket, server_transport](tls_session*, binary_t& wire) -> return_t {
            size_t sent = 0;
            return_t send_ret = server_socket.naive_tcp_server_socket::send(server_transport, (const char*)wire.data(), wire.size(), &sent);
            if (errorcode_t::success != send_ret) {
                return send_ret;
            }
            return (sent == wire.size()) ? errorcode_t::success : errorcode_t::send_failure;
        };
        server_session->set_hook_param(server_transport);
        server_session->set_hook_change_session_status([server_send_wire](tls_session* current, uint32 status) -> return_t {
            return current->get_tls_composer()->session_status_changed(status, from_server, 1000, server_send_wire);
        });

        constexpr uint64 sequence_max = ~static_cast<uint64>(0);
        constexpr uint64 sequence_reserve = 65535;
        constexpr uint64 sequence_reserve_start = sequence_max - (sequence_reserve - 1);
        client_session->set_recordno(from_client, sequence_reserve_start);
        server_session->set_recordno(from_client, sequence_reserve_start);

        reader = std::thread([&]() {
            auto read_exact = [&](char* output, size_t size) -> bool {
                size_t offset = 0;
                while (offset < size) {
                    size_t received = 0;
                    return_t read_ret = server_socket.naive_tcp_server_socket::read(server_transport, 0, output + offset, size - offset, &received);
                    if ((errorcode_t::success != read_ret) && (errorcode_t::more_data != read_ret)) {
                        reader_ret = read_ret;
                        return false;
                    }
                    if (0 == received) {
                        reader_ret = errorcode_t::closed;
                        return false;
                    }
                    offset += received;
                }
                return true;
            };

            while (false == peer_application_record_processed.load(std::memory_order_acquire)) {
                byte_t header[5] = {};
                if (false == read_exact((char*)header, sizeof(header))) {
                    break;
                }

                const size_t fragment_size = (static_cast<size_t>(header[3]) << 8) | static_cast<size_t>(header[4]);
                if (0 == fragment_size) {
                    reader_ret = errorcode_t::bad_format;
                    break;
                }

                binary_t wire(sizeof(header) + fragment_size);
                memcpy(wire.data(), header, sizeof(header));
                if (false == read_exact((char*)wire.data() + sizeof(header), fragment_size)) {
                    break;
                }

                size_t input_size = wire.size();
                reader_ret = server_socket.read(server_transport, tls_io_flag_t::read_bio_write, (char*)wire.data(), wire.size(), &input_size);
                if (errorcode_t::success != reader_ret) {
                    break;
                }
                if (0x17 == header[0]) {
                    peer_application_record_processed.store(true, std::memory_order_release);
                }
            }
        });

        _test_case.assert(sequence_reserve_start == client_session->get_recordno(from_client), function_name,
                          "place the client write sequence at the first reserved value");
        _test_case.assert(sequence_reserve_start == server_session->get_recordno(from_client), function_name,
                          "align the server read sequence with the client's reserved write sequence");

        client_send_ret = client.send((const char*)client_payload.data(), client_payload.size(), &client_sent);
        _test_case.test(client_send_ret, function_name, "complete a client-triggered full renegotiation and retry the original application payload");
        if (errorcode_t::success != client_send_ret) {
            close_client();
        }
    } while (false);

    if ((errorcode_t::success == client_send_ret) && (false == peer_application_record_processed.load(std::memory_order_acquire))) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while ((false == peer_application_record_processed.load(std::memory_order_acquire)) && (std::chrono::steady_clock::now() < deadline)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }

    if ((false == peer_application_record_processed.load(std::memory_order_acquire)) && client_connected) {
        close_client();
    }
    if (reader.joinable()) {
        reader.join();
    }

    if ((nullptr != server_session) && (nullptr != client_session)) {
        const uint32 completed_status = session_status_client_finished | session_status_server_finished;
        _test_case.assert(completed_status == (server_session->get_session_status() & completed_status), function_name,
                          "publish both Finished messages on the server session");
        _test_case.assert(completed_status == (client_session->get_session_status() & completed_status), function_name,
                          "publish both Finished messages on the client session");
        _test_case.assert(tls_flow_t::one_rtt == server_session->get_tls_protection().get_flow(), function_name,
                          "restore the server to one_rtt after the full renegotiation");
        _test_case.assert(tls_flow_t::one_rtt == client_session->get_tls_protection().get_flow(), function_name,
                          "restore the client to one_rtt after the full renegotiation");
        const uint32 full_handshake_status =
            session_status_server_hello | session_status_server_cert | session_status_server_key_exchange | session_status_server_hello_done;
        _test_case.assert(full_handshake_status == (server_session->get_session_status() & full_handshake_status), function_name,
                          "complete the full server flight rather than an abbreviated handshake");
        _test_case.assert(full_handshake_status == (client_session->get_session_status() & full_handshake_status), function_name,
                          "process ServerHello, Certificate, ServerKeyExchange, and ServerHelloDone at the client");
        _test_case.assert(0 == server_session->get_keyvalue().get(session_tls1_2_ticket_resumed), function_name,
                          "keep the server renegotiation on the full-handshake path");
        _test_case.assert(0 == client_session->get_keyvalue().get(session_tls1_2_ticket_resumed), function_name,
                          "keep the client renegotiation on the full-handshake path");
    }

    _test_case.assert(errorcode_t::success == client_send_ret, function_name,
                      "return success after the original client application payload is retried (actual return 0x%08x)", static_cast<uint32>(client_send_ret));
    _test_case.assert(client_payload.size() == client_sent, function_name, "report the complete original client application payload length");
    _test_case.assert(true == peer_application_record_processed.load(std::memory_order_acquire), function_name, "receive the retried client application record over TCP");
    if (true == peer_application_record_processed.load(std::memory_order_acquire)) {
        _test_case.assert(errorcode_t::success == reader_ret, function_name, "process the client application record through the production TLS read path");
    }

    if ((errorcode_t::success == client_send_ret) && (true == peer_application_record_processed.load(std::memory_order_acquire)) && (nullptr != server_transport)) {
        char received[32] = {};
        size_t received_size = 0;
        return_t read_ret = server_socket.read(server_transport, tls_io_flag_t::read_ssl_read, received, sizeof(received), &received_size);
        _test_case.test(read_ret, function_name, "consume and decrypt the retried client application payload at the server");
        _test_case.assert((client_payload.size() == received_size) && (0 == memcmp(received, client_payload.data(), client_payload.size())), function_name,
                          "deliver the original client application payload exactly once");
    }

    if ((errorcode_t::success == client_send_ret) && (true == peer_application_record_processed.load(std::memory_order_acquire)) && (nullptr != server_session) &&
        (nullptr != client_session)) {
        _test_case.assert(2 == client_session->get_recordno(from_client), function_name,
                          "use one new-key Finished record and exactly one retried client application record");
        _test_case.assert(2 == server_session->get_recordno(from_client), function_name,
                          "keep the server read sequence aligned with the client Finished and application records");
        _test_case.assert(1 == client_session->get_recordno(from_server), function_name, "read the single server Finished record in the new protection state");
        _test_case.assert(1 == server_session->get_recordno(from_server), function_name, "send the single server Finished record in the new protection state");
    }

    close_client();
    if (nullptr != server_transport) {
        server_socket.close(server_transport);
    } else if (INVALID_SOCKET != accepted_socket) {
        server_socket.tls_accept_fails(accepted_socket);
    }
    if (nullptr != listen_context) {
        server_socket.close(listen_context);
    }
}

void testcase_gpt_loopback_tcp_tls12_renegotiation() {
    // Start with protected ClientHello offer replacement on a fresh renegotiation.
    test_tls12_renegotiation_cipher_suite_offer_replacement();
    // Exercise a simple HelloRequest exchange before full client/server initiation flows.
    test_tls12_socket_hello_request_loopback_tcp();
    test_tls12_client_initiated_renegotiation_loopback_tcp();
    test_tls12_server_initiated_renegotiation_loopback_tcp();
    // Finish with concurrent application sends during renegotiation.
    test_tls12_server_concurrent_application_sends_loopback_tcp();
}
