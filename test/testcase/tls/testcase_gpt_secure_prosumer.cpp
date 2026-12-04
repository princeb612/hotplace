/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_secure_prosumer.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   TLS secure-prosumer queueing and consumption tests.
 * @remarks
 *
 * Revision History
 * Date         Name                Description
 *
 */

#include <atomic>
#include <chrono>
#include <cstring>
#include <thread>
#include <utility>

#include "sample.hpp"

class client_close_test_fixture : public hotplace::net::client_socket_prosumer {
   public:
    client_close_test_fixture() : _stage(0) {}
    int stage() const { return _stage; }
    bool remote_closed() const { return is_remote_transport_closed(); }

   protected:
    hotplace::return_t do_transport_disconnect() override {
        _stage = (_stage == 0) ? 1 : -1;
        return hotplace::errorcode_t::success;
    }
    hotplace::return_t do_shutdown() override {
        _stage = (_stage == 1) ? 2 : -1;
        return hotplace::errorcode_t::success;
    }
    hotplace::return_t do_close() override {
        _stage = (_stage == 2) ? 3 : -1;
        return hotplace::errorcode_t::success;
    }

   private:
    int _stage;
};

class client_receive_error_test_fixture : public hotplace::net::client_socket_prosumer {
   public:
#if defined __linux__
    hotplace::return_t dispatch_invalid_read() {
        void* data[2] = {nullptr, reinterpret_cast<void*>(static_cast<hotplace::arch_t>(-1))};
        return do_consumer_routine(hotplace::io::mux_read, 2, data, nullptr, this);
    }
#endif
    int disconnect_count() const { return _disconnect_count; }
    bool remote_closed() const { return is_remote_transport_closed(); }
    hotplace::return_t dispatch_disconnect() { return do_consumer_routine(hotplace::io::mux_disconnect, 0, nullptr, nullptr, this); }

   protected:
    hotplace::return_t do_transport_disconnect() override {
        ++_disconnect_count;
        return hotplace::errorcode_t::success;
    }

   private:
    int _disconnect_count = 0;
};

#if defined _WIN32 || defined _WIN64
class iocp_read_rearm_test_fixture : public hotplace::net::secure_client_socket {
   public:
    iocp_read_rearm_test_fixture()
        : secure_client_socket(hotplace::net::tls_version_t::tls1_3), _secure_count(0), _processed_size(0), _secure_status(hotplace::errorcode_t::success) {}
    void set_secure_status(hotplace::return_t status) { _secure_status = status; }

    hotplace::return_t dispatch_read(const char* payload, size_t size) {
        _mplexer_key.buffer.init();
        memcpy(_mplexer_key.buffer.wsabuf.buf, payload, size);
        void* data[3] = {nullptr, reinterpret_cast<void*>(static_cast<hotplace::arch_t>(size)), &_mplexer_key};
        return do_consumer_routine(hotplace::io::mux_read, 3, data, nullptr, this);
    }

    size_t secure_count() const { return _secure_count; }
    size_t processed_size() const { return _processed_size; }
    const char* processed_data() const { return _processed; }
    bool remote_closed() const { return is_remote_transport_closed(); }

   protected:
    hotplace::return_t do_secure() override {
        ++_secure_count;
        hotplace::basic_stream stream;
        hotplace::io::sockaddr_storage_t addr = {};
        hotplace::return_t ret = do_consume(stream, addr);
        if ((hotplace::errorcode_t::success == ret) && (stream.size() <= sizeof(_processed))) {
            _processed_size = stream.size();
            if (0 != _processed_size) {
                memcpy(_processed, stream.data(), _processed_size);
            }
        }
        return (hotplace::errorcode_t::success == ret) ? _secure_status : ret;
    }

   private:
    size_t _secure_count;
    size_t _processed_size;
    hotplace::return_t _secure_status;
    char _processed[16] = {};
};
#endif

class secure_prosumer_test_fixture : public hotplace::net::secure_prosumer {
   public:
    hotplace::return_t enqueue(const char* data, size_t size) {
        hotplace::net::socket_buffer_t item;
        hotplace::return_t ret = item.buffer.write((hotplace::byte_t*)data, size);
        if (hotplace::errorcode_t::success != ret) {
            return ret;
        }

        hotplace::critical_section_guard guard(_mlock);
        _mq.push(std::move(item));
        return _msem.signal();
    }
};

class tls12_fatal_alert_client_test_fixture : public hotplace::net::secure_client_socket {
   public:
    tls12_fatal_alert_client_test_fixture() : secure_client_socket(hotplace::net::tls1_2) {
        get_session()->set_type(hotplace::net::session_type_t::tls);
        get_session()->get_tls_protection().set_tls_version(hotplace::net::tls1_2);
    }

    void set_input(const hotplace::binary_t& input) { _input = input; }
    hotplace::return_t process_input() { return do_secure(); }
    const hotplace::binary_t& sent_alert() const { return _sent_alert; }

   protected:
    hotplace::return_t do_consume(hotplace::basic_stream& stream, hotplace::io::sockaddr_storage_t&) override { return stream.write(_input.data(), _input.size()); }

    hotplace::return_t do_send(hotplace::binary_t& wire) override {
        _sent_alert = wire;
        return hotplace::errorcode_t::success;
    }

   private:
    hotplace::binary_t _input;
    hotplace::binary_t _sent_alert;
};

static void test_secure_prosumer_fatal_alert() {
    // Scenario under test: a fatal TLS alert makes the secure prosumer terminal and blocks subsequent application data.
    // Action: deliver a fatal alert followed by application data, then attempt later record input and application reads.
    // Expected: surface the fatal alert, deliver no coalesced or later application bytes, and return disconnect to readers.
    _test_case.begin("TLS secure prosumer fatal-alert termination");
    const char* testcase_name = __FUNCTION__;
    hotplace::return_t ret = hotplace::errorcode_t::success;
    {
        hotplace::net::tls_session fatal_session(hotplace::net::session_type_t::tls);
        hotplace::net::secure_prosumer fatal_prosumer;
        const hotplace::byte_t fatal_then_application[] = {
            0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28,      // fatal handshake_failure alert
            0x17, 0x03, 0x03, 0x00, 0x03, 'b',  'a',  'd'  // must not be processed
        };
        ret = fatal_prosumer.produce(&fatal_session, hotplace::net::from_server, fatal_then_application, sizeof(fatal_then_application));
        _test_case.assert(
            (hotplace::errorcode_t::handshake_failure == ret) && fatal_session.has_alert(hotplace::net::from_server, hotplace::net::tls_alertlevel_t::fatal),
            testcase_name, "fatal TLS alert terminates record processing");

        char fatal_buffer[8] = {};
        size_t fatal_read = 0;
        ret = fatal_prosumer.consume(SOCK_STREAM, 1, fatal_buffer, sizeof(fatal_buffer), &fatal_read);
        _test_case.assert((hotplace::errorcode_t::disconnect == ret) && (0 == fatal_read), testcase_name,
                          "do not deliver application data coalesced after a fatal alert");

        const hotplace::byte_t later_application[] = {0x17, 0x03, 0x03, 0x00, 0x03, 'n', 'e', 'w'};
        hotplace::net::tls_session preexisting_fatal_session(hotplace::net::session_type_t::tls);
        hotplace::net::secure_prosumer preexisting_fatal_prosumer;
        preexisting_fatal_session.push_alert(hotplace::net::from_server, hotplace::net::tls_alertlevel_t::fatal, hotplace::net::tls_alertdesc_t::internal_error);
        ret = preexisting_fatal_prosumer.produce(&preexisting_fatal_session, hotplace::net::from_server, later_application, sizeof(later_application));
        _test_case.assert(hotplace::errorcode_t::handshake_failure == ret, testcase_name, "reject input when a fatal TLS alert is already pending");
        fatal_read = 0;
        ret = preexisting_fatal_prosumer.consume(SOCK_STREAM, 1, fatal_buffer, sizeof(fatal_buffer), &fatal_read);
        _test_case.assert((hotplace::errorcode_t::disconnect == ret) && (0 == fatal_read), testcase_name, "preexisting fatal alert marks the secure prosumer terminal");

        ret = fatal_prosumer.produce(&fatal_session, hotplace::net::from_server, later_application, sizeof(later_application));
        _test_case.assert(hotplace::errorcode_t::disconnect == ret, testcase_name, "reject subsequent TLS records after a fatal alert");
    }
}

static void test_tls12_serverhello_unoffered_extension_alert_flush() {
    // Scenario under test: a TLS 1.2 client receives a ServerHello extension absent from its ClientHello offer.
    // Action: process the malformed peer response, flush the locally generated fatal alert, and read from the application interface.
    // Expected: send one plaintext fatal unsupported_extension alert to the peer, make the session terminal, and wake the reader with disconnect.
    _test_case.begin("TLS 1.2 unoffered ServerHello extension sends fatal unsupported_extension");
    const char* testcase_name = __FUNCTION__;

    tls12_fatal_alert_client_test_fixture client;
    auto client_hello = new hotplace::net::tls_handshake_client_hello(client.get_session());
    client_hello->add_ciphersuite(0xc02f);
    hotplace::net::tls_record_handshake client_record(client.get_session());
    client_record << client_hello;
    hotplace::binary_t client_hello_wire;
    hotplace::return_t ret = client_record.write(hotplace::net::from_client, client_hello_wire);
    _test_case.test(ret, testcase_name, "serialize the client's TLS 1.2 ClientHello");
    if (hotplace::errorcode_t::success != ret) {
        return;
    }

    hotplace::net::tls_session server(hotplace::net::session_type_t::tls);
    server.get_tls_protection().set_tls_version(hotplace::net::tls1_2);
    hotplace::net::tls_records incoming_client_hello;
    ret = incoming_client_hello.read(&server, hotplace::net::from_client, client_hello_wire);
    _test_case.test(ret, testcase_name, "parse the ClientHello before constructing the peer response");
    if (hotplace::errorcode_t::success != ret) {
        return;
    }

    // Isolate the deliberately malformed peer response from the production
    // writer-side guard; the client's independently captured offer stays intact.
    server.get_tls_protection().get_protection_context().clear_client_hello_extension_offer();
    auto server_hello = new hotplace::net::tls_handshake_server_hello(&server);
    server_hello->set_version(hotplace::net::tls1_2);
    ret = server_hello->set_cipher_suite(0xc02f);
    _test_case.test(ret, testcase_name, "select the cipher suite offered by the ClientHello");
    if (hotplace::errorcode_t::success != ret) {
        delete server_hello;
        return;
    }
    server_hello->set_random(hotplace::binary_t(32, 0x5a));
    server_hello->get_extensions().add(static_cast<hotplace::net::tls_extension_type_t>(0xfafa), hotplace::net::from_server, server_hello, nullptr);

    hotplace::net::tls_record_handshake server_record(&server);
    server_record << server_hello;
    hotplace::binary_t server_hello_wire;
    ret = server_record.write(hotplace::net::from_server, server_hello_wire);
    _test_case.test(ret, testcase_name, "serialize a syntactically valid but unoffered ServerHello extension");
    if (hotplace::errorcode_t::success != ret) {
        return;
    }

    client.set_input(server_hello_wire);
    ret = client.process_input();
    _test_case.assert(hotplace::errorcode_t::handshake_failure == ret, testcase_name, "reject the unoffered ServerHello extension");
    _test_case.assert(client.get_session()->is_terminal(), testcase_name, "make the client session terminal after the fatal alert");
    _test_case.assert(7 == client.sent_alert().size(), testcase_name, "serialize one complete plaintext TLS 1.2 fatal-alert record");
    if (7 == client.sent_alert().size()) {
        const auto& alert_wire = client.sent_alert();
        _test_case.assert((0x15 == alert_wire[0]) && (0x03 == alert_wire[1]) && (0x03 == alert_wire[2]) && (0x00 == alert_wire[3]) && (0x02 == alert_wire[4]) &&
                              (0x02 == alert_wire[5]) && (static_cast<hotplace::byte_t>(hotplace::net::tls_alertdesc_t::unsupported_extension) == alert_wire[6]),
                          testcase_name, "send the exact fatal unsupported_extension alert to the peer");
    }

    hotplace::net::tls_session peer(hotplace::net::session_type_t::tls);
    peer.get_tls_protection().set_tls_version(hotplace::net::tls1_2);
    hotplace::net::tls_records incoming_alert;
    ret = incoming_alert.read(&peer, hotplace::net::from_client, client.sent_alert());
    _test_case.test(ret, testcase_name, "parse the emitted fatal alert at the peer");
    _test_case.assert(peer.has_alert(hotplace::net::from_client, hotplace::net::tls_alertlevel_t::fatal), testcase_name, "deliver a peer-visible fatal alert");
    char buffer[1] = {};
    size_t cbread = 0;
    ret = client.read(buffer, sizeof(buffer), &cbread);
    _test_case.assert((hotplace::errorcode_t::disconnect == ret) && (0 == cbread), testcase_name, "wake the application reader after the local fatal alert is sent");
}

static void test_secure_prosumer_queue_lifecycle() {
    // Scenario under test: secure_prosumer preserves queued application data across partial reads and transport closure.
    // Action: enqueue and partially dequeue payloads, wake a blocked reader, and drain queued data after disconnect.
    // Expected: preserve byte order and queue accounting, deliver queued bytes before terminal status, and return disconnect afterward.
    _test_case.begin("TLS secure prosumer application-data queue lifecycle");
    const char* testcase_name = __FUNCTION__;
    hotplace::return_t ret = hotplace::errorcode_t::success;
    secure_prosumer_test_fixture prosumer;
    const char* payload = "abcdef";
    ret = prosumer.enqueue(payload, 6);
    _test_case.test(ret, testcase_name, "enqueue application data");

    char buffer[8] = {};
    size_t cbread = 0;
    ret = prosumer.consume(SOCK_STREAM, 100, buffer, 3, &cbread);
    _test_case.assert((hotplace::errorcode_t::more_data == ret) && (3 == cbread) && (0 == memcmp(buffer, "abc", 3)), testcase_name,
                      "partial read keeps the remaining bytes ready");

    memset(buffer, 0, sizeof(buffer));
    cbread = 0;
    ret = prosumer.consume(SOCK_STREAM, 100, buffer, 3, &cbread);
    _test_case.assert((hotplace::errorcode_t::success == ret) && (3 == cbread) && (0 == memcmp(buffer, "def", 3)), testcase_name,
                      "second read consumes the remaining bytes");

    ret = prosumer.enqueue("xyz", 3);
    _test_case.test(ret, testcase_name, "enqueue exact-size application data");

    memset(buffer, 0, sizeof(buffer));
    cbread = 0;
    ret = prosumer.consume(SOCK_STREAM, 100, buffer, 3, &cbread);
    _test_case.assert((hotplace::errorcode_t::success == ret) && (3 == cbread) && (0 == memcmp(buffer, "xyz", 3)), testcase_name,
                      "exact-size read removes the queue item");

    cbread = 0;
    ret = prosumer.consume(SOCK_STREAM, 1, buffer, 1, &cbread);
    _test_case.assert(hotplace::errorcode_t::timeout == ret, testcase_name, "empty queue waits for new application data");

    ret = prosumer.notify_transport_closed();
    _test_case.test(ret, testcase_name, "mark transport terminal");
    cbread = 0;
    ret = prosumer.consume(SOCK_STREAM, 1000, buffer, 1, &cbread);
    _test_case.assert((hotplace::errorcode_t::disconnect == ret) && (0 == cbread), testcase_name, "terminal state wakes and ends a waiting read");
    cbread = 0;
    ret = prosumer.consume(SOCK_STREAM, 1000, buffer, 1, &cbread);
    _test_case.assert((hotplace::errorcode_t::disconnect == ret) && (0 == cbread), testcase_name, "repeated reads return terminal state immediately");

    secure_prosumer_test_fixture waiting;
    std::atomic<bool> read_started(false);
    hotplace::return_t waiting_result = hotplace::errorcode_t::success;
    size_t waiting_read = 0;
    std::thread reader([&]() {
        char waiting_buffer[4] = {};
        read_started.store(true);
        waiting_result = waiting.consume(SOCK_STREAM, 5000, waiting_buffer, sizeof(waiting_buffer), &waiting_read);
    });
    while (false == read_started.load()) {
        std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    ret = waiting.notify_transport_closed();
    reader.join();
    _test_case.assert((hotplace::errorcode_t::success == ret) && (hotplace::errorcode_t::disconnect == waiting_result) && (0 == waiting_read), testcase_name,
                      "disconnect wakes a read already waiting on the semaphore");

    secure_prosumer_test_fixture queued;
    ret = queued.enqueue("one", 3);
    _test_case.test(ret, testcase_name, "enqueue first item before disconnect");
    ret = queued.enqueue("two", 3);
    _test_case.test(ret, testcase_name, "enqueue second item before disconnect");
    ret = queued.notify_transport_closed();
    _test_case.test(ret, testcase_name, "disconnect with queued application data");

    memset(buffer, 0, sizeof(buffer));
    cbread = 0;
    ret = queued.consume(SOCK_STREAM, 100, buffer, 3, &cbread);
    _test_case.assert((hotplace::errorcode_t::more_data == ret) && (3 == cbread) && (0 == memcmp(buffer, "one", 3)), testcase_name,
                      "queued data is delivered before terminal status");
    memset(buffer, 0, sizeof(buffer));
    cbread = 0;
    ret = queued.consume(SOCK_STREAM, 100, buffer, 3, &cbread);
    _test_case.assert((hotplace::errorcode_t::success == ret) && (3 == cbread) && (0 == memcmp(buffer, "two", 3)), testcase_name,
                      "all queued data is drained after disconnect");
    cbread = 0;
    ret = queued.consume(SOCK_STREAM, 100, buffer, 1, &cbread);
    _test_case.assert((hotplace::errorcode_t::disconnect == ret) && (0 == cbread), testcase_name, "terminal status follows the last queued item");
}

static void test_secure_prosumer_transport_disconnect() {
    // Scenario under test: secure_prosumer distinguishes explicit local close from remote transport failure.
    // Action: close a client with pending readers, then simulate local read failure and remote multiplexer disconnect.
    // Expected: notify readers before TLS shutdown/socket cleanup and track remote closure separately from explicit local close.
    _test_case.begin("TLS secure prosumer transport-disconnect lifecycle");
    const char* testcase_name = __FUNCTION__;
    hotplace::return_t ret = hotplace::errorcode_t::success;
    client_close_test_fixture client;
    ret = client.close();
    _test_case.assert((hotplace::errorcode_t::success == ret) && (3 == client.stage()) && (false == client.remote_closed()), testcase_name,
                      "explicit close notifies readers before TLS shutdown and socket cleanup");

#if defined __linux__
    client_receive_error_test_fixture receive_error;
    ret = receive_error.dispatch_invalid_read();
    _test_case.assert((hotplace::errorcode_t::success != ret) && (1 == receive_error.disconnect_count()) && receive_error.remote_closed(), testcase_name,
                      "fatal Linux socket read error marks the TLS transport terminal");
#endif

    client_receive_error_test_fixture remote_disconnect;
    ret = remote_disconnect.dispatch_disconnect();
    _test_case.assert((hotplace::errorcode_t::success == ret) && (1 == remote_disconnect.disconnect_count()) && remote_disconnect.remote_closed(), testcase_name,
                      "remote multiplexer disconnect is tracked separately from explicit local close");

#if defined _WIN32 || defined _WIN64
    iocp_read_rearm_test_fixture iocp_read;
    ret = iocp_read.dispatch_read("last", 4);
    _test_case.assert((hotplace::errorcode_t::success != ret) && (1 == iocp_read.secure_count()) && (4 == iocp_read.processed_size()) &&
                          (0 == memcmp(iocp_read.processed_data(), "last", 4)) && iocp_read.remote_closed(),
                      testcase_name, "completed IOCP read is processed even when the next asynchronous read cannot be queued");

    iocp_read_rearm_test_fixture iocp_read_error;
    iocp_read_error.set_secure_status(hotplace::errorcode_t::internal_error);
    ret = iocp_read_error.dispatch_read("fail", 4);
    _test_case.assert((hotplace::errorcode_t::internal_error == ret) && (1 == iocp_read_error.secure_count()) && (4 == iocp_read_error.processed_size()) &&
                          (0 == memcmp(iocp_read_error.processed_data(), "fail", 4)) && iocp_read_error.remote_closed(),
                      testcase_name, "TLS processing failure takes precedence over a subsequent IOCP read rearm failure");
#endif
}

void testcase_gpt_secure_prosumer() {
    test_secure_prosumer_fatal_alert();
    test_tls12_serverhello_unoffered_extension_alert_flush();
    test_secure_prosumer_queue_lifecycle();
    test_secure_prosumer_transport_disconnect();
}
