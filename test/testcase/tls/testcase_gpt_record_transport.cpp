/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_record_transport.cpp
 * @author GPT
 * @desc   TLS socket, TLS record writer, and DTLS publisher send-failure propagation.
 */

#include "testcase_gpt_common.hpp"

static void test_trial_tls_socket_send_propagates_record_failure() {
    // Scenario: TLS record protection refuses an application-data record at the TLS 1.3 key-usage boundary.
    // Action: send through the trial TLS client and server socket wrappers.
    // Expected: return the record-layer failure, report zero application bytes, and do not call the transport with an empty record.
    _test_case.begin("TLS trial socket send propagates record-layer failures");
    constexpr uint64 aes_max_records = 23726566ULL;
    const binary_t plaintext{'x'};

    {
        trial_tls_client_socket client;
        tls_session* session = client.get_session();
        test_configure_tls13_inner_plaintext_session(*session);
        session->set_recordno(from_client, aes_max_records - 2);

        size_t sent = 99;
        return_t ret = client.send((const char*)plaintext.data(), plaintext.size(), &sent);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "propagate the client record-layer key-usage refusal");
        _test_case.assert(0 == sent, __FUNCTION__, "report no application bytes when record construction fails");
        _test_case.assert(1 == test_count_fatal_alert(*session, from_client, tls_alertdesc_t::internal_error), __FUNCTION__,
                          "preserve the record-layer fatal internal_error");
    }

    {
        // socket_context_t owns the session reference and releases it on destruction.
        tls_session* session = new tls_session;
        test_configure_tls13_inner_plaintext_session(*session);
        session->set_recordno(from_server, aes_max_records - 2);

        trial_tls_server_socket server;
        socket_context_t context(INVALID_SOCKET, 0);
        context.handle.session = session;

        size_t sent = 99;
        return_t ret = server.send(&context, (const char*)plaintext.data(), plaintext.size(), &sent);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "propagate the server record-layer key-usage refusal");
        _test_case.assert(0 == sent, __FUNCTION__, "report no application bytes when server record construction fails");
        _test_case.assert(1 == test_count_fatal_alert(*session, from_server, tls_alertdesc_t::internal_error), __FUNCTION__,
                          "preserve the server record-layer fatal internal_error");
    }
}

class dtls_fragment_test_handshake : public hotplace::net::tls_handshake {
   public:
    dtls_fragment_test_handshake(hotplace::net::tls_handshake_type_t type, hotplace::net::tls_session* session, size_t size)
        : tls_handshake(type, session), _body(size, 0x5a) {}

   protected:
    hotplace::return_t do_write_body(hotplace::net::tls_direction_t, hotplace::binary_t& bin) override {
        bin.insert(bin.end(), _body.begin(), _body.end());
        return hotplace::errorcode_t::success;
    }

   private:
    hotplace::binary_t _body;
};

static void test_tls_record_writer_propagates_send_callback_failure() {
    // Scenario under test: TLS record writer propagates a transport send-callback failure.
    // Action: fail the callback after record serialization reaches the transport boundary.
    // Expected: return the callback's original error and invoke the callback exactly once.
    _test_case.begin("TLS record writer propagates send callback failure");
    tls_session session(session_type_t::tls);
    tls_records records;
    bool send_callback_called = false;
    return_t ret = records.write(&session, from_client, [&](tls_session*, binary_t&) -> return_t {
        send_callback_called = true;
        return errorcode_t::internal_error;
    });
    _test_case.assert((errorcode_t::internal_error == ret) && send_callback_called, __FUNCTION__, "TLS record writer returns the send callback failure");
}

static void test_dtls_record_publisher_propagates_fragment_send_failure() {
    // Scenario under test: DTLS record publisher propagates a mid-stream fragment send failure.
    // Action: publish a multi-fragment Handshake record, then fail the second callback on a fresh publish.
    // Expected: preserve the callback error and skip all remaining fragments.
    _test_case.begin("DTLS record publisher propagates fragment send failure");
    tls_session session(session_type_t::dtls);
    auto& publisher = session.get_dtls_record_publisher();
    publisher.set_fragment_size(128);
    auto dtls_record = new tls_record_handshake(&session);
    dtls_record->get_handshakes().add(new dtls_fragment_test_handshake(tls_handshake_type_t::client_hello, &session, 100));
    dtls_record->get_handshakes().add(new dtls_fragment_test_handshake(tls_handshake_type_t::server_hello, &session, 100));
    dtls_record->get_handshakes().add(new dtls_fragment_test_handshake(tls_handshake_type_t::encrypted_extensions, &session, 100));

    size_t successful_fragments = 0;
    return_t ret = publisher.publish(dtls_record, from_client, [&](tls_session*, binary_t&) -> return_t {
        ++successful_fragments;
        return errorcode_t::success;
    });
    _test_case.assert((errorcode_t::success == ret) && (successful_fragments > 2), __FUNCTION__, "DTLS handshake publisher emits multiple fragments");

    size_t failed_send_calls = 0;
    ret = publisher.publish(dtls_record, from_client, [&](tls_session*, binary_t&) -> return_t {
        ++failed_send_calls;
        return (2 == failed_send_calls) ? errorcode_t::internal_error : errorcode_t::success;
    });
    _test_case.assert((errorcode_t::internal_error == ret) && (2 == failed_send_calls), __FUNCTION__,
                      "DTLS publisher propagates a mid-stream send failure and skips remaining fragments");
    dtls_record->release();
}

void testcase_gpt_record_transport() {
    test_tls_record_writer_propagates_send_callback_failure();
    test_dtls_record_publisher_propagates_fragment_send_failure();
    test_trial_tls_socket_send_propagates_record_failure();
}
