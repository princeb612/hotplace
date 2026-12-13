/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_record_transport.cpp
 * @author GPT
 * @desc   TLS socket, TLS record writer, and DTLS publisher send-failure propagation.
 */

#include <utility>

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

class dtls_fragment_test_handshake : public tls_handshake {
   public:
    dtls_fragment_test_handshake(tls_handshake_type_t type, tls_session* session, size_t size) : tls_handshake(type, session), _body(size, 0x5a) {}

   protected:
    return_t do_write_body(tls_direction_t, binary_t& bin) override {
        binary_stream builder(std::move(bin));
        builder.set_endian(true).append(_body);
        bin = std::move(builder.get());
        return errorcode_t::success;
    }

   private:
    binary_t _body;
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

class test_warn_retry_record : public tls_record {
   public:
    explicit test_warn_retry_record(tls_session* session) : tls_record(tls_content_type_t::handshake, session) {}

   protected:
    return_t do_read_body(tls_direction_t, const byte_t*, size_t size, size_t& pos) override {
        // Model a handshake body that has been fully consumed before its
        // postprocessing requests the caller to retry (the HRR path).
        pos = size;
        return errorcode_t::warn_retry;
    }
};

static void test_tls_record_read_preserves_consumed_cursor_on_warn_retry() {
    // Scenario: a TLS handshake body is consumed, then its postprocessing returns warn_retry.
    // Action: parse the containing record through the shared tls_record::read() pipeline.
    // Expected: publish the consumed record cursor so secure_prosumer can discard the complete record.
    _test_case.begin("TLS record reader preserves the consumed cursor when handshake processing requests retry");

    tls_session session(session_type_t::tls);
    auto record = new test_warn_retry_record(&session);
    const byte_t wire[] = {0x16, 0x03, 0x03, 0x00, 0x03, 0x01, 0x02, 0x03};
    size_t pos = 0;

    return_t ret = record->read(from_client, wire, sizeof(wire), pos);
    _test_case.assert(errorcode_t::warn_retry == ret, __FUNCTION__, "propagate the retry result from the consumed handshake body");
    _test_case.assert(sizeof(wire) == pos, __FUNCTION__, "advance the caller cursor past the complete TLS record");
    record->release();
}

static void test_tls_records_read_coalesced_tls12_protected_application_data() {
    // Scenario under test: TCP delivers two independently protected TLS 1.2 application-data records in one input buffer.
    // Action: serialize both records with one directional AES-GCM write state, then parse them with a matching read state.
    // Expected: decrypt both records in order and preserve their distinct plaintext payloads.
    _test_case.begin("TLS 1.2 reader accepts coalesced protected application-data records");

    auto configure = [](tls_session& session) {
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_flow(tls_flow_t::one_rtt);
        protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        protection.get_secrets().assign(tls_secret_t::client_key, binary_t(16, 0x11));
        protection.get_secrets().assign(tls_secret_t::client_iv, binary_t(4, 0x21));
        protection.get_secrets().assign(tls_secret_t::server_key, binary_t(16, 0x12));
        protection.get_secrets().assign(tls_secret_t::server_iv, binary_t(4, 0x22));
        session.get_keyvalue().set(session_tls_version, tls1_2);
        session.update_session_status(session_status_server_key_exchange);
        session.update_session_status(session_status_client_key_exchange);
        auto& info = session.get_session_info(from_client);
        info.set_active_cipher_suite(0xc02f);
        info.begin_protection();
        info.set_status(tls_handshake_type_t::finished);
        session.update_session_status(session_status_server_finished);
    };

    const binary_t first_plaintext{'f', 'i', 'r', 's', 't'};
    const binary_t second_plaintext{'s', 'e', 'c', 'o', 'n', 'd'};

    tls_session writer(session_type_t::tls);
    configure(writer);
    tls_record_application_data first(&writer, first_plaintext);
    tls_record_application_data second(&writer, second_plaintext);
    binary_t first_wire;
    binary_t second_wire;
    return_t ret = first.write(from_client, first_wire);
    _test_case.test(ret, __FUNCTION__, "encrypt the first TLS 1.2 application-data record");
    ret = second.write(from_client, second_wire);
    _test_case.test(ret, __FUNCTION__, "encrypt the second TLS 1.2 application-data record");

    binary_t coalesced_wire;
    binary_append(coalesced_wire, first_wire);
    binary_append(coalesced_wire, second_wire);

    tls_session reader(session_type_t::tls);
    configure(reader);
    tls_records records;
    ret = records.read(&reader, from_client, coalesced_wire);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "decrypt both protected records from one coalesced input buffer");
    _test_case.assert(2 == records.size(), __FUNCTION__, "publish exactly two protected records");
    _test_case.assert(2 == reader.get_recordno(from_client), __FUNCTION__, "advance the inbound directional sequence for both records");
    if (2 == records.size()) {
        auto first_record = static_cast<tls_record_application_data*>(records[0]);
        auto second_record = static_cast<tls_record_application_data*>(records[1]);
        _test_case.assert(first_plaintext == first_record->get_binary(), __FUNCTION__, "recover the first record plaintext");
        _test_case.assert(second_plaintext == second_record->get_binary(), __FUNCTION__, "recover the second record plaintext");
    }
}

static void test_tls_records_read_coalesced_tls13_protected_application_data() {
    // Scenario under test: TCP delivers two independently protected TLS 1.3 application-data records in one input buffer.
    // Action: serialize both records with one directional AES-GCM write state, then parse them with a matching read state.
    // Expected: decrypt both records in order and preserve their distinct plaintext payloads and sequence progression.
    _test_case.begin("TLS 1.3 reader accepts coalesced protected application-data records");

    const binary_t first_plaintext{'f', 'i', 'r', 's', 't'};
    const binary_t second_plaintext{'s', 'e', 'c', 'o', 'n', 'd'};

    tls_session writer(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(writer);
    tls_record_application_data first(&writer, first_plaintext);
    tls_record_application_data second(&writer, second_plaintext);
    binary_t first_wire;
    binary_t second_wire;
    return_t ret = first.write(from_client, first_wire);
    _test_case.test(ret, __FUNCTION__, "encrypt the first TLS 1.3 application-data record");
    ret = second.write(from_client, second_wire);
    _test_case.test(ret, __FUNCTION__, "encrypt the second TLS 1.3 application-data record");

    binary_t coalesced_wire;
    binary_append(coalesced_wire, first_wire);
    binary_append(coalesced_wire, second_wire);

    tls_session reader(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(reader);
    tls_records records;
    ret = records.read(&reader, from_client, coalesced_wire);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "decrypt both protected TLS 1.3 records from one coalesced input buffer");
    _test_case.assert(2 == records.size(), __FUNCTION__, "publish exactly two protected TLS 1.3 records");
    _test_case.assert(2 == reader.get_recordno(from_client), __FUNCTION__, "advance the inbound TLS 1.3 directional sequence for both records");
    if (2 == records.size()) {
        auto first_record = static_cast<tls_record_application_data*>(records[0]);
        auto second_record = static_cast<tls_record_application_data*>(records[1]);
        _test_case.assert(first_plaintext == first_record->get_binary(), __FUNCTION__, "recover the first TLS 1.3 application payload");
        _test_case.assert(second_plaintext == second_record->get_binary(), __FUNCTION__, "recover the second TLS 1.3 application payload");
    }
}

static void test_tls_record_read_handles_transport_fragment_boundaries() {
    // Scenario under test: TCP splits one TLS record across transport reads.
    // Action: retry parsing with a partial header, a partial body, and then the complete record.
    // Expected: preserve the input cursor on incomplete input and accept the complete record.
    _test_case.begin("TLS record reader preserves the cursor across fragmented transport input");

    tls_session session(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_2);
    tls_record_alert record(&session);

    const binary_t wire{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a};
    size_t pos = 0;

    return_t ret = record.read(from_client, wire.data(), 4, pos);
    _test_case.assert(errorcode_t::no_more == ret, __FUNCTION__, "report an incomplete TLS record header");
    _test_case.assert(0 == pos, __FUNCTION__, "restore the cursor after an incomplete header");

    pos = 0;
    ret = record.read(from_client, wire.data(), 6, pos);
    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "report an incomplete TLS record body");
    _test_case.assert(0 == pos, __FUNCTION__, "restore the cursor after an incomplete body");

    pos = 0;
    ret = record.read(from_client, wire.data(), wire.size(), pos);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept the complete record after transport reassembly");
    _test_case.assert(wire.size() == pos, __FUNCTION__, "consume exactly one complete TLS record");
    _test_case.assert(tls_alertdesc_t::user_canceled == record.get_desc(), __FUNCTION__, "decode the alert body after reassembly");
}

static void test_tls_records_read_coalesced_tls12_records() {
    // Scenario under test: TCP delivers two complete TLS records in one input buffer.
    // Action: pass two valid plaintext Alert records through tls_records::read().
    // Expected: consume both records in order and publish both records exactly once.
    // Exclusions: protected application data, partial trailing records, and socket buffering.
    _test_case.begin("TLS record reader accepts coalesced records in one input buffer");

    tls_session session(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_2);
    session.get_tls_protection().set_flow(tls_flow_t::one_rtt);

    const binary_t wire{
        0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a, 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a,
    };

    tls_records records;
    return_t ret = records.read(&session, from_client, wire);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "parse both complete records from one coalesced input buffer");
    _test_case.assert(2 == records.size(), __FUNCTION__, "publish exactly two records");
    if (2 == records.size()) {
        _test_case.assert(tls_content_type_t::alert == records[0]->get_type(), __FUNCTION__, "preserve the first record content type");
        _test_case.assert(tls_content_type_t::alert == records[1]->get_type(), __FUNCTION__, "preserve the second record content type");
    }
}

void testcase_gpt_record_transport() {
    // Start with complete plaintext records, then exercise transport fragmentation.
    test_tls_records_read_coalesced_tls12_records();
    test_tls_record_read_handles_transport_fragment_boundaries();
    // Add TLS 1.2 and TLS 1.3 protection and retry-cursor behavior.
    test_tls_records_read_coalesced_tls12_protected_application_data();
    test_tls_records_read_coalesced_tls13_protected_application_data();
    test_tls_record_read_preserves_consumed_cursor_on_warn_retry();
    // Finish with writer/publisher callback failures and socket integration.
    test_tls_record_writer_propagates_send_callback_failure();
    test_dtls_record_publisher_propagates_fragment_send_failure();
    test_trial_tls_socket_send_propagates_record_failure();
}
