/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_handshake_order.cpp
 * @author GPT
 * @desc   TLS 1.2, TLS 1.3, and DTLS 1.2 handshake-message ordering tests.
 *
 * Scenarios exercise the server flight boundary after ClientHello, including
 * protocol-specific exceptions and local-versus-peer message direction.
 */

#include "testcase_gpt_common.hpp"

static return_t test_read_encrypted_extensions(tls_session& session) {
    // TLS 1.3 carries EncryptedExtensions inside protected outer application_data.
    // Call the typed handshake parser directly here to isolate its state-machine
    // prerequisite from record protection and TLSInnerPlaintext dispatch.
    const binary_t handshake{0x08, 0x00, 0x00, 0x02, 0x00, 0x00};
    tls_handshake_encrypted_extensions message(&session);
    size_t pos = 0;
    return message.read(from_server, handshake.data(), handshake.size(), pos);
}

static void test_encrypted_extensions_requires_final_server_hello() {
    // Scenario: TLS 1.3 EncryptedExtensions arrives before the final ServerHello, including during HRR.
    // Action: exercise pre-ServerHello, HRR, ClientHello2, final-ServerHello, and duplicate-message states.
    // Expected: reject premature/duplicate messages with fatal unexpected_message and accept exactly one after final ServerHello.
    // EncryptedExtensions is valid only after the final ServerHello. Aggregate
    // milestone bits alone are not enough after HRR because ClientHello2 can
    // coexist with the HRR ServerHello bit.
    _test_case.begin("EncryptedExtensions requires the final ServerHello");

    // A ClientHello without a following ServerHello must not advance the handshake.
    {
        tls_session client_session;
        client_session.set_type(session_type_t::tls);
        client_session.get_tls_protection().set_tls_version(tls1_3);
        client_session.get_keyvalue().set(session_tls_version, tls1_3);
        client_session.update_session_status(session_status_client_hello);

        return_t ret = test_read_encrypted_extensions(client_session);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject EncryptedExtensions before ServerHello");

        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_alert_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal alert for early EncryptedExtensions");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for EncryptedExtensions before ServerHello");
        _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "retire the invalid pre-ServerHello handshake state");
    }

    // Immediately after HRR, both directional cursors still identify the
    // HRR ServerHello. The flow marker must prevent EE before ClientHello2.
    {
        tls_session client_session;
        client_session.set_type(session_type_t::tls);
        client_session.get_tls_protection().set_tls_version(tls1_3);
        client_session.get_keyvalue().set(session_tls_version, tls1_3);
        client_session.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        client_session.update_session_status(session_status_client_hello);
        client_session.update_session_status(session_status_server_hello);
        client_session.update_session_status(session_status_hello_retry_request);
        client_session.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        client_session.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);

        return_t ret = test_read_encrypted_extensions(client_session);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject EncryptedExtensions immediately after HRR");
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_alert_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal alert for EncryptedExtensions immediately after HRR");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__, "use unexpected_message while HRR is pending");
    }

    // The HRR ServerHello bit remains set after ClientHello2. The directional
    // cursors distinguish that state from the final ServerHello boundary.
    {
        tls_session client_session;
        client_session.set_type(session_type_t::tls);
        client_session.get_tls_protection().set_tls_version(tls1_3);
        client_session.get_keyvalue().set(session_tls_version, tls1_3);
        client_session.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        client_session.update_session_status(session_status_client_hello);
        client_session.update_session_status(session_status_server_hello);
        client_session.update_session_status(session_status_hello_retry_request);
        client_session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        client_session.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);

        return_t ret = test_read_encrypted_extensions(client_session);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject EncryptedExtensions after HRR but before the final ServerHello");

        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_alert_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal alert for EncryptedExtensions after HRR");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message before the final ServerHello");
    }

    // A final ServerHello establishes both directional cursors. One EE is
    // accepted, recorded in the aggregate status, and advances the server cursor.
    {
        tls_session client_session;
        client_session.set_type(session_type_t::tls);
        client_session.get_tls_protection().set_tls_version(tls1_3);
        client_session.get_tls_protection().set_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256
        client_session.get_keyvalue().set(session_tls_version, tls1_3);
        client_session.update_session_status(session_status_client_hello);
        client_session.update_session_status(session_status_server_hello);
        client_session.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        client_session.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);

        return_t ret = test_read_encrypted_extensions(client_session);
        _test_case.test(ret, __FUNCTION__, "accept EncryptedExtensions after the final ServerHello");
        const uint32 status = client_session.get_session_status();
        _test_case.assert(0 != (session_status_encrypted_extensions & status), __FUNCTION__, "record EncryptedExtensions in aggregate handshake status");
        _test_case.assert(tls_handshake_type_t::encrypted_extensions == client_session.get_session_info(from_server).get_status(), __FUNCTION__,
                          "advance the server-direction handshake cursor to EncryptedExtensions");

        ret = test_read_encrypted_extensions(client_session);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a duplicate EncryptedExtensions message");
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_alert_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal alert for duplicate EncryptedExtensions");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for duplicate EncryptedExtensions");
    }
}

static void test_tls13_certificate_rejects_before_server_hello() {
    // Scenario: a TLS 1.3 server is still at ClientHello and has not sent ServerHello.
    // Action: parse a peer Certificate and attempt to serialize a local Certificate.
    // Expected: reject the peer message with fatal unexpected_message, but reject
    // the local write as invalid_parameter without queuing an alert or resetting state.
    _test_case.begin("TLS 1.3 Certificate is rejected before ServerHello");

    const binary_t wire{0x0b, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00};  // Empty TLS 1.3 Certificate body.

    tls_session reader;
    reader.set_type(session_type_t::tls);
    reader.get_tls_protection().set_tls_version(tls1_3);
    reader.get_tls_protection().set_cipher_suite(0x1301);
    reader.update_session_status(session_status_client_hello);

    size_t pos = 0;
    auto parsed = tls_handshake::read(&reader, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject peer Certificate before ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> read_alerts;
    size_t read_fatal_count = test_collect_fatal_alerts(reader, from_server, read_alerts);
    _test_case.assert(1 == read_fatal_count, __FUNCTION__, "queue one fatal alert for peer Certificate before ServerHello");
    _test_case.assert(read_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for peer Certificate before ServerHello");
    _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "retire the invalid peer handshake state");

    tls_session writer;
    writer.set_type(session_type_t::tls);
    writer.get_tls_protection().set_tls_version(tls1_3);
    writer.get_tls_protection().set_cipher_suite(0x1301);
    writer.update_session_status(session_status_client_hello);

    tls_handshake_certificate certificate(&writer);
    binary_t message;
    return_t ret = certificate.write(from_server, message);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse local Certificate serialization before ServerHello");
    _test_case.assert(message.empty(), __FUNCTION__, "emit no Certificate bytes before ServerHello");

    std::set<tls_alertdesc_t> write_alerts;
    size_t write_fatal_count = test_collect_fatal_alerts(writer, from_server, write_alerts);
    _test_case.assert(0 == write_fatal_count && write_alerts.empty(), __FUNCTION__, "do not queue a peer-facing fatal alert for a local ordering error");
    _test_case.assert(session_status_client_hello == writer.get_session_status(), __FUNCTION__,
                      "preserve local handshake state after refusing Certificate serialization");
}

static void test_tls12_certificate_rejects_before_server_hello() {
    // Scenario: a TLS 1.2 client has sent ClientHello but has not received ServerHello.
    // Action: parse a peer Certificate and attempt to serialize a local Certificate.
    // Expected: reject the peer message with fatal unexpected_message and refuse
    // local serialization without queuing an alert or resetting the handshake state.
    _test_case.begin("TLS 1.2 Certificate is rejected before ServerHello");

    const binary_t wire{0x0b, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00};  // Empty Certificate body.

    tls_session reader;
    reader.set_type(session_type_t::tls);
    reader.get_tls_protection().set_tls_version(tls1_2);
    reader.get_tls_protection().set_cipher_suite(0x002f);
    reader.get_keyvalue().set(session_tls_version, tls1_2);
    reader.update_session_status(session_status_client_hello);

    size_t pos = 0;
    auto parsed = tls_handshake::read(&reader, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject peer Certificate before ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> read_alerts;
    size_t read_fatal_count = test_collect_fatal_alerts(reader, from_server, read_alerts);
    _test_case.assert(1 == read_fatal_count, __FUNCTION__, "queue one fatal alert for peer Certificate before ServerHello");
    _test_case.assert(read_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for peer Certificate before ServerHello");
    _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "retire the invalid peer handshake state");

    tls_session writer;
    writer.set_type(session_type_t::tls);
    writer.get_tls_protection().set_tls_version(tls1_2);
    writer.get_tls_protection().set_cipher_suite(0x002f);
    writer.get_keyvalue().set(session_tls_version, tls1_2);
    writer.update_session_status(session_status_client_hello);

    tls_handshake_certificate certificate(&writer);
    binary_t message;
    return_t ret = certificate.write(from_server, message);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse local Certificate serialization before ServerHello");
    _test_case.assert(message.empty(), __FUNCTION__, "emit no Certificate bytes before ServerHello");

    std::set<tls_alertdesc_t> write_alerts;
    size_t write_fatal_count = test_collect_fatal_alerts(writer, from_server, write_alerts);
    _test_case.assert(0 == write_fatal_count && write_alerts.empty(), __FUNCTION__, "do not queue a peer-facing fatal alert for a local ordering error");
    _test_case.assert(session_status_client_hello == writer.get_session_status(), __FUNCTION__,
                      "preserve local handshake state after refusing Certificate serialization");
}

static void test_tls12_server_key_exchange_rejects_before_server_hello() {
    // Scenario: an ECDHE_RSA TLS 1.2 client has sent ClientHello but has not received ServerHello.
    // Action: parse a peer ServerKeyExchange at that point.
    // Expected: reject the out-of-order message with fatal unexpected_message.
    _test_case.begin("reject TLS 1.2 ServerKeyExchange before ServerHello");

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    client_session.get_tls_protection().set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.
    client_session.get_keyvalue().set(session_tls_version, tls1_2);
    client_session.update_session_status(session_status_client_hello);

    const binary_t wire{0x0c, 0x00, 0x00, 0x00};  // Empty ServerKeyExchange body.
    size_t pos = 0;
    auto parsed = tls_handshake::read(&client_session, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject ServerKeyExchange before ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for premature ServerKeyExchange");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for ServerKeyExchange before ServerHello");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate the invalid TLS 1.2 handshake state");

    tls_session server_session;
    server_session.set_type(session_type_t::tls);
    server_session.get_tls_protection().set_tls_version(tls1_2);
    server_session.get_tls_protection().set_cipher_suite(0xc02f);
    server_session.get_keyvalue().set(session_tls_version, tls1_2);
    server_session.update_session_status(session_status_client_hello);
    tls_handshake_server_key_exchange message(&server_session);
    binary_t output;
    return_t ret = message.write(from_server, output);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse local ServerKeyExchange before ServerHello");
    _test_case.assert(output.empty(), __FUNCTION__, "emit no ServerKeyExchange bytes before ServerHello");
    std::set<tls_alertdesc_t> write_alerts;
    size_t write_fatal_count = test_collect_fatal_alerts(server_session, from_server, write_alerts);
    _test_case.assert(0 == write_fatal_count && write_alerts.empty(), __FUNCTION__, "do not queue a peer-facing alert for a local ordering error");
    _test_case.assert(session_status_client_hello == server_session.get_session_status(), __FUNCTION__, "preserve local state after refusing ServerKeyExchange");
}

static void test_tls12_server_hello_done_rejects_before_required_server_key_exchange() {
    // Scenario: an ECDHE_RSA TLS 1.2 client has received ServerHello and Certificate but no ServerKeyExchange.
    // Action: parse a peer ServerHelloDone before the required ephemeral key-exchange parameters.
    // Expected: reject the incomplete server flight with fatal unexpected_message.
    _test_case.begin("reject TLS 1.2 ServerHelloDone before required ServerKeyExchange");

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    client_session.get_tls_protection().set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.
    client_session.get_keyvalue().set(session_tls_version, tls1_2);
    client_session.update_session_statuses(session_status_client_hello | session_status_server_hello | session_status_server_cert);

    const binary_t wire{0x0e, 0x00, 0x00, 0x00};  // ServerHelloDone has an empty body.
    size_t pos = 0;
    auto parsed = tls_handshake::read(&client_session, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject ServerHelloDone before required ServerKeyExchange");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for premature ServerHelloDone");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for ServerHelloDone before required ServerKeyExchange");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate the invalid TLS 1.2 handshake state");

    tls_session server_session;
    server_session.set_type(session_type_t::tls);
    server_session.get_tls_protection().set_tls_version(tls1_2);
    server_session.get_tls_protection().set_cipher_suite(0xc02f);
    server_session.get_keyvalue().set(session_tls_version, tls1_2);
    server_session.update_session_statuses(session_status_client_hello | session_status_server_hello | session_status_server_cert);
    tls_handshake_server_hello_done message(&server_session);
    binary_t output;
    return_t ret = message.write(from_server, output);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse local ServerHelloDone before required ServerKeyExchange");
    _test_case.assert(output.empty(), __FUNCTION__, "emit no ServerHelloDone bytes before required ServerKeyExchange");
    std::set<tls_alertdesc_t> write_alerts;
    size_t write_fatal_count = test_collect_fatal_alerts(server_session, from_server, write_alerts);
    _test_case.assert(0 == write_fatal_count && write_alerts.empty(), __FUNCTION__, "do not queue a peer-facing alert for a local ordering error");
    _test_case.assert((session_status_client_hello | session_status_server_hello | session_status_server_cert) == server_session.get_session_status(), __FUNCTION__,
                      "preserve local state after refusing ServerHelloDone");
}

static void test_tls12_server_hello_done_rejects_before_server_hello() {
    // Scenario: a TLS 1.2 client has sent ClientHello but has not received ServerHello.
    // Action: parse ServerHelloDone before the server's first response.
    // Expected: reject it with fatal unexpected_message.
    _test_case.begin("reject TLS 1.2 ServerHelloDone before ServerHello");

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    client_session.get_tls_protection().set_cipher_suite(0x002f);  // TLS_RSA_WITH_AES_128_CBC_SHA does not require ServerKeyExchange.
    client_session.get_keyvalue().set(session_tls_version, tls1_2);
    client_session.update_session_status(session_status_client_hello);

    const binary_t wire{0x0e, 0x00, 0x00, 0x00};
    size_t pos = 0;
    auto parsed = tls_handshake::read(&client_session, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject ServerHelloDone before ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for premature ServerHelloDone");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for ServerHelloDone before ServerHello");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate the invalid TLS 1.2 handshake state");
}

static void test_tls12_server_hello_done_allows_rsa_without_server_key_exchange() {
    // Scenario: the selected static-RSA suite requires no ServerKeyExchange.
    // Action: process ServerHelloDone after ServerHello and Certificate, on read and write paths.
    // Expected: accept the legal abbreviated server flight without a ServerKeyExchange message.
    _test_case.begin("allow TLS 1.2 RSA ServerHelloDone without ServerKeyExchange");

    const uint32 expected_status = session_status_client_hello | session_status_server_hello | session_status_server_cert | session_status_server_hello_done;
    const binary_t wire{0x0e, 0x00, 0x00, 0x00};

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    client_session.get_tls_protection().set_cipher_suite(0x002f);
    client_session.get_keyvalue().set(session_tls_version, tls1_2);
    client_session.update_session_statuses(session_status_client_hello | session_status_server_hello | session_status_server_cert);

    size_t pos = 0;
    auto parsed = tls_handshake::read(&client_session, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "accept ServerHelloDone when static RSA does not require ServerKeyExchange");
    if (nullptr != parsed) {
        parsed->release();
    }
    _test_case.assert(expected_status == client_session.get_session_status(), __FUNCTION__, "record ServerHelloDone after legal RSA server flight");
    std::set<tls_alertdesc_t> read_alerts;
    _test_case.assert(0 == test_collect_fatal_alerts(client_session, from_server, read_alerts) && read_alerts.empty(), __FUNCTION__,
                      "do not queue a fatal alert for legal RSA ServerHelloDone");

    tls_session server_session;
    server_session.set_type(session_type_t::tls);
    server_session.get_tls_protection().set_tls_version(tls1_2);
    server_session.get_tls_protection().set_cipher_suite(0x002f);
    server_session.get_keyvalue().set(session_tls_version, tls1_2);
    server_session.update_session_statuses(session_status_client_hello | session_status_server_hello | session_status_server_cert);
    tls_handshake_server_hello_done message(&server_session);
    binary_t output;
    return_t ret = message.write(from_server, output);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize legal RSA ServerHelloDone without ServerKeyExchange");
    _test_case.assert(wire == output, __FUNCTION__, "emit the empty ServerHelloDone handshake message");
    _test_case.assert(expected_status == server_session.get_session_status(), __FUNCTION__, "record locally serialized ServerHelloDone");
    std::set<tls_alertdesc_t> write_alerts;
    _test_case.assert(0 == test_collect_fatal_alerts(server_session, from_server, write_alerts) && write_alerts.empty(), __FUNCTION__,
                      "do not queue a fatal alert for local RSA ServerHelloDone");
}

static void test_tls_session_rejects_hello_verify_request() {
    // Scenario: a TLS 1.2 client has sent ClientHello and receives the DTLS-only HelloVerifyRequest.
    // Action: parse a structurally valid HelloVerifyRequest in a TLS Handshake record.
    // Expected: reject it with one fatal unexpected_message before accepting the cookie.
    _test_case.begin("reject DTLS HelloVerifyRequest on a TLS session");

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    client_session.get_keyvalue().set(session_tls_version, tls1_2);
    client_session.update_session_status(session_status_client_hello);

    // HelloVerifyRequest: server_version=DTLS 1.2, cookie length=1, cookie=0xaa.
    // The version field is parsed as an opaque protocol value here; session type determines legality.
    const binary_t wire{0x16, 0x03, 0x03, 0x00, 0x08, 0x03, 0x00, 0x00, 0x04, 0xfe, 0xfd, 0x01, 0xaa};
    tls_records records;
    return_t ret = records.read(&client_session, from_server, wire);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject HelloVerifyRequest on TLS");

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for DTLS-only HelloVerifyRequest on TLS");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate the invalid TLS handshake state");
}

static binary_t test_dtls_handshake_message(uint8 message_type, const binary_t& body, uint16 sequence) {
    binary_stream builder;
    builder.set_endian(true)
        .append(message_type)
        .append24(t_narrow_cast<uint32>(body.size()))
        .append(sequence)
        .append24(0)
        .append24(t_narrow_cast<uint32>(body.size()))
        .append(body);
    return builder.get();
}

static void test_dtls12_rejects_server_handshake_messages_before_server_hello() {
    // Scenario: a DTLS 1.2 client has sent ClientHello and has not received ServerHello.
    // Action: feed server-flight messages that are not the permitted HelloVerifyRequest exception.
    // Expected: reject the premature typed messages with fatal unexpected_message.
    // DTLS 1.2 keeps the TLS 1.2 server-flight order but permits HelloVerifyRequest
    // between ClientHello and ServerHello. Other server messages must not bypass it.
    const auto verify_rejected = [](uint8 message_type, const char* name) -> void {
        _test_case.begin(name);
        tls_session session;
        session.set_type(session_type_t::dtls);
        session.get_tls_protection().set_tls_version(dtls1_2);
        session.get_keyvalue().set(session_tls_version, dtls1_2);
        session.update_session_status(session_status_client_hello);

        binary_t body;
        binary_t wire = test_dtls_handshake_message(message_type, body, 1);
        size_t pos = 0;
        auto parsed = tls_handshake::read(&session, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject out-of-order DTLS server handshake message");
        if (nullptr != parsed) {
            parsed->release();
        }

        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(session, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for out-of-order DTLS server handshake message");
        _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "terminate invalid DTLS handshake state");
    };

    verify_rejected(0x7f, "reject unknown DTLS 1.2 server handshake message before ServerHello");
    verify_rejected(0x0b, "reject DTLS 1.2 Certificate before ServerHello");
    verify_rejected(0x0c, "reject DTLS 1.2 ServerKeyExchange before ServerHello");
    verify_rejected(0x0d, "reject DTLS 1.2 CertificateRequest before ServerHello");
    verify_rejected(0x0e, "reject DTLS 1.2 ServerHelloDone before ServerHello");
}

static void test_dtls12_hello_verify_request_boundary() {
    // Scenario: a DTLS 1.2 server may issue HelloVerifyRequest before ServerHello, but not after it.
    // Action: parse the same valid cookie challenge in pre- and post-ServerHello states.
    // Expected: accept the pre-ServerHello challenge and reject the late challenge with fatal unexpected_message.
    // HelloVerifyRequest is the DTLS 1.2 exception before ServerHello, not a
    // general-purpose server handshake message that remains valid afterward.
    const binary_t body{0xfe, 0xfd, 0x01, 0xaa};  // DTLS 1.2 version, one-byte cookie.
    const binary_t wire = test_dtls_handshake_message(0x03, body, 1);

    _test_case.begin("allow DTLS 1.2 HelloVerifyRequest before ServerHello");
    tls_session initial;
    initial.set_type(session_type_t::dtls);
    initial.get_tls_protection().set_tls_version(dtls1_2);
    initial.get_keyvalue().set(session_tls_version, dtls1_2);
    initial.update_session_status(session_status_client_hello);

    size_t pos = 0;
    auto parsed = tls_handshake::read(&initial, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "accept HelloVerifyRequest after ClientHello");
    if (nullptr != parsed) {
        parsed->release();
    }
    _test_case.assert(0 != (initial.get_session_status() & session_status_hello_verify_request), __FUNCTION__, "record the HelloVerifyRequest milestone");
    _test_case.assert(0 == (initial.get_session_status() & session_status_client_hello), __FUNCTION__, "clear the first ClientHello milestone after HelloVerifyRequest");

    _test_case.begin("reject DTLS 1.2 HelloVerifyRequest after ServerHello");
    tls_session established;
    established.set_type(session_type_t::dtls);
    established.get_tls_protection().set_tls_version(dtls1_2);
    established.get_keyvalue().set(session_tls_version, dtls1_2);
    established.update_session_statuses(session_status_client_hello | session_status_server_hello);

    pos = 0;
    parsed = tls_handshake::read(&established, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject HelloVerifyRequest after ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(established, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for HelloVerifyRequest after ServerHello");
    _test_case.assert(0 == established.get_session_status(), __FUNCTION__, "terminate invalid DTLS handshake state");
}

static void test_dtls12_certificate_request_rejects_before_server_hello() {
    // Scenario: a DTLS 1.2 client has sent ClientHello but has not received ServerHello.
    // Action: exercise both peer-originated and locally serialized CertificateRequest messages.
    // Expected: reject peer input with fatal unexpected_message; refuse the local write
    // with invalid_parameter while preserving the local handshake state and emitting no alert.
    class testable_certificate_request : public tls_handshake_certificate_request {
       public:
        using tls_handshake_certificate_request::do_preprocess;
        using tls_handshake_certificate_request::tls_handshake_certificate_request;
    };

    _test_case.begin("reject DTLS 1.2 CertificateRequest before ServerHello");
    tls_session peer;
    peer.set_type(session_type_t::dtls);
    peer.get_tls_protection().set_tls_version(dtls1_2);
    peer.get_keyvalue().set(session_tls_version, dtls1_2);
    peer.update_session_status(session_status_client_hello);

    testable_certificate_request reader(&peer);
    return_t ret = reader.do_preprocess(from_server, tls_io_operation_t::read);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject peer CertificateRequest before ServerHello");
    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(peer, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for premature DTLS CertificateRequest");
    _test_case.assert(0 == peer.get_session_status(), __FUNCTION__, "terminate invalid DTLS handshake state");

    _test_case.begin("refuse local DTLS 1.2 CertificateRequest before ServerHello");
    tls_session local;
    local.set_type(session_type_t::dtls);
    local.get_tls_protection().set_tls_version(dtls1_2);
    local.get_keyvalue().set(session_tls_version, dtls1_2);
    local.update_session_status(session_status_client_hello);

    testable_certificate_request writer(&local);
    ret = writer.do_preprocess(from_server, tls_io_operation_t::write);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse local CertificateRequest before ServerHello");
    std::set<tls_alertdesc_t> write_alerts;
    size_t write_fatal_count = test_collect_fatal_alerts(local, from_server, write_alerts);
    _test_case.assert(0 == write_fatal_count && write_alerts.empty(), __FUNCTION__, "do not queue a peer-facing alert for local ordering error");
    _test_case.assert(session_status_client_hello == local.get_session_status(), __FUNCTION__, "preserve local DTLS handshake state");
}

static void test_server_direction_client_handshake_messages_rejected() {
    // Scenario: client-only handshake messages are received or locally written in the server direction.
    // Action: exercise peer reads and local writes for ClientHello, ClientKeyExchange, and TLS 1.2 CertificateVerify.
    // Expected: peer violations produce fatal unexpected_message; local misuse returns invalid_parameter without alert or state reset.
    // ClientHello, ClientKeyExchange, and TLS 1.2 CertificateVerify are not
    // valid server messages. A peer sending one must receive fatal unexpected_message.
    const auto verify_rejected = [](session_type_t type, tls_version_t version, uint8 message_type, const char* name) -> void {
        _test_case.begin(name);
        tls_session session;
        session.set_type(type);
        session.get_tls_protection().set_tls_version(version);
        session.get_keyvalue().set(session_tls_version, version);
        session.update_session_status(session_status_client_hello);

        const binary_t body;
        binary_t wire = (session_type_t::dtls == type) ? test_dtls_handshake_message(message_type, body, 1) : binary_t{message_type, 0x00, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&session, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a client-only handshake message from the server");
        if (nullptr != parsed) {
            parsed->release();
        }

        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(session, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for a client-only message received from the server");
        _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "terminate the invalid handshake state");
    };

    verify_rejected(session_type_t::tls, tls1_2, 0x01, "reject server-originated TLS 1.2 ClientHello");
    verify_rejected(session_type_t::tls, tls1_2, 0x10, "reject server-originated TLS 1.2 ClientKeyExchange");
    verify_rejected(session_type_t::tls, tls1_2, 0x0f, "reject server-originated TLS 1.2 CertificateVerify");
    verify_rejected(session_type_t::dtls, dtls1_2, 0x01, "reject server-originated DTLS 1.2 ClientHello");
    verify_rejected(session_type_t::dtls, dtls1_2, 0x10, "reject server-originated DTLS 1.2 ClientKeyExchange");
    verify_rejected(session_type_t::dtls, dtls1_2, 0x0f, "reject server-originated DTLS 1.2 CertificateVerify");

    _test_case.begin("refuse local TLS 1.2 ClientHello serialization in server direction");
    tls_session client_hello_session;
    client_hello_session.set_type(session_type_t::tls);
    client_hello_session.get_tls_protection().set_tls_version(tls1_2);
    client_hello_session.get_keyvalue().set(session_tls_version, tls1_2);
    client_hello_session.update_session_status(session_status_client_hello);
    tls_handshake_client_hello client_hello(&client_hello_session);
    binary_t client_hello_output;
    return_t client_hello_ret = client_hello.write(from_server, client_hello_output);
    _test_case.assert(errorcode_t::invalid_parameter == client_hello_ret, __FUNCTION__, "reject local wrong-direction ClientHello");
    _test_case.assert(client_hello_output.empty(), __FUNCTION__, "emit no ClientHello bytes in server direction");
    std::set<tls_alertdesc_t> client_hello_alerts;
    size_t client_hello_fatal_count = test_collect_fatal_alerts(client_hello_session, from_server, client_hello_alerts);
    _test_case.assert(0 == client_hello_fatal_count && client_hello_alerts.empty(), __FUNCTION__, "do not queue a peer-facing alert for local ClientHello misuse");
    _test_case.assert(session_status_client_hello == client_hello_session.get_session_status(), __FUNCTION__, "preserve ClientHello session state");

    _test_case.begin("refuse local TLS 1.2 ClientKeyExchange serialization in server direction");
    tls_session client_key_exchange_session;
    client_key_exchange_session.set_type(session_type_t::tls);
    client_key_exchange_session.get_tls_protection().set_tls_version(tls1_2);
    client_key_exchange_session.get_keyvalue().set(session_tls_version, tls1_2);
    client_key_exchange_session.update_session_status(session_status_client_hello);
    tls_handshake_client_key_exchange client_key_exchange(&client_key_exchange_session);
    binary_t client_key_exchange_output;
    return_t client_key_exchange_ret = client_key_exchange.write(from_server, client_key_exchange_output);
    _test_case.assert(errorcode_t::invalid_parameter == client_key_exchange_ret, __FUNCTION__, "reject local wrong-direction ClientKeyExchange");
    _test_case.assert(client_key_exchange_output.empty(), __FUNCTION__, "emit no ClientKeyExchange bytes in server direction");
    std::set<tls_alertdesc_t> client_key_exchange_alerts;
    size_t client_key_exchange_fatal_count = test_collect_fatal_alerts(client_key_exchange_session, from_server, client_key_exchange_alerts);
    _test_case.assert(0 == client_key_exchange_fatal_count && client_key_exchange_alerts.empty(), __FUNCTION__,
                      "do not queue a peer-facing alert for local ClientKeyExchange misuse");
    _test_case.assert(session_status_client_hello == client_key_exchange_session.get_session_status(), __FUNCTION__, "preserve ClientKeyExchange session state");
}

static void test_tls13_new_session_ticket_rejects_before_server_hello() {
    // Scenario: a TLS 1.3 client has sent ClientHello but has not received ServerHello.
    // Action: parse a peer NewSessionTicket before the handshake has completed.
    // Expected: reject the post-handshake message with fatal unexpected_message.
    _test_case.begin("reject TLS 1.3 NewSessionTicket before ServerHello");

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_3);
    client_session.get_tls_protection().set_cipher_suite(0x1301);
    client_session.get_keyvalue().set(session_tls_version, tls1_3);
    client_session.update_session_status(session_status_client_hello);

    const binary_t wire{0x04, 0x00, 0x00, 0x00};  // NewSessionTicket; preprocessing must reject before body parsing.
    size_t pos = 0;
    auto parsed = tls_handshake::read(&client_session, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject NewSessionTicket before ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for premature NewSessionTicket");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for NewSessionTicket before ServerHello");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate the invalid TLS 1.3 handshake state");
}

static void test_tls12_new_session_ticket_rejects_before_server_hello() {
    // Scenario: a TLS 1.2 or DTLS 1.2 client receives NewSessionTicket before ServerHello.
    // Action: parse the version-appropriate handshake encoding while only ClientHello state is present.
    // Expected: reject the message with one fatal unexpected_message and terminate the unfinished handshake.
    // RFC 5077 NewSessionTicket is part of the TLS 1.2 server flight and
    // cannot precede ServerHello. The same ordering applies to DTLS 1.2.
    const auto verify_rejected = [](session_type_t type, tls_version_t version, const char* name) -> void {
        _test_case.begin(name);
        tls_session client_session;
        client_session.set_type(type);
        client_session.get_tls_protection().set_tls_version(version);
        client_session.get_keyvalue().set(session_tls_version, version);
        client_session.update_session_status(session_status_client_hello);

        const binary_t empty_body;
        const binary_t wire = (session_type_t::dtls == type) ? test_dtls_handshake_message(0x04, empty_body, 1) : binary_t{0x04, 0x00, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&client_session, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject NewSessionTicket before ServerHello");
        if (nullptr != parsed) {
            parsed->release();
        }

        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for NewSessionTicket before ServerHello");
        _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate the invalid handshake state");
    };

    verify_rejected(session_type_t::tls, tls1_2, "reject TLS 1.2 NewSessionTicket before ServerHello");
    verify_rejected(session_type_t::dtls, dtls1_2, "reject DTLS 1.2 NewSessionTicket before ServerHello");
}

static void test_tls13_finished_rejects_before_server_hello() {
    // Scenario: a TLS 1.3 client has sent ClientHello but has not received ServerHello.
    // Action: parse a peer Finished message before the server flight has begun.
    // Expected: reject it with one fatal unexpected_message and terminate the unfinished handshake.
    _test_case.begin("reject TLS 1.3 Finished before ServerHello");

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_3);
    client_session.get_tls_protection().set_cipher_suite(0x1301);
    client_session.get_keyvalue().set(session_tls_version, tls1_3);
    client_session.update_session_status(session_status_client_hello);

    const binary_t wire{0x14, 0x00, 0x00, 0x00};  // Finished with an empty body.
    size_t pos = 0;
    auto parsed = tls_handshake::read(&client_session, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject Finished before ServerHello");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for premature Finished");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for Finished before ServerHello");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate the invalid TLS 1.3 handshake state");
}

static void test_tls13_rejects_server_hello_done_before_server_hello() {
    // Scenario: a TLS 1.3 client has sent ClientHello but has not received ServerHello.
    // Action: parse the legacy TLS 1.2 ServerHelloDone message in that state.
    // Expected: reject the message with one fatal unexpected_message before transcript advancement.
    _test_case.begin("reject TLS 1.2 ServerHelloDone in TLS 1.3 before ServerHello");

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_3);
    client_session.get_tls_protection().set_cipher_suite(0x1301);
    client_session.get_keyvalue().set(session_tls_version, tls1_3);
    client_session.update_session_status(session_status_client_hello);

    const binary_t wire{0x0e, 0x00, 0x00, 0x00};  // ServerHelloDone has an empty body.
    size_t pos = 0;
    auto parsed = tls_handshake::read(&client_session, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject ServerHelloDone before ServerHello in TLS 1.3");
    if (nullptr != parsed) {
        parsed->release();
    }

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for TLS 1.3 ServerHelloDone");
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                      "use unexpected_message for TLS 1.2-only ServerHelloDone in TLS 1.3");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate the invalid TLS 1.3 handshake state");
}

static void test_unknown_server_handshake_before_server_hello() {
    // Scenario: the client has sent ClientHello but has not received ServerHello.
    // Action: feed an unknown handshake type through TLS 1.2 and TLS 1.3 record parsing.
    // Expected: reject it with fatal unexpected_message and terminate the unfinished handshake.
    // Typed parsers enforce message-specific prerequisites; unknown messages
    // must not bypass the same ordering boundary or enter the transcript.
    _test_case.begin("reject unknown server handshake message before ServerHello");

    auto verify_rejected = [](tls_version_t version, errorcode_t expected, const char* version_name) {
        tls_session client_session;
        client_session.set_type(session_type_t::tls);
        client_session.get_tls_protection().set_tls_version(version);
        client_session.get_keyvalue().set(session_tls_version, version);
        client_session.update_session_status(session_status_client_hello);

        // TLS Handshake record containing an unknown, empty handshake message (0x7f).
        const binary_t wire{0x16, 0x03, 0x03, 0x00, 0x04, 0x7f, 0x00, 0x00, 0x00};
        tls_records records;
        return_t ret = records.read(&client_session, from_server, wire);
        _test_case.assert(expected == ret, __FUNCTION__, version_name);

        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for the out-of-order unknown handshake message");
        _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate the unfinished handshake state");
    };

    // TLS 1.2 reaches the unknown-message parser; TLS 1.3 rejects the type
    // earlier in the plaintext Handshake record allow-list.
    verify_rejected(tls1_2, errorcode_t::handshake_failure, "reject unknown TLS 1.2 server handshake message before ServerHello");
    verify_rejected(tls1_3, errorcode_t::unexpected, "reject unknown TLS 1.3 server handshake message before ServerHello");
}

void testcase_gpt_negotiation_handshake_order() {
    // Start with individual typed-message prerequisites in the TLS 1.2 and TLS 1.3 handshakes.
    test_tls12_certificate_rejects_before_server_hello();
    test_tls12_server_key_exchange_rejects_before_server_hello();
    test_tls12_server_hello_done_rejects_before_server_hello();
    test_tls12_server_hello_done_allows_rsa_without_server_key_exchange();
    test_tls12_server_hello_done_rejects_before_required_server_key_exchange();
    test_tls13_certificate_rejects_before_server_hello();

    // Continue with post-handshake messages that must not appear before ServerHello.
    test_tls12_new_session_ticket_rejects_before_server_hello();
    test_tls13_new_session_ticket_rejects_before_server_hello();
    test_tls13_finished_rejects_before_server_hello();
    test_tls13_rejects_server_hello_done_before_server_hello();

    // DTLS has its own HelloVerifyRequest exception and typed-message boundary.
    test_tls_session_rejects_hello_verify_request();
    test_dtls12_rejects_server_handshake_messages_before_server_hello();
    test_dtls12_hello_verify_request_boundary();
    test_dtls12_certificate_request_rejects_before_server_hello();

    // Distinguish peer protocol violations from local API direction misuse.
    test_server_direction_client_handshake_messages_rejected();

    // Finish with the more involved extension-state rollback and unknown-message fallback paths.
    test_encrypted_extensions_requires_final_server_hello();
    test_unknown_server_handshake_before_server_hello();
}
