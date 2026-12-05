/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_post_handshake_auth_request.cpp
 * @author GPT
 * @desc   TLS 1.3 post-handshake CertificateRequest validation, offer lifecycle, and composer tests.
 */

#include "testcase_gpt_common.hpp"

static return_t write_tls13_client_hello_with_pha_offer(tls_session& session, bool offer) {
    tls_handshake_client_hello hello(&session);
    hello.add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(&hello);
    versions->add(tls1_3);
    hello.get_extensions().add(versions);
    if (offer) {
        hello.get_extensions().add(new tls_extension_unknown(tls_extension_type_t::post_handshake_auth, &hello));
    }
    binary_t wire;
    return hello.write(from_client, wire);
}

static void test_tls13_client_hello2_pha_offer_consistency(const char* function_name, bool initial_offer, bool retry_offer, bool expect_success,
                                                           const char* initial_description, const char* retry_description, const char* outcome_description,
                                                           const char* state_description) {
    // Scenario under test: ClientHello2 post_handshake_auth offer consistency.
    // Action: compare initial and retry ClientHello extension offers.
    // Expected: reject changed offers and preserve a consistent offer.

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    // The ClientHello's offered suite does not configure the local transcript
    // hash. This fixture exercises HRR consistency, so initialize the selected
    // TLS 1.3 suite explicitly before either ClientHello is serialized.
    client.get_tls_protection().set_cipher_suite(0x1301);

    return_t ret = write_tls13_client_hello_with_pha_offer(client, initial_offer);
    _test_case.test(ret, function_name, initial_description);
    if (errorcode_t::success != ret) {
        return;
    }

    client.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
    ret = write_tls13_client_hello_with_pha_offer(client, retry_offer);
    if (expect_success) {
        _test_case.test(ret, function_name, retry_description);
        if (errorcode_t::success == ret) {
            _test_case.assert(1 == client.get_keyvalue().get(session_client_post_handshake_auth), function_name, state_description);
        }
        return;
    }

    _test_case.assert(errorcode_t::handshake_failure == ret, function_name, retry_description);
    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_count = test_collect_fatal_alerts(client, from_client, fatal_alerts);
    _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, function_name, outcome_description);
    _test_case.assert((initial_offer ? 1 : 0) == client.get_keyvalue().get(session_client_post_handshake_auth), function_name, state_description);
}

static return_t test_make_tls13_certificate_request_message(binary_t& request_message) {
    tls_session request_writer;
    request_writer.set_type(session_type_t::tls);
    request_writer.get_tls_protection().set_tls_version(tls1_3);
    request_writer.get_tls_protection().set_cipher_suite(0x1301);
    request_writer.update_session_status(session_status_client_hello);
    request_writer.update_session_status(session_status_server_hello);
    request_writer.update_session_status(session_status_encrypted_extensions);
    tls_handshake_certificate_request request(&request_writer);
    auto algorithms = new tls_extension_signature_algorithms(&request);
    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
    request.get_extensions().add(algorithms);
    return request.write(from_server, request_message);
}

static void test_tls13_certificate_request_must_follow_encrypted_extensions() {
    // Scenario under test: RFC 8446 4.3.2 requires a main-handshake CertificateRequest to follow EncryptedExtensions.
    // Action: receive and serialize CertificateRequest before EncryptedExtensions.
    // Expected: the client rejects the out-of-order message and the server emits no bytes.
    _test_case.begin("TLS 1.3 CertificateRequest must follow EncryptedExtensions");

    binary_t request_message;
    return_t request_ret = test_make_tls13_certificate_request_message(request_message);
    _test_case.test(request_ret, __FUNCTION__, "construct a valid main-handshake TLS 1.3 CertificateRequest");
    if (errorcode_t::success != request_ret) {
        return;
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_server_hello);

        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject CertificateRequest received before EncryptedExtensions");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal alert for out-of-order CertificateRequest");
        _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "use unexpected_message for CertificateRequest received before EncryptedExtensions");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "retain handshake/record-protection state until the socket flushes the protected fatal alert");
        reader.reset_session_status();
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after protected fatal-alert flush cleanup");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.update_session_status(session_status_client_hello);
        writer.update_session_status(session_status_server_hello);

        tls_handshake_certificate_request request(&writer);
        auto algorithms = new tls_extension_signature_algorithms(&request);
        algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        request.get_extensions().add(algorithms);
        binary_t message;
        return_t ret = request.write(from_server, message);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize CertificateRequest before EncryptedExtensions");
        _test_case.assert(message.empty(), __FUNCTION__, "emit no bytes for out-of-order CertificateRequest");
    }
}

static void test_tls13_post_handshake_certificate_request_context_rules() {
    // Scenario under test: TLS 1.3 CertificateRequest request_context rules.
    // Action: serialize and parse main-handshake and post-handshake request contexts.
    // Expected: enforce main-handshake context format and reject reused post-handshake contexts.
    _test_case.begin("TLS 1.3 post-handshake CertificateRequest context rules");

    binary_t request_message;
    return_t request_ret = test_make_tls13_certificate_request_message(request_message);
    _test_case.test(request_ret, __FUNCTION__, "construct a valid main-handshake TLS 1.3 CertificateRequest");
    if (errorcode_t::success != request_ret) {
        return;
    }

    return_t ret = errorcode_t::success;
    binary_t empty_post_handshake_message;
    {
        tls_session empty_context_writer;
        empty_context_writer.set_type(session_type_t::tls);
        empty_context_writer.get_tls_protection().set_tls_version(tls1_3);
        empty_context_writer.get_tls_protection().set_cipher_suite(0x1301);
        empty_context_writer.update_session_status(session_status_server_finished);
        empty_context_writer.update_session_status(session_status_client_finished);
        empty_context_writer.get_keyvalue().set(session_client_post_handshake_auth, 1);
        tls_handshake_certificate_request empty_post_handshake_request(&empty_context_writer);
        auto empty_post_algorithms = new tls_extension_signature_algorithms(&empty_post_handshake_request);
        empty_post_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        empty_post_handshake_request.get_extensions().add(empty_post_algorithms);
        ret = empty_post_handshake_request.write(from_server, empty_post_handshake_message);
        _test_case.test(ret, __FUNCTION__, "construct a post-handshake CertificateRequest with an empty request context");
        if (errorcode_t::success == ret) {
            _test_case.assert(1 == empty_context_writer.get_pending_certificate_request_contexts().size(), __FUNCTION__,
                              "track the written post-handshake request context as pending");
            tls_session reader;
            reader.set_type(session_type_t::tls);
            reader.get_tls_protection().set_tls_version(tls1_3);
            reader.get_tls_protection().set_cipher_suite(0x1301);
            reader.get_keyvalue().set(session_client_post_handshake_auth, 1);
            reader.update_session_status(session_status_server_finished);
            reader.update_session_status(session_status_client_finished);
            size_t pos = 0;
            auto parsed = tls_handshake::read(&reader, from_server, empty_post_handshake_message.data(), empty_post_handshake_message.size(), pos);
            _test_case.assert(nullptr != parsed, __FUNCTION__, "accept an empty request_context when it is unique within the connection");
            _test_case.assert(1 == reader.get_pending_certificate_request_contexts().size(), __FUNCTION__,
                              "track the received post-handshake request context as pending");
            if (nullptr != parsed) {
                parsed->release();
            }
            size_t fatal_count = test_count_fatal_alerts(reader, from_server);
            _test_case.assert(0 == fatal_count, __FUNCTION__, "do not require a non-empty post-handshake request_context when unique");
        }
    }

    {
        tls_session duplicate_writer;
        duplicate_writer.set_type(session_type_t::tls);
        duplicate_writer.get_tls_protection().set_tls_version(tls1_3);
        duplicate_writer.get_tls_protection().set_cipher_suite(0x1301);
        duplicate_writer.update_session_status(session_status_client_hello);
        duplicate_writer.update_session_status(session_status_server_hello);
        duplicate_writer.update_session_status(session_status_encrypted_extensions);
        tls_handshake_certificate_request first(&duplicate_writer);
        auto first_algorithms = new tls_extension_signature_algorithms(&first);
        first_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        first.get_extensions().add(first_algorithms);
        binary_t first_message;
        ret = first.write(from_server, first_message);
        _test_case.test(ret, __FUNCTION__, "serialize the first empty CertificateRequest context");
        if (errorcode_t::success == ret) {
            tls_handshake_certificate_request duplicate(&duplicate_writer);
            auto duplicate_algorithms = new tls_extension_signature_algorithms(&duplicate);
            duplicate_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            duplicate.get_extensions().add(duplicate_algorithms);
            binary_t duplicate_message;
            ret = duplicate.write(from_server, duplicate_message);
            _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize a duplicate CertificateRequest context");
            _test_case.assert(duplicate_message.empty(), __FUNCTION__, "do not emit bytes for a duplicate CertificateRequest context");
        }
    }

    {
        tls_session duplicate_reader;
        duplicate_reader.set_type(session_type_t::tls);
        duplicate_reader.get_tls_protection().set_tls_version(tls1_3);
        duplicate_reader.get_tls_protection().set_cipher_suite(0x1301);
        duplicate_reader.update_session_status(session_status_client_hello);
        duplicate_reader.update_session_status(session_status_server_hello);
        duplicate_reader.update_session_status(session_status_encrypted_extensions);
        size_t pos = 0;
        auto first = tls_handshake::read(&duplicate_reader, from_server, request_message.data(), request_message.size(), pos);
        _test_case.assert(nullptr != first, __FUNCTION__, "accept the first empty CertificateRequest context");
        if (nullptr != first) {
            first->release();
        }
        duplicate_reader.get_keyvalue().set(session_client_post_handshake_auth, 1);
        duplicate_reader.update_session_status(session_status_server_finished);
        duplicate_reader.update_session_status(session_status_client_finished);
        pos = 0;
        auto duplicate = tls_handshake::read(&duplicate_reader, from_server, empty_post_handshake_message.data(), empty_post_handshake_message.size(), pos);
        _test_case.assert(nullptr == duplicate, __FUNCTION__, "reject a post-handshake CertificateRequest that reuses the main-handshake context");
        if (nullptr != duplicate) {
            duplicate->release();
        }
        size_t illegal_parameter_count = test_count_fatal_alert(duplicate_reader, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue fatal illegal_parameter for a duplicate request_context");
    }

    {
        tls_session main_context_writer;
        main_context_writer.set_type(session_type_t::tls);
        main_context_writer.get_tls_protection().set_tls_version(tls1_3);
        main_context_writer.update_session_status(session_status_client_hello);
        main_context_writer.update_session_status(session_status_server_hello);
        main_context_writer.update_session_status(session_status_encrypted_extensions);
        tls_handshake_certificate_request nonempty_main_request(&main_context_writer);
        nonempty_main_request.set_request_context(binary_t{0x4d, 0x41, 0x49, 0x4e});
        auto main_algorithms = new tls_extension_signature_algorithms(&nonempty_main_request);
        main_algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        nonempty_main_request.get_extensions().add(main_algorithms);
        binary_t rejected_main_message;
        ret = nonempty_main_request.write(from_server, rejected_main_message);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize a non-empty main-handshake request_context");
        _test_case.assert(rejected_main_message.empty(), __FUNCTION__, "do not emit a malformed main-handshake CertificateRequest");

        binary_t nonempty_main_message = request_message;
        nonempty_main_message.insert(nonempty_main_message.begin() + 5, {0x4d, 0x41, 0x49, 0x4e});
        nonempty_main_message[4] = 4;
        uint32 main_body_size =
            (static_cast<uint32>(nonempty_main_message[1]) << 16) | (static_cast<uint32>(nonempty_main_message[2]) << 8) | static_cast<uint32>(nonempty_main_message[3]);
        main_body_size += 4;
        nonempty_main_message[1] = static_cast<byte_t>((main_body_size >> 16) & 0xff);
        nonempty_main_message[2] = static_cast<byte_t>((main_body_size >> 8) & 0xff);
        nonempty_main_message[3] = static_cast<byte_t>(main_body_size & 0xff);
        {
            tls_session reader;
            reader.set_type(session_type_t::tls);
            reader.get_tls_protection().set_tls_version(tls1_3);
            reader.update_session_status(session_status_client_hello);
            reader.update_session_status(session_status_server_hello);
            reader.update_session_status(session_status_encrypted_extensions);
            size_t pos = 0;
            auto parsed = tls_handshake::read(&reader, from_server, nonempty_main_message.data(), nonempty_main_message.size(), pos);
            _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a non-empty request_context in main-handshake CertificateRequest");
            if (nullptr != parsed) {
                parsed->release();
            }
            size_t decode_error_count = test_count_fatal_alert(reader, from_server, tls_alertdesc_t::decode_error);
            _test_case.assert(1 == decode_error_count, __FUNCTION__, "queue fatal decode_error for a non-empty main-handshake request_context");
        }
    }
}

static void test_tls13_post_handshake_certificate_request_offer_lifecycle() {
    // Scenario under test: ClientHello post_handshake_auth offer lifecycle.
    // Action: serialize ClientHello messages with and without the extension.
    // Expected: record the current offer and clear stale offer state when omitted.
    _test_case.begin("TLS 1.3 post-handshake CertificateRequest offer lifecycle");

    return_t ret = errorcode_t::success;
    {
        tls_session client;
        client.set_type(session_type_t::tls);
        client.get_tls_protection().set_tls_version(tls1_3);

        tls_handshake_client_hello offered(&client);
        offered.add_ciphersuite(0x1301);
        auto offered_versions = new tls_extension_client_supported_versions(&offered);
        offered_versions->add(tls1_3);
        offered.get_extensions().add(offered_versions);
        offered.get_extensions().add(new tls_extension_unknown(tls_extension_type_t::post_handshake_auth, &offered));
        binary_t offered_client_hello;
        ret = offered.write(from_client, offered_client_hello);
        _test_case.test(ret, __FUNCTION__, "serialize ClientHello with post_handshake_auth");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(1 == client.get_keyvalue().get(session_client_post_handshake_auth), __FUNCTION__, "remember the extension actually offered by the client");

        tls_session server;
        server.set_type(session_type_t::tls);
        size_t server_pos = 0;
        auto server_parsed = tls_handshake::read(&server, from_client, offered_client_hello.data(), offered_client_hello.size(), server_pos);
        _test_case.assert(nullptr != server_parsed, __FUNCTION__, "parse ClientHello with post_handshake_auth on the server side");
        if (nullptr == server_parsed) {
            return;
        }
        server_parsed->release();
        _test_case.assert(1 == server.get_keyvalue().get(session_client_post_handshake_auth), __FUNCTION__,
                          "server records the client's actual post_handshake_auth offer");

        tls_handshake_client_hello not_offered(&client);
        not_offered.add_ciphersuite(0x1301);
        auto plain_versions = new tls_extension_client_supported_versions(&not_offered);
        plain_versions->add(tls1_3);
        not_offered.get_extensions().add(plain_versions);
        binary_t plain_client_hello;
        ret = not_offered.write(from_client, plain_client_hello);
        _test_case.test(ret, __FUNCTION__, "serialize a subsequent ClientHello without post_handshake_auth");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0 == client.get_keyvalue().get(session_client_post_handshake_auth), __FUNCTION__,
                          "clear a previous offer when the new ClientHello omits the extension");

        tls_session server_without_offer;
        server_without_offer.set_type(session_type_t::tls);
        size_t plain_server_pos = 0;
        auto plain_server_parsed = tls_handshake::read(&server_without_offer, from_client, plain_client_hello.data(), plain_client_hello.size(), plain_server_pos);
        _test_case.assert(nullptr != plain_server_parsed, __FUNCTION__, "parse ClientHello without post_handshake_auth on the server side");
        if (nullptr == plain_server_parsed) {
            return;
        }
        plain_server_parsed->release();
        _test_case.assert(0 == server_without_offer.get_keyvalue().get(session_client_post_handshake_auth), __FUNCTION__,
                          "server records the absence of the client's post_handshake_auth offer");
    }
}

static void test_tls13_post_handshake_certificate_request_malformed_offer() {
    // Scenario under test: malformed post_handshake_auth extension body.
    // Action: corrupt the empty marker extension into a non-empty body.
    // Expected: reject it with decode_error and do not record a valid offer.
    _test_case.begin("TLS 1.3 post-handshake CertificateRequest rejects malformed offers");

    return_t ret = errorcode_t::success;
    // The extension is an empty marker. A non-empty body must not be treated as a valid offer.
    {
        tls_session client;
        client.set_type(session_type_t::tls);
        client.get_tls_protection().set_tls_version(tls1_3);
        tls_handshake_client_hello offered(&client);
        offered.add_ciphersuite(0x1301);
        auto versions = new tls_extension_client_supported_versions(&offered);
        versions->add(tls1_3);
        offered.get_extensions().add(versions);
        offered.get_extensions().add(new tls_extension_unknown(tls_extension_type_t::post_handshake_auth, &offered));
        binary_t malformed_client_hello;
        ret = offered.write(from_client, malformed_client_hello);
        _test_case.test(ret, __FUNCTION__, "construct a valid ClientHello before corrupting the PHA extension length");
        if (errorcode_t::success != ret) {
            return;
        }

        size_t extension_length_pos = 4 + 2 + 32;
        uint8 session_id_length = malformed_client_hello[extension_length_pos];
        extension_length_pos += 1 + session_id_length;
        uint16 cipher_suites_length = t_binary_to_integer<uint16>(&malformed_client_hello[extension_length_pos], sizeof(uint16));
        extension_length_pos += sizeof(uint16) + cipher_suites_length;
        uint8 compression_methods_length = malformed_client_hello[extension_length_pos];
        extension_length_pos += 1 + compression_methods_length;
        size_t extension_data_pos = extension_length_pos + sizeof(uint16);

        size_t post_handshake_auth_pos = malformed_client_hello.size();
        for (size_t i = extension_data_pos; i + 4 <= malformed_client_hello.size(); ++i) {
            if ((0x00 == malformed_client_hello[i]) && (0x31 == malformed_client_hello[i + 1]) && (0x00 == malformed_client_hello[i + 2]) &&
                (0x00 == malformed_client_hello[i + 3])) {
                post_handshake_auth_pos = i;
                break;
            }
        }
        _test_case.assert(malformed_client_hello.size() != post_handshake_auth_pos, __FUNCTION__, "locate the empty post_handshake_auth extension");
        if (malformed_client_hello.size() == post_handshake_auth_pos) {
            return;
        }

        malformed_client_hello.insert(malformed_client_hello.begin() + post_handshake_auth_pos + 4, 0x00);
        // The inserted byte belongs to post_handshake_auth itself. Update the
        // extension's own length, not only the enclosing ClientHello length.
        malformed_client_hello[post_handshake_auth_pos + 2] = 0x00;
        malformed_client_hello[post_handshake_auth_pos + 3] = 0x01;
        uint16 extension_length = t_binary_to_integer<uint16>(&malformed_client_hello[extension_length_pos], sizeof(uint16)) + 1;
        malformed_client_hello[extension_length_pos] = (byte_t)(extension_length >> 8);
        malformed_client_hello[extension_length_pos + 1] = (byte_t)extension_length;
        uint32 handshake_length = ((uint32)malformed_client_hello[1] << 16) | ((uint32)malformed_client_hello[2] << 8) | malformed_client_hello[3];
        ++handshake_length;
        malformed_client_hello[1] = (byte_t)(handshake_length >> 16);
        malformed_client_hello[2] = (byte_t)(handshake_length >> 8);
        malformed_client_hello[3] = (byte_t)handshake_length;

        tls_session server;
        server.set_type(session_type_t::tls);
        size_t server_pos = 0;
        auto parsed = tls_handshake::read(&server, from_client, malformed_client_hello.data(), malformed_client_hello.size(), server_pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a non-empty post_handshake_auth extension");
        if (nullptr != parsed) {
            parsed->release();
        }
        size_t decode_error_count = test_count_fatal_alert(server, from_client, tls_alertdesc_t::decode_error);
        _test_case.assert(1 == decode_error_count, __FUNCTION__, "queue fatal decode_error for a non-empty post_handshake_auth extension");
        _test_case.assert(0 == server.get_keyvalue().get(session_client_post_handshake_auth), __FUNCTION__,
                          "do not record a malformed post_handshake_auth extension as an offer");
    }
}

static void test_tls13_post_handshake_certificate_request_direction_and_hrr() {
    // Scenario under test: post_handshake_auth extension direction policy.
    // Action: attempt to send the extension in server EncryptedExtensions.
    // Expected: reject server-originated post_handshake_auth.
    _test_case.begin("TLS 1.3 post-handshake CertificateRequest direction and HRR");

    return_t ret = errorcode_t::success;
    // post_handshake_auth is permitted only in a client-originated ClientHello.
    {
        tls_session server;
        server.set_type(session_type_t::tls);
        tls_handshake_encrypted_extensions encrypted_extensions(&server);
        encrypted_extensions.get_extensions().add(new tls_extension_unknown(tls_extension_type_t::post_handshake_auth, &encrypted_extensions));
        binary_t wire;
        ret = encrypted_extensions.write(from_server, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "do not serialize post_handshake_auth from a server EncryptedExtensions");

        binary_t server_extension{0x00, 0x31, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_extension::read(&encrypted_extensions, from_server, server_extension.data(), server_extension.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject server-sent post_handshake_auth in EncryptedExtensions");
        size_t illegal_parameter_count = test_count_fatal_alert(server, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue fatal illegal_parameter for server-sent post_handshake_auth");
    }
}

static void test_tls13_post_handshake_certificate_request_hrr_consistency() {
    // Scenario under test: post_handshake_auth consistency across HelloRetryRequest.
    // Action: compare ClientHello2 offer with ClientHello1 offer.
    // Expected: reject changed offers and accept an unchanged offer.
    _test_case.begin("TLS 1.3 post-handshake CertificateRequest HRR consistency");

    // ClientHello2 must preserve the post_handshake_auth offer from ClientHello1.
    test_tls13_client_hello2_pha_offer_consistency(__FUNCTION__, true, false, false, "write initial ClientHello with post_handshake_auth before HRR",
                                                   "reject ClientHello2 that removes the original post_handshake_auth offer",
                                                   "reject inconsistent ClientHello2 with one fatal illegal_parameter",
                                                   "retain the original PHA offer after rejecting inconsistent ClientHello2");
    test_tls13_client_hello2_pha_offer_consistency(__FUNCTION__, false, true, false, "write initial ClientHello without post_handshake_auth before HRR",
                                                   "reject ClientHello2 that adds a new post_handshake_auth offer",
                                                   "reject inconsistent ClientHello2 with one fatal illegal_parameter",
                                                   "do not promote a CH2-only PHA extension into an initial offer");
    test_tls13_client_hello2_pha_offer_consistency(__FUNCTION__, true, true, true, "write initial ClientHello with post_handshake_auth for valid HRR retry",
                                                   "accept ClientHello2 that preserves post_handshake_auth", "",
                                                   "preserve the original PHA offer across a valid HRR retry");
}

void test_tls13_post_handshake_certificate_request_composer() {
    // Scenario under test: TLS 1.3 server sends a protected PHA CertificateRequest and client declines with an empty Certificate.
    // Action: compose a protected server PHA CertificateRequest and a client empty-Certificate/Finished decline.
    // Inputs/preconditions: completed one-RTT certificate-authenticated TLS 1.3 peers; the client offered
    // post_handshake_auth, and the request uses a caller-supplied request_context.
    // Execution: deliver and parse the request, compose the client decline, then authenticate it at the server.
    // Expected: request-scoped signature policy is retained and the matched request retires on both peers.
    // Exclusions: non-empty client certificate response, socket orchestration, resumed-PSK PHA, and external-PSK policy.
    _test_case.begin("TLS 1.3 post-handshake CertificateRequest composer");

    tls_session writer;
    tls_session reader;
    writer.set_type(session_type_t::tls);
    reader.set_type(session_type_t::tls);
    test_configure_tls13_inner_plaintext_session(writer, true, true);
    test_configure_tls13_inner_plaintext_session(reader, true, true);
    writer.get_keyvalue().set(session_client_post_handshake_auth, 1);
    reader.get_keyvalue().set(session_client_post_handshake_auth, 1);

    const binary_t request_context{0x70, 0x68, 0x61, 0x01};
    binary_t wire;
    auto composer = writer.get_tls_composer();
    return_t ret = composer->request_post_handshake_auth(
        request_context,
        [](tls_handshake_certificate_request* request) -> return_t {
            auto algorithms = new tls_extension_signature_algorithms(request);
            algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        },
        [&](tls_session*, binary_t& output) -> return_t {
            wire = output;
            return errorcode_t::success;
        });
    _test_case.test(ret, __FUNCTION__, "compose and deliver a protected PHA CertificateRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(false == wire.empty() && (tls_content_type_t::application_data == static_cast<tls_content_type_t>(wire[0])), __FUNCTION__,
                      "encapsulate the post-handshake request in a protected TLS 1.3 application_data record");
    _test_case.assert(1 == writer.get_recordno(from_server), __FUNCTION__, "consume one server application record number");
    _test_case.assert(1 == writer.get_pending_certificate_request_contexts().size(), __FUNCTION__, "register one pending request context at the server");
    _test_case.assert(writer.has_pending_certificate_request_context(request_context), __FUNCTION__, "retain the exact request context at the server");

    tls_records incoming;
    ret = incoming.read(&reader, from_server, wire);
    _test_case.test(ret, __FUNCTION__, "authenticate and parse the composed CertificateRequest at the client");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == incoming.size(), __FUNCTION__, "emit exactly one protected TLS record");
    _test_case.assert(1 == reader.get_recordno(from_server), __FUNCTION__, "consume one client read record number");
    _test_case.assert(1 == reader.get_pending_certificate_request_contexts().size(), __FUNCTION__, "register one pending request context at the client");
    _test_case.assert(reader.has_pending_certificate_request_context(request_context), __FUNCTION__, "preserve the exact echoed request context");
    std::vector<tls_sigscheme_t> actual_algorithms;
    const bool has_request_policy = reader.get_certificate_request_signature_algorithms(request_context, actual_algorithms);
    _test_case.assert(has_request_policy && (actual_algorithms == std::vector<tls_sigscheme_t>{tls_sigscheme_t::rsa_pss_rsae_sha256}), __FUNCTION__,
                      "retain the request-scoped signature policy after parsing");

    // The empty-Certificate decline is a complete PHA response: Certificate
    // followed by Finished under the client application traffic secret.
    writer.update_session_status(session_status_server_cert_verified);
    reader.update_session_status(session_status_server_cert_verified);
    writer.update_session_status(session_status_client_hello);
    writer.update_session_status(session_status_encrypted_extensions);
    reader.update_session_status(session_status_client_hello);
    reader.update_session_status(session_status_encrypted_extensions);
    const binary_t client_application_traffic_secret(32, 0x5a);
    writer.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);
    reader.get_tls_protection().get_secrets().assign(tls_secret_t::c_ap_traffic, client_application_traffic_secret);

    binary_t response_wire;
    ret = reader.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
        response_wire = output;
        return errorcode_t::success;
    });
    _test_case.test(ret, __FUNCTION__, "compose the client empty-Certificate and Finished PHA decline");
    if (errorcode_t::success == ret) {
        _test_case.assert(false == response_wire.empty() && (tls_content_type_t::application_data == static_cast<tls_content_type_t>(response_wire[0])), __FUNCTION__,
                          "protect the complete PHA decline in an application_data record");
        _test_case.assert(1 == reader.get_recordno(from_client), __FUNCTION__, "consume one client application record number");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "retire the client PHA response after Finished");
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matched client request context");

        tls_records response_records;
        ret = response_records.read(&writer, from_client, response_wire);
        _test_case.test(ret, __FUNCTION__, "authenticate the empty-Certificate and Finished response at the server");
        if (errorcode_t::success == ret) {
            _test_case.assert(1 == response_records.size(), __FUNCTION__, "send Certificate and Finished in one protected record");
            _test_case.assert(1 == writer.get_recordno(from_client), __FUNCTION__, "consume one server read record number");
            _test_case.assert(false == writer.is_pha_certificate_response_active(), __FUNCTION__, "retire the server PHA response after Finished");
            _test_case.assert(writer.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire the matched server request context");
            _test_case.assert(0 == test_count_fatal_alerts(writer, from_client), __FUNCTION__, "accept a valid empty-Certificate PHA decline without a fatal alert");
        }
    }

    binary_t duplicate_response_wire;
    return_t duplicate_ret = reader.get_tls_composer()->decline_post_handshake_auth(request_context, [&](tls_session*, binary_t& output) -> return_t {
        duplicate_response_wire = output;
        return errorcode_t::success;
    });
    _test_case.assert(errorcode_t::bad_request == duplicate_ret, __FUNCTION__, "reject a second response after the request context has been retired");
    _test_case.assert(duplicate_response_wire.empty(), __FUNCTION__, "emit no bytes for a retired request context");
    _test_case.assert(false == reader.is_terminal(), __FUNCTION__, "keep the session nonterminal when refusing an unstarted duplicate response");

    {
        tls_session no_offer;
        no_offer.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(no_offer, true, true);
        binary_t rejected_wire;
        ret = no_offer.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                rejected_wire = output;
                return errorcode_t::success;
            });
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse PHA composition when the client did not offer post_handshake_auth");
        _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes when the client did not offer PHA");
    }

    {
        tls_session incomplete;
        incomplete.set_type(session_type_t::tls);
        test_configure_tls13_inner_plaintext_session(incomplete, true, false);
        incomplete.get_keyvalue().set(session_client_post_handshake_auth, 1);
        binary_t rejected_wire;
        ret = incomplete.get_tls_composer()->request_post_handshake_auth(
            request_context,
            [](tls_handshake_certificate_request* request) -> return_t {
                auto algorithms = new tls_extension_signature_algorithms(request);
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
                request->get_extensions().add(algorithms);
                return errorcode_t::success;
            },
            [&](tls_session*, binary_t& output) -> return_t {
                rejected_wire = output;
                return errorcode_t::success;
            });
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse PHA composition before both Finished messages");
        _test_case.assert(rejected_wire.empty(), __FUNCTION__, "emit no bytes before the initial handshake is complete");
    }
}

void run_tls13_post_handshake_certificate_request_gate_cases() {
    // Each gate/ordering rule is checked with its own session and test result.
    test_tls13_certificate_request_must_follow_encrypted_extensions();
    test_tls13_post_handshake_certificate_request_context_rules();
    test_tls13_post_handshake_certificate_request_offer_lifecycle();
    test_tls13_post_handshake_certificate_request_malformed_offer();
    test_tls13_post_handshake_certificate_request_direction_and_hrr();
    test_tls13_post_handshake_certificate_request_hrr_consistency();
}
