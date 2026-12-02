/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_vectors.cpp
 * @author GPT
 * @desc   TLS ClientHello/ServerHello vector framing and optional-extension field tests.
 */

#include "testcase_gpt_common.hpp"

static bool test_rewrite_client_hello_cipher_suites(binary_t& message, const binary_t& suites, uint16 declared_length) {
    if ((message.size() < 9) || (0x16 != message[0]) || (0x01 != message[5])) {
        return false;
    }

    size_t pos = 9 + 2 + 32;
    if (pos >= message.size()) {
        return false;
    }
    size_t session_id_length = message[pos++];
    if (session_id_length > message.size() - pos) {
        return false;
    }
    pos += session_id_length;
    if (message.size() - pos < sizeof(uint16)) {
        return false;
    }

    size_t length_offset = pos;
    size_t old_length = test_read_u16(message, length_offset);
    size_t suites_offset = length_offset + sizeof(uint16);
    if (old_length > message.size() - suites_offset) {
        return false;
    }
    size_t old_end = suites_offset + old_length;
    int delta = static_cast<int>(suites.size()) - static_cast<int>(old_length);
    int new_handshake_length = static_cast<int>(test_read_u24(message, 6)) + delta;
    int new_record_length = static_cast<int>(test_read_u16(message, 3)) + delta;
    if ((new_handshake_length < 0) || (new_handshake_length > 0xffffff) || (new_record_length < 0) || (new_record_length > 0xffff)) {
        return false;
    }

    message.erase(message.begin() + suites_offset, message.begin() + old_end);
    message.insert(message.begin() + suites_offset, suites.begin(), suites.end());
    test_write_u16(message, length_offset, declared_length);
    test_write_u24(message, 6, static_cast<uint32>(new_handshake_length));
    test_write_u16(message, 3, static_cast<uint16>(new_record_length));
    return true;
}

static bool test_truncate_client_hello_cipher_suites(binary_t& message, uint16 declared_length) {
    if ((message.size() < 9) || (0x16 != message[0]) || (0x01 != message[5])) {
        return false;
    }

    size_t pos = 9 + 2 + 32;
    if (pos >= message.size()) {
        return false;
    }
    size_t session_id_length = message[pos++];
    if (session_id_length > message.size() - pos) {
        return false;
    }
    pos += session_id_length;
    if (message.size() - pos < sizeof(uint16)) {
        return false;
    }

    size_t length_offset = pos;
    size_t suites_offset = length_offset + sizeof(uint16);
    size_t old_length = test_read_u16(message, length_offset);
    if (old_length > message.size() - suites_offset) {
        return false;
    }
    size_t suites_end = suites_offset + old_length;
    message.resize(suites_end);
    test_write_u16(message, length_offset, declared_length);
    test_write_u24(message, 6, static_cast<uint32>(message.size() - 9));
    test_write_u16(message, 3, static_cast<uint16>(message.size() - 5));
    return true;
}

static bool test_get_hello_extensions_offset(const binary_t& message, uint8 handshake_type, size_t& extension_offset, bool& field_present) {
    field_present = false;
    if ((message.size() < 9) || (0x16 != message[0]) || (handshake_type != message[5]) || (test_read_u16(message, 3) != message.size() - 5) ||
        (test_read_u24(message, 6) != message.size() - 9)) {
        return false;
    }

    const size_t handshake_end = message.size();
    size_t pos = 9 + 2 + 32;
    if (pos >= handshake_end) {
        return false;
    }
    size_t session_id_length = message[pos++];
    if (session_id_length > handshake_end - pos) {
        return false;
    }
    pos += session_id_length;

    if (0x01 == handshake_type) {
        if (handshake_end - pos < sizeof(uint16)) {
            return false;
        }
        size_t cipher_suites_length = test_read_u16(message, pos);
        pos += sizeof(uint16);
        if (cipher_suites_length > handshake_end - pos) {
            return false;
        }
        pos += cipher_suites_length;
        if (pos >= handshake_end) {
            return false;
        }
        size_t compression_methods_length = message[pos++];
        if (compression_methods_length > handshake_end - pos) {
            return false;
        }
        pos += compression_methods_length;
    } else if (0x02 == handshake_type) {
        if (handshake_end - pos < 3) {
            return false;
        }
        pos += 3;  // cipher_suite and compression_method
    } else {
        return false;
    }

    extension_offset = pos;
    if (pos == handshake_end) {
        return true;  // optional field is absent
    }
    if (handshake_end - pos < sizeof(uint16)) {
        return false;
    }
    field_present = true;
    return true;
}

static bool test_find_hello_extensions_field(const binary_t& message, uint8 handshake_type, size_t& extension_offset) {
    bool field_present = false;
    return test_get_hello_extensions_offset(message, handshake_type, extension_offset, field_present) && field_present;
}

static bool test_replace_hello_extensions_with_empty_vector(binary_t& message, uint8 handshake_type) {
    size_t extension_offset = 0;
    bool field_present = false;
    if (false == test_get_hello_extensions_offset(message, handshake_type, extension_offset, field_present)) {
        return false;
    }

    if (field_present) {
        size_t old_tail_size = message.size() - extension_offset;
        size_t record_length = test_read_u16(message, 3);
        size_t handshake_length = test_read_u24(message, 6);
        message.erase(message.begin() + extension_offset, message.end());
        message.push_back(0);
        message.push_back(0);
        test_write_u16(message, 3, static_cast<uint16>(record_length - old_tail_size + sizeof(uint16)));
        test_write_u24(message, 6, static_cast<uint32>(handshake_length - old_tail_size + sizeof(uint16)));
    } else {
        message.push_back(0);
        message.push_back(0);
        test_write_u16(message, 3, static_cast<uint16>(test_read_u16(message, 3) + sizeof(uint16)));
        test_write_u24(message, 6, test_read_u24(message, 6) + sizeof(uint16));
    }
    return true;
}

static bool test_remove_hello_extensions_field(binary_t& message, uint8 handshake_type) {
    size_t extension_offset = 0;
    if (false == test_find_hello_extensions_field(message, handshake_type, extension_offset)) {
        return false;
    }

    size_t removed_size = message.size() - extension_offset;
    size_t record_length = test_read_u16(message, 3);
    size_t handshake_length = test_read_u24(message, 6);
    message.erase(message.begin() + extension_offset, message.end());
    test_write_u16(message, 3, static_cast<uint16>(record_length - removed_size));
    test_write_u24(message, 6, static_cast<uint32>(handshake_length - removed_size));
    return true;
}

static bool test_truncate_hello_extensions_length(binary_t& message, uint8 handshake_type) {
    if (false == test_replace_hello_extensions_with_empty_vector(message, handshake_type)) {
        return false;
    }
    size_t record_length = test_read_u16(message, 3);
    size_t handshake_length = test_read_u24(message, 6);
    message.pop_back();
    test_write_u16(message, 3, static_cast<uint16>(record_length - 1));
    test_write_u24(message, 6, static_cast<uint32>(handshake_length - 1));
    return true;
}

static bool test_set_hello_extensions_length(binary_t& message, uint8 handshake_type, uint16 length) {
    if (false == test_replace_hello_extensions_with_empty_vector(message, handshake_type)) {
        return false;
    }
    size_t extension_offset = 0;
    if (false == test_find_hello_extensions_field(message, handshake_type, extension_offset)) {
        return false;
    }
    test_write_u16(message, extension_offset, length);
    return true;
}

static return_t test_build_tls12_server_hello_with_empty_extensions(tls_session& client, tls_session& server, binary_t& wire) {
    client.set_type(session_type_t::tls);
    binary_t client_hello_wire;
    return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }

    // Remove the automatically offered SCSV so the focused ServerHello
    // fixture does not require the independent RFC 5746 renegotiation_info response.
    bool rewritten = test_rewrite_client_hello_cipher_suites(client_hello_wire, binary_t{0xc0, 0x2f}, 2);
    if (false == rewritten) {
        return errorcode_t::bad_format;
    }

    server.set_type(session_type_t::tls);
    tls_records client_records;
    ret = client_records.read(&server, from_client, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }
    server.get_tls_protection().set_tls_version(tls1_2);
    server.get_keyvalue().set(session_tls12_secure_renegotiation_offered, 0);

    auto hello = new tls_handshake_server_hello(&server);
    hello->set_version(tls1_2);
    ret = hello->set_cipher_suite(0xc02f);
    if (errorcode_t::success != ret) {
        delete hello;
        return ret;
    }
    hello->set_random(binary_t(32, 0x5a));

    tls_record_handshake record(&server);
    record << hello;
    ret = record.write(from_server, wire);
    if (errorcode_t::success != ret) {
        return ret;
    }
    return test_replace_hello_extensions_with_empty_vector(wire, 0x02) ? errorcode_t::success : errorcode_t::bad_format;
}

static void test_client_hello_cipher_suites_vector() {
    // Scenario under test: TLS ClientHello cipher_suites vector structure.
    // Action: parse a complete vector and reject empty, odd, and truncated encodings; reject writing an empty vector.
    // Expected: require at least one complete two-byte CipherSuite element and exact vector framing.
    _test_case.begin("ClientHello cipher_suites vector requires complete two-byte elements");

    tls_session valid_server;
    tls_session valid_client;
    binary_t valid_hello;
    return_t ret = test_client_supportedversion_clienthello(&valid_client, tls1_2, tls1_3, valid_hello);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello with a non-empty cipher_suites vector");
    if (errorcode_t::success != ret) {
        return;
    }
    bool single_suite = test_rewrite_client_hello_cipher_suites(valid_hello, binary_t{0x13, 0x01}, 2);
    _test_case.assert(single_suite, __FUNCTION__, "construct a ClientHello with one complete cipher suite");
    if (false == single_suite) {
        return;
    }
    tls_records valid_records;
    ret = valid_records.read(&valid_server, from_client, valid_hello);
    _test_case.test(ret, __FUNCTION__, "accept the minimum two-byte cipher_suites vector");
    if (errorcode_t::success != ret) {
        return;
    }

    const auto test_bad_vector = [&](const char* name, const binary_t& replacement, uint16 declared_length, bool truncate) -> void {
        _test_case.begin(name);
        tls_session client;
        tls_session server;
        binary_t malformed;
        return_t build_ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_3, malformed);
        _test_case.test(build_ret, __FUNCTION__, "construct baseline ClientHello");
        if (errorcode_t::success != build_ret) {
            return;
        }

        bool rewritten = truncate ? test_truncate_client_hello_cipher_suites(malformed, declared_length)
                                  : test_rewrite_client_hello_cipher_suites(malformed, replacement, declared_length);
        _test_case.assert(rewritten, __FUNCTION__, "rewrite cipher_suites vector framing");
        if (false == rewritten) {
            return;
        }

        tls_records records;
        return_t parse_ret = records.read(&server, from_client, malformed);
        _test_case.assert(errorcode_t::bad_format == parse_ret, __FUNCTION__, "reject malformed cipher_suites vector");
        size_t fatal_alert_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_alert_count = test_collect_fatal_alerts(server, from_client, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                          "queue exactly one fatal decode_error");
        _test_case.assert(0 == server.get_session_status(), __FUNCTION__, "terminate malformed ClientHello handshake state");
    };

    test_bad_vector("ClientHello rejects an empty cipher_suites vector", binary_t(), 0, false);
    test_bad_vector("ClientHello rejects a one-byte cipher_suites vector", binary_t{0xff}, 1, false);
    test_bad_vector("ClientHello rejects an odd three-byte cipher_suites vector", binary_t{0x13, 0x01, 0xff}, 3, false);
    test_bad_vector("ClientHello rejects a truncated cipher_suites vector", binary_t(), 0xffff, true);

    // Scenario under test: ClientHello writer receives no CipherSuite entries.
    // Action: serialize a ClientHello with an empty cipher_suites vector.
    // Expected: reject the invalid local message with invalid_parameter.
    _test_case.begin("ClientHello writer rejects an empty cipher_suites vector");
    tls_session writer_session;
    tls_handshake_client_hello empty_hello(&writer_session);
    binary_t encoded;
    ret = empty_hello.write(from_client, encoded);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize an empty cipher_suites vector");

    // Scenario under test: ClientHello writer serializes the maximum legal cipher_suites vector.
    // Action: add 32767 two-byte CipherSuite entries and serialize the ClientHello.
    // Expected: accept and encode the vector length as 65534 bytes.
    _test_case.begin("ClientHello writer accepts the maximum cipher_suites vector length");
    tls_session maximum_writer_session;
    tls_handshake_client_hello maximum_hello(&maximum_writer_session);
    for (size_t i = 0; i < 0x7fff; ++i) {
        maximum_hello.add_ciphersuite(0x1301);
    }
    binary_t maximum_encoded;
    ret = maximum_hello.write(from_client, maximum_encoded);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize the maximum 65534-byte cipher_suites vector");
    if (errorcode_t::success == ret) {
        _test_case.assert(0xfffe == test_read_u16(maximum_encoded, 39), __FUNCTION__, "encode the maximum legal cipher_suites vector length");
    }

    // Scenario under test: ClientHello writer receives a cipher_suites vector one element beyond the protocol maximum.
    // Action: add 32768 two-byte CipherSuite entries and serialize the ClientHello.
    // Expected: reject the 65536-byte vector with invalid_parameter.
    _test_case.begin("ClientHello writer rejects a cipher_suites vector longer than 65534 bytes");
    tls_session oversized_writer_session;
    tls_handshake_client_hello oversized_hello(&oversized_writer_session);
    for (size_t i = 0; i < 0x8000; ++i) {
        oversized_hello.add_ciphersuite(0x1301);
    }
    binary_t oversized_encoded;
    ret = oversized_hello.write(from_client, oversized_encoded);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize a 65536-byte cipher_suites vector");
}

static void test_tls12_client_hello_optional_extensions_field() {
    // Scenario under test: RFC 5246 ClientHello optional extensions field.
    // Action: parse an omitted field, a present empty vector, a non-empty vector,
    //         and malformed partial or mismatched length fields.
    // Expected: accept both legal TLS 1.2 forms and reject malformed framing with decode_error.
    _test_case.begin("TLS 1.2 ClientHello distinguishes an omitted extensions field from an empty vector");

    const auto build_client_hello = [](tls_session& client, binary_t& wire, bool with_extension) -> return_t {
        client.set_type(session_type_t::tls);
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
        if (errorcode_t::success != ret) {
            return ret;
        }
        if (false == with_extension) {
            return test_replace_hello_extensions_with_empty_vector(wire, 0x01) ? errorcode_t::success : errorcode_t::bad_format;
        }
        return ret;
    };

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        server.get_tls_protection().set_tls_version(tls1_2);
        binary_t wire;
        return_t ret = build_client_hello(client, wire, false);
        _test_case.test(ret, __FUNCTION__, "write ClientHello with a present empty extensions vector");
        if (errorcode_t::success != ret) {
            return;
        }
        size_t extension_offset = 0;
        bool found = test_find_hello_extensions_field(wire, 0x01, extension_offset);
        _test_case.assert(found && (0 == test_read_u16(wire, extension_offset)), __FUNCTION__, "encode the present empty extensions vector as a zero uint16 length");
        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.test(ret, __FUNCTION__, "accept a present empty ClientHello extensions vector");
        _test_case.assert(tls_handshake_type_t::client_hello == server.get_session_info(from_client).get_status(), __FUNCTION__,
                          "record the parsed ClientHello message state");
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        server.get_tls_protection().set_tls_version(tls1_2);
        binary_t wire;
        return_t ret = build_client_hello(client, wire, false);
        _test_case.test(ret, __FUNCTION__, "write a ClientHello before omitting its extensions field");
        if (errorcode_t::success != ret) {
            return;
        }
        bool removed = test_remove_hello_extensions_field(wire, 0x01);
        _test_case.assert(removed, __FUNCTION__, "remove the optional extensions field and update both enclosing lengths");
        if (false == removed) {
            return;
        }
        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.test(ret, __FUNCTION__, "accept a ClientHello with no extensions field");
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        server.get_tls_protection().set_tls_version(tls1_2);
        binary_t wire;
        return_t ret = build_client_hello(client, wire, true);
        _test_case.test(ret, __FUNCTION__, "write a ClientHello with a non-empty extension vector");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.test(ret, __FUNCTION__, "continue to accept a non-empty ClientHello extension vector");
        _test_case.assert(tls_handshake_type_t::client_hello == server.get_session_info(from_client).get_status(), __FUNCTION__,
                          "record the parsed ClientHello state with a non-empty extension");
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        server.get_tls_protection().set_tls_version(tls1_2);
        binary_t wire;
        return_t ret = build_client_hello(client, wire, false);
        _test_case.test(ret, __FUNCTION__, "write a ClientHello before truncating the optional extension length");
        if (errorcode_t::success != ret) {
            return;
        }
        bool truncated = test_truncate_hello_extensions_length(wire, 0x01);
        _test_case.assert(truncated, __FUNCTION__, "construct a one-byte optional extension length field");
        if (false == truncated) {
            return;
        }
        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a truncated optional extension length");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(server, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}), __FUNCTION__,
                          "queue exactly one fatal decode_error for a truncated optional length");
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        server.get_tls_protection().set_tls_version(tls1_2);
        binary_t wire;
        return_t ret = build_client_hello(client, wire, false);
        _test_case.test(ret, __FUNCTION__, "write a ClientHello before mismatching the optional extension length");
        if (errorcode_t::success != ret) {
            return;
        }
        bool changed = test_set_hello_extensions_length(wire, 0x01, 1);
        _test_case.assert(changed, __FUNCTION__, "declare one extension byte without providing it");
        if (false == changed) {
            return;
        }
        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject an extension length that exceeds the remaining ClientHello body");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(server, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}), __FUNCTION__,
                          "queue exactly one fatal decode_error for a mismatched extension length");
    }

    {
        tls_session client;
        tls_session server;
        server.set_type(session_type_t::tls);
        server.get_tls_protection().set_tls_version(tls1_3);
        server.get_tls_protection().set_flow(tls_flow_t::hello_retry_request);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        server.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        server.update_session_status(session_status_hello_retry_request);
        binary_t wire;
        return_t ret = build_client_hello(client, wire, false);
        _test_case.test(ret, __FUNCTION__, "write a TLS 1.2-shaped ClientHello for the TLS 1.3 HRR continuation guard");
        if (errorcode_t::success != ret) {
            return;
        }
        bool removed = test_remove_hello_extensions_field(wire, 0x01);
        _test_case.assert(removed, __FUNCTION__, "omit the optional field from the TLS 1.3 HRR continuation fixture");
        if (false == removed) {
            return;
        }
        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "retain the TLS 1.3 continuation extension requirement");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(server, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::missing_extension}), __FUNCTION__,
                          "queue one fatal missing_extension for an extensionless ClientHello2");
    }
}

static void test_tls12_server_hello_optional_extensions_field() {
    // Scenario under test: RFC 5246 ServerHello optional extensions field.
    // Action: parse an omitted field, a present empty vector, and malformed length framing.
    // Expected: accept both legal TLS 1.2 forms and reject malformed framing with decode_error.
    _test_case.begin("TLS 1.2 ServerHello distinguishes an omitted extensions field from an empty vector");

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_with_empty_extensions(client, server, wire);
        _test_case.test(ret, __FUNCTION__, "write a ServerHello with a present empty extensions vector");
        if (errorcode_t::success != ret) {
            return;
        }
        size_t extension_offset = 0;
        bool found = test_find_hello_extensions_field(wire, 0x02, extension_offset);
        _test_case.assert(found && (0 == test_read_u16(wire, extension_offset)), __FUNCTION__, "encode the present empty ServerHello extensions vector");
        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept a present empty ServerHello extensions vector");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete ServerHello");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_with_empty_extensions(client, server, wire);
        _test_case.test(ret, __FUNCTION__, "write a ServerHello before omitting its extensions field");
        if (errorcode_t::success != ret) {
            return;
        }
        bool removed = test_remove_hello_extensions_field(wire, 0x02);
        _test_case.assert(removed, __FUNCTION__, "remove the optional ServerHello extensions field and update enclosing lengths");
        if (false == removed) {
            return;
        }
        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept a ServerHello with no extensions field");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete ServerHello without extensions");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_with_empty_extensions(client, server, wire);
        _test_case.test(ret, __FUNCTION__, "write a ServerHello before truncating its optional extension length");
        if (errorcode_t::success != ret) {
            return;
        }
        bool truncated = test_truncate_hello_extensions_length(wire, 0x02);
        _test_case.assert(truncated, __FUNCTION__, "construct a one-byte ServerHello extension length field");
        if (false == truncated) {
            return;
        }
        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a truncated ServerHello extension length");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(client, from_server, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}), __FUNCTION__,
                          "queue exactly one fatal decode_error for a truncated ServerHello length");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_with_empty_extensions(client, server, wire);
        _test_case.test(ret, __FUNCTION__, "write a ServerHello before mismatching its optional extension length");
        if (errorcode_t::success != ret) {
            return;
        }
        bool changed = test_set_hello_extensions_length(wire, 0x02, 1);
        _test_case.assert(changed, __FUNCTION__, "declare one ServerHello extension byte without providing it");
        if (false == changed) {
            return;
        }
        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a ServerHello extension length that exceeds its body");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(client, from_server, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}), __FUNCTION__,
                          "queue exactly one fatal decode_error for a mismatched ServerHello length");
    }
}

void testcase_gpt_negotiation_vectors() {
    test_client_hello_cipher_suites_vector();
    test_tls12_client_hello_optional_extensions_field();
    test_tls12_server_hello_optional_extensions_field();
}
