/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation.cpp
 * @author GPT
 * @desc   TLS negotiation and session-status synchronization tests.
 */

#include <atomic>
#include <chrono>
#include <thread>

#include "testcase_gpt_common.hpp"

static void assert_single_fatal_illegal_parameter_alert(tls_session& session, const char* test_function, const char* count_message, const char* description_message) {
    size_t fatal_alert_count = 0;
    std::set<tls_alertdesc_t> fatal_alerts;
    fatal_alert_count = test_collect_fatal_alerts(session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count, test_function, count_message);
    _test_case.assert(fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, test_function, description_message);
}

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

static bool test_rewrite_client_hello_compression_methods(binary_t& message, const binary_t& methods) {
    if ((message.size() < 9) || (0x16 != message[0]) || (0x01 != message[5]) || (test_read_u16(message, 3) != message.size() - 5) ||
        (test_read_u24(message, 6) != message.size() - 9) || (methods.size() > 0xff)) {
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

    size_t cipher_suites_length = test_read_u16(message, pos);
    pos += sizeof(uint16);
    if (cipher_suites_length > message.size() - pos) {
        return false;
    }
    pos += cipher_suites_length;
    if (pos >= message.size()) {
        return false;
    }

    size_t compression_methods_length_offset = pos++;
    size_t old_length = message[compression_methods_length_offset];
    if (old_length > message.size() - pos) {
        return false;
    }
    size_t old_end = pos + old_length;
    int delta = static_cast<int>(methods.size()) - static_cast<int>(old_length);
    int new_handshake_length = static_cast<int>(test_read_u24(message, 6)) + delta;
    int new_record_length = static_cast<int>(test_read_u16(message, 3)) + delta;
    if ((new_handshake_length < 0) || (new_handshake_length > 0xffffff) || (new_record_length < 0) || (new_record_length > 0xffff)) {
        return false;
    }

    message.erase(message.begin() + pos, message.begin() + old_end);
    message.insert(message.begin() + pos, methods.begin(), methods.end());
    message[compression_methods_length_offset] = static_cast<byte_t>(methods.size());
    test_write_u24(message, 6, static_cast<uint32>(new_handshake_length));
    test_write_u16(message, 3, static_cast<uint16>(new_record_length));
    return true;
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

static return_t test_build_tls12_server_hello_for_cipher_suite(tls_session& client, tls_session& server, uint16 selected_cipher_suite, binary_t& wire,
                                                               uint16 additional_offered_cipher_suite = 0, bool bypass_selection_setter = false,
                                                               bool use_name_setter = false) {
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);

    // Seed a stale suite to verify that ClientHello processing replaces the
    // previous offer rather than accepting a suite from an earlier handshake.
    client.get_tls_protection().get_protection_context().add_cipher_suite(0xc030);

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0xc02f);
    if (0 != additional_offered_cipher_suite) {
        client_hello->add_ciphersuite(additional_offered_cipher_suite);
    }
    tls_record_handshake client_record(&client);
    client_record << client_hello;

    binary_t client_hello_wire;
    return_t ret = client_record.write(from_client, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }

    server.set_type(session_type_t::tls);
    server.get_tls_protection().set_tls_version(tls1_2);
    server.get_tls_protection().get_protection_context().add_cipher_suite(0xc030);
    tls_records incoming_client_hello;
    ret = incoming_client_hello.read(&server, from_client, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    if (bypass_selection_setter) {
        // Exercise do_write_body() independently of both validating setter overloads.
        server.get_tls_protection().set_cipher_suite(selected_cipher_suite);
    } else if (use_name_setter) {
        ret = server_hello->set_cipher_suite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
    } else {
        ret = server_hello->set_cipher_suite(selected_cipher_suite);
    }
    if (errorcode_t::success != ret) {
        delete server_hello;
        return ret;
    }
    server_hello->set_random(binary_t(32, 0x5a));

    tls_record_handshake server_record(&server);
    server_record << server_hello;
    return server_record.write(from_server, wire);
}

static void test_tls12_serverhello_cipher_suite_selection() {
    // Scenario under test: TLS 1.2 ServerHello cipher-suite selection.
    // Action: accept an offered suite, reject a server writer's unoffered selection,
    //         and reject a peer's unoffered selection before committing it.
    // Expected: the selected suite must belong to the exact current ClientHello offer.
    _test_case.begin("TLS 1.2 ServerHello cipher_suite must be selected from the current ClientHello offer");

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc02f, wire);
        _test_case.test(ret, __FUNCTION__, "write a ServerHello selecting the single offered cipher suite");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept a ServerHello selecting the offered cipher suite");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete valid ServerHello");
        _test_case.assert(0xc02f == client.get_tls_protection().get_cipher_suite(), __FUNCTION__, "commit the offered cipher suite after successful parsing");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc030, wire, 0xc030);
        _test_case.test(ret, __FUNCTION__, "allow selection of a later suite that is also present in the current ClientHello offer");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept a ServerHello selecting the second offered cipher suite");
        _test_case.assert(0xc030 == client.get_tls_protection().get_cipher_suite(), __FUNCTION__, "commit the second offered cipher suite after successful parsing");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc030, wire);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject an unoffered local suite through the numeric selection setter");
        _test_case.assert(0xc030 != server.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                          "do not commit an unoffered local suite when numeric selection is rejected");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc030, wire, 0, false, true);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject an unoffered local suite through the name-based selection setter");
        _test_case.assert(0xc030 != server.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                          "do not commit an unoffered local suite when name-based selection is rejected");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc030, wire, 0, true);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject an unoffered suite in the ServerHello writer even when the setter is bypassed");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no ServerHello bytes for an unoffered local suite");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc02f, wire);
        _test_case.test(ret, __FUNCTION__, "construct a valid ServerHello before mutating its selected suite");
        if (errorcode_t::success != ret) {
            return;
        }

        size_t extension_offset = 0;
        bool field_present = false;
        bool parsed_offset = test_get_hello_extensions_offset(wire, 0x02, extension_offset, field_present);
        _test_case.assert(parsed_offset && (extension_offset >= 3), __FUNCTION__,
                          "locate the ServerHello cipher_suite field before its compression and extension fields");
        if (false == parsed_offset || (extension_offset < 3)) {
            return;
        }
        test_write_u16(wire, extension_offset - 3, 0xc030);

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ServerHello selecting a supported but unoffered cipher suite");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(client, from_server, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                          "queue exactly one fatal illegal_parameter for an unoffered cipher suite");
        _test_case.assert(0xc030 != client.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                          "do not commit the unoffered cipher suite before rejecting ServerHello");
        _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "terminate the failed handshake after rejecting the unoffered cipher suite");
    }

    {
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);
        protection.get_protection_context().add_cipher_suite(0xc02f).add_cipher_suite(0xc030);
        server.get_keyvalue().set(session_tls_version, tls1_2);
        server.update_session_status(session_status_client_hello);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        auto server_hello = new tls_handshake_server_hello(&server);
        return_t ret = server_hello->set_cipher_suite(0xc030);
        _test_case.test(ret, __FUNCTION__, "select an offered TLS 1.2 suite before ServerHello serialization");
        _test_case.assert(0xc030 == protection.get_cipher_suite(), __FUNCTION__, "stage the selected suite before serialization");

        // This extension is invalid because the ClientHello did not offer
        // secure renegotiation. The failure occurs after suite selection.
        server_hello->get_extensions().add(new tls_extension_renegotiation_info(server_hello));
        tls_record_handshake record(&server);
        record << server_hello;
        binary_t wire;
        ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject the invalid ServerHello extension");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no ServerHello bytes after the writer failure");
        _test_case.assert(0xc02f == protection.get_cipher_suite(), __FUNCTION__, "restore the prior cipher suite when ServerHello serialization fails");
        _test_case.assert(tls1_2 == server.get_keyvalue().get(session_tls_version), __FUNCTION__,
                          "preserve the prior session TLS-version marker after ServerHello serialization fails");
    }

    {
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);
        protection.get_protection_context().add_cipher_suite(0xc02f).add_cipher_suite(0xc030);
        server.get_keyvalue().set(session_tls_version, tls1_2);

        auto server_hello = new tls_handshake_server_hello(&server);
        return_t ret = server_hello->set_cipher_suite(0xc030);
        _test_case.test(ret, __FUNCTION__, "stage an offered TLS 1.2 suite before a ServerHello precondition failure");
        tls_record_handshake record(&server);
        record << server_hello;
        binary_t wire;
        ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject ServerHello when the ClientHello handshake state is absent");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no bytes when ServerHello preprocessing fails");
        _test_case.assert(0xc02f == protection.get_cipher_suite(), __FUNCTION__, "restore the prior cipher suite when ServerHello preprocessing fails");
        _test_case.assert(tls1_2 == server.get_keyvalue().get(session_tls_version), __FUNCTION__,
                          "preserve the prior session TLS-version marker after preprocessing fails");
    }

    {
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);
        protection.set_flow(tls_flow_t::renegotiation);
        protection.get_protection_context().add_cipher_suite(0xc02f).add_cipher_suite(0xc030);
        server.get_keyvalue().set(session_tls_version, tls1_2);
        server.update_session_status(session_status_client_hello);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        auto server_hello = new tls_handshake_server_hello(&server);
        return_t ret = server_hello->set_cipher_suite(0xc030);
        _test_case.test(ret, __FUNCTION__, "stage an offered TLS 1.2 suite before a ServerHello postprocessing failure");
        if (errorcode_t::success != ret) {
            return;
        }

        // The renegotiation writer has no secure-renegotiation binding to
        // serialize. The failure is deliberately deferred to ServerHello
        // postprocessing, after the suite setter has staged the new choice.
        tls_record_handshake record(&server);
        record << server_hello;
        binary_t wire;
        ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                          "reject a TLS 1.2 renegotiation ServerHello without renegotiation_info during postprocessing");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(server, from_server, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::missing_extension}), __FUNCTION__,
                          "queue exactly one fatal missing_extension for the invalid renegotiation ServerHello");
        _test_case.assert(0xc02f == protection.get_cipher_suite(), __FUNCTION__, "restore the prior cipher suite when ServerHello postprocessing fails");
        _test_case.assert(tls1_2 == server.get_keyvalue().get(session_tls_version), __FUNCTION__,
                          "preserve the prior session TLS-version marker after ServerHello postprocessing fails");
    }
}

static void test_tls_serverhello_scsv_only_offer_cannot_select_suite() {
    // Scenario under test: the ClientHello contains only TLS_EMPTY_RENEGOTIATION_INFO_SCSV.
    // Action: ensure the SCSV is not treated as an offered negotiable cipher suite.
    // Expected: reject a ServerHello selection on receive and write paths.
    _test_case.begin("SCSV-only ClientHello cannot authorize a ServerHello cipher suite");

    tls_session builder(session_type_t::tls);
    binary_t client_hello;
    return_t ret = test_client_supportedversion_clienthello(&builder, tls1_2, tls1_3, client_hello);
    _test_case.test(ret, __FUNCTION__, "construct a TLS 1.2/1.3 ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    bool rewritten = test_rewrite_client_hello_cipher_suites(client_hello, binary_t{0x00, 0xff}, 2);
    _test_case.assert(rewritten, __FUNCTION__, "rewrite cipher_suites to contain only TLS_EMPTY_RENEGOTIATION_INFO_SCSV");
    if (false == rewritten) {
        return;
    }

    tls_session client_session(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    tls_records client_hello_records;
    ret = client_hello_records.read(&client_session, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "process an SCSV-only ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session server_session(session_type_t::tls);
    server_session.get_tls_protection().set_tls_version(tls1_2);
    tls_records server_client_hello_records;
    ret = server_client_hello_records.read(&server_session, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "process the same SCSV-only ClientHello on the server");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake_server_hello local_hello(&server_session);
    local_hello.set_version(tls1_2);
    ret = local_hello.set_cipher_suite(0xc02f);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject a local cipher-suite selection when the effective offer is empty");

    server_session.get_tls_protection().set_cipher_suite(0xc02f);
    auto bypassed_hello = new tls_handshake_server_hello(&server_session);
    bypassed_hello->set_version(tls1_2);
    bypassed_hello->set_random(binary_t(32, 0x5a));
    tls_record_handshake server_record(&server_session);
    server_record << bypassed_hello;
    binary_t server_wire;
    ret = server_record.write(from_server, server_wire);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "retain the empty-effective-offer guard when bypassing both selection setters");
    _test_case.assert(server_wire.empty(), __FUNCTION__, "emit no ServerHello bytes for the SCSV-only offer");

    size_t client_hello_pos = 9 + 2 + 32;
    uint8 session_id_len = client_hello[client_hello_pos++];
    binary_t session_id(client_hello.begin() + client_hello_pos, client_hello.begin() + client_hello_pos + session_id_len);

    binary_t body;
    body.push_back(0x03);
    body.push_back(0x03);              // TLS 1.2 ServerHello version
    body.resize(body.size() + 32, 0);  // random
    body.push_back(session_id_len);
    body.insert(body.end(), session_id.begin(), session_id.end());
    body.push_back(0xc0);
    body.push_back(0x2f);  // supported TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, but not offered
    body.push_back(0);     // null compression; extensions omitted

    binary_t handshake;
    handshake.push_back(0x02);  // server_hello
    handshake.push_back(static_cast<byte_t>(body.size() >> 16));
    handshake.push_back(static_cast<byte_t>(body.size() >> 8));
    handshake.push_back(static_cast<byte_t>(body.size()));
    handshake.insert(handshake.end(), body.begin(), body.end());

    binary_t server_hello;
    server_hello.push_back(0x16);
    server_hello.push_back(0x03);
    server_hello.push_back(0x03);
    server_hello.push_back(static_cast<byte_t>(handshake.size() >> 8));
    server_hello.push_back(static_cast<byte_t>(handshake.size()));
    server_hello.insert(server_hello.end(), handshake.begin(), handshake.end());

    tls_records records;
    ret = records.read(&client_session, from_server, server_hello);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a supported but unoffered suite after processing an SCSV-only ClientHello");
    std::set<tls_alertdesc_t> alerts;
    size_t count = test_collect_fatal_alerts(client_session, from_server, alerts);
    _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                      "queue exactly one fatal illegal_parameter for the unoffered suite");
    _test_case.assert(0xc02f != client_session.get_tls_protection().get_cipher_suite(), __FUNCTION__, "do not commit a suite when the ClientHello offered only the SCSV");
}

static void test_tls12_compression_method_selection() {
    // Scenario under test: TLS 1.2 compression-method offer and selection.
    // Action: require null in ClientHello and reject a ServerHello selection outside the offer.
    // Expected: accept an offer containing null; reject an offer without it and a non-null server selection.
    _test_case.begin("TLS 1.2 compression-method selection must match the ClientHello offer");

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello with null compression");
        if (errorcode_t::success != ret) {
            return;
        }

        size_t extension_offset = 0;
        bool field_present = false;
        bool parsed_offset = test_get_hello_extensions_offset(wire, 0x01, extension_offset, field_present);
        _test_case.assert(parsed_offset && (extension_offset >= 2) && (1 == wire[extension_offset - 2]) && (0 == wire[extension_offset - 1]), __FUNCTION__,
                          "ClientHello writer offers exactly null compression");
        bool rewritten = test_rewrite_client_hello_compression_methods(wire, binary_t{0x01, 0x00});
        _test_case.assert(rewritten, __FUNCTION__, "construct a ClientHello offering another method followed by null");
        if (false == rewritten) {
            return;
        }

        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.test(ret, __FUNCTION__, "accept a ClientHello whose compression_methods includes null after another method");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello before removing null compression");
        if (errorcode_t::success != ret) {
            return;
        }
        bool rewritten = test_rewrite_client_hello_compression_methods(wire, binary_t{0x01});
        _test_case.assert(rewritten, __FUNCTION__, "construct a ClientHello that offers only an unsupported compression method");
        if (false == rewritten) {
            return;
        }

        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "fail when the ClientHello offers no supported compression method");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(server, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::handshake_failure}), __FUNCTION__,
                          "queue exactly one fatal handshake_failure when null compression is absent");
        _test_case.assert(0 == server.get_session_status(), __FUNCTION__, "terminate the handshake after no common compression method");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello before emptying compression_methods");
        if (errorcode_t::success != ret) {
            return;
        }
        bool rewritten = test_rewrite_client_hello_compression_methods(wire, binary_t());
        _test_case.assert(rewritten, __FUNCTION__, "construct an empty compression_methods vector");
        if (false == rewritten) {
            return;
        }

        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject an empty compression_methods vector");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(server, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}), __FUNCTION__,
                          "queue exactly one fatal decode_error for an empty compression_methods vector");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_with_empty_extensions(client, server, wire);
        _test_case.test(ret, __FUNCTION__, "construct a valid ServerHello that selects null compression");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept a ServerHello that selects the offered null compression method");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_with_empty_extensions(client, server, wire);
        _test_case.test(ret, __FUNCTION__, "construct a ServerHello that selects null compression");
        if (errorcode_t::success != ret) {
            return;
        }

        size_t extension_offset = 0;
        bool field_present = false;
        bool parsed_offset = test_get_hello_extensions_offset(wire, 0x02, extension_offset, field_present);
        _test_case.assert(parsed_offset && (extension_offset >= 1) && (0 == wire[extension_offset - 1]), __FUNCTION__, "ServerHello writer selects null compression");
        if (false == parsed_offset) {
            return;
        }
        wire[extension_offset - 1] = 0x01;

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ServerHello that selects unoffered compression");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(client, from_server, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                          "queue exactly one fatal illegal_parameter for an unoffered compression method");
        _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "terminate the handshake after an unoffered compression selection");
    }
}

static void test_client_supported_versions_vector(const char* name, uint8 vector_len, const binary_t& versions, bool expect_success) {
    // Scenario under test: the caller-selected supported_versions vector boundary or malformed encoding.
    // Action: construct ClientHello and replace the vector with the supplied length and bytes.
    // Expected: accept valid even-length vectors up to 254 bytes; reject malformed or oversized vectors with decode_error.
    _test_case.begin(name);

    tls_session client_session;
    tls_session server_session;
    binary_t client_hello;

    return_t ret = test_client_supportedversion_clienthello(&client_session, tls1_2, tls1_3, client_hello);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    bool rewritten = test_rewrite_client_hello_supported_versions(client_hello, vector_len, versions);
    _test_case.assert(rewritten, __FUNCTION__, "rewrite supported_versions vector");
    if (false == rewritten) {
        return;
    }

    tls_records records;
    ret = records.read(&server_session, from_client, client_hello);
    if (expect_success) {
        _test_case.test(ret, __FUNCTION__, "accept supported_versions vector");
    } else {
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject malformed supported_versions vector");

        size_t fatal_alert_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_alert_count = test_collect_fatal_alerts(server_session, from_client, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                          "exactly one fatal decode_error alert");
        _test_case.assert(0 == server_session.get_session_status(), __FUNCTION__, "terminate malformed ClientHello handshake state");
    }
}

static void test_serverhello_unoffered_supported_version() {
    // Scenario under test: ServerHello selects an unoffered supported_version.
    // Action: parse a TLS 1.2-only ClientHello, then feed a ServerHello selecting TLS 1.3.
    // Expected: reject the unoffered TLS 1.3 selection with one fatal illegal_parameter and preserve the prior negotiated state.
    _test_case.begin("ServerHello selects an unoffered supported_version");

    tls_session client_session;
    binary_t client_hello;
    return_t ret = test_client_supportedversion_clienthello(&client_session, tls1_2, tls1_2, client_hello);
    _test_case.test(ret, __FUNCTION__, "construct TLS 1.2-only ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    // Echo the ClientHello session ID and an actually offered cipher suite.
    size_t client_hello_pos = 9 + 2 + 32;
    uint8 session_id_len = client_hello[client_hello_pos++];
    binary_t session_id(client_hello.begin() + client_hello_pos, client_hello.begin() + client_hello_pos + session_id_len);
    client_hello_pos += session_id_len;
    uint16 cipher_suites_len = test_read_u16(client_hello, client_hello_pos);
    client_hello_pos += 2;
    if (cipher_suites_len < 2) {
        _test_case.assert(false, __FUNCTION__, "ClientHello cipher suite list");
        return;
    }
    uint16 cipher_suite = test_read_u16(client_hello, client_hello_pos);

    // Minimal ServerHello selecting TLS 1.3 although the ClientHello offered TLS 1.2 only.
    binary_t body;
    body.push_back(0x03);
    body.push_back(0x03);              // legacy_version
    body.resize(body.size() + 32, 0);  // random
    body.push_back(session_id_len);
    body.insert(body.end(), session_id.begin(), session_id.end());
    body.push_back((byte_t)(cipher_suite >> 8));
    body.push_back((byte_t)cipher_suite);
    body.push_back(0);  // legacy_compression_method
    body.push_back(0);
    body.push_back(6);  // extensions length
    body.push_back(0);
    body.push_back(0x2b);  // supported_versions
    body.push_back(0);
    body.push_back(2);
    body.push_back(0x03);
    body.push_back(0x04);  // TLS 1.3

    binary_t handshake;
    handshake.push_back(0x02);  // server_hello
    handshake.push_back((byte_t)(body.size() >> 16));
    handshake.push_back((byte_t)(body.size() >> 8));
    handshake.push_back((byte_t)body.size());
    handshake.insert(handshake.end(), body.begin(), body.end());

    binary_t server_hello;
    server_hello.push_back(0x16);  // handshake record
    server_hello.push_back(0x03);
    server_hello.push_back(0x03);
    server_hello.push_back((byte_t)(handshake.size() >> 8));
    server_hello.push_back((byte_t)handshake.size());
    server_hello.insert(server_hello.end(), handshake.begin(), handshake.end());

    client_session.get_tls_protection().set_tls_version(tls1_2);
    const uint16 original_cipher_suite = client_session.get_tls_protection().get_cipher_suite();
    const uint64 original_session_tls_version = client_session.get_keyvalue().get(session_tls_version);

    tls_records records;
    ret = records.read(&client_session, from_server, server_hello);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject unoffered TLS 1.3 selection");

    size_t fatal_alert_count = 0;
    std::set<tls_alertdesc_t> fatal_alerts;
    fatal_alert_count = test_collect_fatal_alerts(client_session, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                      "exactly one fatal illegal_parameter alert");
    _test_case.assert(0 == client_session.get_session_status(), __FUNCTION__, "terminate handshake after unoffered version selection");
    _test_case.assert(tls1_2 == client_session.get_tls_protection().get_tls_version(), __FUNCTION__,
                      "restore the previously negotiated TLS version after rejecting ServerHello");
    _test_case.assert(original_cipher_suite == client_session.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                      "do not commit the ServerHello cipher suite after rejecting its version");
    _test_case.assert(original_session_tls_version == client_session.get_keyvalue().get(session_tls_version), __FUNCTION__,
                      "preserve the prior session TLS-version marker after rejecting ServerHello");
}

static void test_supported_versions_negative_paths() {
    // Scenario under test: supported_versions rejects malformed and out-of-range vector lengths.
    // Action: exercise empty, odd, truncated, trailing-byte, and boundary-length vectors, plus unoffered server selection.
    // Expected: accept valid even-length vectors within the one-byte limit and reject malformed or oversized vectors.
    test_client_supported_versions_vector("supported_versions vector length 2 boundary", 2, binary_t{0x03, 0x04}, true);
    test_client_supported_versions_vector("supported_versions vector length 0", 0, binary_t(), false);
    test_client_supported_versions_vector("supported_versions vector length 1", 1, binary_t{0x03}, false);
    test_client_supported_versions_vector("supported_versions odd vector length 3", 3, binary_t{0x03, 0x04, 0x03}, false);

    binary_t versions_254;
    for (uint16 i = 0; i < 127; ++i) {
        uint16 version = (uint16)(0x7f00 + i);
        versions_254.push_back((byte_t)(version >> 8));
        versions_254.push_back((byte_t)version);
    }
    test_client_supported_versions_vector("supported_versions vector length 254 boundary", 254, versions_254, true);

    binary_t versions_255(255, (byte_t)0x7f);
    test_client_supported_versions_vector("supported_versions vector length 255", 255, versions_255, false);
    test_client_supported_versions_vector("supported_versions declared length exceeds available bytes", 4, binary_t{0x03, 0x04}, false);
    test_client_supported_versions_vector("supported_versions has trailing bytes beyond declared vector", 2, binary_t{0x03, 0x04, 0x03, 0x04}, false);

    test_serverhello_unoffered_supported_version();
}

static void test_supported_versions_unknown_and_legacy_fallback() {
    // Scenario under test: supported_versions ignores unknown values and preserves TLS 1.2 fallback.
    // Action: construct mixed-version ClientHello.
    // Expected: write mixed known/unknown supported_versions.
    _test_case.begin("supported_versions ignores unknown values and preserves TLS 1.2 fallback");

    tls_session mixed_client;
    tls_session mixed_server;
    binary_t mixed_client_hello;
    return_t ret = test_client_supportedversion_clienthello(&mixed_client, tls1_2, tls1_3, mixed_client_hello);
    _test_case.test(ret, __FUNCTION__, "construct mixed-version ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    // Unknown versions surrounding known TLS 1.3 and TLS 1.2 values must be ignored.
    const binary_t mixed_versions{0x7f, 0x1c, 0x03, 0x04, 0x7f, 0x1d, 0x03, 0x03};
    bool rewritten = test_rewrite_client_hello_supported_versions(mixed_client_hello, (uint8)mixed_versions.size(), mixed_versions);
    _test_case.assert(rewritten, __FUNCTION__, "write mixed known/unknown supported_versions");
    if (false == rewritten) {
        return;
    }

    tls_records records;
    ret = records.read(&mixed_server, from_client, mixed_client_hello);
    _test_case.test(ret, __FUNCTION__, "parse mixed known/unknown supported_versions");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_version_t selected = tls_version_t{};
    ret = test_client_supportedversion_serverhello(&mixed_server, tls1_2, tls1_3, selected);
    _test_case.test(ret, __FUNCTION__, "negotiate from mixed known/unknown versions");
    _test_case.assert(tls1_3 == selected, __FUNCTION__, "select highest locally supported version offered by peer");

    tls_session unknown_client;
    tls_session unknown_server;
    binary_t unknown_client_hello;
    ret = test_client_supportedversion_clienthello(&unknown_client, tls1_2, tls1_3, unknown_client_hello);
    _test_case.test(ret, __FUNCTION__, "construct unknown-only ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    // Unknown values are ignored; with no mutually supported version, negotiation fails.
    const binary_t unknown_versions{0x7f, 0x1c, 0x7f, 0x1d};
    rewritten = test_rewrite_client_hello_supported_versions(unknown_client_hello, (uint8)unknown_versions.size(), unknown_versions);
    _test_case.assert(rewritten, __FUNCTION__, "write unknown-only supported_versions");
    if (false == rewritten) {
        return;
    }

    tls_records unknown_records;
    ret = unknown_records.read(&unknown_server, from_client, unknown_client_hello);
    _test_case.test(ret, __FUNCTION__, "parse unknown-only supported_versions");
    if (errorcode_t::success != ret) {
        return;
    }

    selected = tls_version_t{};
    ret = test_client_supportedversion_serverhello(&unknown_server, tls1_2, tls1_3, selected);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "fail when no mutually supported version remains");

    tls_session legacy_client;
    tls_session legacy_server;
    binary_t legacy_client_hello;
    ret = test_client_supportedversion_clienthello(&legacy_client, tls1_2, tls1_3, legacy_client_hello);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello for legacy fallback");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(0x0303 == test_read_u16(legacy_client_hello, 9), __FUNCTION__, "ClientHello legacy_version is TLS 1.2");
    bool removed = test_remove_client_hello_supported_versions(legacy_client_hello);
    _test_case.assert(removed, __FUNCTION__, "remove supported_versions extension");
    if (false == removed) {
        return;
    }

    tls_records legacy_records;
    ret = legacy_records.read(&legacy_server, from_client, legacy_client_hello);
    _test_case.test(ret, __FUNCTION__, "parse ClientHello without supported_versions");
    if (errorcode_t::success != ret) {
        return;
    }

    selected = tls_version_t{};
    ret = test_client_supportedversion_serverhello(&legacy_server, tls1_2, tls1_3, selected);
    _test_case.test(ret, __FUNCTION__, "negotiate using legacy_version fallback");
    _test_case.assert(tls1_2 == selected, __FUNCTION__, "fall back to TLS 1.2 when supported_versions is absent");
}

static void test_psk_hash_does_not_override_cipher_suite_preference() {
    // Scenario under test: TLS 1.3 PSK hash mismatch does not override cipher-suite preference.
    // Action: negotiate with a verified SHA-256 PSK and SHA-384-first client preference.
    // Expected: preserve the client's first offered TLS 1.3 cipher suite even when its hash differs from the PSK.
    _test_case.begin("TLS 1.3 PSK hash mismatch does not override cipher-suite preference");

    auto run_case = [](bool psk_selected, uint16& selected_suite) -> return_t {
        tls_session session;
        auto& protection = session.get_tls_protection();
        auto& context = protection.get_protection_context();

        // The server follows the client's cipher-suite order. A PSK with a
        // different hash is declined later when composing ServerHello.
        context.add_cipher_suite(0x1302).add_cipher_suite(0x1301).add_supported_version(tls1_3);

        const tls_cipher_suite_t* sha256_suite = tls_advisor::get_instance()->hintof_cipher_suite(0x1301);
        if (nullptr == sha256_suite) {
            return errorcode_t::not_found;
        }
        session.get_keyvalue().set(session_server_psk_selected_identity, psk_selected ? 0 : 0xffff);
        session.get_keyvalue().set(session_client_psk_hash, static_cast<uint16>(sha256_suite->mac));

        tls_version_t selected_version = tls_version_t{};
        return protection.negotiate(&session, tls1_3, tls1_3, selected_suite, selected_version);
    };

    uint16 selected_suite = 0;
    return_t ret = run_case(true, selected_suite);
    _test_case.test(ret, __FUNCTION__, "negotiate with a verified SHA-256 PSK and SHA-384-first client preference");
    _test_case.assert(0x1302 == selected_suite, __FUNCTION__, "preserve the client's first offered TLS 1.3 cipher suite even when its hash differs from the PSK");

    selected_suite = 0;
    ret = run_case(false, selected_suite);
    _test_case.test(ret, __FUNCTION__, "negotiate without a selected PSK");
    _test_case.assert(0x1302 == selected_suite, __FUNCTION__, "preserve ordinary client cipher-suite preference when no PSK was selected");
}

static void test_tls_downgrade_sentinel() {
    static const byte_t downgrade_tls12[8] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01};
    static const byte_t downgrade_tls11[8] = {0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00};
    static const byte_t no_sentinel[8] = {0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5};

    // Scenario under test: TLS downgrade sentinel emission and validation.
    // Action: construct TLS 1.2 ServerHello after a TLS 1.3-capable ClientHello.
    // Expected: TLS 1.3 server emits DOWNGRD\\x01 in TLS 1.2 ServerHello.random.
    _test_case.begin("TLS downgrade sentinel emission and validation");

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello after a TLS 1.3-capable ClientHello");
        if (errorcode_t::success == ret) {
            bool marker_found = (wire.size() >= 43);
            bool random_prefix_preserved = marker_found;
            if (marker_found) {
                for (size_t i = 0; i < 8; ++i) {
                    marker_found = marker_found && (wire[35 + i] == downgrade_tls12[i]);
                }
                for (size_t i = 0; i < 24; ++i) {
                    random_prefix_preserved = random_prefix_preserved && (wire[11 + i] == 0x5a);
                }
            }
            _test_case.assert(marker_found, __FUNCTION__, "TLS 1.3 server emits DOWNGRD\\x01 in TLS 1.2 ServerHello.random");
            _test_case.assert(random_prefix_preserved, __FUNCTION__, "preserve the first 24 ServerHello.random bytes");
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello for DOWNGRD\\x01 validation");
        if (errorcode_t::success == ret) {
            tls_records records;
            ret = records.read(&client, from_server, wire);
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "TLS 1.3 client rejects DOWNGRD\\x01");
            assert_single_fatal_illegal_parameter_alert(client, __FUNCTION__, "queue exactly one fatal alert for DOWNGRD\\x01", "use illegal_parameter for DOWNGRD\\x01");
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello for DOWNGRD\\x00 validation");
        if (errorcode_t::success == ret) {
            bool rewritten = test_set_tls_serverhello_random_suffix(wire, downgrade_tls11);
            _test_case.assert(rewritten, __FUNCTION__, "rewrite ServerHello.random with DOWNGRD\\x00");
            if (rewritten) {
                tls_records records;
                ret = records.read(&client, from_server, wire);
                _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "TLS 1.3 client rejects DOWNGRD\\x00");
                assert_single_fatal_illegal_parameter_alert(client, __FUNCTION__, "queue exactly one fatal alert for DOWNGRD\\x00",
                                                            "use illegal_parameter for DOWNGRD\\x00");
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello without a downgrade marker");
        if (errorcode_t::success == ret) {
            bool rewritten = test_set_tls_serverhello_random_suffix(wire, no_sentinel);
            _test_case.assert(rewritten, __FUNCTION__, "remove the downgrade marker from ServerHello.random");
            if (rewritten) {
                tls_records records;
                ret = records.read(&client, from_server, wire);
                _test_case.test(ret, __FUNCTION__, "accept TLS 1.2 when no downgrade sentinel is present");
            }
        }
    }

    {
        tls_session source_client;
        tls_session server;
        tls_session legacy_client;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(source_client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello carrying a downgrade sentinel");
        if (errorcode_t::success == ret) {
            binary_t legacy_client_hello;
            ret = test_client_supportedversion_clienthello(&legacy_client, tls1_2, tls1_3, legacy_client_hello);
            _test_case.test(ret, __FUNCTION__, "construct ClientHello before removing supported_versions");
            if (errorcode_t::success == ret) {
                bool removed = test_remove_client_hello_supported_versions(legacy_client_hello);
                _test_case.assert(removed, __FUNCTION__, "remove supported_versions to model a legacy TLS 1.2 client");
                if (removed) {
                    tls_records client_hello_records;
                    ret = client_hello_records.read(&legacy_client, from_client, legacy_client_hello);
                    _test_case.test(ret, __FUNCTION__, "parse legacy ClientHello without supported_versions");
                    if (errorcode_t::success == ret) {
                        tls_records records;
                        ret = records.read(&legacy_client, from_server, wire);
                        _test_case.test(ret, __FUNCTION__, "accept TLS 1.2 ServerHello sentinel from a legacy ClientHello peer");
                    }
                }
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.2 ServerHello for misplaced-marker validation");
        if (errorcode_t::success == ret) {
            bool rewritten = test_set_tls_serverhello_random_suffix(wire, downgrade_tls12);
            _test_case.assert(rewritten, __FUNCTION__, "rewrite the final eight bytes of ServerHello.random");
            if (rewritten) {
                // Move the marker one byte earlier, leaving the final byte unchanged.
                for (size_t i = 0; i < 8; ++i) {
                    wire[34 + i] = downgrade_tls12[i];
                }
                wire[42] = 0x5a;
                tls_records records;
                ret = records.read(&client, from_server, wire);
                _test_case.test(ret, __FUNCTION__, "ignore a marker that is not aligned to the final eight bytes");
            }
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_serverhello(client, server, tls1_2, tls1_3, wire, true);
        _test_case.test(ret, __FUNCTION__, "construct TLS 1.3-capable client offering only TLS 1.2 through supported_versions");
        if (errorcode_t::success == ret) {
            tls_records records;
            ret = records.read(&client, from_server, wire);
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                              "TLS 1.3-capable client checks the sentinel even when its offer is restricted to TLS 1.2");
            assert_single_fatal_illegal_parameter_alert(client, __FUNCTION__, "queue exactly one fatal alert for a TLS 1.3-capable client with a TLS 1.2-only offer",
                                                        "use illegal_parameter for a TLS 1.3-capable client with a TLS 1.2-only offer");
        }
    }
}

static void test_tls_composer_handshake_send_failure() {
    // Scenario under test: TLS client handshake propagates a ClientHello send-callback failure.
    // Action: fail the transport callback when the composer sends ClientHello.
    // Expected: stop the handshake immediately and return the callback's original error.
    _test_case.begin("TLS composer propagates ClientHello send failure");
    tls_session session(session_type_t::tls);
    tls_composer composer(&session);
    composer.set_minver(tls1_3);
    composer.set_maxver(tls1_3);
    size_t send_calls = 0;
    return_t ret = composer.handshake(from_client, 1, [&](tls_session*, binary_t&) -> return_t {
        ++send_calls;
        return errorcode_t::internal_error;
    });
    _test_case.assert((errorcode_t::internal_error == ret) && (1 == send_calls), __FUNCTION__,
                      "TLS client handshake stops at ClientHello send failure and propagates its status");
}

static void test_tls_composer_handshake_wait_timeout() {
    // Scenario under test: TLS client handshake propagates the ServerHello wait timeout.
    // Action: allow ClientHello transmission but provide no ServerHello response.
    // Expected: return timeout after exactly one transport send.
    _test_case.begin("TLS composer propagates ServerHello wait timeout");
    tls_session session(session_type_t::tls);
    tls_composer composer(&session);
    composer.set_minver(tls1_3);
    composer.set_maxver(tls1_3);
    size_t send_calls = 0;
    return_t ret = composer.handshake(from_client, 1, [&](tls_session*, binary_t&) -> return_t {
        ++send_calls;
        return errorcode_t::success;
    });
    _test_case.assert((errorcode_t::timeout == ret) && (1 == send_calls), __FUNCTION__, "TLS client handshake propagates the ServerHello wait timeout");
}

static void test_tls_session_status_wait_requires_complete_mask() {
    // Scenario under test: TLS session-status wait requires the complete requested status mask.
    // Action: set only ServerHello status and wait for ServerHello plus ServerCert.
    // Expected: time out rather than treating a partial status mask as complete.
    _test_case.begin("TLS session-status wait requires complete mask");
    tls_session session(session_type_t::tls);
    session.update_session_status(session_status_server_hello);
    return_t ret = session.wait_change_session_status(session_status_server_hello | session_status_server_cert, 1);
    _test_case.assert(errorcode_t::timeout == ret, __FUNCTION__, "session status wait does not accept a partial status mask");
}

static void test_tls13_fatal_reset_wakes_status_waiter() {
    // Scenario under test: TLS 1.3 fatal reset wakes handshake status waiters.
    // Action: block a waiter on a handshake-status transition, then trigger fatal reset.
    // Expected: consume the prior status notification before waiting.
    _test_case.begin("TLS 1.3 fatal reset wakes handshake status waiters");

    tls_session session;
    session.update_session_status(session_status_server_hello);
    return_t ret = session.wait_change_session_status(session_status_server_finished, 1);
    _test_case.assert(errorcode_t::timeout == ret, __FUNCTION__, "consume the prior status notification before waiting");

    std::atomic<bool> wait_started(false);
    return_t wait_result = errorcode_t::success;
    std::thread waiter([&]() {
        wait_started.store(true);
        wait_result = session.wait_change_session_status(session_status_server_finished, 1000);
    });
    while (false == wait_started.load()) {
        std::this_thread::yield();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    session.reset_session_status();
    waiter.join();

    _test_case.assert(errorcode_t::mismatch == wait_result, __FUNCTION__, "wake a blocked status waiter and report that its requested status was cleared");
}

static void test_tls_session_status_hook_propagates_error() {
    // Scenario under test: a synchronous session-status observer fails while composing a server flight.
    // Action: return send_failure from the installed status hook.
    // Expected: preserve the status update and return the observer's transport error to the caller.
    _test_case.begin("TLS session status hook propagates transport failure");

    tls_session session;
    session.set_hook_change_session_status([](tls_session*, uint32) -> return_t { return errorcode_t::send_failure; });

    return_t ret = session.update_session_status(session_status_client_hello);
    _test_case.assert(errorcode_t::send_failure == ret, __FUNCTION__, "return the status-hook transport failure");
    _test_case.assert(0 != (session.get_session_status() & session_status_client_hello), __FUNCTION__, "retain the status update before notifying the hook");
}

void testcase_gpt_negotiation() {
    // Basic ClientHello/ServerHello vector and optional-field framing.
    test_client_hello_cipher_suites_vector();
    test_tls12_client_hello_optional_extensions_field();
    test_tls12_server_hello_optional_extensions_field();
    test_supported_versions_negative_paths();

    // Negotiated values and cross-message offer constraints.
    test_supported_versions_unknown_and_legacy_fallback();
    test_tls12_serverhello_cipher_suite_selection();
    test_tls_serverhello_scsv_only_offer_cannot_select_suite();
    test_tls12_compression_method_selection();
    test_psk_hash_does_not_override_cipher_suite_preference();
    test_tls_downgrade_sentinel();

    // Composer and asynchronous session-status behavior.
    test_tls_composer_handshake_send_failure();
    test_tls_composer_handshake_wait_timeout();
    test_tls_session_status_wait_requires_complete_mask();
    test_tls13_fatal_reset_wakes_status_waiter();
    test_tls_session_status_hook_propagates_error();
}
