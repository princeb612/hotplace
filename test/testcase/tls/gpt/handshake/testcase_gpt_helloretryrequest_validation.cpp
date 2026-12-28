/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_helloretryrequest_validation.cpp
 * @author GPT
 * @desc   TLS HelloRetryRequest key_share and ClientHello2 validation tests.
 */

#include <algorithm>
#include <chrono>
#include <thread>

#include "testcase_gpt_common.hpp"
#include "testcase_gpt_helloretryrequest_helpers.hpp"

static bool mutate_client_hello2_key_share(binary_t& message, uint8 mutation) {
    test_tls_client_hello_view hello;
    if (false == test_parse_client_hello_view(message, hello)) {
        return false;
    }

    test_tls_extension_view extension;
    if (false == test_find_tls_extension(message, hello.extensions_length_offset, hello.handshake_end, 0x0033, extension) || (extension.extension_length < 2)) {
        return false;
    }

    const size_t vector_length_offset = extension.body_offset;
    const size_t vector_length = test_read_u16(message, vector_length_offset);
    const size_t entries_begin = vector_length_offset + 2;
    if (vector_length != extension.extension_length - 2) {
        return false;
    }

    auto append_range = [&message](binary_stream& stream, size_t begin, size_t end) {
        if (begin < end) {
            stream.append(message.data() + begin, end - begin);
        }
    };

    binary_stream rewritten;
    rewritten.set_endian(true);
    auto append_u24 = [&rewritten](size_t value) {
        rewritten.append(t_narrow_cast<uint8>((value >> 16) & 0xff)).append(t_narrow_cast<uint8>((value >> 8) & 0xff)).append(t_narrow_cast<uint8>(value & 0xff));
    };
    if (0 == mutation) {
        if (vector_length < 4) {
            return false;
        }
        append_range(rewritten, 0, entries_begin);
        rewritten.append(t_narrow_cast<uint16>(t_underlying(tls_group_t::secp256r1)));
        append_range(rewritten, entries_begin + 2, message.size());
    } else if (1 == mutation) {
        const size_t added = vector_length;
        if ((vector_length < 4) || (added > 0xffffu - vector_length) || (added > 0xffffu - extension.extension_length) ||
            (added > 0xffffu - extension.extensions_length) || (added > 0xffffu - hello.record_length) || (added > 0xffffffu - hello.handshake_length) ||
            (extension.end_offset > message.size())) {
            return false;
        }

        // Duplicate the complete KeyShareEntry vector, then rebuild every
        // enclosing length in wire order rather than patching the byte vector.
        append_range(rewritten, 0, 3);
        rewritten.append(t_narrow_cast<uint16>(hello.record_length + added));
        append_range(rewritten, 5, 6);
        append_u24(hello.handshake_length + added);
        append_range(rewritten, 9, extension.extensions_length_offset);
        rewritten.append(t_narrow_cast<uint16>(extension.extensions_length + added));
        append_range(rewritten, extension.extensions_length_offset + 2, extension.extension_length_offset);
        rewritten.append(t_narrow_cast<uint16>(extension.extension_length + added));
        append_range(rewritten, extension.extension_length_offset + 2, vector_length_offset);
        rewritten.append(t_narrow_cast<uint16>(vector_length + added));
        append_range(rewritten, entries_begin, extension.end_offset);
        append_range(rewritten, entries_begin, extension.end_offset);
        append_range(rewritten, extension.end_offset, message.size());
    } else if (2 == mutation) {
        const size_t removed = vector_length;
        if ((removed > extension.extensions_length) || (removed > hello.record_length) || (removed > hello.handshake_length) || (extension.end_offset > message.size())) {
            return false;
        }

        // Retain an empty key_share vector and omit its former entries.
        append_range(rewritten, 0, 3);
        rewritten.append(t_narrow_cast<uint16>(hello.record_length - removed));
        append_range(rewritten, 5, 6);
        append_u24(hello.handshake_length - removed);
        append_range(rewritten, 9, extension.extensions_length_offset);
        rewritten.append(t_narrow_cast<uint16>(extension.extensions_length - removed));
        append_range(rewritten, extension.extensions_length_offset + 2, extension.extension_length_offset);
        rewritten.append(static_cast<uint16>(2));
        append_range(rewritten, extension.extension_length_offset + 2, vector_length_offset);
        rewritten.append(static_cast<uint16>(0));
        append_range(rewritten, extension.end_offset, message.size());
    } else {
        return false;
    }

    message = rewritten.get();
    return true;
}

static bool do_test_mutate_server_hello_key_share(binary_t& bin, tls_group_t group, bool empty_key_exchange = false) {
    // TLSPlaintext record + ServerHello handshake framing.
    if ((bin.size() < 9) || (0x16 != bin[0]) || (0x02 != bin[5])) {
        return false;
    }

    size_t record_length = test_read_u16(bin, 3);
    if ((record_length < 4) || (record_length > bin.size() - 5)) {
        return false;
    }
    size_t record_end = 5 + record_length;

    size_t handshake_length = test_read_u24(bin, 6);
    if (handshake_length > record_end - 9) {
        return false;
    }
    size_t handshake_end = 9 + handshake_length;

    size_t pos = 9;
    // ServerHello: legacy_version, random, legacy_session_id_echo,
    // cipher_suite, legacy_compression_method, extensions.
    if (handshake_end - pos < 2 + 32 + 1) {
        return false;
    }
    pos += 2 + 32;

    size_t session_id_len = bin[pos++];
    if (session_id_len > handshake_end - pos) {
        return false;
    }
    pos += session_id_len;

    if (handshake_end - pos < 2 + 1 + 2) {
        return false;
    }
    pos += 2 + 1;

    test_tls_extension_view extension;
    if (false == test_find_tls_extension(bin, pos, handshake_end, 0x0033, extension) || (extension.extension_length < 2)) {
        return false;
    }
    if (empty_key_exchange && (extension.extension_length < 4)) {
        return false;
    }

    binary_stream rewritten;
    rewritten.append(bin.data(), extension.body_offset);
    rewritten.set_endian(true).append(t_narrow_cast<uint16>(t_underlying(group)));
    if (empty_key_exchange) {
        rewritten.append(static_cast<uint16>(0));
        const size_t key_exchange_offset = extension.body_offset + 4;
        if (key_exchange_offset < extension.end_offset) {
            rewritten.append(bin.data() + key_exchange_offset, extension.end_offset - key_exchange_offset);
        }
        if (extension.end_offset < bin.size()) {
            rewritten.append(bin.data() + extension.end_offset, bin.size() - extension.end_offset);
        }
    } else {
        const size_t remainder_offset = extension.body_offset + 2;
        if (remainder_offset < bin.size()) {
            rewritten.append(bin.data() + remainder_offset, bin.size() - remainder_offset);
        }
    }
    bin = rewritten.get();
    return true;
}

static bool do_test_mutate_server_hello_random(binary_t& bin, bool use_hrr_random) {
    if ((bin.size() < 9) || (0x16 != bin[0]) || (0x02 != bin[5])) {
        return false;
    }

    size_t record_length = test_read_u16(bin, 3);
    if ((record_length < 4) || (record_length > bin.size() - 5)) {
        return false;
    }
    size_t record_end = 5 + record_length;
    size_t handshake_length = test_read_u24(bin, 6);
    if (handshake_length > record_end - 9) {
        return false;
    }
    size_t handshake_end = 9 + handshake_length;
    size_t random_offset = 9 + 2;
    if ((handshake_end < random_offset) || (handshake_end - random_offset < 32)) {
        return false;
    }

    if (use_hrr_random) {
        static const byte_t hrr_random[32] = {
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
            0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
        };
        std::copy(hrr_random, hrr_random + sizeof(hrr_random), bin.begin() + random_offset);
    } else {
        std::fill(bin.begin() + random_offset, bin.begin() + random_offset + 32, 0x42);
    }
    return true;
}

static void test_server_hello_hrr_random_and_key_share_shape_must_match() {
    // Scenario under test: the fixed HRR Random distinguishes HelloRetryRequest from an ordinary ServerHello.
    // Action: build both message forms, then mutate the Random while retaining the original key_share payload shape.
    // Expected: reject mismatched Random/payload combinations with fatal illegal_parameter and terminate the handshake.
    // RFC 8446 4.1.3-4.1.4: the fixed HRR Random selects the HRR message
    // interpretation, whose key_share payload is selected_group only.
    _test_case.begin("ServerHello Random must match the key_share message shape");

    auto run_case = [](bool construct_hrr, bool mutate_to_hrr_random, const char* label) -> void {
        tls_session session_client;
        tls_session session_server;
        binary_t client_hello;
        binary_t server_hello;

        return_t ret = do_test_construct_client_hello(&session_client, from_client, "secp256r1", client_hello);
        _test_case.test(ret, __FUNCTION__, "%s: construct ClientHello", label);
        if (errorcode_t::success != ret) {
            return;
        }
        ret = do_test_send_record(&session_server, from_client, client_hello);
        _test_case.test(ret, __FUNCTION__, "%s: process ClientHello", label);
        if (errorcode_t::success != ret) {
            return;
        }

        tls_group_t selected_group = construct_hrr ? tls_group_t::x25519 : tls_group_t::secp256r1;
        session_server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(selected_group));
        ret = do_test_construct_server_hello(&session_server, &session_client, from_server, server_hello);
        _test_case.test(ret, __FUNCTION__, "%s: construct %s", label, construct_hrr ? "HelloRetryRequest" : "ServerHello");
        if (errorcode_t::success != ret) {
            return;
        }

        bool mutated = do_test_mutate_server_hello_random(server_hello, mutate_to_hrr_random);
        _test_case.assert(mutated, __FUNCTION__, "%s: mutate ServerHello Random", label);
        if (false == mutated) {
            return;
        }

        ret = do_test_send_record(&session_client, from_server, server_hello);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "%s: reject mismatched ServerHello form", label);

        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_alert_count = test_collect_fatal_alerts(session_client, from_server, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                          "%s: report exactly one fatal illegal_parameter", label);
        _test_case.assert(0 == session_client.get_session_status(), __FUNCTION__, "%s: terminate handshake", label);
    };

    // A selected_group-only HRR key_share must not be accepted with an ordinary ServerHello Random.
    run_case(true, false, "HRR key_share with ordinary Random");
    // A full KeyShareEntry must not be accepted when the fixed HRR Random is present.
    run_case(false, true, "ServerHello key_share with HRR Random");
}

static void test_server_hello_key_share_validation(const char* name, const char* omit_supported_group, bool mutate_group) {
    // Scenario under test: ServerHello selects a key_share group the client did not offer or support.
    // Action: vary the ClientHello supported_groups extension and the selected ServerHello key_share group.
    // Expected: reject either invalid selection with exactly one fatal illegal_parameter.
    _test_case.begin(name);

    tls_session session_client;
    tls_session session_server;
    binary_t client_hello;
    binary_t server_hello;
    return_t ret = errorcode_t::success;

    ret = do_test_construct_client_hello(&session_client, from_client, "secp256r1", client_hello, omit_supported_group);
    _test_case.test(ret, __FUNCTION__, "client hello");
    ret = do_test_send_record(&session_server, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "client hello");

    session_server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(tls_group_t::secp256r1));

    ret = do_test_construct_server_hello(&session_server, &session_client, from_server, server_hello);
    _test_case.test(ret, __FUNCTION__, "server hello");

    if (mutate_group) {
        bool mutated = do_test_mutate_server_hello_key_share(server_hello, tls_group_t::x25519);
        _test_case.assert(mutated, __FUNCTION__, "mutate ServerHello key_share group");
    }

    ret = do_test_send_record(&session_client, from_server, server_hello);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject invalid ServerHello key_share group");

    size_t fatal_alert_count = 0;
    std::set<tls_alertdesc_t> fatal_alerts;
    fatal_alert_count = test_collect_fatal_alerts(session_client, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                      "exactly one fatal illegal_parameter alert");
    _test_case.assert(0 == session_client.get_session_status(), __FUNCTION__, "terminate handshake after invalid ServerHello key_share");
}

static void test_server_hello_key_share_rejects_empty_key_exchange() {
    // Scenario under test: ServerHello key_share rejects an empty key_exchange vector.
    // Expected: reject the malformed selected group with fatal illegal_parameter.
    // Action: serialize ServerHello key_share with an empty key_exchange vector and parse the malformed extension.
    _test_case.begin("ServerHello key_share rejects an empty key_exchange");

    tls_session session_client;
    tls_session session_server;
    binary_t client_hello;
    binary_t server_hello;
    return_t ret = errorcode_t::success;

    ret = do_test_construct_client_hello(&session_client, from_client, "secp256r1", client_hello);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = do_test_send_record(&session_server, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "process ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    session_server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(tls_group_t::secp256r1));
    ret = do_test_construct_server_hello(&session_server, &session_client, from_server, server_hello);
    _test_case.test(ret, __FUNCTION__, "construct ServerHello");
    if (errorcode_t::success != ret) {
        return;
    }

    bool mutated = do_test_mutate_server_hello_key_share(server_hello, tls_group_t::secp256r1, true);
    _test_case.assert(mutated, __FUNCTION__, "set ServerHello key_share key_exchange length to zero");
    ret = do_test_send_record(&session_client, from_server, server_hello);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject empty ServerHello key_exchange");

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_alert_count = test_collect_fatal_alerts(session_client, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                      "queue exactly one fatal decode_error");
    _test_case.assert(0 == session_client.get_session_status(), __FUNCTION__, "terminate handshake after malformed key_share");
}

static void test_hello_retry_request_group_validation(const char* name, const char* omit_supported_group, tls_group_t selected_group) {
    // Scenario under test: HelloRetryRequest selects a group the client does not support or has already offered.
    // Action: vary the ClientHello supported_groups extension and the HRR selected_group.
    // Expected: reject either invalid selection with exactly one fatal illegal_parameter.
    _test_case.begin(name);

    tls_session session_client;
    tls_session session_server;
    binary_t client_hello;
    binary_t hello_retry_request;
    return_t ret = errorcode_t::success;

    ret = do_test_construct_client_hello(&session_client, from_client, "secp256r1", client_hello, omit_supported_group);
    _test_case.test(ret, __FUNCTION__, "client hello");
    ret = do_test_send_record(&session_server, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "client hello");

    session_server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(tls_group_t::x25519));

    ret = do_test_construct_server_hello(&session_server, &session_client, from_server, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "HelloRetryRequest");

    bool mutated = do_test_mutate_server_hello_key_share(hello_retry_request, selected_group);
    _test_case.assert(mutated, __FUNCTION__, "mutate HelloRetryRequest selected_group");

    ret = do_test_send_record(&session_client, from_server, hello_retry_request);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject invalid HelloRetryRequest selected_group");

    size_t fatal_alert_count = 0;
    std::set<tls_alertdesc_t> fatal_alerts;
    fatal_alert_count = test_collect_fatal_alerts(session_client, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                      "exactly one fatal illegal_parameter alert");
    _test_case.assert(0 == session_client.get_session_status(), __FUNCTION__, "terminate handshake after invalid HRR selected_group");
}

static void test_clienthello2_requires_hrr_key_share() {
    // Scenario under test: ClientHello2 must include the key_share requested by HelloRetryRequest.
    // Action: construct the initial ClientHello.
    // Expected: retain the requested group on the server.
    _test_case.begin("ClientHello2 must include the key_share requested by HelloRetryRequest");

    tls_session session_client;
    tls_session session_server;
    binary_t client_hello;
    binary_t hello_retry_request;
    binary_t malformed_client_hello2;

    return_t ret = do_test_construct_client_hello(&session_client, from_client, "secp256r1", client_hello);
    _test_case.test(ret, __FUNCTION__, "construct the initial ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = do_test_send_record(&session_server, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "process the initial ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    session_server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(tls_group_t::x25519));
    ret = do_test_construct_server_hello(&session_server, &session_client, from_server, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "construct HelloRetryRequest requesting x25519");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = do_test_send_record(&session_client, from_server, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "process HelloRetryRequest and retain selected_group");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(t_underlying(tls_group_t::x25519) == session_server.get_session_info(from_server).get_keyvalue().get(session_key_share_group), __FUNCTION__,
                      "retain the requested group on the server");
    ret = do_test_construct_client_hello(&session_client, from_client, "x25519", malformed_client_hello2, nullptr, false);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 without the requested key_share extension");
    if (errorcode_t::success != ret) {
        return;
    }

    ret = do_test_send_record(&session_server, from_client, malformed_client_hello2);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject ClientHello2 that omits the HRR-requested key_share");

    size_t illegal_parameter_count = 0;
    illegal_parameter_count = test_count_fatal_alert(session_server, from_client, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "report exactly one fatal illegal_parameter for a missing retry key_share");
}

static void test_clienthello2_rejects_invalid_hrr_key_share_entries() {
    // Scenario under test: ClientHello2 key_share must contain exactly the HRR-selected group.
    // Action: construct the initial ClientHello.
    // Expected: %s: mutate ClientHello2 key_share.
    _test_case.begin("ClientHello2 key_share must contain exactly the HRR-selected group");

    auto run_case = [](uint8 mutation, const char* label) -> void {
        tls_session session_client;
        tls_session session_server;
        binary_t client_hello;
        binary_t hello_retry_request;
        binary_t malformed_client_hello2;

        return_t ret = do_test_construct_client_hello(&session_client, from_client, "secp256r1", client_hello);
        _test_case.test(ret, __FUNCTION__, "construct the initial ClientHello");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = do_test_send_record(&session_server, from_client, client_hello);
        _test_case.test(ret, __FUNCTION__, "process the initial ClientHello");
        if (errorcode_t::success != ret) {
            return;
        }

        session_server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(tls_group_t::x25519));
        ret = do_test_construct_server_hello(&session_server, &session_client, from_server, hello_retry_request);
        _test_case.test(ret, __FUNCTION__, "construct HelloRetryRequest requesting x25519");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = do_test_send_record(&session_client, from_server, hello_retry_request);
        _test_case.test(ret, __FUNCTION__, "process HelloRetryRequest");
        if (errorcode_t::success != ret) {
            return;
        }

        ret = do_test_construct_client_hello(&session_client, from_client, "x25519", malformed_client_hello2);
        _test_case.test(ret, __FUNCTION__, "construct valid ClientHello2");
        if (errorcode_t::success != ret) {
            return;
        }
        bool mutated = mutate_client_hello2_key_share(malformed_client_hello2, mutation);
        _test_case.assert(mutated, __FUNCTION__, "%s: mutate ClientHello2 key_share", label);

        ret = do_test_send_record(&session_server, from_client, malformed_client_hello2);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "%s: reject invalid ClientHello2 key_share", label);

        size_t fatal_alert_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        session_server.get_alert(from_client, [&](tls_alertlevel_t level, tls_alertdesc_t desc) -> void {
            if (tls_alertlevel_t::fatal == level) {
                ++fatal_alert_count;
                fatal_alerts.insert(desc);
                _logger->writeln("%s: fatal alert desc=%u", label, t_underlying(desc));
            }
        });
        _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                          "%s: expected exactly one fatal illegal_parameter (count=%zu, distinct=%zu)", label, fatal_alert_count, fatal_alerts.size());
    };

    run_case(0, "wrong retry group");
    run_case(1, "multiple key-share entries");
    run_case(2, "empty key-share vector");
}

static void test_server_hello_after_hrr_group_validation() {
    // Scenario under test: ServerHello key_share does not match retry ClientHello.
    // Action: initial client hello.
    // Expected: mutate final ServerHello key_share group.
    _test_case.begin("ServerHello key_share does not match retry ClientHello");

    tls_session session_client;
    tls_session session_server;
    binary_t client_hello;
    binary_t hello_retry_request;
    binary_t retry_client_hello;
    binary_t server_hello;
    return_t ret = errorcode_t::success;

    ret = do_test_construct_client_hello(&session_client, from_client, "secp256r1", client_hello);
    _test_case.test(ret, __FUNCTION__, "initial client hello");
    ret = do_test_send_record(&session_server, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "initial client hello");

    session_server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(tls_group_t::x25519));
    ret = do_test_construct_server_hello(&session_server, &session_client, from_server, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "HelloRetryRequest");
    ret = do_test_send_record(&session_client, from_server, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "HelloRetryRequest");

    ret = do_test_construct_client_hello(&session_client, from_client, "x25519", retry_client_hello);
    _test_case.test(ret, __FUNCTION__, "retry client hello");
    ret = do_test_send_record(&session_server, from_client, retry_client_hello);
    _test_case.test(ret, __FUNCTION__, "retry client hello");

    ret = do_test_construct_server_hello(&session_server, &session_client, from_server, server_hello);
    _test_case.test(ret, __FUNCTION__, "final ServerHello");
    bool mutated = do_test_mutate_server_hello_key_share(server_hello, tls_group_t::secp256r1);
    _test_case.assert(mutated, __FUNCTION__, "mutate final ServerHello key_share group");

    ret = do_test_send_record(&session_client, from_server, server_hello);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject ServerHello group not in retry key_share");

    size_t fatal_alert_count = 0;
    std::set<tls_alertdesc_t> fatal_alerts;
    fatal_alert_count = test_collect_fatal_alerts(session_client, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                      "exactly one fatal illegal_parameter alert");
    _test_case.assert(0 == session_client.get_session_status(), __FUNCTION__, "terminate handshake after mismatched post-HRR ServerHello");
}

static bool append_client_hello_extension(binary_t& message, uint16 extension_type, const binary_t& extension_body) {
    test_tls_client_hello_view hello;
    if ((false == test_parse_client_hello_view(message, hello)) || (hello.record_end != message.size()) || (hello.handshake_end != hello.record_end) ||
        (hello.extensions_end != hello.handshake_end) || (extension_body.size() > 0xffff - 4)) {
        return false;
    }

    binary_stream entry;
    entry.set_endian(true).append(extension_type).append(t_narrow_cast<uint16>(extension_body.size())).append(extension_body);
    const size_t added = entry.get().size();
    if ((added > 0xffffu - hello.extensions_length) || (added > 0xffffu - hello.record_length) || (added > 0xffffffu - hello.handshake_length)) {
        return false;
    }

    binary_stream rewritten;
    rewritten.set_endian(true);
    rewritten.append(message.data(), 3)
        .append(t_narrow_cast<uint16>(hello.record_length + added))
        .append(message[5])
        .append24(t_narrow_cast<uint32>(hello.handshake_length + added))
        .append(message.data() + 9, hello.extensions_length_offset - 9)
        .append(t_narrow_cast<uint16>(hello.extensions_length + added))
        .append(message.data() + hello.extensions_begin, hello.extensions_end - hello.extensions_begin)
        .append(entry.get())
        .append(message.data() + hello.handshake_end, message.size() - hello.handshake_end);
    message = rewritten.get();
    return true;
}

static bool remove_client_hello_extension(binary_t& message, uint16 extension_type) {
    test_tls_client_hello_view hello;
    if ((false == test_parse_client_hello_view(message, hello)) || (hello.record_end != message.size()) || (hello.handshake_end != hello.record_end) ||
        (hello.extensions_end != hello.handshake_end)) {
        return false;
    }

    test_tls_extension_view extension;
    if (false == test_find_tls_extension(message, hello.extensions_length_offset, hello.handshake_end, extension_type, extension)) {
        return false;
    }

    const size_t removed = 4 + extension.extension_length;
    if ((removed > hello.extensions_length) || (removed > hello.record_length) || (removed > hello.handshake_length)) {
        return false;
    }

    const size_t extension_begin = extension.extension_length_offset - 2;
    binary_stream rewritten;
    rewritten.set_endian(true);
    rewritten.append(message.data(), 3)
        .append(t_narrow_cast<uint16>(hello.record_length - removed))
        .append(message[5])
        .append24(t_narrow_cast<uint32>(hello.handshake_length - removed))
        .append(message.data() + 9, hello.extensions_length_offset - 9)
        .append(t_narrow_cast<uint16>(hello.extensions_length - removed))
        .append(message.data() + hello.extensions_begin, extension_begin - hello.extensions_begin)
        .append(message.data() + extension.end_offset, hello.handshake_end - extension.end_offset)
        .append(message.data() + hello.handshake_end, message.size() - hello.handshake_end);
    message = rewritten.get();
    return true;
}

static return_t construct_hrr_with_cookie(tls_session& client, tls_session& server, const binary_t& cookie, binary_t& hello_retry_request,
                                          binary_t* client_hello1 = nullptr, bool include_key_share = true) {
    binary_t client_hello;
    return_t ret = do_test_construct_client_hello(&client, from_client, "secp256r1", client_hello);
    if (errorcode_t::success != ret) {
        return ret;
    }
    if (client_hello1) {
        *client_hello1 = client_hello;
    }
    ret = do_test_send_record(&server, from_client, client_hello);
    if (errorcode_t::success != ret) {
        return ret;
    }

    if (include_key_share) {
        server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(tls_group_t::x25519));
    }
    return do_test_construct_server_hello(&server, &client, from_server, hello_retry_request, &cookie, include_key_share);
}

/*
Scenario: the server requests a retry using only the TLS 1.3 Cookie extension.
Action: the client processes HRR, composes ClientHello2, and completes the handshake.
Expected: Cookie is echoed byte-for-byte and the original ClientHello1 key_share is unchanged.
*/
static void test_cookie_only_hrr_preserves_original_key_share() {
    _test_case.begin("Cookie-only HRR echoes Cookie without changing the original key_share");

    tls_session client;
    tls_session server;
    // Cookie-only HRR does not request a key-share group change. Select the
    // group already present in ClientHello1 instead of the default x25519
    // preference, which is not among this fixture's key shares.
    server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(tls_group_t::secp256r1));
    const binary_t cookie = {0x91, 0x82, 0x73, 0x64};
    binary_t client_hello1;
    binary_t hello_retry_request;
    return_t ret = construct_hrr_with_cookie(client, server, cookie, hello_retry_request, &client_hello1, false);
    _test_case.test(ret, __FUNCTION__, "construct Cookie-only HelloRetryRequest without key_share");
    if (errorcode_t::success != ret) {
        return;
    }
    size_t hrr_extensions_offset = 0;
    bool hrr_extension_field_present = false;
    bool hrr_extensions_parsed = test_get_hello_extensions_offset(hello_retry_request, 0x02, hrr_extensions_offset, hrr_extension_field_present);
    test_tls_extension_view hrr_key_share_extension;
    bool hrr_has_key_share = hrr_extensions_parsed && hrr_extension_field_present &&
                             test_find_tls_extension(hello_retry_request, hrr_extensions_offset, hello_retry_request.size(),
                                                     static_cast<uint16>(tls_extension_type_t::key_share), hrr_key_share_extension);
    _test_case.assert(hrr_extensions_parsed && hrr_extension_field_present && (false == hrr_has_key_share), __FUNCTION__,
                      "confirm HRR carries Cookie without a key_share extension");

    ret = do_test_send_record(&client, from_server, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "process Cookie-only HelloRetryRequest");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_flow_t::hello_retry_request == client.get_tls_protection().get_flow(), __FUNCTION__, "enter HRR flow when Cookie is the only retry extension");
    _test_case.assert(cookie == client.get_tls_protection().get_secrets().get(tls_secret_t::tls13_hrr_cookie), __FUNCTION__, "retain the Cookie from Cookie-only HRR");

    binary_t client_hello2;
    ret = do_test_construct_client_hello(&client, from_client, "secp256r1", client_hello2);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello2 with the original key-share group");
    if (errorcode_t::success != ret) {
        return;
    }

    size_t original_key_share_pos = 0;
    size_t original_key_share_size = 0;
    size_t retry_key_share_pos = 0;
    size_t retry_key_share_size = 0;
    bool original_key_share =
        test_find_client_hello_extension(client_hello1, static_cast<uint16>(tls_extension_type_t::key_share), original_key_share_pos, original_key_share_size);
    bool retry_key_share =
        test_find_client_hello_extension(client_hello2, static_cast<uint16>(tls_extension_type_t::key_share), retry_key_share_pos, retry_key_share_size);
    _test_case.assert(original_key_share && retry_key_share && (original_key_share_size == retry_key_share_size) &&
                          std::equal(client_hello1.begin() + original_key_share_pos, client_hello1.begin() + original_key_share_pos + original_key_share_size,
                                     client_hello2.begin() + retry_key_share_pos),
                      __FUNCTION__, "preserve the exact ClientHello1 key_share bytes when HRR does not select a new group");
    if (false == original_key_share || false == retry_key_share) {
        return;
    }

    size_t cookie_body_pos = 0;
    size_t cookie_body_size = 0;
    bool cookie_present = test_find_client_hello_extension(client_hello2, static_cast<uint16>(tls_extension_type_t::cookie), cookie_body_pos, cookie_body_size);
    _test_case.assert(cookie_present && (cookie_body_size == 2 + cookie.size()) && (test_read_u16(client_hello2, cookie_body_pos) == cookie.size()) &&
                          std::equal(cookie.begin(), cookie.end(), client_hello2.begin() + cookie_body_pos + 2),
                      __FUNCTION__, "include the exact Cookie in ClientHello2");

    ret = do_test_send_record(&server, from_client, client_hello2);
    _test_case.test(ret, __FUNCTION__, "accept ClientHello2 and validate its Cookie");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(cookie == server.get_tls_protection().get_secrets().get(tls_secret_t::tls13_hrr_cookie), __FUNCTION__,
                      "retain server Cookie state through ClientHello2");

    binary_t final_server_hello;
    ret = do_test_construct_server_hello(&server, &client, from_server, final_server_hello);
    _test_case.test(ret, __FUNCTION__, "construct final ServerHello after Cookie-only HRR");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(t_underlying(tls_group_t::secp256r1) == server.get_session_info(from_server).get_keyvalue().get(session_key_share_group), __FUNCTION__,
                      "select the original ClientHello1 key-share group after Cookie-only HRR");
    ret = do_test_send_record(&client, from_server, final_server_hello);
    _test_case.test(ret, __FUNCTION__, "complete the handshake after Cookie-only HRR");
    if (errorcode_t::success != ret) {
        client.get_alert(from_server,
                         [&](tls_alertlevel_t level, tls_alertdesc_t desc) -> void { _logger->writeln("Cookie-only HRR client alert: level=%d desc=%d", level, desc); });
        return;
    }
    _test_case.assert(client.get_tls_protection().get_secrets().get(tls_secret_t::tls13_hrr_cookie).empty() &&
                          server.get_tls_protection().get_secrets().get(tls_secret_t::tls13_hrr_cookie).empty(),
                      __FUNCTION__, "retire Cookie state after the final ServerHello");
}

/*
Scenario: the server included Cookie in HelloRetryRequest.
Action: remove Cookie from the otherwise valid ClientHello2 and send it to the server.
Expected: the server rejects the retry with missing_extension.
*/
static void test_clienthello2_rejects_missing_hrr_cookie() {
    _test_case.begin("ClientHello2 must echo the Cookie received in HelloRetryRequest");

    tls_session client;
    tls_session server;
    const binary_t cookie = {0x31, 0x42, 0x53};
    binary_t hello_retry_request;
    return_t ret = construct_hrr_with_cookie(client, server, cookie, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "construct HelloRetryRequest with Cookie");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = do_test_send_record(&client, from_server, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "process HelloRetryRequest and retain Cookie");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t client_hello2;
    ret = do_test_construct_client_hello(&client, from_client, "x25519", client_hello2);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello2 with automatic Cookie echo");
    if (errorcode_t::success != ret) {
        return;
    }
    bool removed = remove_client_hello_extension(client_hello2, static_cast<uint16>(tls_extension_type_t::cookie));
    _test_case.assert(removed, __FUNCTION__, "remove Cookie from ClientHello2 and rebuild enclosing lengths");
    if (false == removed) {
        return;
    }

    ret = do_test_send_record(&server, from_client, client_hello2);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject ClientHello2 without the required Cookie");
    _test_case.assert(1 == test_count_fatal_alert(server, from_client, tls_alertdesc_t::missing_extension), __FUNCTION__,
                      "report exactly one fatal missing_extension alert");
}

/*
Scenario: the server included a specific opaque Cookie in HelloRetryRequest.
Action: alter one byte in the ClientHello2 Cookie without changing its vector length.
Expected: the server rejects the retry with illegal_parameter.
*/
static void test_clienthello2_rejects_modified_hrr_cookie() {
    _test_case.begin("ClientHello2 must preserve the exact HRR Cookie bytes");

    tls_session client;
    tls_session server;
    const binary_t cookie = {0x61, 0x72, 0x83};
    binary_t hello_retry_request;
    return_t ret = construct_hrr_with_cookie(client, server, cookie, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "construct HelloRetryRequest with Cookie");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = do_test_send_record(&client, from_server, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "process HelloRetryRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t client_hello2;
    ret = do_test_construct_client_hello(&client, from_client, "x25519", client_hello2);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello2 with automatic Cookie echo");
    if (errorcode_t::success != ret) {
        return;
    }
    size_t cookie_body_pos = 0;
    size_t cookie_body_size = 0;
    bool found = test_find_client_hello_extension(client_hello2, static_cast<uint16>(tls_extension_type_t::cookie), cookie_body_pos, cookie_body_size);
    _test_case.assert(found && (cookie_body_size == 2 + cookie.size()), __FUNCTION__, "locate the serialized Cookie extension");
    if (false == found || (cookie_body_size < 3)) {
        return;
    }

    const byte_t changed_value = static_cast<byte_t>(client_hello2[cookie_body_pos + cookie_body_size - 1] ^ 0xff);
    bool changed = test_replace_wire_bytes(client_hello2, cookie_body_pos + cookie_body_size - 1, binary_t{changed_value});
    _test_case.assert(changed, __FUNCTION__, "change one Cookie byte without changing message lengths");
    if (false == changed) {
        return;
    }

    ret = do_test_send_record(&server, from_client, client_hello2);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ClientHello2 Cookie that differs from HRR");
    _test_case.assert(1 == test_count_fatal_alert(server, from_client, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                      "report exactly one fatal illegal_parameter alert");
}

/*
Scenario: ClientHello2 already contains the Cookie echoed from HelloRetryRequest.
Action: append a second syntactically valid Cookie extension.
Expected: the server rejects the duplicate extension with illegal_parameter.
*/
static void test_clienthello2_rejects_duplicate_cookie_extension() {
    _test_case.begin("ClientHello2 must not contain duplicate Cookie extensions");

    tls_session client;
    tls_session server;
    const binary_t cookie = {0x51, 0x62, 0x73};
    binary_t hello_retry_request;
    return_t ret = construct_hrr_with_cookie(client, server, cookie, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "construct HelloRetryRequest with Cookie");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = do_test_send_record(&client, from_server, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "process HelloRetryRequest");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t client_hello2;
    ret = do_test_construct_client_hello(&client, from_client, "x25519", client_hello2);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello2 with the required Cookie");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t duplicate_cookie_body;
    duplicate_cookie_body.push_back(static_cast<byte_t>((cookie.size() >> 8) & 0xff));
    duplicate_cookie_body.push_back(static_cast<byte_t>(cookie.size() & 0xff));
    duplicate_cookie_body.insert(duplicate_cookie_body.end(), cookie.begin(), cookie.end());
    bool appended = append_client_hello_extension(client_hello2, static_cast<uint16>(tls_extension_type_t::cookie), duplicate_cookie_body);
    _test_case.assert(appended, __FUNCTION__, "append a second syntactically valid Cookie extension");
    if (false == appended) {
        return;
    }

    ret = do_test_send_record(&server, from_client, client_hello2);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject duplicate Cookie extensions");
    _test_case.assert(1 == test_count_fatal_alert(server, from_client, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                      "report exactly one fatal illegal_parameter alert");
}

/*
Scenario: a peer sends Cookie without first receiving a HelloRetryRequest.
Action: append a well-formed Cookie extension to the initial ClientHello.
Expected: the server rejects the extension placement with illegal_parameter.
*/
static void test_initial_clienthello_rejects_cookie_extension() {
    _test_case.begin("An initial ClientHello must not carry the TLS 1.3 Cookie extension");

    tls_session client;
    tls_session server;
    binary_t client_hello;
    return_t ret = do_test_construct_client_hello(&client, from_client, "secp256r1", client_hello);
    _test_case.test(ret, __FUNCTION__, "construct an initial ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    const binary_t cookie_body = {0x00, 0x01, 0xa5};
    bool appended = append_client_hello_extension(client_hello, static_cast<uint16>(tls_extension_type_t::cookie), cookie_body);
    _test_case.assert(appended, __FUNCTION__, "append a syntactically valid Cookie extension to the initial ClientHello");
    if (false == appended) {
        return;
    }

    ret = do_test_send_record(&server, from_client, client_hello);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject Cookie outside the ClientHello2 retry context");
    _test_case.assert(1 == test_count_fatal_alert(server, from_client, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                      "report exactly one fatal illegal_parameter alert");
}

/*
Scenario: the server has a valid ClientHello and is ready to send an ordinary ServerHello.
Action: attach a Cookie extension without triggering a retry.
Expected: the local ServerHello writer rejects Cookie outside HelloRetryRequest.
*/
static void test_final_serverhello_rejects_cookie_extension() {
    _test_case.begin("Cookie is not permitted in an ordinary ServerHello");

    tls_session client;
    tls_session server;
    binary_t client_hello;
    return_t ret = do_test_construct_client_hello(&client, from_client, "secp256r1", client_hello);
    _test_case.test(ret, __FUNCTION__, "construct ClientHello1");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = do_test_send_record(&server, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "process ClientHello1");
    if (errorcode_t::success != ret) {
        return;
    }

    server.get_keyvalue().set(session_conf_enforce_key_share_group, t_underlying(tls_group_t::secp256r1));
    const binary_t cookie = {0xc1, 0xc2};
    binary_t server_hello;
    ret = do_test_construct_server_hello(&server, &client, from_server, server_hello, &cookie, true);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject Cookie in a non-HRR ServerHello");
}

/*
Scenario: a HelloRetryRequest contains a Cookie vector whose declared length is inconsistent.
Action: increase the inner Cookie length without extending the extension body.
Expected: the client rejects the malformed vector with decode_error.
*/
static void test_hrr_cookie_rejects_inconsistent_cookie_length() {
    _test_case.begin("HelloRetryRequest Cookie length must match its opaque value");

    tls_session client;
    tls_session server;
    const binary_t cookie = {0x91, 0xa2, 0xb3};
    binary_t hello_retry_request;
    return_t ret = construct_hrr_with_cookie(client, server, cookie, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "construct HelloRetryRequest with Cookie");
    if (errorcode_t::success != ret) {
        return;
    }

    size_t extension_offset = 0;
    bool extension_field_present = false;
    bool parsed = test_get_hello_extensions_offset(hello_retry_request, 0x02, extension_offset, extension_field_present);
    _test_case.assert(parsed && extension_field_present, __FUNCTION__, "locate the ServerHello extension vector");
    if (false == parsed || false == extension_field_present) {
        return;
    }

    test_tls_extension_view cookie_extension;
    bool found =
        test_find_tls_extension(hello_retry_request, extension_offset, hello_retry_request.size(), static_cast<uint16>(tls_extension_type_t::cookie), cookie_extension);
    _test_case.assert(found && (cookie_extension.extension_length >= 3), __FUNCTION__, "locate the HRR Cookie body");
    if (false == found || (cookie_extension.extension_length < 3)) {
        return;
    }

    // Keep the extension envelope unchanged but claim one more Cookie byte
    // than the body contains. The codec must reject the inconsistent vector.
    const uint16 declared_length = t_narrow_cast<uint16>(cookie.size() + 1);
    binary_t malformed_length = {static_cast<byte_t>((declared_length >> 8) & 0xff), static_cast<byte_t>(declared_length & 0xff)};
    bool mutated = test_replace_wire_bytes(hello_retry_request, cookie_extension.body_offset, malformed_length);
    _test_case.assert(mutated, __FUNCTION__, "increase the Cookie vector length without extending the body");
    if (false == mutated) {
        return;
    }

    ret = do_test_send_record(&client, from_server, hello_retry_request);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a Cookie vector whose declared length exceeds its body");
    _test_case.assert(1 == test_count_fatal_alert(client, from_server, tls_alertdesc_t::decode_error), __FUNCTION__, "report exactly one fatal decode_error alert");
}

/*
Scenario: a HelloRetryRequest contains a Cookie extension with an empty vector.
Action: change the Cookie vector length to zero while retaining the extension envelope.
Expected: the client rejects the malformed body with decode_error.
*/
static void test_hrr_cookie_rejects_empty_cookie_vector() {
    _test_case.begin("HelloRetryRequest Cookie must contain a non-empty opaque value");

    tls_session client;
    tls_session server;
    const binary_t cookie = {0xb1, 0xb2};
    binary_t hello_retry_request;
    return_t ret = construct_hrr_with_cookie(client, server, cookie, hello_retry_request);
    _test_case.test(ret, __FUNCTION__, "construct HelloRetryRequest with Cookie");
    if (errorcode_t::success != ret) {
        return;
    }

    size_t extension_offset = 0;
    bool extension_field_present = false;
    bool parsed = test_get_hello_extensions_offset(hello_retry_request, 0x02, extension_offset, extension_field_present);
    _test_case.assert(parsed && extension_field_present, __FUNCTION__, "locate the ServerHello extension vector");
    if (false == parsed || false == extension_field_present) {
        return;
    }
    test_tls_extension_view cookie_extension;
    bool found =
        test_find_tls_extension(hello_retry_request, extension_offset, hello_retry_request.size(), static_cast<uint16>(tls_extension_type_t::cookie), cookie_extension);
    _test_case.assert(found && (cookie_extension.extension_length >= 3), __FUNCTION__, "locate the HRR Cookie body");
    if (false == found || (cookie_extension.extension_length < 3)) {
        return;
    }

    const binary_t empty_length = {0x00, 0x00};
    bool mutated = test_replace_wire_bytes(hello_retry_request, cookie_extension.body_offset, empty_length);
    _test_case.assert(mutated, __FUNCTION__, "set the Cookie vector length to zero");
    if (false == mutated) {
        return;
    }

    ret = do_test_send_record(&client, from_server, hello_retry_request);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject an empty HRR Cookie vector");
    _test_case.assert(1 == test_count_fatal_alert(client, from_server, tls_alertdesc_t::decode_error), __FUNCTION__, "report exactly one fatal decode_error alert");
}

void testcase_gpt_helloretryrequest_validation() {
    test_server_hello_hrr_random_and_key_share_shape_must_match();
    test_server_hello_key_share_validation("ServerHello key_share not offered", nullptr, true);
    test_server_hello_key_share_validation("ServerHello key_share not supported", "secp256r1", false);
    test_server_hello_key_share_rejects_empty_key_exchange();
    test_hello_retry_request_group_validation("HRR selected_group not supported", "x25519", tls_group_t::x25519);
    test_hello_retry_request_group_validation("HRR selected_group already offered", nullptr, tls_group_t::secp256r1);
    test_clienthello2_requires_hrr_key_share();
    test_clienthello2_rejects_invalid_hrr_key_share_entries();
    test_initial_clienthello_rejects_cookie_extension();
    test_final_serverhello_rejects_cookie_extension();
    test_hrr_cookie_rejects_empty_cookie_vector();
    test_hrr_cookie_rejects_inconsistent_cookie_length();
    test_clienthello2_rejects_missing_hrr_cookie();
    test_clienthello2_rejects_modified_hrr_cookie();
    test_clienthello2_rejects_duplicate_cookie_extension();
    test_cookie_only_hrr_preserves_original_key_share();
    test_server_hello_after_hrr_group_validation();
}
