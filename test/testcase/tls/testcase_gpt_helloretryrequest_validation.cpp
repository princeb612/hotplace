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

void testcase_gpt_helloretryrequest_validation() {
    test_server_hello_hrr_random_and_key_share_shape_must_match();
    test_server_hello_key_share_validation("ServerHello key_share not offered", nullptr, true);
    test_server_hello_key_share_validation("ServerHello key_share not supported", "secp256r1", false);
    test_server_hello_key_share_rejects_empty_key_exchange();
    test_hello_retry_request_group_validation("HRR selected_group not supported", "x25519", tls_group_t::x25519);
    test_hello_retry_request_group_validation("HRR selected_group already offered", nullptr, tls_group_t::secp256r1);
    test_clienthello2_requires_hrr_key_share();
    test_clienthello2_rejects_invalid_hrr_key_share_entries();
    test_server_hello_after_hrr_group_validation();
}
