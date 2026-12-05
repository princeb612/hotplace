/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_early_data_buffer_pending.cpp
 * @author GPT
 * @desc   TLS 1.3 pending/in-flight early-data buffering, fragmentation, and acceptance delivery.
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"

static void test_tls13_clienthello_fragmentation_preserves_incomplete_records(const binary_t& client_hello_wire) {
    // Scenario under test: preserve incomplete TLS records across fragmented ClientHello input.
    // Action: deliver the ClientHello at record-header and record-body boundaries.
    // Expected: commit ClientHello only after the complete record body arrives.
    _test_case.begin("TLS 1.3 ClientHello fragmentation preserves incomplete records");

    return_t ret = errorcode_t::success;
    // A TCP input chunk may end after part of the TLS record header, after the
    // complete header, or in the middle of the record body. Preserve the
    // incomplete tail and parse the ClientHello only after its final byte.
    for (size_t header_fragment_size = 1; header_fragment_size < 4; ++header_fragment_size) {
        tls_session partial_header_server;
        partial_header_server.set_type(session_type_t::tls);
        partial_header_server.get_tls_protection().set_tls_version(tls1_3);
        partial_header_server.get_tls_protection().set_cipher_suite(0x1301);
        auto partial_header_prosumer = partial_header_server.get_secure_prosumer();
        ret = partial_header_prosumer->produce(&partial_header_server, from_client, client_hello_wire.data(), header_fragment_size);
        _test_case.test(ret, __FUNCTION__, "retain a one-to-three-byte TLS record header fragment");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = partial_header_prosumer->produce(&partial_header_server, from_client, client_hello_wire.data() + header_fragment_size,
                                               client_hello_wire.size() - header_fragment_size);
        _test_case.test(ret, __FUNCTION__, "parse ClientHello after the remaining record bytes arrive");
        _test_case.assert(0 != (partial_header_server.get_session_status() & session_status_client_hello), __FUNCTION__,
                          "commit ClientHello state after a one-to-three-byte header split");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    tls_session fragmented_client_hello_server;
    fragmented_client_hello_server.set_type(session_type_t::tls);
    fragmented_client_hello_server.get_tls_protection().set_tls_version(tls1_3);
    fragmented_client_hello_server.get_tls_protection().set_cipher_suite(0x1301);
    auto fragmented_client_hello_prosumer = fragmented_client_hello_server.get_secure_prosumer();
    size_t fragmented_pos = 0;
    const size_t fragmented_sizes[] = {4, 1, 7};
    for (size_t i = 0; i < RTL_NUMBER_OF(fragmented_sizes); ++i) {
        ret = fragmented_client_hello_prosumer->produce(&fragmented_client_hello_server, from_client, client_hello_wire.data() + fragmented_pos, fragmented_sizes[i]);
        _test_case.test(ret, __FUNCTION__, "retain a partial ClientHello TLS record across input chunks");
        fragmented_pos += fragmented_sizes[i];
        if (errorcode_t::success != ret) {
            return;
        }
    }
    ret = fragmented_client_hello_prosumer->produce(&fragmented_client_hello_server, from_client, client_hello_wire.data() + fragmented_pos,
                                                    client_hello_wire.size() - fragmented_pos);
    _test_case.test(ret, __FUNCTION__, "parse a fragmented ClientHello after the complete TLS record arrives");
    _test_case.assert(0 != (fragmented_client_hello_server.get_session_status() & session_status_client_hello), __FUNCTION__,
                      "commit ClientHello state only after its complete record body is received");

    // Pin the exact five-byte record-header boundary and distinct partial-body
    // offsets. None of these prefixes may commit ClientHello before the body
    // is complete; the remaining bytes must produce the same final state.
    const size_t client_hello_record_body_size = (static_cast<size_t>(client_hello_wire[3]) << 8) | client_hello_wire[4];
    const size_t client_hello_split_sizes[] = {5, 6, 5 + client_hello_record_body_size / 2};
    for (size_t i = 0; i < RTL_NUMBER_OF(client_hello_split_sizes); ++i) {
        const size_t split_size = client_hello_split_sizes[i];
        if (split_size >= client_hello_wire.size()) {
            _test_case.assert(false, __FUNCTION__, "ClientHello split point is inside the record");
            return;
        }

        tls_session split_client_hello_server;
        split_client_hello_server.set_type(session_type_t::tls);
        split_client_hello_server.get_tls_protection().set_tls_version(tls1_3);
        split_client_hello_server.get_tls_protection().set_cipher_suite(0x1301);
        auto split_client_hello_prosumer = split_client_hello_server.get_secure_prosumer();
        ret = split_client_hello_prosumer->produce(&split_client_hello_server, from_client, client_hello_wire.data(), split_size);
        _test_case.test(ret, __FUNCTION__, "retain ClientHello at a record-header or partial-body boundary");
        _test_case.assert(0 == (split_client_hello_server.get_session_status() & session_status_client_hello), __FUNCTION__,
                          "do not commit ClientHello before the complete record body arrives");
        if (errorcode_t::success != ret) {
            return;
        }

        ret = split_client_hello_prosumer->produce(&split_client_hello_server, from_client, client_hello_wire.data() + split_size, client_hello_wire.size() - split_size);
        _test_case.test(ret, __FUNCTION__, "complete ClientHello after a header/body boundary split");
        _test_case.assert(0 != (split_client_hello_server.get_session_status() & session_status_client_hello), __FUNCTION__,
                          "commit ClientHello after the remaining record body arrives");
        if (errorcode_t::success != ret) {
            return;
        }
    }
}

static void test_tls13_coalesced_clienthello_early_data_pending_buffer_limits(const binary_t& client_hello_wire, const binary_t& early_record_wire) {
    // Scenario under test: enforce pending-ciphertext limits when ClientHello and early data arrive together.
    // Action: coalesce a PSK-capable ClientHello with 0-RTT records at and beyond buffer limits.
    // Expected: reject both configured pending-buffer overflow and the hard record-buffer ceiling.
    _test_case.begin("TLS 1.3 coalesced ClientHello and early data pending-buffer limits");

    return_t ret = errorcode_t::success;
    binary_t coalesced_client_hello_wire = client_hello_wire;
    // Add psk_key_exchange_modes, early_data, and a structurally valid
    // pre_shared_key extension. RFC 8446 requires the modes extension when PSK
    // is offered and pre_shared_key to be the final ClientHello extension.
    if (coalesced_client_hello_wire.size() < 9 || coalesced_client_hello_wire[0] != 0x16 || coalesced_client_hello_wire[5] != 0x01) {
        _test_case.assert(false, __FUNCTION__, "baseline ClientHello has TLS record and handshake framing");
        return;
    }
    size_t coalesced_handshake_end = 9 + test_read_u24(coalesced_client_hello_wire, 6);
    size_t coalesced_pos = 9 + 2 + 32;
    uint8 coalesced_session_id_len = coalesced_client_hello_wire[coalesced_pos++];
    coalesced_pos += coalesced_session_id_len;
    uint16 coalesced_cipher_suites_len = test_read_u16(coalesced_client_hello_wire, coalesced_pos);
    coalesced_pos += 2 + coalesced_cipher_suites_len;
    uint8 coalesced_compression_len = coalesced_client_hello_wire[coalesced_pos++];
    coalesced_pos += coalesced_compression_len;
    size_t coalesced_extensions_len_pos = coalesced_pos;
    uint16 coalesced_extensions_len = test_read_u16(coalesced_client_hello_wire, coalesced_extensions_len_pos);
    size_t coalesced_extensions_end = coalesced_extensions_len_pos + 2 + coalesced_extensions_len;
    if (coalesced_extensions_end != coalesced_handshake_end || coalesced_handshake_end != coalesced_client_hello_wire.size()) {
        _test_case.assert(false, __FUNCTION__, "baseline ClientHello extension vector is well framed");
        return;
    }
    // early_data (empty), then pre_shared_key with one identity and one
    // 32-byte binder. The binder is only structurally parsed in this test.
    binary_t coalesced_early_data_and_psk = {0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x29, 0x00, 0x2c, 0x00, 0x07, 0x00, 0x01, 0x01, 0x00,
                                             0x00, 0x00, 0x00, 0x00, 0x21, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    // The composer may already include psk_key_exchange_modes. Keep the
    // synthesized ClientHello unique so this test reaches the pending-record
    // limit path rather than the independent duplicate-extension rejection.
    bool has_psk_key_exchange_modes = false;
    size_t existing_extension_pos = coalesced_extensions_len_pos + 2;
    while (existing_extension_pos + 4 <= coalesced_extensions_end) {
        uint16 extension_type = test_read_u16(coalesced_client_hello_wire, existing_extension_pos);
        uint16 extension_size = test_read_u16(coalesced_client_hello_wire, existing_extension_pos + 2);
        if (0x002d == extension_type) {
            has_psk_key_exchange_modes = true;
            break;
        }
        existing_extension_pos += 4 + extension_size;
    }
    if (has_psk_key_exchange_modes) {
        coalesced_early_data_and_psk.erase(coalesced_early_data_and_psk.begin(), coalesced_early_data_and_psk.begin() + 6);
    }
    const size_t coalesced_extra_size = coalesced_early_data_and_psk.size();
    const size_t coalesced_handshake_length = test_read_u24(coalesced_client_hello_wire, 6);
    const size_t coalesced_record_length = test_read_u16(coalesced_client_hello_wire, 3);
    if ((coalesced_record_length != coalesced_client_hello_wire.size() - 5) || (coalesced_handshake_length != coalesced_handshake_end - 9) ||
        (coalesced_extra_size > 0xffffu - coalesced_extensions_len) || (coalesced_extra_size > 0xffffffu - coalesced_handshake_length) ||
        (coalesced_extra_size > 0xffffu - coalesced_record_length)) {
        _test_case.assert(false, __FUNCTION__, "synthesized ClientHello lengths fit their TLS wire fields");
        return;
    }

    // Rebuild the complete record and all enclosing length fields together.
    // Keep the existing extension bytes, append early_data and the final PSK
    // extension, then emit the new extension, Handshake, and record lengths.
    binary_stream coalesced_rewritten;
    coalesced_rewritten.set_endian(true);
    auto append_coalesced_range = [&coalesced_client_hello_wire, &coalesced_rewritten](size_t begin, size_t end) {
        if (begin < end) {
            coalesced_rewritten.append(coalesced_client_hello_wire.data() + begin, end - begin);
        }
    };
    coalesced_rewritten.append(coalesced_client_hello_wire.data(), 3)
        .append(static_cast<uint16>(coalesced_record_length + coalesced_extra_size))
        .append(coalesced_client_hello_wire[5])
        .append24(static_cast<uint32>(coalesced_handshake_length + coalesced_extra_size));
    append_coalesced_range(9, coalesced_extensions_len_pos);
    coalesced_rewritten.append(static_cast<uint16>(coalesced_extensions_len + coalesced_extra_size));
    append_coalesced_range(coalesced_extensions_len_pos + 2, coalesced_extensions_end);
    coalesced_rewritten.append(coalesced_early_data_and_psk);
    append_coalesced_range(coalesced_handshake_end, coalesced_client_hello_wire.size());
    coalesced_client_hello_wire = coalesced_rewritten.get();

    tls_session coalesced_server;
    coalesced_server.set_type(session_type_t::tls);
    auto& coalesced_server_protection = coalesced_server.get_tls_protection();
    coalesced_server_protection.set_tls_version(tls1_3);
    coalesced_server_protection.set_cipher_suite(0x1301);
    coalesced_server_protection.set_flow(tls_flow_t::zero_rtt);
    coalesced_server_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
    coalesced_server_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
    binary_stream coalesced_input_builder(coalesced_client_hello_wire);
    coalesced_input_builder.append(early_record_wire);
    binary_t coalesced_input = coalesced_input_builder.get();
    auto coalesced_prosumer = coalesced_server.get_secure_prosumer();
    coalesced_prosumer->set_pending_early_data_buffer_limit(1);
    ret = coalesced_prosumer->produce(&coalesced_server, from_client, coalesced_input.data(), coalesced_input.size());
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "enforce the pending ciphertext limit when ClientHello and 0-RTT arrive in one input chunk");
    _test_case.assert(0 == coalesced_server.get_session_status(), __FUNCTION__, "reset the handshake after coalesced pending ciphertext overflow");

    tls_session oversized_coalesced_server;
    oversized_coalesced_server.set_type(session_type_t::tls);
    auto& oversized_coalesced_protection = oversized_coalesced_server.get_tls_protection();
    oversized_coalesced_protection.set_tls_version(tls1_3);
    oversized_coalesced_protection.set_cipher_suite(0x1301);
    oversized_coalesced_protection.set_flow(tls_flow_t::zero_rtt);
    oversized_coalesced_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
    oversized_coalesced_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
    auto oversized_coalesced_prosumer = oversized_coalesced_server.get_secure_prosumer();
    oversized_coalesced_prosumer->set_pending_early_data_buffer_limit(0);
    const size_t pending_record_wire_limit = 5 + 0xffff;
    const size_t pending_record_buffer_limit = 64 * pending_record_wire_limit;
    binary_t oversized_coalesced_input = coalesced_client_hello_wire;
    const size_t oversized_early_data_offset = oversized_coalesced_input.size();
    oversized_coalesced_input.resize(oversized_early_data_offset + pending_record_buffer_limit + 1, 0);
    for (size_t i = 0; i < 64; ++i) {
        size_t record_pos = oversized_early_data_offset + i * pending_record_wire_limit;
        oversized_coalesced_input[record_pos] = 0x17;
        oversized_coalesced_input[record_pos + 1] = 0x03;
        oversized_coalesced_input[record_pos + 2] = 0x03;
        oversized_coalesced_input[record_pos + 3] = 0xff;
        oversized_coalesced_input[record_pos + 4] = 0xff;
    }
    ret = oversized_coalesced_prosumer->produce(&oversized_coalesced_server, from_client, oversized_coalesced_input.data(), oversized_coalesced_input.size());
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__,
                      "reject coalesced 0-RTT input beyond the hard buffer ceiling after parsing ClientHello but before buffering early records");
    _test_case.assert(0 == oversized_coalesced_server.get_session_status(), __FUNCTION__, "reset the handshake after coalesced hard-buffer overflow");
}

template <typename TPrepareServer>
static void test_tls13_server_pending_early_data_buffer_limits(const binary_t& early_record_wire, size_t first_fragment_size, TPrepareServer prepare_server) {
    // Scenario under test: enforce pending early-data byte, record-count, and callback buffer limits.
    // Action: exceed configured limits through direct input and callback stream APIs.
    // Expected: reject overflow before pending ciphertext storage can exceed its bounds.
    _test_case.begin("TLS 1.3 server enforces pending early-data buffer limits");

    return_t ret = errorcode_t::success;
    tls_session overflow_server;
    prepare_server(overflow_server, true);
    auto overflow_prosumer = overflow_server.get_secure_prosumer();
    overflow_prosumer->set_pending_early_data_buffer_limit(first_fragment_size);
    ret = overflow_prosumer->produce(&overflow_server, from_client, early_record_wire.data(), first_fragment_size);
    _test_case.test(ret, __FUNCTION__, "accept a pending ciphertext fragment exactly at the configured buffer limit");
    ret = overflow_prosumer->produce(&overflow_server, from_client, early_record_wire.data() + first_fragment_size, 1);
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject cumulative pending 0-RTT ciphertext beyond the configured buffer limit");
    size_t pending_buffer_overflow_alert_count = test_count_fatal_alert(overflow_server, from_client, tls_alertdesc_t::internal_error);
    _test_case.assert(1 == pending_buffer_overflow_alert_count, __FUNCTION__,
                      "raise exactly one fatal internal_error when the pending ciphertext buffer limit is exceeded");
    _test_case.assert(0 == overflow_server.get_session_status(), __FUNCTION__, "reset the handshake state after pending ciphertext buffer overflow");
    char overflow_output[8] = {};
    size_t overflow_read = 0;
    overflow_prosumer->consume(0, 0, overflow_output, sizeof(overflow_output), &overflow_read);
    _test_case.assert(0 == overflow_read, __FUNCTION__, "do not deliver data after the pending ciphertext buffer overflow");

    tls_session record_count_boundary_server;
    prepare_server(record_count_boundary_server, true);
    auto record_count_boundary_prosumer = record_count_boundary_server.get_secure_prosumer();
    record_count_boundary_prosumer->set_pending_early_data_buffer_limit(0);
    binary_stream max_pending_records_builder;
    for (size_t i = 0; i < 64; ++i) {
        max_pending_records_builder.append(early_record_wire);
    }
    binary_t max_pending_records = max_pending_records_builder.get();
    ret = record_count_boundary_prosumer->produce(&record_count_boundary_server, from_client, max_pending_records.data(), max_pending_records.size());
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "allow exactly 64 pending records when the byte cap is disabled");

    tls_session record_count_server;
    prepare_server(record_count_server, true);
    auto record_count_prosumer = record_count_server.get_secure_prosumer();
    record_count_prosumer->set_pending_early_data_buffer_limit(0);
    binary_stream too_many_pending_records_builder;
    for (size_t i = 0; i < 65; ++i) {
        too_many_pending_records_builder.append(early_record_wire);
    }
    binary_t too_many_pending_records = too_many_pending_records_builder.get();
    ret = record_count_prosumer->produce(&record_count_server, from_client, too_many_pending_records.data(), too_many_pending_records.size());
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "enforce the pending 0-RTT record-count limit independently of the byte limit");

    tls_session record_buffer_limit_server;
    prepare_server(record_buffer_limit_server, true);
    auto record_buffer_limit_prosumer = record_buffer_limit_server.get_secure_prosumer();
    record_buffer_limit_prosumer->set_pending_early_data_buffer_limit(0);
    const size_t record_buffer_limit = 64 * (5 + 0xffff);
    binary_t oversized_pending_input(record_buffer_limit + 1, 0);
    oversized_pending_input[0] = 0x17;
    oversized_pending_input[1] = 0x03;
    oversized_pending_input[2] = 0x03;
    oversized_pending_input[3] = 0xff;
    oversized_pending_input[4] = 0xff;
    ret = record_buffer_limit_prosumer->produce(&record_buffer_limit_server, from_client, oversized_pending_input.data(), oversized_pending_input.size());
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject input beyond the record-count-derived hard buffer ceiling before copying it");
    size_t record_count_overflow_alert_count = test_count_fatal_alert(record_count_server, from_client, tls_alertdesc_t::internal_error);
    _test_case.assert(1 == record_count_overflow_alert_count, __FUNCTION__, "raise exactly one fatal internal_error for pending record-count overflow");

    tls_session callback_overflow_server;
    prepare_server(callback_overflow_server, true);
    auto callback_overflow_prosumer = callback_overflow_server.get_secure_prosumer();
    callback_overflow_prosumer->set_pending_early_data_buffer_limit(1);
    bool callback_write_rejected = false;
    ret = callback_overflow_prosumer->produce(&callback_overflow_server, from_client, [&](basic_stream& stream, sockaddr_storage_t&) -> void {
        callback_write_rejected = (errorcode_t::overflow == stream.write(early_record_wire.data(), early_record_wire.size()));
    });
    _test_case.assert(callback_write_rejected, __FUNCTION__, "reject callback input before it grows the pending buffer beyond its byte limit");
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "enforce the pending ciphertext bound on callback-based input");
    size_t callback_overflow_alert_count = test_count_fatal_alert(callback_overflow_server, from_client, tls_alertdesc_t::internal_error);
    _test_case.assert(1 == callback_overflow_alert_count, __FUNCTION__, "raise exactly one fatal internal_error for callback-based buffer overflow");

    tls_session callback_api_server;
    prepare_server(callback_api_server, true);
    auto callback_api_prosumer = callback_api_server.get_secure_prosumer();
    callback_api_prosumer->set_pending_early_data_buffer_limit(1);
    bool callback_printf_rejected = false;
    bool callback_large_printf_rejected = false;
    bool callback_insert_rejected = false;
    bool callback_fill_rejected = false;
    bool callback_resize_rejected = false;
    const std::string large_printf_output(4096, 'p');
    ret = callback_api_prosumer->produce(&callback_api_server, from_client, [&](basic_stream& stream, sockaddr_storage_t&) -> void {
        callback_printf_rejected = (errorcode_t::overflow == stream.printf("%s", "formatted output"));
        callback_large_printf_rejected = (errorcode_t::overflow == stream.printf("%s", large_printf_output.c_str()));
        callback_insert_rejected = (errorcode_t::overflow == stream.insert(0, early_record_wire.data(), early_record_wire.size()));
        callback_fill_rejected = (errorcode_t::overflow == stream.fill(2, 'x'));
        stream.resize(2);
        callback_resize_rejected = (0 == stream.size());
    });
    _test_case.assert(callback_printf_rejected, __FUNCTION__, "bound printf output before formatted data grows the pending buffer");
    _test_case.assert(callback_large_printf_rejected, __FUNCTION__, "bound a large formatted output chunk without materializing it in an intermediate stream");
    _test_case.assert(callback_insert_rejected, __FUNCTION__, "bound insert output before inserted data grows the pending buffer");
    _test_case.assert(callback_fill_rejected, __FUNCTION__, "bound fill output before it grows the pending buffer");
    _test_case.assert(callback_resize_rejected, __FUNCTION__, "reject callback resize before it grows the pending buffer");
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject callback mutation APIs that exceed the pending ciphertext limit");

    tls_session callback_encoder_server;
    prepare_server(callback_encoder_server, true);
    auto callback_encoder_prosumer = callback_encoder_server.get_secure_prosumer();
    callback_encoder_prosumer->set_pending_early_data_buffer_limit(1);
    return_t callback_encoder_ret = errorcode_t::success;
    ret = callback_encoder_prosumer->produce(&callback_encoder_server, from_client, [&](basic_stream& stream, sockaddr_storage_t&) -> void {
        callback_encoder_ret = base64_encode(binary_t{0x01, 0x02, 0x03}, stream);
    });
    _test_case.assert(errorcode_t::overflow == callback_encoder_ret, __FUNCTION__, "reject a Base64 encoder reservation before writing through its raw output pointer");
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "propagate an over-limit Base64 reservation to pending ciphertext handling");

    tls_session callback_base16_server;
    prepare_server(callback_base16_server, true);
    auto callback_base16_prosumer = callback_base16_server.get_secure_prosumer();
    callback_base16_prosumer->set_pending_early_data_buffer_limit(1);
    return_t callback_base16_ret = errorcode_t::success;
    ret = callback_base16_prosumer->produce(&callback_base16_server, from_client, [&](basic_stream& stream, sockaddr_storage_t&) -> void {
        callback_base16_ret = base16_encode(binary_t{0x01, 0x02, 0x03}, stream);
    });
    _test_case.assert(errorcode_t::overflow == callback_base16_ret, __FUNCTION__, "reject a Base16 encoder reservation before writing through its raw output pointer");
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "propagate an over-limit Base16 reservation to pending ciphertext handling");

    tls_session callback_integer_server;
    prepare_server(callback_integer_server, true);
    auto callback_integer_prosumer = callback_integer_server.get_secure_prosumer();
    callback_integer_prosumer->set_pending_early_data_buffer_limit(1);
    ret = callback_integer_prosumer->produce(&callback_integer_server, from_client, [&](basic_stream& stream, sockaddr_storage_t&) -> void { stream << 123456; });
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "bound integral stream insertion through the formatted output hook");

    tls_session callback_assignment_server;
    prepare_server(callback_assignment_server, true);
    auto callback_assignment_prosumer = callback_assignment_server.get_secure_prosumer();
    callback_assignment_prosumer->set_pending_early_data_buffer_limit(1);
    ret = callback_assignment_prosumer->produce(&callback_assignment_server, from_client, [&](basic_stream& stream, sockaddr_storage_t&) -> void {
        basic_stream oversized;
        oversized.write("oversized", 9);
        stream = oversized;
    });
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "bound callback stream copy assignment before replacing the pending buffer");

    tls_session callback_move_assignment_server;
    prepare_server(callback_move_assignment_server, true);
    auto callback_move_assignment_prosumer = callback_move_assignment_server.get_secure_prosumer();
    callback_move_assignment_prosumer->set_pending_early_data_buffer_limit(1);
    ret = callback_move_assignment_prosumer->produce(&callback_move_assignment_server, from_client, [&](basic_stream& stream, sockaddr_storage_t&) -> void {
        basic_stream oversized;
        oversized.write("oversized", 9);
        stream = std::move(oversized);
    });
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "bound callback stream move assignment before replacing the pending buffer");
}

template <typename TPrepareServer>
static void test_tls13_server_discards_rejected_inflight_early_data(const binary_t& early_record_wire, size_t first_fragment_size, const size_t* early_record_split_sizes,
                                                                    size_t split_count, TPrepareServer prepare_server) {
    // Scenario under test: defer rejected in-flight early data until EncryptedExtensions.
    // Action: complete buffered records before and after the rejection decision.
    // Expected: discard each rejected record exactly once without delivering plaintext.
    {
        tls_session rejected_server;
        prepare_server(rejected_server, false);
        // PSK rejection may select one_rtt during ClientHello processing, but
        // in-flight early data must remain pending until EncryptedExtensions.
        rejected_server.get_tls_protection().set_flow(tls_flow_t::one_rtt);
        auto rejected_prosumer = rejected_server.get_secure_prosumer();
        return_t ret = rejected_prosumer->produce(&rejected_server, from_client, early_record_wire.data(), early_record_wire.size());
        _test_case.test(ret, __FUNCTION__, "buffer in-flight early data after PSK rejection has selected one_rtt but before EncryptedExtensions");
        if (errorcode_t::success != ret) {
            return;
        }
        char rejected_output[8] = {};
        size_t rejected_read = 0;
        rejected_prosumer->consume(0, 0, rejected_output, sizeof(rejected_output), &rejected_read);
        _test_case.assert(0 == rejected_read, __FUNCTION__, "do not deliver data before a rejection decision");

        tls_handshake_encrypted_extensions rejected_ee(&rejected_server);
        binary_t rejected_ee_wire;
        ret = rejected_ee.write(from_server, rejected_ee_wire);
        _test_case.test(ret, __FUNCTION__, "omit early_data and discard the buffered rejected ciphertext under handshake keys");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0 == rejected_server.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                          "retain rejection state when EncryptedExtensions omits early_data");
        _test_case.assert(tls_flow_t::one_rtt == rejected_server.get_tls_protection().get_flow(), __FUNCTION__,
                          "retain handshake-key flow while resuming rejected records");
        _test_case.assert(early_record_wire.size() - 5 == rejected_server.get_session_info(from_server).get_keyvalue().get(session_early_data_discarded), __FUNCTION__,
                          "discard the buffered ciphertext within the configured skip bound");
        size_t rejected_after_ee = 0;
        ret = rejected_prosumer->consume(0, 0, rejected_output, sizeof(rejected_output), &rejected_after_ee);
        _test_case.assert(0 == rejected_after_ee, __FUNCTION__, "never deliver rejected early-data plaintext");

        // A record may be split across the EncryptedExtensions decision. Keep its
        // prefix buffered, then finish it after rejection so the completed record
        // still follows the rejected-0-RTT trial-decryption path.
        tls_session rejected_split_server;
        prepare_server(rejected_split_server, false);
        rejected_split_server.get_tls_protection().set_flow(tls_flow_t::one_rtt);
        auto rejected_split_prosumer = rejected_split_server.get_secure_prosumer();
        ret = rejected_split_prosumer->produce(&rejected_split_server, from_client, early_record_wire.data(), first_fragment_size);
        _test_case.test(ret, __FUNCTION__, "buffer a partial rejected early-data record before EncryptedExtensions");
        if (errorcode_t::success != ret) {
            return;
        }
        tls_handshake_encrypted_extensions rejected_split_ee(&rejected_split_server);
        binary_t rejected_split_ee_wire;
        ret = rejected_split_ee.write(from_server, rejected_split_ee_wire);
        _test_case.test(ret, __FUNCTION__, "commit early-data rejection while retaining the incomplete record");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = rejected_split_prosumer->produce(&rejected_split_server, from_client, early_record_wire.data() + first_fragment_size,
                                               early_record_wire.size() - first_fragment_size);
        _test_case.test(ret, __FUNCTION__, "trial-decrypt and discard the record completed after EncryptedExtensions rejection");
        if (errorcode_t::success != ret) {
            return;
        }
        const auto& rejected_split_state = rejected_split_server.get_session_info(from_server).get_keyvalue();
        _test_case.assert(early_record_wire.size() - 5 == rejected_split_state.get(session_early_data_discarded), __FUNCTION__,
                          "account the rejected ciphertext completed after EncryptedExtensions exactly once");
        _test_case.assert(1 == rejected_split_state.get(session_early_data_discarded_records), __FUNCTION__, "count the post-decision rejected record exactly once");
        size_t rejected_split_read = 0;
        rejected_split_prosumer->consume(0, 0, rejected_output, sizeof(rejected_output), &rejected_split_read);
        _test_case.assert(0 == rejected_split_read, __FUNCTION__, "never deliver a record completed after early-data rejection");

        for (size_t i = 0; i < split_count; ++i) {
            const size_t split_size = early_record_split_sizes[i];
            tls_session partitioned_rejected_server;
            prepare_server(partitioned_rejected_server, false);
            partitioned_rejected_server.get_tls_protection().set_flow(tls_flow_t::one_rtt);
            auto partitioned_rejected_prosumer = partitioned_rejected_server.get_secure_prosumer();
            ret = partitioned_rejected_prosumer->produce(&partitioned_rejected_server, from_client, early_record_wire.data(), split_size);
            _test_case.test(ret, __FUNCTION__, "buffer the first fragment of rejected in-flight early data");
            if (errorcode_t::success != ret) {
                return;
            }
            ret = partitioned_rejected_prosumer->produce(&partitioned_rejected_server, from_client, early_record_wire.data() + split_size,
                                                         early_record_wire.size() - split_size);
            _test_case.test(ret, __FUNCTION__, "retain the complete rejected early-data record before EncryptedExtensions");
            if (errorcode_t::success != ret) {
                return;
            }

            tls_handshake_encrypted_extensions partitioned_rejected_ee(&partitioned_rejected_server);
            binary_t partitioned_rejected_ee_wire;
            ret = partitioned_rejected_ee.write(from_server, partitioned_rejected_ee_wire);
            _test_case.test(ret, __FUNCTION__, "resume and discard fragmented early data after EncryptedExtensions rejection");
            if (errorcode_t::success != ret) {
                return;
            }
            const auto& partitioned_rejected_state = partitioned_rejected_server.get_session_info(from_server).get_keyvalue();
            _test_case.assert(early_record_wire.size() - 5 == partitioned_rejected_state.get(session_early_data_discarded), __FUNCTION__,
                              "account the fragmented rejected ciphertext exactly once");
            _test_case.assert(1 == partitioned_rejected_state.get(session_early_data_discarded_records), __FUNCTION__, "count one fragmented rejected early-data record");
            size_t partitioned_rejected_read = 0;
            partitioned_rejected_prosumer->consume(0, 0, rejected_output, sizeof(rejected_output), &partitioned_rejected_read);
            _test_case.assert(0 == partitioned_rejected_read, __FUNCTION__, "never deliver fragmented rejected early-data plaintext");
        }
    }
}

template <typename TPrepareServer>
static void test_tls13_server_delivers_coalesced_early_data(const binary_t& early_record_wire, const binary_t& second_early_record_wire,
                                                            const binary_t& third_early_record_wire, size_t third_record_prefix_size, TPrepareServer prepare_server) {
    // Scenario under test: TLS 1.3 server buffers coalesced early-data records until EncryptedExtensions.
    // Action: deliver two complete records and one fragmented record, including every two-chunk stream partition.
    // Expected: preserve record order and deliver each accepted plaintext byte exactly once.
    _test_case.begin("TLS 1.3 server delivers coalesced early data across every stream partition");

    return_t ret = errorcode_t::success;
    tls_session coalesced_early_server;
    prepare_server(coalesced_early_server, true);
    auto coalesced_early_ticket = coalesced_early_server.get_early_data_ticket();
    coalesced_early_ticket.max_early_data_size = 12;
    coalesced_early_server.set_early_data_ticket(coalesced_early_ticket);
    auto& coalesced_early_state = coalesced_early_server.get_session_info(from_server).get_keyvalue();
    coalesced_early_state.set(session_early_data_limit, 12);
    auto coalesced_early_prosumer = coalesced_early_server.get_secure_prosumer();
    coalesced_early_prosumer->set_pending_early_data_buffer_limit(3 * early_record_wire.size());

    binary_stream coalesced_early_input_builder(early_record_wire);
    coalesced_early_input_builder.append(second_early_record_wire).append(third_early_record_wire.data(), third_record_prefix_size);
    binary_t coalesced_early_input = coalesced_early_input_builder.get();
    ret = coalesced_early_prosumer->produce(&coalesced_early_server, from_client, coalesced_early_input.data(), coalesced_early_input.size());
    _test_case.test(ret, __FUNCTION__, "buffer two complete coalesced 0-RTT records and an incomplete trailing record before EncryptedExtensions");
    if (errorcode_t::success != ret) {
        return;
    }

    char coalesced_early_output[16] = {};
    size_t coalesced_early_read = 0;
    coalesced_early_prosumer->consume(0, 0, coalesced_early_output, sizeof(coalesced_early_output), &coalesced_early_read);
    _test_case.assert(0 == coalesced_early_read, __FUNCTION__, "do not deliver coalesced early data before the EncryptedExtensions decision");

    tls_handshake_encrypted_extensions coalesced_early_ee(&coalesced_early_server);
    coalesced_early_ee.get_extensions().add(new tls_extension_early_data(&coalesced_early_ee));
    binary_t coalesced_early_ee_wire;
    ret = coalesced_early_ee.write(from_server, coalesced_early_ee_wire);
    _test_case.test(ret, __FUNCTION__, "resume coalesced complete early-data records after EncryptedExtensions acceptance");
    if (errorcode_t::success != ret) {
        return;
    }
    ret = coalesced_early_prosumer->consume(0, 0, coalesced_early_output, sizeof(coalesced_early_output), &coalesced_early_read);
    _test_case.assert((errorcode_t::success == ret) || (errorcode_t::more_data == ret), __FUNCTION__,
                      "deliver the first complete record retained before EncryptedExtensions");
    if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
        return;
    }
    size_t second_coalesced_early_read = 0;
    ret = coalesced_early_prosumer->consume(0, 0, coalesced_early_output + coalesced_early_read, sizeof(coalesced_early_output) - coalesced_early_read,
                                            &second_coalesced_early_read);
    _test_case.assert((errorcode_t::success == ret) || (errorcode_t::more_data == ret), __FUNCTION__,
                      "deliver the second complete record retained before EncryptedExtensions");
    coalesced_early_read += second_coalesced_early_read;
    _test_case.assert(6 == coalesced_early_read, __FUNCTION__, "deliver both complete coalesced records exactly once while retaining the incomplete tail");
    _test_case.assert(binary_t({0x31, 0x32, 0x33, 0x41, 0x42, 0x43}) == binary_t(coalesced_early_output, coalesced_early_output + coalesced_early_read), __FUNCTION__,
                      "preserve the ordered plaintext from both coalesced records");
    _test_case.assert(6 == coalesced_early_state.get(session_early_data_received), __FUNCTION__,
                      "account only the two complete coalesced records before the trailing fragment is completed");

    ret = coalesced_early_prosumer->produce(&coalesced_early_server, from_client, third_early_record_wire.data() + third_record_prefix_size,
                                            third_early_record_wire.size() - third_record_prefix_size);
    _test_case.test(ret, __FUNCTION__, "complete the retained trailing 0-RTT record after EncryptedExtensions");
    if (errorcode_t::success != ret) {
        return;
    }
    size_t trailing_early_read = 0;
    ret = coalesced_early_prosumer->consume(0, 0, coalesced_early_output, sizeof(coalesced_early_output), &trailing_early_read);
    _test_case.test(ret, __FUNCTION__, "deliver the trailing record after its final fragment arrives");
    _test_case.assert(3 == trailing_early_read, __FUNCTION__, "deliver the trailing record exactly once");
    _test_case.assert(binary_t({0x51, 0x52, 0x53}) == binary_t(coalesced_early_output, coalesced_early_output + trailing_early_read), __FUNCTION__,
                      "preserve plaintext from the completed trailing record");
    _test_case.assert(9 == coalesced_early_state.get(session_early_data_received), __FUNCTION__, "account all coalesced and trailing early-data records exactly once");

    // Exercise every two-chunk partition of the coalesced stream. This pins
    // chunking invariance across record headers, record bodies, record
    // boundaries, and the incomplete trailing record.
    for (size_t split_size = 1; split_size < coalesced_early_input.size(); ++split_size) {
        tls_session partitioned_coalesced_server;
        prepare_server(partitioned_coalesced_server, true);
        auto partitioned_coalesced_ticket = partitioned_coalesced_server.get_early_data_ticket();
        partitioned_coalesced_ticket.max_early_data_size = 12;
        partitioned_coalesced_server.set_early_data_ticket(partitioned_coalesced_ticket);
        auto& partitioned_coalesced_state = partitioned_coalesced_server.get_session_info(from_server).get_keyvalue();
        partitioned_coalesced_state.set(session_early_data_limit, 12);

        auto partitioned_coalesced_prosumer = partitioned_coalesced_server.get_secure_prosumer();
        partitioned_coalesced_prosumer->set_pending_early_data_buffer_limit(3 * early_record_wire.size());
        ret = partitioned_coalesced_prosumer->produce(&partitioned_coalesced_server, from_client, coalesced_early_input.data(), split_size);
        _test_case.test(ret, __FUNCTION__, "retain the first partition of coalesced early-data records");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = partitioned_coalesced_prosumer->produce(&partitioned_coalesced_server, from_client, coalesced_early_input.data() + split_size,
                                                      coalesced_early_input.size() - split_size);
        _test_case.test(ret, __FUNCTION__, "process the second partition of coalesced early-data records");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0 == partitioned_coalesced_state.get(session_early_data_received), __FUNCTION__,
                          "defer all coalesced plaintext until the EncryptedExtensions decision");

        tls_handshake_encrypted_extensions partitioned_coalesced_ee(&partitioned_coalesced_server);
        partitioned_coalesced_ee.get_extensions().add(new tls_extension_early_data(&partitioned_coalesced_ee));
        binary_t partitioned_coalesced_ee_wire;
        ret = partitioned_coalesced_ee.write(from_server, partitioned_coalesced_ee_wire);
        _test_case.test(ret, __FUNCTION__, "resume every complete record after the partitioned EncryptedExtensions acceptance");
        if (errorcode_t::success != ret) {
            return;
        }

        char partitioned_coalesced_output[16] = {};
        size_t partitioned_first_read = 0;
        ret = partitioned_coalesced_prosumer->consume(0, 0, partitioned_coalesced_output, sizeof(partitioned_coalesced_output), &partitioned_first_read);
        _test_case.assert((errorcode_t::success == ret) || (errorcode_t::more_data == ret), __FUNCTION__, "consume the first partitioned coalesced early-data record");
        if ((errorcode_t::success != ret) && (errorcode_t::more_data != ret)) {
            return;
        }
        size_t partitioned_second_read = 0;
        ret = partitioned_coalesced_prosumer->consume(0, 0, partitioned_coalesced_output + partitioned_first_read,
                                                      sizeof(partitioned_coalesced_output) - partitioned_first_read, &partitioned_second_read);
        _test_case.assert((errorcode_t::success == ret) || (errorcode_t::more_data == ret), __FUNCTION__, "consume the second partitioned coalesced early-data record");
        const size_t partitioned_total_read = partitioned_first_read + partitioned_second_read;
        _test_case.assert(6 == partitioned_total_read, __FUNCTION__, "deliver both complete records for every stream split exactly once");
        _test_case.assert(binary_t({0x31, 0x32, 0x33, 0x41, 0x42, 0x43}) == binary_t(partitioned_coalesced_output, partitioned_coalesced_output + partitioned_total_read),
                          __FUNCTION__, "preserve coalesced plaintext ordering for every stream split");
        _test_case.assert(6 == partitioned_coalesced_state.get(session_early_data_received), __FUNCTION__,
                          "account complete coalesced records once for every stream split");

        ret = partitioned_coalesced_prosumer->produce(&partitioned_coalesced_server, from_client, third_early_record_wire.data() + third_record_prefix_size,
                                                      third_early_record_wire.size() - third_record_prefix_size);
        _test_case.test(ret, __FUNCTION__, "complete the trailing record after every coalesced stream split");
        if (errorcode_t::success != ret) {
            return;
        }
        size_t partitioned_trailing_read = 0;
        ret = partitioned_coalesced_prosumer->consume(0, 0, partitioned_coalesced_output, sizeof(partitioned_coalesced_output), &partitioned_trailing_read);
        _test_case.test(ret, __FUNCTION__, "consume the trailing record after every coalesced stream split");
        _test_case.assert(3 == partitioned_trailing_read, __FUNCTION__, "deliver the completed trailing record exactly once for every stream split");
        _test_case.assert(binary_t({0x51, 0x52, 0x53}) == binary_t(partitioned_coalesced_output, partitioned_coalesced_output + partitioned_trailing_read), __FUNCTION__,
                          "preserve trailing plaintext for every coalesced stream split");
        _test_case.assert(9 == partitioned_coalesced_state.get(session_early_data_received), __FUNCTION__,
                          "account all coalesced and trailing records exactly once for every stream split");
    }
}

template <typename TPrepareServer>
static void test_tls13_server_resumes_fragmented_accepted_early_data(const binary_t& early_record_wire, const size_t* split_sizes, size_t split_count,
                                                                     TPrepareServer prepare_server) {
    // Scenario under test: TLS 1.3 server resumes fragmented accepted early data after EncryptedExtensions.
    // Action: retain each record split before the acceptance decision, then complete it.
    // Expected: deliver the accepted plaintext exactly once for every tested split.
    _test_case.begin("TLS 1.3 server resumes fragmented accepted early data after EncryptedExtensions");

    return_t ret = errorcode_t::success;
    // Fragment the same pending 0-RTT record at multiple offsets, but deliver
    // every fragment before EncryptedExtensions. The EE write must resume and
    // process the complete retained record exactly once.
    for (size_t i = 0; i < split_count; ++i) {
        const size_t split_size = split_sizes[i];
        if (0 == split_size || split_size >= early_record_wire.size()) {
            _test_case.assert(false, __FUNCTION__, "early-data split point is inside the TLS record");
            return;
        }

        tls_session partitioned_accepted_server;
        prepare_server(partitioned_accepted_server, true);
        auto partitioned_accepted_prosumer = partitioned_accepted_server.get_secure_prosumer();
        partitioned_accepted_prosumer->set_pending_early_data_buffer_limit(early_record_wire.size());
        ret = partitioned_accepted_prosumer->produce(&partitioned_accepted_server, from_client, early_record_wire.data(), split_size);
        _test_case.test(ret, __FUNCTION__, "buffer the first fragment of an in-flight early-data record");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = partitioned_accepted_prosumer->produce(&partitioned_accepted_server, from_client, early_record_wire.data() + split_size,
                                                     early_record_wire.size() - split_size);
        _test_case.test(ret, __FUNCTION__, "retain the complete fragmented early-data record before EncryptedExtensions");
        if (errorcode_t::success != ret) {
            return;
        }

        char partitioned_output[8] = {};
        size_t partitioned_read = 0;
        partitioned_accepted_prosumer->consume(0, 0, partitioned_output, sizeof(partitioned_output), &partitioned_read);
        _test_case.assert(0 == partitioned_read, __FUNCTION__, "do not deliver fragmented early data before the EncryptedExtensions decision");

        tls_handshake_encrypted_extensions partitioned_accepted_ee(&partitioned_accepted_server);
        partitioned_accepted_ee.get_extensions().add(new tls_extension_early_data(&partitioned_accepted_ee));
        binary_t partitioned_accepted_ee_wire;
        ret = partitioned_accepted_ee.write(from_server, partitioned_accepted_ee_wire);
        _test_case.test(ret, __FUNCTION__, "resume the complete fragmented early-data record after EncryptedExtensions acceptance");
        if (errorcode_t::success != ret) {
            return;
        }
        ret = partitioned_accepted_prosumer->consume(0, 0, partitioned_output, sizeof(partitioned_output), &partitioned_read);
        _test_case.test(ret, __FUNCTION__, "deliver accepted early data retained across multiple input chunks");
        _test_case.assert(3 == partitioned_read, __FUNCTION__, "deliver exactly one accepted early-data payload after fragmented buffering");
        _test_case.assert(binary_t({0x31, 0x32, 0x33}) == binary_t(partitioned_output, partitioned_output + partitioned_read), __FUNCTION__,
                          "preserve plaintext for fragmented pending early data");
        _test_case.assert(3 == partitioned_accepted_server.get_session_info(from_server).get_keyvalue().get(session_early_data_received), __FUNCTION__,
                          "account fragmented accepted early data exactly once");
    }
}

template <typename TPrepareServer>
static void test_tls13_server_resumes_accepted_early_data_after_encrypted_extensions(const binary_t& early_record_wire, size_t first_fragment_size,
                                                                                     TPrepareServer prepare_server) {
    // Scenario under test: accepted TLS 1.3 early data resumes after EncryptedExtensions.
    // Action: retain fragmented 0-RTT ciphertext until the server accepts early data.
    // Expected: resume the pending record and deliver the accepted plaintext once.
    return_t ret = errorcode_t::success;
    tls_session accepted_server;
    prepare_server(accepted_server, true);
    auto accepted_prosumer = accepted_server.get_secure_prosumer();
    _test_case.assert((1024 * 1024) == accepted_prosumer->get_pending_early_data_buffer_limit(), __FUNCTION__,
                      "apply a bounded 1 MiB pending ciphertext buffer by default");
    accepted_prosumer->set_pending_early_data_buffer_limit(early_record_wire.size());
    _test_case.assert(early_record_wire.size() == accepted_prosumer->get_pending_early_data_buffer_limit(), __FUNCTION__,
                      "allow the server to configure the pending ciphertext buffer limit");
    ret = accepted_prosumer->produce(&accepted_server, from_client, early_record_wire.data(), first_fragment_size);
    _test_case.test(ret, __FUNCTION__, "buffer a partial in-flight 0-RTT record until the server's EncryptedExtensions decision");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 == accepted_server.get_session_info(from_server).get_keyvalue().get(session_early_data_received), __FUNCTION__,
                      "do not decrypt or account early data before the server decides");
    char accepted_output[8] = {};
    size_t accepted_read = 0;
    accepted_prosumer->consume(0, 0, accepted_output, sizeof(accepted_output), &accepted_read);
    _test_case.assert(0 == accepted_read, __FUNCTION__, "do not deliver early data before EncryptedExtensions");

    tls_handshake_encrypted_extensions accepted_ee(&accepted_server);
    accepted_ee.get_extensions().add(new tls_extension_early_data(&accepted_ee));
    binary_t accepted_ee_wire;
    ret = accepted_ee.write(from_server, accepted_ee_wire);
    _test_case.test(ret, __FUNCTION__, "serialize the acceptance signal and resume buffered early data");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(1 == accepted_server.get_session_info(from_server).get_keyvalue().get(session_early_data_accepted), __FUNCTION__,
                      "record server acceptance before resuming in-flight early data");
    ret = accepted_prosumer->produce(&accepted_server, from_client, early_record_wire.data() + first_fragment_size, early_record_wire.size() - first_fragment_size);
    _test_case.test(ret, __FUNCTION__, "complete the buffered TLS record after EncryptedExtensions has committed acceptance");
    size_t accepted_after_ee = 0;
    ret = accepted_prosumer->consume(0, 0, accepted_output, sizeof(accepted_output), &accepted_after_ee);
    _test_case.test(ret, __FUNCTION__, "deliver buffered early data after EncryptedExtensions acceptance");
    _test_case.assert(3 == accepted_after_ee, __FUNCTION__, "deliver the complete buffered early-data payload");
    _test_case.assert(3 == accepted_server.get_session_info(from_server).get_keyvalue().get(session_early_data_received), __FUNCTION__,
                      "account the accepted early-data payload only after it is processed");
    _test_case.assert(binary_t({0x31, 0x32, 0x33}) == binary_t(accepted_output, accepted_output + accepted_after_ee), __FUNCTION__,
                      "preserve the buffered early-data plaintext");
}

void test_tls13_server_defers_inflight_early_data_until_encrypted_extensions() {
    // Scenario under test: TLS 1.3 server defers in-flight early data until EncryptedExtensions decides acceptance.
    // Action: prepare a valid protected 0-RTT record for the server.
    // Expected: commit ClientHello state after a one-to-three-byte header split.
    _test_case.begin("TLS 1.3 server defers in-flight early data until EncryptedExtensions decides acceptance");

    tls_session client;
    client.set_type(session_type_t::tls);
    auto& client_protection = client.get_tls_protection();
    client_protection.set_tls_version(tls1_3);
    client_protection.set_cipher_suite(0x1301);
    client_protection.set_flow(tls_flow_t::zero_rtt);
    client_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
    client_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
    client.update_session_status(session_status_client_hello);
    client.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    client.get_session_info(from_client).begin_protection();
    auto& client_early_state = client.get_session_info(from_server).get_keyvalue();
    client_early_state.set(session_early_data_offered, 1);
    client_early_state.set(session_early_data_limit, 4);
    client_early_state.set(session_early_data_sent, 0);

    tls_record_application_data client_early_record(&client);
    client_early_record.set_binary(binary_t{0x31, 0x32, 0x33});
    binary_t early_record_wire;
    return_t ret = client_early_record.write(from_client, early_record_wire);
    _test_case.test(ret, __FUNCTION__, "prepare a valid protected 0-RTT record for the server");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session coalesced_client;
    coalesced_client.set_type(session_type_t::tls);
    auto& coalesced_client_protection = coalesced_client.get_tls_protection();
    coalesced_client_protection.set_tls_version(tls1_3);
    coalesced_client_protection.set_cipher_suite(0x1301);
    // Generate an ordinary valid ClientHello, then add early_data to its
    // serialized extension vector below. The fixture has no PSK ticket, so
    // its composer flow must remain one_rtt.
    coalesced_client_protection.set_flow(tls_flow_t::one_rtt);
    binary_t coalesced_client_hello_wire;
    ret = test_client_supportedversion_clienthello(&coalesced_client, tls1_3, tls1_3, coalesced_client_hello_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a baseline TLS 1.3 ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    test_tls13_clienthello_fragmentation_preserves_incomplete_records(coalesced_client_hello_wire);

    test_tls13_coalesced_clienthello_early_data_pending_buffer_limits(coalesced_client_hello_wire, early_record_wire);

    auto prepare_server = [&](tls_session& session, bool eligible) -> void {
        session.set_type(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_3);
        protection.set_cipher_suite(0x1301);
        protection.set_flow(tls_flow_t::zero_rtt);
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, binary_t(16, 0x11));
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, binary_t(12, 0x22));
        protection.reset_transcript_hash(&session);
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_server_hello);
        session.get_session_info(from_client).set_status(tls_handshake_type_t::server_hello);
        session.get_session_info(from_server).set_status(tls_handshake_type_t::server_hello);
        session.get_session_info(from_client).begin_protection();
        session.get_keyvalue().set(session_server_psk_selected_identity, 0);
        session.get_keyvalue().set(session_server_psk_ticket_cipher_suite, 0x1301);

        tls_resumption_ticket ticket;
        ticket.identity = binary_t{0x01};
        ticket.version = static_cast<uint16>(tls1_3);
        ticket.cipher_suite = 0x1301;
        ticket.max_early_data_size = 4;
        session.set_early_data_ticket(ticket);

        auto& early_state = session.get_session_info(from_server).get_keyvalue();
        early_state.set(session_early_data_offered, 1);
        early_state.set(session_early_data_accepted, 0);
        early_state.set(session_early_data_limit, eligible ? 4 : 0);
        early_state.set(session_early_data_received, 0);
        early_state.set(session_early_data_discard_limit, 4096);
        early_state.set(session_early_data_discarded, 0);
    };

    const size_t first_fragment_size = 7;
    test_tls13_server_resumes_accepted_early_data_after_encrypted_extensions(early_record_wire, first_fragment_size, prepare_server);

    const size_t early_record_split_sizes[] = {1, 4, 5, 6, early_record_wire.size() / 2};
    test_tls13_server_resumes_fragmented_accepted_early_data(early_record_wire, early_record_split_sizes, RTL_NUMBER_OF(early_record_split_sizes), prepare_server);

    // Coalesce multiple complete 0-RTT records with an incomplete trailing
    // record. Resuming after EncryptedExtensions must process each complete
    // record once, retain the tail, and finish it when the final bytes arrive.
    client_early_state.set(session_early_data_limit, 12);
    tls_record_application_data second_early_record(&client);
    second_early_record.set_binary(binary_t{0x41, 0x42, 0x43});
    binary_t second_early_record_wire;
    ret = second_early_record.write(from_client, second_early_record_wire);
    _test_case.test(ret, __FUNCTION__, "prepare a second sequential protected 0-RTT record");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_record_application_data third_early_record(&client);
    third_early_record.set_binary(binary_t{0x51, 0x52, 0x53});
    binary_t third_early_record_wire;
    ret = third_early_record.write(from_client, third_early_record_wire);
    _test_case.test(ret, __FUNCTION__, "prepare a third sequential protected 0-RTT record");
    if (errorcode_t::success != ret) {
        return;
    }

    const size_t third_record_prefix_size = 7;
    test_tls13_server_delivers_coalesced_early_data(early_record_wire, second_early_record_wire, third_early_record_wire, third_record_prefix_size, prepare_server);

    test_tls13_server_pending_early_data_buffer_limits(early_record_wire, first_fragment_size, prepare_server);

    test_tls13_server_discards_rejected_inflight_early_data(early_record_wire, first_fragment_size, early_record_split_sizes, RTL_NUMBER_OF(early_record_split_sizes),
                                                            prepare_server);
}