/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_record_dtls.cpp
 * @author GPT
 * @desc   DTLS record content-type demultiplexing, ciphertext sizing, publisher boundaries, and PMTU.
 */

#include <utility>

#include "testcase_gpt_common.hpp"

static void test_dtls_record_publisher_segment_boundary() {
    // Scenario under test: DTLS record publisher enforces the configured datagram segment boundary.
    // Action: publish records below, at, and above the configured segment size through batch and single-record paths.
    // Expected: reject oversized datagrams without invoking the transport callback and publish an exact-boundary datagram once.
    _test_case.begin("DTLS record publisher segment boundary");

    {
        tls_session session(session_type_t::dtls);
        auto& publisher = session.get_dtls_record_publisher();
        publisher.set_segment_size(1);

        tls_records records;
        records.add(tls_content_type_t::change_cipher_spec, &session);

        size_t callback_count = 0;
        return_t ret = records.write(&session, from_client, [&](tls_session*, binary_t&) { ++callback_count; });
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject a record larger than the datagram segment target");
        _test_case.assert(0 == callback_count, __FUNCTION__, "do not publish an empty or oversized datagram");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& publisher = session.get_dtls_record_publisher();
        publisher.set_segment_size(1);

        tls_records records;
        records.add(tls_content_type_t::change_cipher_spec, &session);

        size_t callback_count = 0;
        return_t ret = publisher.publish(records.getat(0), from_client, [&](tls_session*, binary_t&) { ++callback_count; });
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject an oversized record on the single-record callback path");
        _test_case.assert(0 == callback_count, __FUNCTION__, "do not publish an oversized single-record datagram");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& publisher = session.get_dtls_record_publisher();
        publisher.set_segment_size(14);  // DTLS 1.2 header (13) + ChangeCipherSpec (1)

        tls_records records;
        records.add(tls_content_type_t::change_cipher_spec, &session);

        size_t callback_count = 0;
        size_t datagram_size = 0;
        return_t ret = records.write(&session, from_client, [&](tls_session*, binary_t& bin) {
            ++callback_count;
            datagram_size = bin.size();
        });
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "allow a datagram exactly at the segment target");
        _test_case.assert(1 == callback_count && 14 == datagram_size, __FUNCTION__, "publish one exact-boundary DTLS datagram");
    }
}

static void test_dtls_record_publisher_pmtu_api() {
    // Scenario under test: DTLS record publisher reports path-MTU estimates and wire expansion.
    // Action: query record expansion before protection and for DTLS 1.2/1.3 cipher suites, then update the PMTU estimate.
    // Expected: include the correct version/cipher protection overhead while keeping fragment and segment targets independent of the PMTU estimate.
    _test_case.begin("DTLS record publisher PMTU API");

    {
        tls_session session(session_type_t::dtls);
        auto& publisher = session.get_dtls_record_publisher();
        size_t expansion = 0;
        return_t ret = publisher.get_record_expansion(from_client, 120, expansion);
        _test_case.assert(errorcode_t::success == ret && sizeof(dtls_header) == expansion, __FUNCTION__, "report legacy DTLS record header expansion before protection");
        _test_case.assert(0 == publisher.get_pmtu_estimate(), __FUNCTION__, "report unknown PMTU estimate as zero");
        auto fragment_size = publisher.get_fragment_size();
        auto segment_size = publisher.get_max_size();
        publisher.set_pmtu_estimate(1500);
        _test_case.assert(1500 == publisher.get_pmtu_estimate(), __FUNCTION__, "expose the transport-provided PMTU estimate");
        _test_case.assert(fragment_size == publisher.get_fragment_size() && segment_size == publisher.get_max_size(), __FUNCTION__,
                          "do not change fragment or segment targets when PMTU estimate changes");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_2);
        protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 120, expansion);
        _test_case.assert(errorcode_t::success == ret && 37 == expansion, __FUNCTION__, "include DTLS 1.2 GCM explicit nonce, tag and record header");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_2);
        protection.set_cipher_suite(0xcca8);  // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 120, expansion);
        _test_case.assert(errorcode_t::success == ret && 29 == expansion, __FUNCTION__, "include DTLS 1.2 ChaCha20-Poly1305 tag without an explicit nonce");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_3);
        protection.set_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 120, expansion);
        _test_case.assert(errorcode_t::success == ret && 22 == expansion, __FUNCTION__, "include DTLS 1.3 inner content type, conservative unified header and tag");
    }
    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_3);
        protection.set_cipher_suite(0x1305);  // TLS_AES_128_CCM_8_SHA256
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 2, expansion);
        _test_case.assert(errorcode_t::success == ret && 19 == expansion, __FUNCTION__, "include DTLS 1.3 padding needed for a short CCM_8 ciphertext sample");
        ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 7, expansion);
        _test_case.assert(errorcode_t::success == ret && 14 == expansion, __FUNCTION__, "do not add DTLS 1.3 padding when the CCM_8 sample is exactly 16 bytes");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_2);
        protection.set_cipher_suite(0xc013);  // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 32, expansion);
        _test_case.assert(errorcode_t::success == ret && 61 == expansion, __FUNCTION__, "calculate DTLS 1.2 CBC MAC-then-encrypt padding expansion");

        session.get_keyvalue().set(session_encrypt_then_mac, 1);
        ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 32, expansion);
        _test_case.assert(errorcode_t::success == ret && 65 == expansion, __FUNCTION__, "calculate DTLS 1.2 CBC encrypt-then-MAC padding expansion");
    }
}

static void test_dtls_record_state_rolls_back_after_body_parse_failure() {
    // Scenario under test: a complete DTLS record header precedes a malformed Alert body.
    // Action: parse the record after seeding a different committed epoch/sequence.
    // Expected: reject the body and restore both session record state and the caller cursor.
    _test_case.begin("DTLS record state rolls back after malformed body");

    tls_session session(session_type_t::dtls);
    auto& dtls_state = session.get_session_info(from_server).get_keyvalue();
    constexpr uint64 previous_epoch = 7;
    constexpr uint64 previous_sequence = 0x010203040506ULL;
    dtls_state.set(session_dtls_epoch, previous_epoch);
    dtls_state.set(session_dtls_seq, previous_sequence);

    tls_record_alert record(&session);
    binary_t malformed = base16_decode_rfc("aa bb 15 fe fd 00 02 00 00 00 00 00 05 00 01 01");
    size_t pos = 2;
    return_t ret = record.read(from_server, malformed.data(), malformed.size(), pos);

    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject a complete DTLS record with a one-byte Alert body");
    _test_case.assert(previous_epoch == dtls_state.get(session_dtls_epoch), __FUNCTION__, "restore the previously committed DTLS epoch");
    _test_case.assert(previous_sequence == dtls_state.get(session_dtls_seq), __FUNCTION__, "restore the previously committed DTLS record sequence");
    _test_case.assert(2 == pos, __FUNCTION__, "restore the input cursor to the rejected record boundary");
}

static void test_dtls13_plaintext_content_type_demux() {
    // Scenario under test: DTLS 1.3 plaintext content-type demultiplexing.
    // Action: construct permitted plaintext records, inspect unified-header dispatch, and parse reserved or forbidden content types under DTLS 1.2 and 1.3.
    // Expected: allow plaintext alert, handshake, and ACK; route unified headers to the protected parser; reject truncated, reserved, or disallowed plaintext records.
    _test_case.begin("DTLS 1.3 plaintext content-type demultiplexing");

    const tls_content_type_t allowed[] = {
        tls_content_type_t::alert,
        tls_content_type_t::handshake,
        tls_content_type_t::ack,
    };
    tls_session session(session_type_t::dtls);
    session.get_tls_protection().set_tls_version(tls_version_t::dtls1_3);

    for (auto type : allowed) {
        tls_record_builder builder;
        auto record = builder.set(&session).set(type).build();
        _test_case.assert(nullptr != record, __FUNCTION__, "allow plaintext alert, handshake, and ACK record builders");
        if (record) {
            record->release();
        }
    }

    {
        tls_record_builder builder;
        auto record = builder.set(&session).set(static_cast<tls_content_type_t>(0x20)).build();
        _test_case.assert((nullptr != record) && (nullptr != dynamic_cast<dtls13_ciphertext*>(record)), __FUNCTION__,
                          "dispatch DTLS 1.3 unified-header values to the protected record parser");
        if (record) {
            record->release();
        }
    }

    {
        binary_t truncated_header{0x20};
        tls_records records;
        return_t ret = records.read(&session, from_server, truncated_header);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a truncated DTLS 1.3 unified header");
    }

    {
        tls_session legacy_session(session_type_t::dtls);
        legacy_session.get_tls_protection().set_tls_version(tls_version_t::dtls1_2);
        tls_record_builder builder;
        auto record = builder.set(&legacy_session).set(static_cast<tls_content_type_t>(0x20)).build();
        _test_case.assert((nullptr != record) && (nullptr == dynamic_cast<dtls13_ciphertext*>(record)), __FUNCTION__,
                          "do not dispatch reserved high-bit values to the DTLS 1.3 parser for DTLS 1.2");
        if (record) {
            record->release();
        }

        binary_t reserved_datagram{0x20, 0xfe, 0xfd,  // reserved unified-header range is not a DTLS 1.2 content type
                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00};
        tls_records records;
        return_t ret = records.read(&legacy_session, from_server, reserved_datagram);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject the DTLS 1.3 reserved unified-header range in DTLS 1.2");
    }

    // RFC 9147 §4.1: non-plaintext values must use the 001 unified-header prefix; RFC 9853 requires RRC to be protected.
    const uint8 forbidden[] = {
        static_cast<uint8>(tls_content_type_t::change_cipher_spec),
        static_cast<uint8>(tls_content_type_t::application_data),
        static_cast<uint8>(tls_content_type_t::heartbeat),
        static_cast<uint8>(tls_content_type_t::tls12_cid),
        static_cast<uint8>(tls_content_type_t::return_routability_check),
        0x1f,
        0x40,
        0xff,
    };
    for (auto type : forbidden) {
        binary_t datagram{
            type, 0xfe, 0xfc,                    // legacy record header: content type, version
            0x00, 0x00,                          // epoch
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // sequence number
            0x00, 0x01,                          // fragment length
            0x00                                 // one-byte body
        };
        tls_records records;
        return_t ret = records.read(&session, from_server, datagram);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject plaintext content types other than alert, handshake, and ACK in DTLS 1.3");
    }
}

static void test_dtls13_minimum_ciphertext_sample() {
    // Scenario under test: DTLS 1.3 ciphertext meets the 16-byte header-protection sample minimum.
    // Action: serialize and parse short CCM_8 records, test exact/above-boundary samples, trailing datagram bytes, truncation, and unsupported inner content types.
    // Expected: add only the padding needed to reach the sample minimum, preserve record boundaries, and reject malformed or unsupported records.
    _test_case.begin("DTLS 1.3 minimum ciphertext sample and padding");

    class dtls13_padding_probe : public dtls13_ciphertext {
       public:
        explicit dtls13_padding_probe(tls_session* session) : dtls13_ciphertext(tls_content_type_t::alert, session) {}

        return_t write_inner(tls_direction_t dir, const binary_t& inner, binary_t& wire) { return do_write_header(dir, wire, inner); }

        return_t read_inner(tls_direction_t dir, const binary_t& wire, size_t start = 0) {
            size_t pos = start;
            return_t ret = do_read_header(dir, wire.data(), wire.size(), pos);
            if (errorcode_t::success == ret) {
                ret = do_read_body(dir, wire.data(), wire.size(), pos);
            }
            return ret;
        }
    };

    tls_session writer(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(writer);
    dtls13_padding_probe outgoing(&writer);

    binary_stream inner_builder;
    inner_builder.append(static_cast<byte_t>(tls_alertlevel_t::fatal))
        .append(static_cast<byte_t>(tls_alertdesc_t::internal_error))
        .append(static_cast<byte_t>(tls_content_type_t::alert));
    binary_t inner = inner_builder.get();

    binary_t wire;
    return_t ret = outgoing.write_inner(from_client, inner, wire);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "write a short DTLS 1.3 CCM_8 record with required padding");
    _test_case.assert(20 == wire.size() && 16 == test_read_u16(wire, 2), __FUNCTION__, "pad ciphertext plus tag to a 16-byte header-protection sample");

    tls_session limited_writer(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(limited_writer);
    limited_writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 3);
    dtls13_padding_probe limited_outgoing(&limited_writer);
    binary_t limited_wire;
    ret = limited_outgoing.write_inner(from_client, inner, limited_wire);
    _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "apply the peer record_size_limit after required DTLS 1.3 padding");

    for (size_t content_size = 0; content_size < 8; ++content_size) {
        tls_session loop_writer(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(loop_writer);
        dtls13_padding_probe loop_outgoing(&loop_writer);
        binary_t loop_inner(content_size + 1, 0x55);
        loop_inner.back() = static_cast<byte_t>(tls_content_type_t::alert);
        binary_t loop_wire;
        ret = loop_outgoing.write_inner(from_client, loop_inner, loop_wire);
        _test_case.assert(errorcode_t::success == ret && 16 == test_read_u16(loop_wire, 2), __FUNCTION__,
                          "pad every CCM_8 inner plaintext that would produce a sample shorter than 16 bytes");
    }

    tls_session exact_writer(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(exact_writer);
    dtls13_padding_probe exact_outgoing(&exact_writer);
    binary_t exact_inner(8, 0x55);
    exact_inner.back() = static_cast<byte_t>(tls_content_type_t::alert);
    binary_t exact_wire;
    ret = exact_outgoing.write_inner(from_client, exact_inner, exact_wire);
    _test_case.assert(errorcode_t::success == ret && 20 == exact_wire.size() && 16 == test_read_u16(exact_wire, 2), __FUNCTION__,
                      "leave an exact 16-byte ciphertext sample unpadded");

    tls_session above_writer(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(above_writer);
    dtls13_padding_probe above_outgoing(&above_writer);
    binary_t above_inner(9, 0x55);
    above_inner.back() = static_cast<byte_t>(tls_content_type_t::alert);
    binary_t above_wire;
    ret = above_outgoing.write_inner(from_client, above_inner, above_wire);
    _test_case.assert(errorcode_t::success == ret && 21 == above_wire.size() && 17 == test_read_u16(above_wire, 2), __FUNCTION__,
                      "leave a ciphertext sample larger than 16 bytes unpadded");

    binary_stream with_trailing_builder;
    with_trailing_builder.set_endian(true).append(uint8(0xa1)).append(uint8(0xb2)).append(uint8(0xc3)).append(wire).append_n(16, 0x5a);
    binary_t with_trailing = std::move(with_trailing_builder.get());

    tls_session reader(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(reader);
    dtls13_padding_probe incoming(&reader);
    ret = incoming.read_inner(from_client, with_trailing, 3);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "decrypt only the current record when trailing datagram bytes exist");

    size_t alert_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::internal_error);
    _test_case.assert(1 == alert_count, __FUNCTION__, "strip zero padding and recover the inner alert content type");

    // The valid alert record above makes its reader terminal. Keep each malformed
    // record check on a fresh session so an earlier fatal alert cannot satisfy it.
    binary_t invalid_fixed_bits = wire;
    invalid_fixed_bits[0] = 0xff;
    tls_session invalid_fixed_bits_reader(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(invalid_fixed_bits_reader);
    dtls13_padding_probe invalid_fixed_bits_incoming(&invalid_fixed_bits_reader);
    ret = invalid_fixed_bits_incoming.read_inner(from_client, invalid_fixed_bits);
    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject a DTLS 1.3 unified header whose leading three bits are not 001");

    binary_t truncated_record = wire;
    truncated_record[2] = 0;
    truncated_record[3] = 17;
    tls_session truncated_reader(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(truncated_reader);
    dtls13_padding_probe truncated_incoming(&truncated_reader);
    ret = truncated_incoming.read_inner(from_client, truncated_record);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a declared DTLS 1.3 ciphertext length that extends beyond the datagram");

    // Heartbeat and RRC are optional and are not negotiated by this test profile.
    const uint8 unsupported_inner_types[] = {
        static_cast<uint8>(tls_content_type_t::change_cipher_spec),
        static_cast<uint8>(tls_content_type_t::heartbeat),
        static_cast<uint8>(tls_content_type_t::tls12_cid),
        static_cast<uint8>(tls_content_type_t::return_routability_check),
    };
    for (auto type : unsupported_inner_types) {
        tls_session invalid_writer(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(invalid_writer);
        dtls13_padding_probe invalid_outgoing(&invalid_writer);
        binary_t invalid_inner{type};
        binary_t invalid_wire;
        ret = invalid_outgoing.write_inner(from_client, invalid_inner, invalid_wire);

        tls_session invalid_reader(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(invalid_reader);
        dtls13_padding_probe invalid_incoming(&invalid_reader);
        if (errorcode_t::success == ret) {
            ret = invalid_incoming.read_inner(from_client, invalid_wire);
        }
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject unsupported authenticated DTLS 1.3 inner content types");
    }

    for (size_t sample_size = 0; sample_size < 16; ++sample_size) {
        binary_stream malformed_builder;
        malformed_builder.set_endian(true)
            .append(uint8(0xa1))
            .append(uint8(0xb2))
            .append(uint8(0xc3))
            .append(wire.data(), 4)
            .append_n(sample_size, 0x5a)
            .append_n(16, 0x5a);
        binary_t malformed = std::move(malformed_builder.get());
        malformed[5] = static_cast<byte_t>((sample_size >> 8) & 0xff);
        malformed[6] = static_cast<byte_t>(sample_size & 0xff);

        tls_session short_reader(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(short_reader);
        dtls13_padding_probe short_incoming(&short_reader);
        ret = short_incoming.read_inner(from_client, malformed, 3);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject every ciphertext sample shorter than 16 bytes even when trailing datagram bytes exist");
    }
}

void testcase_gpt_record_dtls() {
    // Begin with publisher sizing and boundary behavior.
    test_dtls_record_publisher_pmtu_api();
    test_dtls_record_publisher_segment_boundary();
    test_dtls_record_state_rolls_back_after_body_parse_failure();
    // Continue with protocol-specific content-type parsing.
    test_dtls13_plaintext_content_type_demux();
    // Finish with protected ciphertext sample/padding behavior.
    test_dtls13_minimum_ciphertext_sample();
}
