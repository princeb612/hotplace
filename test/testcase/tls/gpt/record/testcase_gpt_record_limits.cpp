/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_record_limits.cpp
 * @author GPT
 * @desc   TLS record plaintext, ciphertext, and negotiated record_size_limit boundaries.
 */

#include "testcase_gpt_common.hpp"

class tls_record_size_boundary_test_record : public tls_record {
   public:
    tls_record_size_boundary_test_record(tls_content_type_t type, tls_session* session, bool protected_record)
        : tls_record(type, session), _protected_record(protected_record) {}

   protected:
    return_t do_read_body(tls_direction_t, const byte_t*, size_t, size_t&) override { return errorcode_t::success; }
    bool apply_protection() const override { return _protected_record; }

   private:
    bool _protected_record;
};

static void test_tls_record_size_limits() {
    // Scenario under test: TLS and DTLS record plaintext/ciphertext size ceilings.
    // Action: exercise inbound header parsing, complete receive processing, and outbound serialization at and beyond each protocol-version limit.
    // Expected: accept exact boundaries, reject oversized records before publication or encryption, and queue the required fatal record_overflow for inbound violations.
    _test_case.begin("TLS record plaintext and ciphertext size limits");

    // Inbound TLS 1.3: plaintext records are limited to 2^14; protected records to 2^14+256.
    {
        tls_session session;
        return_t ret = test_read_tls_record_header_size(tls1_3, false, 16384, session);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "allow TLS 1.3 plaintext header length at 2^14");
        ret = test_read_tls_record_header_size(tls1_3, false, 16385, session);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject TLS 1.3 plaintext fragment above 2^14");
    }
    {
        tls_session session;
        return_t ret = test_read_tls_record_header_size(tls1_3, true, 16640, session);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "allow TLS 1.3 ciphertext header length at 2^14+256");
        ret = test_read_tls_record_header_size(tls1_3, true, 16641, session);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject TLS 1.3 ciphertext fragment above 2^14+256");
        size_t fatal_alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::record_overflow);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal record_overflow alert");
    }

    // Exercise the complete tls_records receive entry point. The oversized
    // TLSCiphertext length must be rejected from its header before body parsing.
    {
        tls_session session;
        tls_records records;
        return_t ret = test_read_tls_record_fragment_size(tls1_3, true, 16641, session, records);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject oversized TLS 1.3 ciphertext through tls_records::read");
        _test_case.assert(0 == records.size(), __FUNCTION__, "do not publish a record rejected by the receive path");

        size_t fatal_alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::record_overflow);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal record_overflow alert through the receive path");
    }

    // Inbound TLS 1.2 retains its 2^14 plaintext and 2^14+2048 ciphertext limits.
    {
        tls_session session;
        return_t ret = test_read_tls_record_header_size(tls1_2, false, 16384, session);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "allow TLS 1.2 plaintext header length at 2^14");
        ret = test_read_tls_record_header_size(tls1_2, false, 16385, session);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject TLS 1.2 plaintext fragment above 2^14");
    }
    {
        tls_session session;
        return_t ret = test_read_tls_record_header_size(tls1_2, true, 18432, session);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "allow TLS 1.2 ciphertext header length at 2^14+2048");
        ret = test_read_tls_record_header_size(tls1_2, true, 18433, session);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject TLS 1.2 ciphertext fragment above 2^14+2048");
    }

    // Exercise the normal do_write_header() path as well as the raw header helper.
    // A size-validation error must be returned to the caller, not silently discarded.
    return_t write_ret = test_write_tls_record_header_path(tls1_3, 16384);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "propagate TLS 1.3 plaintext boundary through record writer");
    write_ret = test_write_tls_record_header_path(tls1_3, 16385);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "propagate TLS 1.3 plaintext size rejection through record writer");
    write_ret = test_write_tls_record_header_path(tls1_2, 16384);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "propagate TLS 1.2 plaintext boundary through record writer");
    write_ret = test_write_tls_record_header_path(tls1_2, 16385);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "propagate TLS 1.2 plaintext size rejection through record writer");

    // Outbound record serialization uses the matching negotiated-version and protection-state limit.
    write_ret = test_write_tls_record_fragment_size(tls1_3, false, 16384);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "write TLS 1.3 plaintext fragment at 2^14");
    write_ret = test_write_tls_record_fragment_size(tls1_3, false, 16385);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "reject TLS 1.3 plaintext fragment above 2^14");
    write_ret = test_write_tls_record_fragment_size(tls1_3, true, 16640);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "write TLS 1.3 ciphertext fragment at 2^14+256");
    write_ret = test_write_tls_record_fragment_size(tls1_3, true, 16641);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "reject TLS 1.3 ciphertext fragment above 2^14+256");

    write_ret = test_write_tls_record_fragment_size(tls1_2, false, 16384);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "write TLS 1.2 plaintext fragment at 2^14");
    write_ret = test_write_tls_record_fragment_size(tls1_2, false, 16385);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "reject TLS 1.2 plaintext fragment above 2^14");
    write_ret = test_write_tls_record_fragment_size(tls1_2, true, 18432);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "write TLS 1.2 ciphertext fragment at 2^14+2048");
    write_ret = test_write_tls_record_fragment_size(tls1_2, true, 18433);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "reject TLS 1.2 ciphertext fragment above 2^14+2048");

    // RFC 6347 4.1 applies the 2^14 record-length ceiling to DTLS 1.2 records,
    // including protected records (DTLSCiphertext).
    auto check_dtls12_record_length = [](bool protected_record, size_t length, return_t expected) {
        tls_session session(session_type_t::dtls);
        session.get_tls_protection().set_tls_version(tls_version_t::dtls1_2);
        if (protected_record) {
            session.get_session_info(from_client).begin_protection();
        }

        tls_record_size_boundary_test_record record(tls_content_type_t::application_data, &session, protected_record);
        binary_stream builder;
        builder.set_endian(true)
            .append(static_cast<uint8>(tls_content_type_t::application_data))
            .append(uint16(0xfefd))
            .append(uint16(0))
            .append_n(6, 0)
            .append(uint16(length))
            .append_n(length, 0x5a);
        binary_t wire = std::move(builder.get());
        size_t pos = 0;
        return_t ret = record.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(expected == ret, __FUNCTION__, "enforce the DTLS 1.2 record-length boundary");
        if (errorcode_t::success == expected) {
            _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete DTLS 1.2 record at the exact maximum");
        } else {
            _test_case.assert(0 == pos, __FUNCTION__, "restore the cursor after an oversized DTLS 1.2 record");
            _test_case.assert(1 == test_count_fatal_alert(session, from_client, tls_alertdesc_t::record_overflow), __FUNCTION__,
                              "queue one fatal record_overflow alert for an oversized DTLS 1.2 record");
        }
    };
    check_dtls12_record_length(false, 16384, errorcode_t::success);
    check_dtls12_record_length(false, 16385, errorcode_t::overflow);
    check_dtls12_record_length(true, 16384, errorcode_t::success);
    check_dtls12_record_length(true, 16385, errorcode_t::overflow);

    // DTLS 1.2 uses the same negotiated plaintext limit; oversized inbound records may be rejected with record_overflow.
    {
        tls_session session(session_type_t::dtls);
        session.get_tls_protection().set_tls_version(tls_version_t::dtls1_2);
        session.get_session_info(from_client).begin_protection();
        session.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        test_tls_record_size_probe record(&session);
        return_t ret = record.validate_plaintext_size(from_client, 64);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept DTLS 1.2 plaintext at negotiated receive limit");
        ret = record.validate_plaintext_size(from_client, 65);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject DTLS 1.2 plaintext above negotiated receive limit");
        size_t overflow_alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::record_overflow);
        _test_case.assert(1 == overflow_alert_count, __FUNCTION__, "queue fatal record_overflow for oversized DTLS 1.2 plaintext");
    }

    // DTLS 1.3 carries TLSInnerPlaintext, including the inner content type, through dtls13_ciphertext.
    {
        class dtls13_size_probe : public dtls13_ciphertext {
           public:
            explicit dtls13_size_probe(tls_session* session) : dtls13_ciphertext(tls_content_type_t::application_data, session) {}
            return_t write_inner(tls_direction_t dir, const binary_t& plaintext, binary_t& record) { return do_write_header(dir, record, plaintext); }
            return_t read_inner(tls_direction_t dir, const binary_t& record) {
                size_t pos = 0;
                return_t ret = do_read_header(dir, record.data(), record.size(), pos);
                if (errorcode_t::success == ret) {
                    ret = do_read_body(dir, record.data(), record.size(), pos);
                }
                return ret;
            }
        };
        tls_session session(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(session);
        session.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        dtls13_size_probe record(&session);
        binary_t wire;
        return_t ret = record.write_inner(from_client, binary_t(64, 0x5a), wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept DTLS 1.3 TLSInnerPlaintext exactly at peer receive limit");
        _test_case.assert(false == wire.empty(), __FUNCTION__, "emit the exact-limit DTLS 1.3 record");

        wire.clear();
        ret = record.write_inner(from_client, binary_t(65, 0x5a), wire);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject DTLS 1.3 TLSInnerPlaintext above peer receive limit before encryption");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no DTLS 1.3 bytes when record_size_limit is exceeded");

        // Verify the receive-side limit against authenticated TLSInnerPlaintext, not only the writer preflight.
        tls_session exact_writer(session_type_t::dtls);
        tls_session exact_reader(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(exact_writer);
        test_configure_dtls13_ccm8_session(exact_reader);
        exact_reader.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        dtls13_size_probe exact_outgoing(&exact_writer);
        dtls13_size_probe exact_incoming(&exact_reader);
        binary_t exact_inner(64, 0x5a);
        exact_inner.back() = static_cast<byte_t>(tls_content_type_t::application_data);
        binary_t exact_wire;
        ret = exact_outgoing.write_inner(from_client, exact_inner, exact_wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "construct authenticated DTLS 1.3 TLSInnerPlaintext at the local receive limit");
        if (errorcode_t::success == ret) {
            ret = exact_incoming.read_inner(from_client, exact_wire);
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept authenticated DTLS 1.3 TLSInnerPlaintext exactly at the local receive limit");

        tls_session oversized_writer(session_type_t::dtls);
        tls_session oversized_reader(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(oversized_writer);
        test_configure_dtls13_ccm8_session(oversized_reader);
        oversized_reader.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        dtls13_size_probe oversized_outgoing(&oversized_writer);
        dtls13_size_probe oversized_incoming(&oversized_reader);
        binary_t oversized_inner(65, 0x5a);
        oversized_inner.back() = static_cast<byte_t>(tls_content_type_t::application_data);
        binary_t oversized_wire;
        ret = oversized_outgoing.write_inner(from_client, oversized_inner, oversized_wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "construct authenticated DTLS 1.3 TLSInnerPlaintext above the local receive limit");
        if (errorcode_t::success == ret) {
            ret = oversized_incoming.read_inner(from_client, oversized_wire);
        }
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject authenticated DTLS 1.3 TLSInnerPlaintext above the local receive limit");
        size_t record_overflow_count = test_count_fatal_alert(oversized_reader, from_client, tls_alertdesc_t::record_overflow);
        _test_case.assert(1 == record_overflow_count, __FUNCTION__, "queue fatal record_overflow for an inbound DTLS 1.3 negotiated-limit violation");
    }

    // TLS 1.2 has no record compression path in this implementation, so its encryption input is TLSPlaintext.
    {
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_2);
        binary_t plaintext(16385, 0x01);
        binary_t ciphertext;
        binary_t additional;
        binary_t tag;
        return_t ret = session.get_tls_protection().encrypt(&session, from_client, plaintext, ciphertext, additional, tag);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject TLS 1.2 plaintext above 2^14 before encryption");
    }

    // The encryption input is TLSInnerPlaintext in TLS 1.3, including type and padding.
    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        test_tls_record_size_probe record(&session);
        binary_t wire;
        binary_t inner_plaintext(16385, 0x01);
        return_t ret = record.write_inner_plaintext(from_client, inner_plaintext, wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "encrypt TLSInnerPlaintext at 2^14+1");
        inner_plaintext.push_back(0x01);
        wire.clear();
        ret = record.write_inner_plaintext(from_client, inner_plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject TLSInnerPlaintext above 2^14+1");
    }
}

static void test_tls_record_read_enforces_record_size_boundaries() {
    // Scenario: the TLS record header advertises lengths at and just beyond the protocol limit.
    // Action: parse plaintext TLS 1.2, protected TLS 1.2, and protected TLS 1.3 records.
    // Expected: accept the exact maximum and reject one byte over before attempting body processing.
    _test_case.begin("TLS record reader enforces plaintext and protected record size boundaries");

    auto check_boundary = [](tls_version_t version, bool protected_record, uint8 content_type, size_t length, return_t expected) {
        tls_session session(session_type_t::tls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(version);
        protection.set_flow(tls_flow_t::one_rtt);
        session.get_keyvalue().set(session_tls_version, version);
        if (protected_record) {
            session.get_session_info(from_client).begin_protection();
        }

        tls_record_size_boundary_test_record record(t_enum_type<tls_content_type_t>(content_type), &session, protected_record);
        binary_stream builder;
        builder.set_endian(true).append(content_type).append(uint16(0x0303)).append(uint16(length)).append_n(length, 0x5a);
        binary_t wire = std::move(builder.get());
        size_t pos = 0;
        return_t ret = record.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(expected == ret, __FUNCTION__, "return the expected result at a TLS record size boundary");
        if (errorcode_t::success == expected) {
            _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete record at the exact maximum size");
        } else {
            _test_case.assert(0 == pos, __FUNCTION__, "roll back the cursor for an oversized record");
            _test_case.assert(1 == test_count_fatal_alert(session, from_client, tls_alertdesc_t::record_overflow), __FUNCTION__,
                              "send exactly one fatal record_overflow alert for an oversized record");
        }
    };

    constexpr size_t tls_plaintext_max = (1U << 14);
    constexpr size_t tls12_ciphertext_max = (1U << 14) + 2048;
    constexpr size_t tls13_ciphertext_max = (1U << 14) + 256;

    check_boundary(tls1_2, false, static_cast<uint8>(tls_content_type_t::handshake), tls_plaintext_max, errorcode_t::success);
    check_boundary(tls1_2, false, static_cast<uint8>(tls_content_type_t::handshake), tls_plaintext_max + 1, errorcode_t::overflow);
    check_boundary(tls1_2, true, static_cast<uint8>(tls_content_type_t::application_data), tls12_ciphertext_max, errorcode_t::success);
    check_boundary(tls1_2, true, static_cast<uint8>(tls_content_type_t::application_data), tls12_ciphertext_max + 1, errorcode_t::overflow);
    check_boundary(tls1_3, true, static_cast<uint8>(tls_content_type_t::application_data), tls13_ciphertext_max, errorcode_t::success);
    check_boundary(tls1_3, true, static_cast<uint8>(tls_content_type_t::application_data), tls13_ciphertext_max + 1, errorcode_t::overflow);
}

static void test_tls12_protected_application_data_obeys_peer_record_size_limit() {
    // Scenario under test: TLS 1.2 protected Application Data respects the peer's negotiated record_size_limit.
    // Action: write and read an exact-limit record, then attempt a record one byte above the peer limit.
    // Expected: accept the exact boundary and reject the oversized plaintext before encryption or sequence consumption.
    _test_case.begin("TLS 1.2 protected Application Data obeys peer record_size_limit");

    auto configure_tls12_peer = [](tls_session& session) -> void {
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        protection.set_flow(tls_flow_t::one_rtt);
        session.get_keyvalue().set(session_tls_version, tls1_2);

        auto& secrets = protection.get_secrets();
        secrets.assign(tls_secret_t::client_key, binary_t(16, 0x11));
        secrets.assign(tls_secret_t::client_iv, binary_t(4, 0x21));
        secrets.assign(tls_secret_t::server_key, binary_t(16, 0x12));
        secrets.assign(tls_secret_t::server_iv, binary_t(4, 0x22));

        auto& client_info = session.get_session_info(from_client);
        client_info.set_active_cipher_suite(0xc02f);
        client_info.set_status(tls_handshake_type_t::finished);
        client_info.begin_protection();
        session.update_session_status(session_status_server_finished);
    };

    constexpr uint16 peer_limit = 64;
    const binary_t boundary_plaintext(peer_limit, 0x5a);
    {
        tls_session writer;
        tls_session reader;
        configure_tls12_peer(writer);
        configure_tls12_peer(reader);
        writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, peer_limit);
        reader.get_session_info(from_client).get_keyvalue().set(session_record_size_limit, peer_limit);

        tls_record_application_data outgoing(&writer, boundary_plaintext);
        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "write protected Application Data exactly at the peer receive limit");
        _test_case.assert(false == wire.empty(), __FUNCTION__, "emit the exact-limit protected record");
        _test_case.assert(1 == writer.get_recordno(from_client), __FUNCTION__, "consume exactly one write sequence number");

        tls_record_application_data incoming(&reader);
        size_t pos = 0;
        if (errorcode_t::success == ret) {
            ret = incoming.read(from_client, wire.data(), wire.size(), pos);
        }
        _test_case.test(ret, __FUNCTION__, "read protected Application Data exactly at the local receive limit");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete protected record");
        _test_case.assert(boundary_plaintext == incoming.get_binary(), __FUNCTION__, "recover the exact application payload");
        _test_case.assert(1 == reader.get_recordno(from_client), __FUNCTION__, "consume exactly one read sequence number");
    }

    {
        tls_session writer;
        configure_tls12_peer(writer);
        writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, peer_limit);

        tls_record_application_data outgoing(&writer, binary_t(peer_limit + 1, 0x5a));
        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject protected Application Data one byte above the peer receive limit");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no record bytes for an oversized application payload");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "do not consume a write sequence number when peer limit rejects the payload");
        _test_case.assert(false == writer.is_terminal(), __FUNCTION__, "keep the session usable after intentional size-limit refusal");
    }
}

static void test_tls13_protected_application_data_obeys_peer_record_size_limit() {
    // Scenario under test: TLS 1.3 protected Application Data respects the peer's negotiated record_size_limit.
    // Action: write and read an exact-limit TLSInnerPlaintext, then attempt one byte above the peer limit.
    // Expected: count the inner content type toward the limit and reject oversized plaintext before encryption or sequence consumption.
    _test_case.begin("TLS 1.3 protected Application Data obeys peer record_size_limit");

    constexpr uint16 peer_limit = 64;
    const binary_t boundary_plaintext(peer_limit - 1, 0x5a);
    {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer);
        test_configure_tls13_inner_plaintext_session(reader);
        writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, peer_limit);
        reader.get_session_info(from_client).get_keyvalue().set(session_record_size_limit, peer_limit);

        tls_record_application_data outgoing(&writer, boundary_plaintext);
        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "write protected Application Data whose TLSInnerPlaintext equals the peer receive limit");
        _test_case.assert(false == wire.empty(), __FUNCTION__, "emit the exact-limit protected TLS 1.3 record");
        _test_case.assert(1 == writer.get_recordno(from_client), __FUNCTION__, "consume exactly one TLS 1.3 write sequence number");

        tls_record_application_data incoming(&reader);
        size_t pos = 0;
        if (errorcode_t::success == ret) {
            ret = incoming.read(from_client, wire.data(), wire.size(), pos);
        }
        _test_case.test(ret, __FUNCTION__, "read protected Application Data exactly at the local TLSInnerPlaintext limit");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete exact-limit TLS 1.3 record");
        _test_case.assert(boundary_plaintext == incoming.get_binary(), __FUNCTION__, "recover the exact TLS 1.3 application payload");
        _test_case.assert(1 == reader.get_recordno(from_client), __FUNCTION__, "consume exactly one TLS 1.3 read sequence number");
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, peer_limit);

        tls_record_application_data outgoing(&writer, binary_t(peer_limit, 0x5a));
        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject protected Application Data whose TLSInnerPlaintext exceeds the peer receive limit");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no record bytes for oversized TLS 1.3 application data");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "do not consume a TLS 1.3 write sequence number when peer limit rejects the payload");
        _test_case.assert(false == writer.is_terminal(), __FUNCTION__, "keep the TLS 1.3 session usable after intentional size-limit refusal");
    }
}

static void test_tls_record_size_limit_extension() {
    // Scenario under test: TLS record_size_limit extension negotiation and enforcement.
    // Action: serialize and parse ClientHello, TLS 1.2 ServerHello, and TLS 1.3 EncryptedExtensions values, then exercise inbound and outbound plaintext limits.
    // Expected: accept valid offered limits, reject invalid or unsolicited acknowledgements with the protocol alert, and enforce the negotiated limit in both directions.
    // Action: serialize record_size_limit in ClientHello.
    // Expected: encode extension type and uint16 limit.
    _test_case.begin("TLS record_size_limit extension negotiation and enforcement");

    {
        tls_session session;
        tls_handshake_client_hello handshake(&session);
        tls_extension_record_size_limit extension(&handshake);
        extension.set_record_size_limit(1024);
        binary_t wire;
        return_t ret = extension.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "serialize record_size_limit in ClientHello");
        _test_case.assert(binary_t({0x00, 0x1c, 0x00, 0x02, 0x04, 0x00}) == wire, __FUNCTION__, "encode extension type and uint16 limit");
        _test_case.assert(1024 == session.get_session_info(from_client).get_keyvalue().get(session_record_size_limit), __FUNCTION__,
                          "retain the local receive limit for the advertised direction");

        tls_session peer_session;
        tls_handshake_client_hello peer_handshake(&peer_session);
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&peer_handshake, from_client, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "parse record_size_limit extension");
        if (parsed) {
            auto typed = (tls_extension_record_size_limit*)parsed;
            _test_case.assert(1024 == typed->get_record_size_limit(), __FUNCTION__, "recover advertised record size limit");
            parsed->release();
        }
        _test_case.assert(1024 == peer_session.get_session_info(from_client).get_keyvalue().get(session_record_size_limit), __FUNCTION__,
                          "retain the peer receive limit for the advertised direction");
    }

    {
        tls_session session;
        tls_handshake_client_hello handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x00, 0x3f};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_client, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject record_size_limit below 64");
        size_t illegal_parameter_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue fatal illegal_parameter for limit below 64");
    }

    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        tls_handshake_encrypted_extensions handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x04, 0x00};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject unsolicited server record_size_limit response");
        size_t unsupported_extension_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::unsupported_extension);
        _test_case.assert(1 == unsupported_extension_count, __FUNCTION__, "queue fatal unsupported_extension when client did not offer record_size_limit");
    }

    {
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_2);
        tls_handshake_encrypted_extensions handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x04, 0x00};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject record_size_limit in TLS 1.2 EncryptedExtensions context");
        size_t illegal_parameter_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue fatal illegal_parameter for invalid EncryptedExtensions context");
    }

    {
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_2);
        session.get_session_info(from_client).get_keyvalue().set(session_record_size_limit, 1024);
        tls_handshake_server_hello handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x04, 0x00};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept TLS 1.2 ServerHello response after client offer");
        if (parsed) {
            parsed->release();
        }
        _test_case.assert(1024 == session.get_session_info(from_server).get_keyvalue().get(session_record_size_limit), __FUNCTION__,
                          "retain server receive limit from TLS 1.2 ServerHello");
    }

    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        session.get_session_info(from_client).get_keyvalue().set(session_record_size_limit, 1024);
        tls_handshake_encrypted_extensions handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x04, 0x00};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept EncryptedExtensions record_size_limit after client offer");
        if (parsed) {
            parsed->release();
        }
        _test_case.assert(1024 == session.get_session_info(from_server).get_keyvalue().get(session_record_size_limit), __FUNCTION__,
                          "retain server receive limit from EncryptedExtensions");
    }

    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        tls_handshake_encrypted_extensions handshake(&session);
        tls_extension_record_size_limit extension(&handshake);
        extension.set_record_size_limit(1024);
        binary_t wire;
        return_t ret = extension.write(from_server, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "do not emit unsolicited server record_size_limit response");
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        binary_t boundary_plaintext(64, 0x01);
        return_t ret = record.write_inner_plaintext(from_client, boundary_plaintext, wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "allow outbound TLSInnerPlaintext at negotiated receive limit");
        wire.clear();
        binary_t inner_plaintext(65, 0x01);
        ret = record.write_inner_plaintext(from_client, inner_plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject outbound TLSInnerPlaintext above peer receive limit");
    }

    {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer);
        test_configure_tls13_inner_plaintext_session(reader);
        reader.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        binary_t boundary_plaintext(64, 0x5a);
        boundary_plaintext.back() = (byte_t)tls_content_type_t::application_data;
        return_t ret = record.write_inner_plaintext(from_client, boundary_plaintext, wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "construct inbound TLSInnerPlaintext at local receive limit");
        tls_records boundary_records;
        if (errorcode_t::success == ret) {
            ret = boundary_records.read(&reader, from_client, wire);
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept inbound TLSInnerPlaintext at local receive limit");

        tls_session oversized_writer;
        tls_session oversized_reader;
        test_configure_tls13_inner_plaintext_session(oversized_writer);
        test_configure_tls13_inner_plaintext_session(oversized_reader);
        oversized_reader.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        test_tls13_inner_plaintext_writer oversized_record(&oversized_writer);
        wire.clear();
        binary_t inner_plaintext(65, 0x01);
        ret = oversized_record.write_inner_plaintext(from_client, inner_plaintext, wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "construct peer record above local receive limit");

        tls_records records;
        if (errorcode_t::success == ret) {
            ret = records.read(&oversized_reader, from_client, wire);
        }
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject inbound TLSInnerPlaintext above local receive limit");
        size_t record_overflow_count = test_count_fatal_alert(oversized_reader, from_client, tls_alertdesc_t::record_overflow);
        _test_case.assert(1 == record_overflow_count, __FUNCTION__, "queue fatal record_overflow for inbound negotiated-limit violation");
    }
}

void testcase_gpt_record_limits() {
    test_tls_record_read_enforces_record_size_boundaries();
    test_tls12_protected_application_data_obeys_peer_record_size_limit();
    test_tls13_protected_application_data_obeys_peer_record_size_limit();
    test_tls_record_size_limits();
    test_tls_record_size_limit_extension();
}
