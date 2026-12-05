/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_record_fragmentation.cpp
 * @author GPT
 * @desc   TLS 1.3 protected Handshake fragmentation, PHA reassembly, and interleaving rejection.
 */

#include "testcase_gpt_common.hpp"

static void test_tls13_pha_response_reassembles_fragmented_handshake_messages() {
    // Scenario under test: TLS 1.3 PHA Certificate is fragmented across protected Handshake records and reassembled once complete.
    // Action: reassemble a TLS 1.3 PHA Certificate message split across protected Handshake records.
    // Inputs/preconditions: an independent one-RTT writer and a reader with one pending PHA request.
    // Execution: split the Certificate once inside its four-byte handshake header and once inside its body.
    // Expected: retain each incomplete prefix without parsing it, then parse the exact Certificate once the suffix arrives.
    // Exclusions: outbound handshake fragmentation, Alert/CCS interruption, and socket orchestration.
    _test_case.begin("TLS 1.3 PHA response reassembles fragmented protected Handshake messages");

    const binary_t request_context{0x51, 0x52};
    const binary_t certificate_message{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x51, 0x52, 0x00, 0x00, 0x00};

    auto run_split = [&](size_t split) -> void {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        test_configure_tls13_inner_plaintext_session(reader, true, true);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_encrypted_extensions);
        bool request_registered = reader.register_certificate_request_context(request_context, true);
        _test_case.assert(request_registered, __FUNCTION__, "register the independent pending PHA request context");

        binary_stream first_plaintext_builder;
        first_plaintext_builder.append(certificate_message.data(), split).append(static_cast<byte_t>(tls_content_type_t::handshake));
        binary_t first_plaintext = first_plaintext_builder.get();
        binary_stream second_plaintext_builder;
        second_plaintext_builder.append(certificate_message.data() + split, certificate_message.size() - split)
            .append(static_cast<byte_t>(tls_content_type_t::handshake));
        binary_t second_plaintext = second_plaintext_builder.get();

        test_tls13_inner_plaintext_writer first_record(&writer);
        binary_t first_wire;
        return_t ret = first_record.write_inner_plaintext(from_client, first_plaintext, first_wire);
        _test_case.test(ret, __FUNCTION__, "construct the first authenticated fragment");

        tls_records first_records;
        if (errorcode_t::success == ret) {
            ret = first_records.read(&reader, from_client, first_wire);
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept and retain an incomplete authenticated Handshake fragment");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "do not activate the PHA response before the Certificate is complete");
        _test_case.assert(false == reader.pha_certificate_response_has_certificate(), __FUNCTION__, "do not publish Certificate state from an incomplete message");
        _test_case.assert(first_plaintext.size() - 1 == reader.get_session_info(from_client).get_handshake_fragment().size(), __FUNCTION__,
                          "retain exactly the incomplete handshake prefix without its inner content type");

        test_tls13_inner_plaintext_writer second_record(&writer);
        binary_t second_wire;
        ret = second_record.write_inner_plaintext(from_client, second_plaintext, second_wire);
        _test_case.test(ret, __FUNCTION__, "construct the completing authenticated fragment");

        tls_records second_records;
        if (errorcode_t::success == ret) {
            ret = second_records.read(&reader, from_client, second_wire);
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "parse the reassembled Certificate after its final fragment arrives");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "activate the PHA response only after the complete Certificate is parsed");
        _test_case.assert(reader.is_expected_pha_certificate_response_message(tls_handshake_type_t::finished), __FUNCTION__,
                          "advance the empty-certificate PHA response to Finished exactly once");
        _test_case.assert(false == reader.pha_certificate_response_has_certificate(), __FUNCTION__, "preserve the empty-certificate response state");
        _test_case.assert(reader.has_pending_certificate_request_context(request_context), __FUNCTION__,
                          "retain the matching request until the PHA Finished is verified");
        _test_case.assert(reader.get_session_info(from_client).get_handshake_fragment().empty(), __FUNCTION__, "clear the consumed handshake fragment");
        _test_case.assert(2 == reader.get_recordno(from_client), __FUNCTION__, "authenticate and consume both protected records");
        _test_case.assert(0 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "do not reject a valid cross-record PHA Certificate fragment");
    };

    run_split(2);
    run_split(7);

    // A fragmented PHA Certificate has started the client's response even
    // though the Certificate parser cannot activate response state yet.
    {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        test_configure_tls13_inner_plaintext_session(reader, true, true);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_encrypted_extensions);
        bool request_registered = reader.register_certificate_request_context(request_context, true);
        _test_case.assert(request_registered, __FUNCTION__, "register the pending request for the interrupted-fragment case");

        const binary_t first_fragment{(byte_t)tls_handshake_type_t::certificate, 0x00, (byte_t)tls_content_type_t::handshake};
        test_tls13_inner_plaintext_writer handshake_record(&writer);
        binary_t handshake_wire;
        return_t ret = handshake_record.write_inner_plaintext(from_client, first_fragment, handshake_wire);
        _test_case.test(ret, __FUNCTION__, "construct a partial PHA Certificate record");

        tls_records handshake_records;
        if (errorcode_t::success == ret) {
            ret = handshake_records.read(&reader, from_client, handshake_wire);
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "retain the partial PHA Certificate before application data arrives");
        _test_case.assert(2 == reader.get_session_info(from_client).get_handshake_fragment().size(), __FUNCTION__,
                          "retain the incomplete Certificate header before the interleaving attempt");

        tls_record_application_data application_record(&writer, std::string("interleaved"));
        binary_t application_wire;
        ret = application_record.write(from_client, application_wire);
        _test_case.test(ret, __FUNCTION__, "construct authenticated Application Data after the first Certificate fragment");

        tls_records application_records;
        if (errorcode_t::success == ret) {
            ret = application_records.read(&reader, from_client, application_wire);
        }
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject Application Data before the fragmented PHA Certificate is complete");
        _test_case.assert(0 == application_records.size(), __FUNCTION__, "do not publish interleaved Application Data");
        _test_case.assert(reader.get_session_info(from_client).get_handshake_fragment().empty(), __FUNCTION__,
                          "discard the incomplete handshake after the fatal interleaving error");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for interleaving during Certificate fragmentation");
    }
}

static void test_tls13_pha_response_rejects_interleaved_client_application_data() {
    // Scenario under test: TLS 1.3 client Application Data is interleaved into an active PHA Certificate response.
    // Action: enforce RFC 8446 4.6.2 consecutive-on-the-wire client PHA response messages at the protected-record layer.
    // Inputs/preconditions: independent TLS 1.3 one-RTT peers with completed initial handshakes and an active PHA response.
    // Execution: attempt client Application Data serialization and process a valid client Application Data record at the peer.
    // Expected: reject both directions of the client Application Data record path with fatal unexpected_message and expose no plaintext.
    // Exclusions: server-to-client application data, alert handling, and transport/socket orchestration.
    _test_case.begin("TLS 1.3 PHA response rejects interleaved client Application Data records");

    const binary_t request_context{0x51, 0x52};
    auto configure_active_pha = [&](tls_session& session) -> void {
        test_configure_tls13_inner_plaintext_session(session, true, true);
        session.set_pha_certificate_response(request_context, true);
        session.mark_pha_certificate_response_certificate_verified();
    };

    {
        tls_session writer;
        configure_active_pha(writer);
        tls_record_application_data outgoing(&writer, std::string("interleaved"));
        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "refuse outbound client Application Data during an active PHA response");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no client Application Data record between PHA response messages");
        _test_case.assert(1 == test_count_fatal_alert(writer, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for outbound interleaving");
    }

    {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        configure_active_pha(reader);
        tls_record_application_data outgoing(&writer, std::string("interleaved"));
        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "construct an authenticated client Application Data record independently of the active peer response");
        tls_records incoming;
        if (errorcode_t::success == ret) {
            ret = incoming.read(&reader, from_client, wire);
        }
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject inbound client Application Data while the peer PHA response is active");
        _test_case.assert(1 == reader.get_recordno(from_client), __FUNCTION__, "authenticate the record before rejecting its interleaved application content");
        _test_case.assert(0 == incoming.size(), __FUNCTION__, "do not publish interleaved application plaintext to the caller");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for inbound interleaving");
    }

    {
        tls_session writer;
        tls_session reader;
        configure_active_pha(writer);
        configure_active_pha(reader);
        tls_record_application_data outgoing(&writer, std::string("server-data"));
        binary_t wire;
        return_t ret = outgoing.write(from_server, wire);
        _test_case.test(ret, __FUNCTION__, "allow independent server Application Data while client PHA response is pending");
        tls_records incoming;
        if (errorcode_t::success == ret) {
            ret = incoming.read(&reader, from_server, wire);
        }
        _test_case.test(ret, __FUNCTION__, "accept server Application Data without interrupting the client's response stream");
        _test_case.assert(0 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "do not apply the client-only consecutive-response rule to server Application Data");
    }
}

static void test_tls13_protected_handshake_writer_fragments_to_peer_limit() {
    // Scenario under test: TLS 1.3 protected Handshake writer fragments messages to the peer's record_size_limit.
    // Action: fragment outbound protected TLS 1.3 Handshake messages without
    // repeating Handshake serialization, transcript updates, or PHA state changes.
    // Inputs/preconditions: independent one-RTT peers with active record protection;
    // PHA Certificate responses use a registered request_context, while the large
    // CertificateRequest case uses a large signature_algorithms vector.
    // Execution: serialize through tls_record_application_data and read the concatenated
    // protected record stream at the peer.
    // Expected: every TLSInnerPlaintext respects the peer/protocol limit, record numbers
    // advance once per fragment, and the complete Handshake is dispatched exactly once.
    // Exclusions: CertificateVerify/Finished response completion, KeyUpdate, transport
    // partial-write behavior, and DTLS fragmentation.
    _test_case.begin("TLS 1.3 protected Handshake writer fragments to peer record_size_limit");

    const auto run_certificate_case = [&](const char* label, size_t context_size, uint16 peer_limit, size_t expected_records) -> void {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        test_configure_tls13_inner_plaintext_session(reader, true, true);
        writer.update_session_status(session_status_client_hello);
        writer.update_session_status(session_status_encrypted_extensions);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_encrypted_extensions);
        writer.get_keyvalue().set(session_client_post_handshake_auth, 1);
        reader.get_keyvalue().set(session_client_post_handshake_auth, 1);
        if (peer_limit) {
            // A client-to-server record is bounded by the server's advertised limit.
            writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, peer_limit);
            reader.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, peer_limit);
        }

        const binary_t request_context(context_size, 0x61);
        _test_case.assert(writer.register_certificate_request_context(request_context, true), __FUNCTION__, "register the client's pending PHA request context");
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register the server's expected PHA request context");

        tls_record_application_data outgoing(&writer);
        outgoing.add(tls_handshake_type_t::certificate, &writer, [&](tls_handshake* handshake) -> return_t {
            auto certificate = static_cast<tls_handshake_certificate*>(handshake);
            certificate->set_request_context(request_context);
            return errorcode_t::success;
        });

        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, label);
        if (errorcode_t::success != ret) {
            return;
        }

        _test_case.assert(expected_records == writer.get_recordno(from_client), __FUNCTION__, "advance the client record number once per emitted fragment");
        _test_case.assert(writer.is_pha_certificate_response_active(), __FUNCTION__, "activate the PHA response once after serializing Certificate");
        _test_case.assert(false == writer.pha_certificate_response_has_certificate(), __FUNCTION__, "preserve the empty Certificate decline semantics");

        tls_records incoming;
        ret = incoming.read(&reader, from_client, wire);
        _test_case.test(ret, __FUNCTION__, "decrypt and reassemble the complete PHA Certificate response");
        if (errorcode_t::success != ret) {
            return;
        }

        _test_case.assert(expected_records == incoming.size(), __FUNCTION__, "emit the expected number of consecutive protected records");
        _test_case.assert(expected_records == reader.get_recordno(from_client), __FUNCTION__, "advance the server read record number once per received fragment");
        _test_case.assert(reader.get_session_info(from_client).get_handshake_fragment().empty(), __FUNCTION__,
                          "dispatch only the complete Certificate and leave no partial fragment");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "activate the server-side PHA response after complete Certificate reassembly");
        _test_case.assert(false == reader.pha_certificate_response_has_certificate(), __FUNCTION__, "recognize the empty Certificate as an authentication decline");
        _test_case.assert(1 == reader.get_pending_certificate_request_contexts().size(), __FUNCTION__, "retain the request context until the mandatory PHA Finished");
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_client), __FUNCTION__, "do not queue a fatal alert for valid fragmented PHA Certificate records");
    };

    const auto run_request_case = [&](const char* label, size_t algorithm_count, size_t expected_records) -> void {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        test_configure_tls13_inner_plaintext_session(reader, true, true);
        writer.get_keyvalue().set(session_client_post_handshake_auth, 1);
        reader.get_keyvalue().set(session_client_post_handshake_auth, 1);

        const binary_t request_context{0x70, 0x68, 0x61};
        tls_record_application_data outgoing(&writer);
        outgoing.add(tls_handshake_type_t::certificate_request, &writer, [&](tls_handshake* handshake) -> return_t {
            auto request = static_cast<tls_handshake_certificate_request*>(handshake);
            request->set_request_context(request_context);
            auto algorithms = new tls_extension_signature_algorithms(request);
            for (size_t i = 0; i < algorithm_count; ++i) {
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            }
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        });

        binary_t wire;
        return_t ret = outgoing.write(from_server, wire);
        _test_case.test(ret, __FUNCTION__, label);
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(expected_records == writer.get_recordno(from_server), __FUNCTION__, "advance the server record number once per emitted fragment");
        _test_case.assert(1 == writer.get_pending_certificate_request_contexts().size(), __FUNCTION__,
                          "serialize and register the PHA request once before record fragmentation");

        tls_records incoming;
        ret = incoming.read(&reader, from_server, wire);
        _test_case.test(ret, __FUNCTION__, "decrypt and reassemble the complete PHA CertificateRequest");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(expected_records == incoming.size(), __FUNCTION__, "emit the expected number of consecutive protected records");
        _test_case.assert(expected_records == reader.get_recordno(from_server), __FUNCTION__, "advance the client read record number once per received fragment");
        _test_case.assert(reader.get_session_info(from_server).get_handshake_fragment().empty(), __FUNCTION__,
                          "dispatch only the complete CertificateRequest and leave no partial fragment");
        _test_case.assert(1 == reader.get_pending_certificate_request_contexts().size(), __FUNCTION__,
                          "parse and register the PHA request exactly once after reassembly");
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_server), __FUNCTION__, "do not queue a fatal alert for valid fragmented Handshake records");
    };

    run_certificate_case("keep a small PHA Certificate response within one record at a 64-octet peer limit", 2, 64, 1);
    run_certificate_case("fragment a maximum-context PHA Certificate response into five records at a 64-octet peer limit", 255, 64, 5);
    run_request_case("fragment an oversized PHA CertificateRequest at the TLS 1.3 protocol maximum without an extension limit", 8200, 2);
}

static void test_tls13_pha_response_rejects_interleaved_alert_during_fragmentation() {
    // Scenario under test: TLS 1.3 Alert arrives between fragments of a protected PHA Handshake message.
    // Action: enforce TLS 1.3 Handshake-fragment contiguity for protected Alert records.
    // Inputs/preconditions: independent one-RTT writer/reader; reader has a pending PHA request.
    // Execution: receive a partial client PHA Certificate, then an authenticated close_notify Alert.
    // Expected: reject the interleaving before processing close_notify and clear the partial Handshake.
    // Exclusions: compatibility CCS handling, outbound fragmentation, and socket orchestration.
    _test_case.begin("TLS 1.3 rejects Alert interleaving during fragmented PHA Handshake");

    tls_session writer;
    tls_session reader;
    test_configure_tls13_inner_plaintext_session(writer, true, true);
    test_configure_tls13_inner_plaintext_session(reader, true, true);
    reader.update_session_status(session_status_client_hello);
    reader.update_session_status(session_status_encrypted_extensions);

    const binary_t request_context{0x61, 0x62};
    bool request_registered = reader.register_certificate_request_context(request_context, true);
    _test_case.assert(request_registered, __FUNCTION__, "register an independent pending PHA request context");

    const binary_t first_fragment{(byte_t)tls_handshake_type_t::certificate, 0x00, (byte_t)tls_content_type_t::handshake};
    test_tls13_inner_plaintext_writer handshake_record(&writer);
    binary_t handshake_wire;
    return_t ret = handshake_record.write_inner_plaintext(from_client, first_fragment, handshake_wire);
    _test_case.test(ret, __FUNCTION__, "construct the first authenticated PHA Certificate fragment");

    tls_records handshake_records;
    if (errorcode_t::success == ret) {
        ret = handshake_records.read(&reader, from_client, handshake_wire);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "retain the incomplete PHA Certificate header");
    _test_case.assert(2 == reader.get_session_info(from_client).get_handshake_fragment().size(), __FUNCTION__, "retain the partial Handshake before the Alert arrives");

    const binary_t alert_plaintext{(byte_t)tls_alertlevel_t::warning, (byte_t)tls_alertdesc_t::close_notify, (byte_t)tls_content_type_t::alert};
    test_tls13_inner_plaintext_writer alert_record(&writer);
    binary_t alert_wire;
    ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
    _test_case.test(ret, __FUNCTION__, "construct an authenticated close_notify Alert between Handshake fragments");

    tls_records alert_records;
    if (errorcode_t::success == ret) {
        ret = alert_records.read(&reader, from_client, alert_wire);
    }
    _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject Alert interleaving before processing its payload");
    _test_case.assert(0 == alert_records.size(), __FUNCTION__, "do not publish the interleaved Alert record");
    _test_case.assert(reader.get_session_info(from_client).get_handshake_fragment().empty(), __FUNCTION__, "clear the incomplete Handshake after fatal interleaving");
    _test_case.assert(0 == (reader.get_session_status() & session_status_client_close_notified), __FUNCTION__,
                      "do not apply close_notify state from an interleaved Alert");
    _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                      "queue exactly one fatal unexpected_message for Alert interleaving");
}

void testcase_gpt_record_fragmentation() {
    test_tls13_pha_response_reassembles_fragmented_handshake_messages();
    test_tls13_protected_handshake_writer_fragments_to_peer_limit();
    test_tls13_pha_response_rejects_interleaved_alert_during_fragmentation();
    test_tls13_pha_response_rejects_interleaved_client_application_data();
}
