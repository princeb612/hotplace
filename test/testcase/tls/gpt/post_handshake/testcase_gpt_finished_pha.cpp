/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_finished_pha.cpp
 * @author GPT
 * @desc   TLS 1.3 post-handshake and PSK Finished completion scenarios.
 */

#include "testcase_gpt_common.hpp"

static void configure_tls13_psk_finished(tls_session& session, bool psk_selected) {
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.use_pre_master_secret(true);
    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::s_hs_traffic, binary_t(32, 0x11));
    secrets.assign(tls_secret_t::c_hs_traffic, binary_t(32, 0x22));
    secrets.assign(tls_secret_t::s_ap_traffic, binary_t(32, 0x33));
    secrets.assign(tls_secret_t::c_ap_traffic, binary_t(32, 0x44));
    secrets.assign(tls_secret_t::application, binary_t(32, 0x99));
    secrets.assign(tls_secret_t::handshake_server_key, binary_t(16, 0x55));
    secrets.assign(tls_secret_t::handshake_server_iv, binary_t(12, 0x66));
    secrets.assign(tls_secret_t::handshake_client_key, binary_t(16, 0x77));
    secrets.assign(tls_secret_t::handshake_client_iv, binary_t(12, 0x88));
    session.update_session_status(session_status_server_hello);
    session.update_session_status(session_status_encrypted_extensions);
    session.get_keyvalue().set(session_client_psk_identity_count, psk_selected ? 1 : 0);
    session.get_keyvalue().set(session_server_psk_selected_identity, psk_selected ? 0 : 0xffff);
    session.get_session_info(from_server).set_status(tls_handshake_type_t::encrypted_extensions);
    session.get_session_info(from_server).begin_protection();
    session.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    session.get_session_info(from_client).begin_protection();
}

void test_tls13_psk_finished_without_certificate_authentication() {
    // Scenario under test: TLS 1.3 PSK-authenticated Finished without certificate authentication.
    // Action: exchange Server Finished and Client Finished after EncryptedExtensions.
    // Expected: accept both Finished messages without server certificate verification.
    _test_case.begin("TLS 1.3 PSK Finished does not require certificate authentication");

    tls_session writer;
    tls_session reader;
    configure_tls13_psk_finished(writer, true);
    configure_tls13_psk_finished(reader, true);

    _test_case.assert(0 == (writer.get_session_status() & session_status_server_cert_verified), __FUNCTION__,
                      "begin the PSK handshake without server certificate verification");
    _test_case.assert(0 == (reader.get_session_status() & session_status_server_cert_verified), __FUNCTION__,
                      "receive the PSK handshake without server certificate verification");

    tls_record_application_data outgoing_server_finished(&writer);
    outgoing_server_finished << new tls_handshake_finished(&writer);
    binary_t server_finished_wire;
    return_t ret = outgoing_server_finished.write(from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write PSK-authenticated Server Finished after EncryptedExtensions");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records decoded_server_finished;
    ret = decoded_server_finished.read(&reader, from_server, server_finished_wire);
    _test_case.test(ret, __FUNCTION__, "verify PSK-authenticated Server Finished without a certificate");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 != (reader.get_session_status() & session_status_server_finished), __FUNCTION__, "record successful PSK-authenticated Server Finished");

    tls_record_application_data outgoing_client_finished(&writer);
    outgoing_client_finished << new tls_handshake_finished(&writer);
    binary_t client_finished_wire;
    ret = outgoing_client_finished.write(from_client, client_finished_wire);
    _test_case.test(ret, __FUNCTION__, "write Client Finished after the PSK-authenticated Server Finished");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_records decoded_client_finished;
    ret = decoded_client_finished.read(&reader, from_client, client_finished_wire);
    _test_case.test(ret, __FUNCTION__, "verify Client Finished in the PSK-authenticated handshake");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(0 != (reader.get_session_status() & session_status_client_finished), __FUNCTION__, "record successful PSK-authenticated Client Finished");

    // Keep the full-handshake prerequisite intact: without a selected PSK,
    // Finished must still wait for server certificate verification.
    tls_session unauthenticated_full_handshake;
    configure_tls13_psk_finished(unauthenticated_full_handshake, false);
    tls_record_application_data premature_server_finished(&unauthenticated_full_handshake);
    premature_server_finished << new tls_handshake_finished(&unauthenticated_full_handshake);
    binary_t rejected_server_finished_wire;
    ret = premature_server_finished.write(from_server, rejected_server_finished_wire);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject full-handshake Server Finished before server certificate verification");

    size_t unexpected_message_count = test_count_fatal_alert(unauthenticated_full_handshake, from_server, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == unexpected_message_count, __FUNCTION__, "retain the fatal unexpected_message alert for a full handshake without certificate verification");
}

void test_tls13_pha_finished_uses_client_application_traffic_secret() {
    // Scenario under test: client Finished completing an active TLS 1.3 PHA response.
    // Inputs: independently initialized TLS 1.3 PSK sessions with distinct handshake and application secrets.
    // Action: serialize a PHA Finished with the client application traffic secret and verify it at the peer.
    // Expected: PHA Finished uses client_application_traffic_secret_0 and is verified by the peer.
    _test_case.begin("TLS 1.3 PHA Finished uses the client application traffic secret");

    const binary_t completed_context{0x01};
    const binary_t outstanding_context{0x02};
    const std::vector<tls_sigscheme_t> completed_algorithms{tls_sigscheme_t::rsa_pss_rsae_sha256};
    const std::vector<tls_sigscheme_t> outstanding_algorithms{tls_sigscheme_t::rsa_pss_rsae_sha384};
    auto configure_pha_response = [&](tls_session& session) -> void {
        configure_tls13_psk_finished(session, true);
        auto& protection = session.get_tls_protection();
        protection.reset_transcript_hash(&session);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        _test_case.assert(session.register_certificate_request_context(completed_context, true), __FUNCTION__, "register the request completed by this response");
        _test_case.assert(session.register_certificate_request_context(outstanding_context, true), __FUNCTION__, "register a separate outstanding request");
        _test_case.assert(session.set_certificate_request_signature_algorithms(completed_context, completed_algorithms), __FUNCTION__,
                          "store the completed request's signature policy");
        _test_case.assert(session.set_certificate_request_signature_algorithms(outstanding_context, outstanding_algorithms), __FUNCTION__,
                          "store the other request's independent signature policy");
        session.set_pha_certificate_response(completed_context, true);
        session.mark_pha_certificate_response_certificate();
        session.mark_pha_certificate_response_certificate_verified();
        auto& secrets = protection.get_secrets();
        secrets.assign(tls_secret_t::client_hello_random, binary_t(32, 0xa1));
        secrets.assign(tls_secret_t::server_hello_random, binary_t(32, 0xb2));
        secrets.assign(tls_secret_t::client_verifydata, binary_t(32, 0xc3));
        session.get_keyvalue().set(session_handshake_finished, 1);
        session.set_recordno(from_client, 13);
        session.set_recordno(from_server, 17);
    };

    tls_session writer;
    tls_session reader;
    tls_session expected;
    configure_pha_response(writer);
    configure_pha_response(reader);
    configure_tls13_psk_finished(expected, true);
    expected.get_tls_protection().reset_transcript_hash(&expected);

    auto& expected_protection = expected.get_tls_protection();
    tls_secret_t expected_secret{};
    binary_t expected_verify_data;
    hash_algorithm_t hash_algorithm = tls_advisor::get_instance()->algof_hash(0x1301);
    return_t ret = expected_protection.calc_finished(from_client, hash_algorithm, 32, expected_secret, expected_verify_data, tls_secret_t::c_ap_traffic);
    _test_case.test(ret, __FUNCTION__, "calculate the expected PHA Finished with client application traffic secret");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(tls_secret_t::c_ap_traffic == expected_secret, __FUNCTION__, "identify client application traffic secret as the expected Finished key source");

    tls_handshake_finished outgoing_finished(&writer);
    binary_t finished_wire;
    ret = outgoing_finished.write(from_client, finished_wire);
    _test_case.test(ret, __FUNCTION__, "write Client Finished for the active PHA response");
    if (errorcode_t::success != ret || finished_wire.size() < expected_verify_data.size()) {
        return;
    }

    binary_t actual_verify_data(finished_wire.end() - expected_verify_data.size(), finished_wire.end());
    _test_case.assert(expected_verify_data == actual_verify_data, __FUNCTION__,
                      "generate PHA verify_data from client_application_traffic_secret_0 rather than client_handshake_traffic_secret");
    {
        const auto& secrets = writer.get_tls_protection().get_secrets();
        _test_case.assert(binary_t(32, 0x44) == secrets.get(tls_secret_t::c_ap_traffic), __FUNCTION__,
                          "preserve the client application traffic secret after PHA Finished");
        _test_case.assert(binary_t(32, 0x33) == secrets.get(tls_secret_t::s_ap_traffic), __FUNCTION__,
                          "preserve the server application traffic secret after PHA Finished");
        _test_case.assert(binary_t(32, 0x22) == secrets.get(tls_secret_t::c_hs_traffic), __FUNCTION__, "preserve the client handshake traffic secret after PHA Finished");
        _test_case.assert(binary_t(32, 0x11) == secrets.get(tls_secret_t::s_hs_traffic), __FUNCTION__, "preserve the server handshake traffic secret after PHA Finished");
        _test_case.assert(binary_t(32, 0xa1) == secrets.get(tls_secret_t::client_hello_random), __FUNCTION__, "retain ClientHello random across PHA Finished");
        _test_case.assert(binary_t(32, 0xb2) == secrets.get(tls_secret_t::server_hello_random), __FUNCTION__, "retain ServerHello random across PHA Finished");
        _test_case.assert(binary_t(32, 0xc3) == secrets.get(tls_secret_t::client_verifydata), __FUNCTION__,
                          "preserve initial-handshake client verify_data across PHA Finished");
        _test_case.assert(1 == writer.get_keyvalue().get(session_handshake_finished), __FUNCTION__, "preserve initial-handshake completion state");
        _test_case.assert(13 == writer.get_recordno(from_client), __FUNCTION__, "preserve client application record number after PHA Finished write");
        _test_case.assert(17 == writer.get_recordno(from_server), __FUNCTION__, "preserve server application record number after PHA Finished write");
        _test_case.assert(false == writer.is_pha_certificate_response_active(), __FUNCTION__, "retire the active PHA response after successful Finished serialization");
        _test_case.assert(false == writer.has_pending_certificate_request_context(completed_context), __FUNCTION__,
                          "complete only the request context answered by this Finished");
        _test_case.assert(true == writer.has_pending_certificate_request_context(outstanding_context), __FUNCTION__, "preserve another outstanding PHA request");
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::certificate_verify);
        outgoing_finished.run_scheduled(from_client);
        _test_case.assert(13 == writer.get_recordno(from_client), __FUNCTION__, "do not reset the client record number if PHA Finished scheduling is invoked");
        _test_case.assert(tls_handshake_type_t::certificate_verify == writer.get_session_info(from_client).get_status(), __FUNCTION__,
                          "do not replace the initial client Finished status in the PHA scheduling path");
        _test_case.assert((session_status_client_finished | session_status_server_finished) ==
                              (writer.get_session_status() & (session_status_client_finished | session_status_server_finished)),
                          __FUNCTION__, "preserve both initial-handshake Finished status bits");
        _test_case.assert(true == writer.is_expected_pha_certificate_response_message(tls_handshake_type_t::key_update), __FUNCTION__,
                          "allow later handshake messages after completing this PHA response");
        writer.set_pha_certificate_response(completed_context, true);
        std::vector<tls_sigscheme_t> completed_policy;
        _test_case.assert(false == writer.get_pha_certificate_response_signature_algorithms(completed_policy), __FUNCTION__,
                          "retire the completed request's signature policy");
        writer.set_pha_certificate_response(outstanding_context, true);
        std::vector<tls_sigscheme_t> outstanding_policy;
        _test_case.assert(true == writer.get_pha_certificate_response_signature_algorithms(outstanding_policy) && (outstanding_algorithms == outstanding_policy),
                          __FUNCTION__, "preserve the other outstanding request's signature policy");
    }

    tls_handshake_finished incoming_finished(&reader);
    size_t pos = 0;
    ret = incoming_finished.read(from_client, finished_wire.data(), finished_wire.size(), pos);
    _test_case.test(ret, __FUNCTION__, "verify the peer Client Finished for the independently initialized PHA response");
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept PHA Finished authenticated with the client application traffic secret");
    {
        const auto& secrets = reader.get_tls_protection().get_secrets();
        _test_case.assert(binary_t(32, 0x44) == secrets.get(tls_secret_t::c_ap_traffic), __FUNCTION__,
                          "preserve the peer client application traffic secret after PHA Finished");
        _test_case.assert(binary_t(32, 0x33) == secrets.get(tls_secret_t::s_ap_traffic), __FUNCTION__,
                          "preserve the peer server application traffic secret after PHA Finished");
        _test_case.assert(binary_t(32, 0x22) == secrets.get(tls_secret_t::c_hs_traffic), __FUNCTION__,
                          "preserve the peer client handshake traffic secret after PHA Finished");
        _test_case.assert(binary_t(32, 0x11) == secrets.get(tls_secret_t::s_hs_traffic), __FUNCTION__,
                          "preserve the peer server handshake traffic secret after PHA Finished");
        _test_case.assert(binary_t(32, 0xa1) == secrets.get(tls_secret_t::client_hello_random), __FUNCTION__, "retain peer ClientHello random across PHA Finished");
        _test_case.assert(binary_t(32, 0xb2) == secrets.get(tls_secret_t::server_hello_random), __FUNCTION__, "retain peer ServerHello random across PHA Finished");
        _test_case.assert(binary_t(32, 0xc3) == secrets.get(tls_secret_t::client_verifydata), __FUNCTION__,
                          "preserve initial-handshake client verify_data across PHA Finished");
        _test_case.assert(1 == reader.get_keyvalue().get(session_handshake_finished), __FUNCTION__, "preserve peer initial-handshake completion state");
        _test_case.assert(13 == reader.get_recordno(from_client), __FUNCTION__, "preserve peer client application record number after PHA Finished read");
        _test_case.assert(17 == reader.get_recordno(from_server), __FUNCTION__, "preserve peer server application record number after PHA Finished read");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "retire the peer PHA response after successful Finished verification");
        _test_case.assert(false == reader.has_pending_certificate_request_context(completed_context), __FUNCTION__,
                          "complete the peer request context authenticated by this Finished");
        _test_case.assert(true == reader.has_pending_certificate_request_context(outstanding_context), __FUNCTION__, "preserve the peer's other outstanding PHA request");
        reader.get_session_info(from_client).set_status(tls_handshake_type_t::certificate_verify);
        incoming_finished.run_scheduled(from_client);
        _test_case.assert(13 == reader.get_recordno(from_client), __FUNCTION__, "do not reset the peer client record number if PHA Finished scheduling is invoked");
        _test_case.assert(tls_handshake_type_t::certificate_verify == reader.get_session_info(from_client).get_status(), __FUNCTION__,
                          "do not replace the peer initial client Finished status in the PHA scheduling path");
        _test_case.assert((session_status_client_finished | session_status_server_finished) ==
                              (reader.get_session_status() & (session_status_client_finished | session_status_server_finished)),
                          __FUNCTION__, "preserve both peer initial-handshake Finished status bits");
        _test_case.assert(true == reader.is_expected_pha_certificate_response_message(tls_handshake_type_t::key_update), __FUNCTION__,
                          "allow later peer handshake messages after completing this PHA response");
        reader.set_pha_certificate_response(completed_context, true);
        std::vector<tls_sigscheme_t> completed_policy;
        _test_case.assert(false == reader.get_pha_certificate_response_signature_algorithms(completed_policy), __FUNCTION__,
                          "retire the completed peer request's signature policy");
        reader.set_pha_certificate_response(outstanding_context, true);
        std::vector<tls_sigscheme_t> outstanding_policy;
        _test_case.assert(true == reader.get_pha_certificate_response_signature_algorithms(outstanding_policy) && (outstanding_algorithms == outstanding_policy),
                          __FUNCTION__, "preserve the other peer request's signature policy");
    }
}

void test_tls13_pha_finished_failure_keeps_request_pending() {
    // Scenario under test: TLS 1.3 PHA Finished authentication failure retains the active response and pending request.
    // Action: keep a PHA request pending when peer Finished authentication fails.
    // Inputs/preconditions: independent TLS 1.3 sessions with one pending request and an active, verified Certificate response.
    // Execution: serialize a valid PHA Finished, corrupt only verify_data, and process it at the peer.
    // Expected: reject Finished and retain the active response, pending request, and correlated signature policy.
    // Exclusions: successful response retirement, multiple outstanding requests, and protected-record orchestration.
    _test_case.begin("TLS 1.3 failed PHA Finished keeps its request pending");

    const binary_t request_context{0x31, 0x32};
    const std::vector<tls_sigscheme_t> signature_algorithms{tls_sigscheme_t::rsa_pss_rsae_sha256};
    auto configure = [&](tls_session& session) -> void {
        configure_tls13_psk_finished(session, true);
        auto& protection = session.get_tls_protection();
        protection.reset_transcript_hash(&session);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        _test_case.assert(session.register_certificate_request_context(request_context, true), __FUNCTION__, "register the pending PHA request");
        _test_case.assert(session.set_certificate_request_signature_algorithms(request_context, signature_algorithms), __FUNCTION__,
                          "store the pending request's signature policy");
        session.set_pha_certificate_response(request_context, true);
        session.mark_pha_certificate_response_certificate();
        session.mark_pha_certificate_response_certificate_verified();
    };

    tls_session writer;
    tls_session reader;
    configure(writer);
    configure(reader);

    tls_handshake_finished outgoing_finished(&writer);
    binary_t finished_wire;
    return_t ret = outgoing_finished.write(from_client, finished_wire);
    _test_case.test(ret, __FUNCTION__, "serialize a valid PHA Finished for the negative-path fixture");
    if (errorcode_t::success != ret || finished_wire.empty()) {
        return;
    }

    finished_wire.back() ^= 0x01;
    tls_handshake_finished incoming_finished(&reader);
    size_t pos = 0;
    ret = incoming_finished.read(from_client, finished_wire.data(), finished_wire.size(), pos);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject PHA Finished with corrupted verify_data");
    _test_case.assert(true == reader.is_pha_certificate_response_active(), __FUNCTION__, "retain the active response after Finished verification failure");
    _test_case.assert(true == reader.has_pending_certificate_request_context(request_context), __FUNCTION__,
                      "do not retire the request before Finished authentication succeeds");
    std::vector<tls_sigscheme_t> retained_algorithms;
    _test_case.assert(true == reader.get_pha_certificate_response_signature_algorithms(retained_algorithms) && (signature_algorithms == retained_algorithms),
                      __FUNCTION__, "retain the request-correlated signature policy after Finished failure");
    _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::decrypt_error), __FUNCTION__,
                      "queue exactly one fatal decrypt_error for invalid PHA Finished verify_data");
}

void test_tls13_pha_finished_requires_certificate_verify_after_nonempty_certificate() {
    // Scenario under test: TLS 1.3 PHA Finished is rejected when a non-empty Certificate response omits CertificateVerify.
    // Action: reject PHA Finished when the active response supplied a certificate but omitted CertificateVerify.
    // Inputs/preconditions: independently initialized TLS 1.3 sessions, both main-handshake Finished states set,
    // and an active PHA response whose Certificate list was non-empty.
    // Execution: attempt to write and read Client Finished without marking the PHA CertificateVerify complete.
    // Expected: both paths return handshake_failure, emit no Finished bytes on write, and queue fatal unexpected_message.
    // Exclusions: empty-Certificate decline, invalid CertificateVerify signatures, and PHA request completion.
    _test_case.begin("TLS 1.3 PHA Finished requires CertificateVerify after a non-empty Certificate");

    auto configure_missing_certificate_verify = [](tls_session& session) -> void {
        configure_tls13_psk_finished(session, true);
        session.get_tls_protection().reset_transcript_hash(&session);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.set_pha_certificate_response(binary_t{0x41, 0x42}, true);
        session.mark_pha_certificate_response_certificate();
    };

    {
        tls_session writer;
        configure_missing_certificate_verify(writer);

        tls_handshake_finished outgoing_finished(&writer);
        binary_t finished_wire;
        return_t ret = outgoing_finished.write(from_client, finished_wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "refuse to serialize Client Finished before PHA CertificateVerify");
        _test_case.assert(finished_wire.empty(), __FUNCTION__, "emit no Finished bytes when PHA CertificateVerify is missing");
        _test_case.assert(1 == test_count_fatal_alert(writer, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message on the writer");
    }

    {
        tls_session reader;
        configure_missing_certificate_verify(reader);

        binary_t finished_wire(4 + 32, 0x00);
        finished_wire[0] = static_cast<byte_t>(tls_handshake_type_t::finished);
        finished_wire[1] = 0x00;
        finished_wire[2] = 0x00;
        finished_wire[3] = 0x20;

        tls_handshake_finished incoming_finished(&reader);
        size_t pos = 0;
        return_t ret = incoming_finished.read(from_client, finished_wire.data(), finished_wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject peer Client Finished before PHA CertificateVerify");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message on the reader");
    }
}

void test_tls13_pha_response_rejects_interleaved_handshake_messages() {
    // Scenario under test: TLS 1.3 PHA response rejects an interleaved handshake message before CertificateVerify or Finished.
    // Action: reject a client handshake message inserted inside a PHA Certificate response.
    // Inputs/preconditions: TLS 1.3 sessions with both main-handshake Finished states set and an active PHA response.
    // Execution: attempt to write and read KeyUpdate before the required CertificateVerify or Finished.
    // Expected: both paths return handshake_failure, emit no writer bytes, and queue one fatal unexpected_message.
    // Exclusions: application-data interleaving, response-context retirement, and KeyUpdate processing itself.
    _test_case.begin("TLS 1.3 PHA response rejects interleaved handshake messages");

    auto configure_active_response = [](tls_session& session, bool certificate_present, bool certificate_verified) -> void {
        configure_tls13_psk_finished(session, true);
        session.get_tls_protection().reset_transcript_hash(&session);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.set_pha_certificate_response(binary_t{0x51, 0x52}, certificate_present);
        session.mark_pha_certificate_response_certificate();
        if (certificate_verified) {
            session.mark_pha_certificate_response_certificate_verified();
        }
    };

    {
        tls_session writer;
        configure_active_response(writer, true, false);

        tls_handshake_unknown interleaved(tls_handshake_type_t::key_update, &writer);
        binary_t wire;
        return_t ret = interleaved.write(from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "refuse KeyUpdate between a non-empty PHA Certificate and CertificateVerify");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no bytes for an interleaved writer message");
        _test_case.assert(1 == test_count_fatal_alert(writer, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for the writer");
    }

    {
        tls_session reader;
        configure_active_response(reader, true, false);

        binary_t wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00};
        size_t pos = 0;
        tls_handshake_unknown interleaved(tls_handshake_type_t::key_update, &reader);
        return_t ret = interleaved.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject KeyUpdate between a non-empty PHA Certificate and CertificateVerify");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for the reader");
    }

    {
        tls_session writer;
        configure_active_response(writer, true, true);

        tls_handshake_unknown interleaved(tls_handshake_type_t::key_update, &writer);
        binary_t wire;
        return_t ret = interleaved.write(from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "refuse KeyUpdate between CertificateVerify and PHA Finished");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no bytes after the PHA CertificateVerify phase");
        _test_case.assert(1 == test_count_fatal_alert(writer, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message after CertificateVerify");
    }

    {
        tls_session reader;
        configure_active_response(reader, true, true);

        binary_t wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00};
        size_t pos = 0;
        tls_handshake_unknown interleaved(tls_handshake_type_t::key_update, &reader);
        return_t ret = interleaved.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject KeyUpdate between CertificateVerify and PHA Finished");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message after CertificateVerify");
    }

    {
        tls_session writer;
        configure_active_response(writer, false, false);

        tls_handshake_unknown interleaved(tls_handshake_type_t::key_update, &writer);
        binary_t wire;
        return_t ret = interleaved.write(from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "refuse KeyUpdate between an empty PHA Certificate and Finished");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no bytes in an empty-Certificate response");
        _test_case.assert(1 == test_count_fatal_alert(writer, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for an empty-Certificate response");
    }

    {
        tls_session reader;
        configure_active_response(reader, false, false);

        binary_t wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00};
        size_t pos = 0;
        tls_handshake_unknown interleaved(tls_handshake_type_t::key_update, &reader);
        return_t ret = interleaved.read(from_client, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject KeyUpdate between an empty PHA Certificate and Finished");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for an empty-Certificate response");
    }
}
