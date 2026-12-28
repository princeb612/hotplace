/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_post_handshake_auth.cpp
 * @author GPT
 * @desc   Dispatcher and tests for TLS 1.3 PHA response context, request lifecycle, and composer behavior.
 */

#include "testcase_gpt_common.hpp"

void test_tls13_post_handshake_certificate_authentication_composer();
void test_tls13_pha_client_composer_accepts_ticket_resumption();
void test_tls13_post_handshake_certificate_request_composer();
void run_tls13_post_handshake_certificate_request_gate_cases();
void test_tls13_certificate_request_post_handshake_offer_gate();
void test_tls13_certificate_request_allows_psk_post_handshake_when_offered();
void test_tls13_certificate_request_rejects_psk_post_handshake_without_offer();

void test_tls13_pha_certificate_context_and_empty_decline() {
    // Scenario under test: TLS 1.3 PHA Certificate response context and empty-list decline.
    // Action: serialize and parse an empty client Certificate against a pending request.
    // Expected: echo the exact request_context and retain the request until Finished.

    _test_case.begin("TLS 1.3 PHA Certificate echoes context and permits empty decline");

    const binary_t request_context{0x50, 0x48};
    const auto configure_pha_session = [&](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_3);
        session.get_tls_protection().set_cipher_suite(0x1301);
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_server_hello);
        session.update_session_status(session_status_encrypted_extensions);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
    };

    {
        tls_session writer;
        configure_pha_session(writer);
        _test_case.assert(writer.register_certificate_request_context(request_context, true), __FUNCTION__, "register pending PHA request");
        tls_handshake_certificate certificate(&writer);
        certificate.set_request_context(request_context);

        binary_t wire;
        return_t ret = certificate.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "serialize an empty client Certificate as an authentication decline");
        const binary_t expected{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x50, 0x48, 0x00, 0x00, 0x00};
        _test_case.assert(expected == wire, __FUNCTION__, "echo request_context and encode an empty certificate_list");
        _test_case.assert(writer.has_pending_certificate_request_context(request_context), __FUNCTION__, "keep the PHA request pending until its Finished response");
    }

    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register expected PHA request context");
        const binary_t wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x50, 0x48, 0x00, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_client, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept empty client Certificate with matching pending context");
        if (nullptr != parsed) {
            auto certificate = static_cast<tls_handshake_certificate*>(parsed);
            _test_case.assert(request_context == certificate->get_request_context(), __FUNCTION__, "retain the echoed request_context");
            parsed->release();
        }
        _test_case.assert(reader.has_pending_certificate_request_context(request_context), __FUNCTION__,
                          "do not complete the request before the mandatory Finished message");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "record the active PHA response after Certificate");
        _test_case.assert(false == reader.pha_certificate_response_has_certificate(), __FUNCTION__, "record that the PHA Certificate response declined authentication");
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_client), __FUNCTION__, "do not queue a fatal alert for an empty client Certificate");

        // CertificateVerify is omitted when the Certificate list is empty.
        const binary_t certificate_verify_wire{(byte_t)tls_handshake_type_t::certificate_verify, 0x00, 0x00, 0x04, 0x08, 0x04, 0x00, 0x00};
        pos = 0;
        auto certificate_verify = tls_handshake::read(&reader, from_client, certificate_verify_wire.data(), certificate_verify_wire.size(), pos);
        _test_case.assert(nullptr == certificate_verify, __FUNCTION__, "reject CertificateVerify after an empty PHA Certificate");
        if (nullptr != certificate_verify) {
            certificate_verify->release();
        }
        std::set<tls_alertdesc_t> certificate_verify_alerts;
        size_t certificate_verify_alert_count = test_collect_fatal_alerts(reader, from_client, certificate_verify_alerts);
        _test_case.assert(1 == certificate_verify_alert_count && certificate_verify_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message},
                          __FUNCTION__, "queue exactly fatal unexpected_message for CertificateVerify after an empty PHA Certificate");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain pending PHA request context until the protected fatal alert is flushed");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "retain active PHA response state until the protected fatal alert is flushed");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "preserve handshake status until the protected fatal alert is flushed");

        // Direct parser coverage has no socket layer; model its post-flush cleanup.
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire pending PHA request contexts after fatal-alert flush cleanup");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "clear active PHA response state after fatal-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after fatal-alert flush cleanup");
    }

    {
        tls_session writer;
        configure_pha_session(writer);
        _test_case.assert(writer.register_certificate_request_context(request_context, true), __FUNCTION__, "register pending PHA request for writer-side ordering test");
        tls_handshake_certificate certificate(&writer);
        certificate.set_request_context(request_context);
        binary_t certificate_wire;
        return_t ret = certificate.write(from_client, certificate_wire);
        _test_case.test(ret, __FUNCTION__, "serialize empty PHA Certificate before writer-side CertificateVerify test");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_handshake_certificate_verify certificate_verify(&writer);
        binary_t certificate_verify_wire;
        ret = certificate_verify.write(from_client, certificate_verify_wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "refuse to serialize CertificateVerify after an empty PHA Certificate");
        _test_case.assert(certificate_verify_wire.empty(), __FUNCTION__, "emit no CertificateVerify bytes after an empty PHA Certificate");
        std::set<tls_alertdesc_t> writer_alerts;
        size_t writer_alert_count = test_collect_fatal_alerts(writer, from_client, writer_alerts);
        _test_case.assert(1 == writer_alert_count && writer_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unexpected_message}, __FUNCTION__,
                          "queue exactly fatal unexpected_message for writer-side CertificateVerify ordering");
        _test_case.assert(writer.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire pending PHA request contexts after the writer-side fatal ordering violation");
        _test_case.assert(false == writer.is_pha_certificate_response_active(), __FUNCTION__,
                          "clear writer-side active PHA response state after the fatal ordering violation");
        _test_case.assert(0 == writer.get_session_status(), __FUNCTION__, "reset writer-side handshake status after the fatal ordering violation");
    }

    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register the expected context before mismatch test");
        const binary_t mismatched_wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x4e, 0x4f, 0x00, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_client, mismatched_wire.data(), mismatched_wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a Certificate whose request_context does not match a pending request");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(reader, from_client, fatal_alerts);
        _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                          "queue exactly one fatal illegal_parameter for a mismatched PHA request_context");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain the pending PHA request context until the protected fatal alert is flushed");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "do not activate a PHA response for a mismatched request_context");
        _test_case.assert(0 != (reader.get_session_status() & session_status_server_hello), __FUNCTION__,
                          "preserve TLS 1.3 one-RTT protection until the protected fatal alert is flushed");
        _test_case.assert(0 != reader.get_session_status(), __FUNCTION__, "preserve handshake status until the protected fatal alert is flushed");

        // Direct parser coverage has no socket layer; model its post-flush cleanup.
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire pending PHA request contexts after fatal-alert flush cleanup");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "clear active PHA response state after fatal-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset handshake status after fatal-alert flush cleanup");
    }

    // Malformed TLS 1.3 PHA Certificate bodies must keep one-RTT state
    // available until the socket layer serializes the queued protected alert.
    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register PHA request before truncated Certificate body");
        const binary_t truncated_wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x05, 0x02, 0x50, 0x48, 0x00, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_client, truncated_wire.data(), truncated_wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a PHA Certificate with a truncated certificate_list length");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(reader, from_client, alerts);
        _test_case.assert(1 == count && alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                          "queue exactly fatal decode_error for a truncated PHA Certificate body");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain the pending PHA request after truncated body rejection until alert flush");
        _test_case.assert(0 != (reader.get_session_status() & session_status_server_hello), __FUNCTION__,
                          "retain TLS 1.3 one-RTT protection after truncated body rejection");
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire the pending request after modeled protected-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset session status after modeled alert flush cleanup");
    }

    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register PHA request before malformed certificate entry");
        const binary_t malformed_list_wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x07, 0x02, 0x50, 0x48, 0x00, 0x00, 0x01, 0x00};
        size_t pos = 0;
        auto parsed = tls_handshake::read(&reader, from_client, malformed_list_wire.data(), malformed_list_wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject a PHA Certificate with a certificate entry shorter than its length field");
        if (nullptr != parsed) {
            parsed->release();
        }
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(reader, from_client, alerts);
        _test_case.assert(1 == count && alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                          "queue exactly fatal decode_error for a malformed PHA certificate_list entry");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain the pending PHA request after certificate_list rejection until alert flush");
        _test_case.assert(0 != (reader.get_session_status() & session_status_server_hello), __FUNCTION__,
                          "retain TLS 1.3 one-RTT protection after certificate_list rejection");
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire the pending request after modeled protected-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset session status after modeled alert flush cleanup");
    }

    // A malformed PHA Finished body must retain one-RTT protection until
    // the socket layer serializes the protected fatal alert.
    {
        tls_session reader;
        configure_pha_session(reader);
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register PHA request before malformed Finished body");
        const binary_t certificate_wire{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x50, 0x48, 0x00, 0x00, 0x00};
        size_t pos = 0;
        auto certificate = tls_handshake::read(&reader, from_client, certificate_wire.data(), certificate_wire.size(), pos);
        _test_case.assert(nullptr != certificate, __FUNCTION__, "accept empty PHA Certificate before malformed Finished");
        if (nullptr != certificate) {
            certificate->release();
        }
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "activate PHA response before malformed Finished parsing");

        const binary_t malformed_finished_wire{(byte_t)tls_handshake_type_t::finished, 0x00, 0x00, 0x01, 0x00};
        pos = 0;
        auto finished = tls_handshake::read(&reader, from_client, malformed_finished_wire.data(), malformed_finished_wire.size(), pos);
        _test_case.assert(nullptr == finished, __FUNCTION__, "reject a PHA Finished body shorter than verify_data");
        if (nullptr != finished) {
            finished->release();
        }
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(reader, from_client, alerts);
        _test_case.assert(1 == count && alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                          "queue exactly fatal decode_error for a truncated PHA Finished body");
        _test_case.assert(reader.get_pending_certificate_request_contexts() == std::vector<binary_t>{request_context}, __FUNCTION__,
                          "retain the pending PHA request until the protected Finished-decode alert is flushed");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__,
                          "retain active PHA response state until the protected Finished-decode alert is flushed");
        _test_case.assert(0 != (reader.get_session_status() & session_status_server_hello), __FUNCTION__,
                          "retain TLS 1.3 one-RTT protection after malformed PHA Finished");
        reader.reset_session_status();
        _test_case.assert(reader.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire the pending PHA request after modeled protected-alert flush cleanup");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__,
                          "clear active PHA response state after modeled protected-alert flush cleanup");
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "reset session status after modeled protected-alert flush cleanup");
    }

    {
        tls_session writer;
        configure_pha_session(writer);
        tls_handshake_certificate certificate(&writer);
        certificate.set_request_context(request_context);
        binary_t wire;
        return_t ret = certificate.write(from_client, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize a PHA response without a pending request");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no bytes when no pending request matches");
    }
}

void test_tls13_pha_certificate_request_signature_policy_correlation() {
    // Scenario under test: multiple outstanding PHA requests retain independent signature and certificate-signature policies.
    // Action: issue two requests with different lists and sign/verify responses out of order.
    // Expected: each policy remains correlated with the request_context echoed in its Certificate.
    _test_case.begin("TLS 1.3 PHA CertificateRequest signature policy correlation");

    EVP_PKEY_CTX* keygen = nullptr;
    EVP_PKEY* pkey = nullptr;
    bool key_generated = false;
    {
        timescope elapsed(_test_case, "keygen");
        keygen = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        key_generated =
            (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen)) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen, 2048)) && (1 == EVP_PKEY_keygen(keygen, &pkey));
    }
    if (nullptr != keygen) {
        EVP_PKEY_CTX_free(keygen);
    }
    _test_case.assert(key_generated, __FUNCTION__, "generate RSA key for PHA CertificateVerify");
    if (false == key_generated) {
        if (nullptr != pkey) {
            EVP_PKEY_free(pkey);
        }
        return;
    }

    const binary_t first_context{0xa1, 0x01};
    const binary_t second_context{0xb2, 0x02};
    const tls_sigscheme_t first_scheme = tls_sigscheme_t::rsa_pss_rsae_sha256;
    const tls_sigscheme_t second_scheme = tls_sigscheme_t::rsa_pss_rsae_sha384;
    const tls_sigscheme_t first_certificate_scheme = tls_sigscheme_t::rsa_pkcs1_sha256;
    const tls_sigscheme_t second_certificate_scheme = tls_sigscheme_t::rsa_pss_rsae_sha384;
    const auto configure_pha_session = [&](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_3);
        session.get_tls_protection().set_cipher_suite(0x1301);
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_server_hello);
        session.update_session_status(session_status_encrypted_extensions);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_keyvalue().set(session_client_post_handshake_auth, 1);
    };
    const auto write_request = [&](tls_session& session, const binary_t& context, tls_sigscheme_t scheme, tls_sigscheme_t certificate_scheme,
                                   binary_t& wire) -> return_t {
        tls_handshake_certificate_request request(&session);
        request.set_request_context(context);
        auto algorithms = new tls_extension_signature_algorithms(&request);
        algorithms->add(scheme);
        request.get_extensions().add(algorithms);
        auto certificate_algorithms = new tls_extension_signature_algorithms_cert(&request);
        certificate_algorithms->add(certificate_scheme);
        request.get_extensions().add(certificate_algorithms);
        return request.write(from_server, wire);
    };

    tls_session signer;
    configure_pha_session(signer);
    binary_t first_request;
    binary_t second_request;
    return_t ret;
    {
        timescope elapsed(_test_case, "reqwrite");
        ret = write_request(signer, first_context, first_scheme, first_certificate_scheme, first_request);
    }
    _test_case.test(ret, __FUNCTION__, "write first PHA CertificateRequest with RSA-PSS-SHA256");
    if (errorcode_t::success != ret) {
        EVP_PKEY_free(pkey);
        return;
    }
    {
        timescope elapsed(_test_case, "reqwrite");
        ret = write_request(signer, second_context, second_scheme, second_certificate_scheme, second_request);
    }
    _test_case.test(ret, __FUNCTION__, "write second PHA CertificateRequest with RSA-PSS-SHA384");
    if (errorcode_t::success != ret) {
        EVP_PKEY_free(pkey);
        return;
    }

    std::vector<tls_sigscheme_t> retained_certificate_algorithms;
    _test_case.assert(signer.get_certificate_request_certificate_signature_algorithms(first_context, retained_certificate_algorithms) &&
                          retained_certificate_algorithms == std::vector<tls_sigscheme_t>{first_certificate_scheme},
                      __FUNCTION__, "retain the first request's certificate-signature policy");
    retained_certificate_algorithms.clear();
    _test_case.assert(signer.get_certificate_request_certificate_signature_algorithms(second_context, retained_certificate_algorithms) &&
                          retained_certificate_algorithms == std::vector<tls_sigscheme_t>{second_certificate_scheme},
                      __FUNCTION__, "retain the second request's distinct certificate-signature policy");

    tls_sigscheme_t second_selected = tls_sigscheme_t::unknown;
    binary_t second_signature;
    signer.set_pha_certificate_response(second_context, true);
    retained_certificate_algorithms.clear();
    _test_case.assert(signer.get_pha_certificate_response_certificate_signature_algorithms(retained_certificate_algorithms) &&
                          retained_certificate_algorithms == std::vector<tls_sigscheme_t>{second_certificate_scheme},
                      __FUNCTION__, "select the second request's certificate-signature policy by active response context");
    testable_tls_handshake_certificate_verify second_signer(&signer);
    {
        timescope elapsed(_test_case, "sign");
        ret = second_signer.sign_for_test(pkey, from_client, second_selected, second_signature);
    }
    _test_case.test(ret, __FUNCTION__, "answer the second request before the first request");
    _test_case.assert(second_scheme == second_selected, __FUNCTION__, "select the second request's SHA384 scheme");

    tls_sigscheme_t first_selected = tls_sigscheme_t::unknown;
    binary_t first_signature;
    signer.set_pha_certificate_response(first_context, true);
    retained_certificate_algorithms.clear();
    _test_case.assert(signer.get_pha_certificate_response_certificate_signature_algorithms(retained_certificate_algorithms) &&
                          retained_certificate_algorithms == std::vector<tls_sigscheme_t>{first_certificate_scheme},
                      __FUNCTION__, "restore the first request's certificate-signature policy for its response");
    testable_tls_handshake_certificate_verify first_signer(&signer);
    {
        timescope elapsed(_test_case, "sign");
        ret = first_signer.sign_for_test(pkey, from_client, first_selected, first_signature);
    }
    _test_case.test(ret, __FUNCTION__, "answer the first request after the second response");
    _test_case.assert(first_scheme == first_selected, __FUNCTION__, "select the first request's SHA256 scheme instead of the latest request's SHA384 scheme");

    tls_session verifier;
    configure_pha_session(verifier);
    size_t pos = 0;
    tls_handshake* parsed = nullptr;
    {
        timescope elapsed(_test_case, "parse");
        parsed = tls_handshake::read(&verifier, from_server, first_request.data(), first_request.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "parse the first PHA CertificateRequest");
        if (nullptr == parsed) {
            EVP_PKEY_free(pkey);
            return;
        }
        parsed->release();

        pos = 0;
        parsed = tls_handshake::read(&verifier, from_server, second_request.data(), second_request.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "parse the second PHA CertificateRequest");
        if (nullptr == parsed) {
            EVP_PKEY_free(pkey);
            return;
        }
        parsed->release();
    }

    retained_certificate_algorithms.clear();
    _test_case.assert(verifier.get_certificate_request_certificate_signature_algorithms(first_context, retained_certificate_algorithms) &&
                          retained_certificate_algorithms == std::vector<tls_sigscheme_t>{first_certificate_scheme},
                      __FUNCTION__, "parse and retain the first request's certificate-signature policy");
    retained_certificate_algorithms.clear();
    _test_case.assert(verifier.get_certificate_request_certificate_signature_algorithms(second_context, retained_certificate_algorithms) &&
                          retained_certificate_algorithms == std::vector<tls_sigscheme_t>{second_certificate_scheme},
                      __FUNCTION__, "parse and retain the second request's independent certificate-signature policy");

    {
        timescope elapsed(_test_case, "verify");
        verifier.set_pha_certificate_response(second_context, true);
        testable_tls_handshake_certificate_verify second_verifier(&verifier);
        ret = second_verifier.verify_for_test(pkey, from_client, second_selected, second_signature);
        _test_case.test(ret, __FUNCTION__, "verify the second response before the first response");

        verifier.set_pha_certificate_response(first_context, true);
        testable_tls_handshake_certificate_verify first_verifier(&verifier);
        ret = first_verifier.verify_for_test(pkey, from_client, first_selected, first_signature);
        _test_case.test(ret, __FUNCTION__, "verify the first response after the second response");
    }

    {
        timescope elapsed(_test_case, "reject");
        verifier.set_pha_certificate_response(first_context, true);
        testable_tls_handshake_certificate_verify mismatched_verifier(&verifier);
        ret = mismatched_verifier.verify_for_test(pkey, from_client, second_scheme, first_signature);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject a scheme offered only by the other outstanding request");
        std::set<tls_alertdesc_t> fatal_alerts;
        size_t fatal_count = test_collect_fatal_alerts(verifier, from_client, fatal_alerts);
        _test_case.assert(1 == fatal_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}, __FUNCTION__,
                          "queue exactly fatal illegal_parameter for a CertificateVerify scheme outside its correlated request");
        _test_case.assert(verifier.get_pending_certificate_request_contexts() == std::vector<binary_t>{first_context, second_context}, __FUNCTION__,
                          "retain pending PHA request contexts until the protected fatal alert is flushed");
        _test_case.assert(verifier.is_pha_certificate_response_active(), __FUNCTION__, "retain active PHA response state until the protected fatal alert is flushed");
        _test_case.assert(0 != verifier.get_session_status(), __FUNCTION__, "preserve handshake status until the protected fatal alert is flushed");

        // The direct verifier test has no socket layer to flush the alert. Model the
        // socket's post-flush retirement step explicitly, then verify full cleanup.
        verifier.reset_session_status();
        _test_case.assert(verifier.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire pending PHA request contexts after fatal-alert flush cleanup");
        _test_case.assert(false == verifier.is_pha_certificate_response_active(), __FUNCTION__, "clear active PHA response state after fatal-alert flush cleanup");
        _test_case.assert(0 == verifier.get_session_status(), __FUNCTION__, "reset handshake status after fatal-alert flush cleanup");

        // Scenario under test: an active PHA response has lost its correlated signature policy.
        // Expected: reject CertificateVerify with missing_extension and retire the unusable PHA response.
        tls_session missing_policy_verifier;
        configure_pha_session(missing_policy_verifier);
        bool registered_without_policy = missing_policy_verifier.register_certificate_request_context(second_context, true);
        _test_case.assert(registered_without_policy, __FUNCTION__, "register PHA request context without a signature-policy entry");
        missing_policy_verifier.set_pha_certificate_response(second_context, true);
        testable_tls_handshake_certificate_verify missing_policy_handshake(&missing_policy_verifier);
        ret = missing_policy_handshake.verify_for_test(pkey, from_client, second_scheme, second_signature);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject PHA CertificateVerify when its correlated signature policy is missing");
        std::set<tls_alertdesc_t> missing_policy_alerts;
        size_t missing_policy_alert_count = test_collect_fatal_alerts(missing_policy_verifier, from_client, missing_policy_alerts);
        _test_case.assert(1 == missing_policy_alert_count && missing_policy_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::missing_extension}, __FUNCTION__,
                          "queue exactly fatal missing_extension for a missing PHA signature policy");
        _test_case.assert(missing_policy_verifier.get_pending_certificate_request_contexts() == std::vector<binary_t>{second_context}, __FUNCTION__,
                          "retain pending PHA request context until the protected fatal alert is flushed");
        _test_case.assert(missing_policy_verifier.is_pha_certificate_response_active(), __FUNCTION__,
                          "retain active PHA response until the protected fatal alert is flushed");
        _test_case.assert(0 != missing_policy_verifier.get_session_status(), __FUNCTION__, "preserve handshake status until the protected fatal alert is flushed");

        // The direct verifier test has no socket layer to flush the alert. Model the
        // socket's post-flush retirement step explicitly, then verify full cleanup.
        missing_policy_verifier.reset_session_status();
        _test_case.assert(missing_policy_verifier.get_pending_certificate_request_contexts().empty(), __FUNCTION__,
                          "retire pending PHA request context after fatal-alert flush cleanup");
        _test_case.assert(false == missing_policy_verifier.is_pha_certificate_response_active(), __FUNCTION__,
                          "clear active PHA response after fatal-alert flush cleanup");
        _test_case.assert(0 == missing_policy_verifier.get_session_status(), __FUNCTION__, "reset handshake status after fatal-alert flush cleanup");

        // Scenario under test: a cryptographically invalid PHA CertificateVerify must
        // retain response state until the socket layer serializes the protected alert.
        tls_session signature_failure_verifier;
        configure_pha_session(signature_failure_verifier);
        pos = 0;
        parsed = tls_handshake::read(&signature_failure_verifier, from_server, second_request.data(), second_request.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "parse PHA CertificateRequest before testing signature failure");
        if (nullptr != parsed) {
            parsed->release();
        }
        signature_failure_verifier.set_pha_certificate_response(second_context, true);
        const uint32 status_before_signature_failure = signature_failure_verifier.get_session_status();
        binary_t invalid_pha_signature(second_signature);
        if (false == invalid_pha_signature.empty()) {
            invalid_pha_signature[0] ^= 0x01;
        }
        testable_tls_handshake_certificate_verify signature_failure_handshake(&signature_failure_verifier);
        ret = signature_failure_handshake.verify_for_test(pkey, from_client, second_scheme, invalid_pha_signature);
        _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "report cryptographic PHA CertificateVerify failure");
        std::set<tls_alertdesc_t> signature_failure_alerts;
        size_t signature_failure_alert_count = test_collect_fatal_alerts(signature_failure_verifier, from_client, signature_failure_alerts);
        _test_case.assert(1 == signature_failure_alert_count && signature_failure_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decrypt_error}, __FUNCTION__,
                          "queue exactly fatal decrypt_error for invalid PHA CertificateVerify signature");
        _test_case.assert(signature_failure_verifier.get_pending_certificate_request_contexts() == std::vector<binary_t>{second_context}, __FUNCTION__,
                          "retain pending PHA request context until protected fatal alert is flushed");
        _test_case.assert(signature_failure_verifier.is_pha_certificate_response_active(), __FUNCTION__,
                          "retain active PHA response until protected fatal alert is flushed");
        _test_case.assert(status_before_signature_failure != 0 && status_before_signature_failure == signature_failure_verifier.get_session_status(), __FUNCTION__,
                          "preserve handshake status until protected fatal alert is flushed");
    }

    EVP_PKEY_free(pkey);
}

void test_tls13_empty_certificate_list_direction_policy() {
    // Scenario under test: TLS 1.3 empty Certificate list direction policy.
    // Action: construct CertificateRequest for client authentication.
    // Expected: reject an empty server Certificate list.
    _test_case.begin("TLS 1.3 empty Certificate list direction policy");

    const binary_t empty_certificate_message{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00};

    tls_session server_reader;
    server_reader.get_tls_protection().set_tls_version(tls1_3);
    server_reader.update_session_status(session_status_client_hello);
    server_reader.update_session_status(session_status_server_hello);
    server_reader.update_session_status(session_status_encrypted_extensions);

    size_t pos = 0;
    auto parsed = tls_handshake::read(&server_reader, from_server, empty_certificate_message.data(), empty_certificate_message.size(), pos);
    _test_case.assert(nullptr == parsed, __FUNCTION__, "reject an empty server Certificate list");

    std::set<tls_alertdesc_t> fatal_alerts;
    size_t fatal_alert_count = test_collect_fatal_alerts(server_reader, from_server, fatal_alerts);
    _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}, __FUNCTION__,
                      "queue exactly one fatal decode_error");
    _test_case.assert(0 == server_reader.get_session_status(), __FUNCTION__, "reset handshake state and do not mark server certificate state after rejection");

    tls_session request_writer;
    request_writer.get_tls_protection().set_tls_version(tls1_3);
    request_writer.get_tls_protection().set_cipher_suite(0x1301);
    request_writer.update_session_status(session_status_client_hello);
    request_writer.update_session_status(session_status_server_hello);
    request_writer.update_session_status(session_status_encrypted_extensions);
    tls_handshake_certificate_request request(&request_writer);
    auto algorithms = new tls_extension_signature_algorithms(&request);
    algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
    request.get_extensions().add(algorithms);
    binary_t request_message;
    return_t ret = request.write(from_server, request_message);
    _test_case.test(ret, __FUNCTION__, "construct CertificateRequest for client authentication");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session client_reader;
    client_reader.get_tls_protection().set_tls_version(tls1_3);
    client_reader.get_tls_protection().set_cipher_suite(0x1301);
    client_reader.update_session_status(session_status_client_hello);
    client_reader.update_session_status(session_status_server_hello);
    client_reader.update_session_status(session_status_encrypted_extensions);

    pos = 0;
    auto parsed_request = tls_handshake::read(&client_reader, from_server, request_message.data(), request_message.size(), pos);
    _test_case.assert(nullptr != parsed_request, __FUNCTION__, "receive CertificateRequest before client Certificate");
    if (nullptr == parsed_request) {
        return;
    }
    parsed_request->release();

    pos = 0;
    parsed = tls_handshake::read(&client_reader, from_client, empty_certificate_message.data(), empty_certificate_message.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "allow an empty client Certificate list in response to CertificateRequest");
    if (nullptr != parsed) {
        parsed->release();
    }
    _test_case.assert(0 != (client_reader.get_session_status() & session_status_client_cert), __FUNCTION__, "complete the client Certificate message state transition");
    size_t client_fatal_alert_count = test_count_fatal_alerts(client_reader, from_client);
    _test_case.assert(0 == client_fatal_alert_count, __FUNCTION__, "do not queue a fatal alert for an empty client Certificate list");
}

void test_tls13_session_reset_retires_pha_context_state() {
    // Scenario under test: reset a TLS session after a PHA request has become active.
    // Action: reset handshake status after registering a request and its signature policy.
    // Expected: all connection-scoped PHA request and response state is retired together.

    _test_case.begin("TLS 1.3 session reset retires PHA context state");

    tls_session session;
    const binary_t request_context{0x52, 0x53, 0x54};
    const std::vector<tls_sigscheme_t> algorithms{tls_sigscheme_t::rsa_pss_rsae_sha256};
    const std::vector<tls_sigscheme_t> certificate_algorithms{tls_sigscheme_t::rsa_pkcs1_sha256};

    _test_case.assert(session.register_certificate_request_context(request_context, true), __FUNCTION__, "register a pending PHA request context");
    _test_case.assert(session.set_certificate_request_signature_algorithms(request_context, algorithms), __FUNCTION__, "associate the PHA request's signature policy");
    _test_case.assert(session.set_certificate_request_certificate_signature_algorithms(request_context, certificate_algorithms), __FUNCTION__,
                      "associate the PHA request's certificate-signature policy");
    session.set_pha_certificate_response(request_context, true);
    session.mark_pha_certificate_response_certificate();
    session.mark_pha_certificate_response_certificate_verified();

    _test_case.assert(session.is_pha_certificate_response_active(), __FUNCTION__, "activate the authenticated PHA response state before reset");
    _test_case.assert(session.pha_certificate_response_certificate_verified(), __FUNCTION__, "record CertificateVerify completion before reset");

    session.reset_session_status();

    _test_case.assert(session.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "retire all pending PHA request contexts on session reset");
    _test_case.assert(false == session.is_pha_certificate_response_active(), __FUNCTION__, "clear the active PHA response on session reset");
    _test_case.assert(false == session.pha_certificate_response_has_certificate(), __FUNCTION__, "clear the response certificate marker on session reset");
    _test_case.assert(false == session.pha_certificate_response_certificate_verified(), __FUNCTION__, "clear the response verification marker on session reset");

    std::vector<tls_sigscheme_t> retained_algorithms;
    _test_case.assert(false == session.get_certificate_request_signature_algorithms(request_context, retained_algorithms), __FUNCTION__,
                      "retire the request-specific signature policy on session reset");
    _test_case.assert(false == session.get_certificate_request_certificate_signature_algorithms(request_context, retained_algorithms), __FUNCTION__,
                      "retire the request-specific certificate-signature policy on session reset");
    _test_case.assert(session.register_certificate_request_context(request_context, true), __FUNCTION__,
                      "allow the same request_context on a fresh handshake after session reset");
}

void test_tls13_pending_certificate_request_context_lifecycle() {
    // Scenario under test: pending post-handshake CertificateRequest context tracking.
    // Action: register multiple contexts and complete them in a different order.
    // Expected: pending state is independent from connection-wide context uniqueness.
    _test_case.begin("TLS 1.3 pending CertificateRequest context lifecycle");

    tls_session session;
    binary_t first_context{0x01, 0x02};
    binary_t second_context{0x03, 0x04};

    _test_case.assert(session.register_certificate_request_context(binary_t(), false), __FUNCTION__,
                      "register the empty main-handshake context without making it a PHA response");
    _test_case.assert(session.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "do not expose a main-handshake CertificateRequest as pending PHA work");

    _test_case.assert(session.register_certificate_request_context(first_context, true), __FUNCTION__, "register the first PHA request as pending");
    _test_case.assert(session.register_certificate_request_context(second_context, true), __FUNCTION__, "register a second outstanding PHA request");
    const std::vector<tls_sigscheme_t> certificate_algorithms{tls_sigscheme_t::rsa_pkcs1_sha256};
    _test_case.assert(session.set_certificate_request_certificate_signature_algorithms(first_context, certificate_algorithms), __FUNCTION__,
                      "associate certificate-signature policy with the first pending request");
    _test_case.assert(session.set_certificate_request_certificate_signature_algorithms(second_context, certificate_algorithms), __FUNCTION__,
                      "associate certificate-signature policy with the second pending request");
    _test_case.assert(false == session.register_certificate_request_context(first_context, true), __FUNCTION__,
                      "reject a duplicate request context across the connection");

    auto pending = session.get_pending_certificate_request_contexts();
    _test_case.assert(2 == pending.size(), __FUNCTION__, "retain both outstanding PHA request contexts");
    if (2 == pending.size()) {
        _test_case.assert(first_context == pending[0], __FUNCTION__, "preserve the first pending request context");
        _test_case.assert(second_context == pending[1], __FUNCTION__, "preserve the second pending request context");
    }
    _test_case.assert(session.has_pending_certificate_request_context(first_context), __FUNCTION__, "find the first pending context");
    _test_case.assert(session.has_pending_certificate_request_context(second_context), __FUNCTION__, "find the second pending context");

    _test_case.assert(session.complete_pending_certificate_request_context(second_context), __FUNCTION__, "complete the second request before the first");
    std::vector<tls_sigscheme_t> completed_certificate_algorithms;
    _test_case.assert(false == session.get_certificate_request_certificate_signature_algorithms(second_context, completed_certificate_algorithms), __FUNCTION__,
                      "retire the completed request's certificate-signature policy");
    _test_case.assert(false == session.has_pending_certificate_request_context(second_context), __FUNCTION__, "remove a completed context from pending state");
    _test_case.assert(false == session.complete_pending_certificate_request_context(second_context), __FUNCTION__,
                      "reject a replayed completion for an already completed context");
    _test_case.assert(false == session.register_certificate_request_context(second_context, true), __FUNCTION__,
                      "retain connection-wide uniqueness after a response completes");

    pending = session.get_pending_certificate_request_contexts();
    _test_case.assert(1 == pending.size(), __FUNCTION__, "retain only the first outstanding context");
    if (1 == pending.size()) {
        _test_case.assert(first_context == pending[0], __FUNCTION__, "keep the uncompleted request pending");
    }

    _test_case.assert(session.complete_pending_certificate_request_context(first_context), __FUNCTION__, "complete the remaining request");
    _test_case.assert(session.get_pending_certificate_request_contexts().empty(), __FUNCTION__, "clear all pending PHA requests after completion");

    session.reset_certificate_request_contexts();
    _test_case.assert(session.register_certificate_request_context(first_context, true), __FUNCTION__, "reset connection context history for a fresh handshake");
    _test_case.assert(1 == session.get_pending_certificate_request_contexts().size(), __FUNCTION__, "reset clears both used and pending context collections");
}

void test_tls13_pha_certificate_request_certificate_signature_fallback() {
    // Scenario under test: RFC 9846 fallback for a PHA CertificateRequest without signature_algorithms_cert.
    // Action: serialize and parse a request containing only signature_algorithms.
    // Expected: the request-scoped certificate-signature policy falls back to signature_algorithms.
    _test_case.begin("TLS 1.3 PHA certificate-signature policy falls back when signature_algorithms_cert is absent");

    const binary_t request_context{0xc3, 0x03};
    const std::vector<tls_sigscheme_t> expected{tls_sigscheme_t::rsa_pss_rsae_sha256};
    const auto configure_pha_session = [&](tls_session& session) -> void {
        session.set_type(session_type_t::tls);
        session.get_tls_protection().set_tls_version(tls1_3);
        session.get_tls_protection().set_cipher_suite(0x1301);
        session.update_session_status(session_status_client_hello);
        session.update_session_status(session_status_server_hello);
        session.update_session_status(session_status_encrypted_extensions);
        session.update_session_status(session_status_server_finished);
        session.update_session_status(session_status_client_finished);
        session.get_keyvalue().set(session_client_post_handshake_auth, 1);
    };

    tls_session writer;
    configure_pha_session(writer);
    tls_handshake_certificate_request request(&writer);
    request.set_request_context(request_context);
    auto algorithms = new tls_extension_signature_algorithms(&request);
    algorithms->add(expected.front());
    request.get_extensions().add(algorithms);

    binary_t wire;
    return_t ret = request.write(from_server, wire);
    _test_case.test(ret, __FUNCTION__, "serialize a PHA CertificateRequest without signature_algorithms_cert");
    if (errorcode_t::success != ret) {
        return;
    }

    std::vector<tls_sigscheme_t> retained;
    _test_case.assert(writer.get_certificate_request_certificate_signature_algorithms(request_context, retained) && retained == expected,
                      __FUNCTION__, "use signature_algorithms as the request's certificate-signature fallback");
    writer.set_pha_certificate_response(request_context, true);
    retained.clear();
    _test_case.assert(writer.get_pha_certificate_response_certificate_signature_algorithms(retained) && retained == expected,
                      __FUNCTION__, "expose the fallback policy for the active PHA response");

    tls_session reader;
    configure_pha_session(reader);
    size_t pos = 0;
    auto parsed = tls_handshake::read(&reader, from_server, wire.data(), wire.size(), pos);
    _test_case.assert(nullptr != parsed, __FUNCTION__, "parse a PHA CertificateRequest without signature_algorithms_cert");
    if (nullptr != parsed) {
        parsed->release();
    }
    retained.clear();
    _test_case.assert(reader.get_certificate_request_certificate_signature_algorithms(request_context, retained) && retained == expected,
                      __FUNCTION__, "apply the fallback after parsing the PHA CertificateRequest");
    reader.set_pha_certificate_response(request_context, true);
    retained.clear();
    _test_case.assert(reader.get_pha_certificate_response_certificate_signature_algorithms(retained) && retained == expected,
                      __FUNCTION__, "select the parsed fallback policy by active request_context");
}

void testcase_gpt_post_handshake_auth() {
    // Request-context and Certificate response lifecycle invariants.
    test_tls13_pending_certificate_request_context_lifecycle();
    test_tls13_pha_certificate_context_and_empty_decline();
    test_tls13_empty_certificate_list_direction_policy();
    test_tls13_pha_certificate_request_signature_policy_correlation();
    test_tls13_pha_certificate_request_certificate_signature_fallback();
    test_tls13_session_reset_retires_pha_context_state();

    // Request ordering, context, offer, direction, and HRR gates precede composition.
    run_tls13_post_handshake_certificate_request_gate_cases();
    test_tls13_certificate_request_post_handshake_offer_gate();
    test_tls13_certificate_request_allows_psk_post_handshake_when_offered();
    test_tls13_certificate_request_rejects_psk_post_handshake_without_offer();

    // Compose the server request, then the authenticated client response and ticket-resumed response.
    test_tls13_post_handshake_certificate_request_composer();
    test_tls13_post_handshake_certificate_authentication_composer();
    test_tls13_pha_client_composer_accepts_ticket_resumption();
}
