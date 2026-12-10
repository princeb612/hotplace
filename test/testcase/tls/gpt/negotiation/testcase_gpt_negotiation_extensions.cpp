/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_extensions.cpp
 * @author GPT
 * @desc   TLS 1.2 ClientHello extension-offer capture and ServerHello response validation tests.
 */

#include "testcase_gpt_common.hpp"

static return_t test_build_tls12_server_hello_with_extension_response(tls_session& client, tls_session& server, tls_extension_type_t extension_type, bool offer_extension,
                                                                      binary_t& wire) {
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0xc02f);
    if (offer_extension) {
        client_hello->get_extensions().add(extension_type, from_client, client_hello, nullptr);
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
    tls_records incoming_client_hello;
    ret = incoming_client_hello.read(&server, from_client, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }

    // Keep the synthetic server writer independent from the client's parsed
    // ClientHello offer so the client can exercise receive-side rejection.
    if (false == offer_extension) {
        server.get_tls_protection().get_protection_context().add_client_hello_extension_type(static_cast<uint16>(extension_type));
    }
    server.get_tls_protection().set_tls_version(tls1_2);

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    ret = server_hello->set_cipher_suite(0xc02f);
    if (errorcode_t::success != ret) {
        server_hello->release();
        return ret;
    }
    server_hello->set_random(binary_t(32, 0x5a));
    server_hello->get_extensions().add(extension_type, from_server, server_hello, nullptr);

    tls_record_handshake server_record(&server);
    server_record << server_hello;
    return server_record.write(from_server, wire);
}

static return_t test_write_tls12_serverhello_extension_response(bool offer_extension, tls_extension_type_t offered_type, tls_extension_type_t response_type,
                                                                bool add_response_extension, bool force_ems, binary_t& wire) {
    tls_session server;
    server.set_type(session_type_t::tls);

    auto client_hello = new tls_handshake_client_hello(&server);
    client_hello->add_ciphersuite(0xc02f);
    if (offer_extension) {
        client_hello->get_extensions().add(offered_type, from_client, client_hello, nullptr);
    }
    tls_record_handshake client_record(&server);
    client_record << client_hello;
    binary_t client_hello_wire;
    return_t ret = client_record.write(from_client, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }

    tls_records incoming_client_hello;
    ret = incoming_client_hello.read(&server, from_client, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }
    server.get_tls_protection().set_tls_version(tls1_2);

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    ret = server_hello->set_cipher_suite(0xc02f);
    if (errorcode_t::success != ret) {
        server_hello->release();
        return ret;
    }
    server_hello->set_random(binary_t(32, 0x5a));
    if (add_response_extension) {
        server_hello->get_extensions().add(response_type, from_server, server_hello, nullptr);
    }
    if (force_ems) {
        server.get_keyvalue().set(session_extended_master_secret, 1);
    }

    tls_record_handshake server_record(&server);
    server_record << server_hello;
    return server_record.write(from_server, wire);
}

static void test_tls12_serverhello_writer_extension_offer_validation() {
    // Scenario under test: a TLS 1.2 ServerHello writer must not send an extension absent from the ClientHello offer.
    // Action: serialize known and unknown response extensions on offered and unoffered paths.
    // Expected: accept offered extensions; refuse unoffered extensions without emitting partial ServerHello bytes.
    const auto run_case = [](bool offer_extension, tls_extension_type_t offered_type, tls_extension_type_t response_type, bool add_response_extension, bool force_ems,
                             bool expected_success, const char* label) -> void {
        _test_case.begin(label);
        binary_t wire;
        return_t ret = test_write_tls12_serverhello_extension_response(offer_extension, offered_type, response_type, add_response_extension, force_ems, wire);
        if (expected_success) {
            _test_case.test(ret, __FUNCTION__, "serialize a TLS 1.2 ServerHello whose response extensions were offered");
            _test_case.assert(false == wire.empty(), __FUNCTION__, "emit the accepted ServerHello bytes");
        } else {
            _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "refuse an unoffered TLS 1.2 ServerHello extension");
            _test_case.assert(wire.empty(), __FUNCTION__, "emit no partial ServerHello bytes after writer refusal");
        }
    };

    run_case(false, tls_extension_type_t::extended_master_secret, tls_extension_type_t::extended_master_secret, true, false, false,
             "TLS 1.2 ServerHello writer refuses an unoffered explicit known extension");
    run_case(false, static_cast<tls_extension_type_t>(0xfafa), static_cast<tls_extension_type_t>(0xfafa), true, false, false,
             "TLS 1.2 ServerHello writer refuses an unoffered explicit unknown extension");
    run_case(false, tls_extension_type_t::extended_master_secret, tls_extension_type_t::extended_master_secret, false, true, false,
             "TLS 1.2 ServerHello writer refuses an unoffered automatically added EMS extension");
    run_case(true, tls_extension_type_t::extended_master_secret, tls_extension_type_t::extended_master_secret, false, false, true,
             "TLS 1.2 ServerHello writer accepts automatically added offered EMS");
    run_case(true, static_cast<tls_extension_type_t>(0xfafa), static_cast<tls_extension_type_t>(0xfafa), true, false, true,
             "TLS 1.2 ServerHello writer accepts an offered unknown extension");
}

static void test_tls12_serverhello_extension_offer_validation() {
    // Scenario under test: a TLS 1.2 ServerHello extension response must match the current ClientHello offer.
    // Action: exercise known and unknown extension types on both offered and unoffered paths.
    // Expected: accept offered response types and reject every unoffered response with one fatal unsupported_extension.
    const auto run_case = [](tls_extension_type_t extension_type, bool offer_extension, bool expected_success, const char* label) -> void {
        _test_case.begin(label);
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_with_extension_response(client, server, extension_type, offer_extension, wire);
        _test_case.test(ret, __FUNCTION__, "construct a TLS 1.2 ServerHello carrying the selected response extension");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_records incoming;
        ret = incoming.read(&client, from_server, wire);
        if (expected_success) {
            _test_case.test(ret, __FUNCTION__, "accept a ServerHello extension that was present in the ClientHello offer");
            _test_case.assert(0 != (client.get_session_status() & session_status_server_hello), __FUNCTION__,
                              "advance the handshake after accepting an offered ServerHello extension");
        } else {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ServerHello extension absent from the ClientHello offer");
            std::set<tls_alertdesc_t> alerts;
            size_t count = test_collect_fatal_alerts(client, from_server, alerts);
            _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::unsupported_extension}), __FUNCTION__,
                              "queue exactly one fatal unsupported_extension for an unoffered ServerHello extension");
            _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "terminate the handshake after an unoffered extension response");
        }
    };

    run_case(tls_extension_type_t::extended_master_secret, true, true, "TLS 1.2 accepts an offered known ServerHello extension");
    run_case(tls_extension_type_t::extended_master_secret, false, false, "TLS 1.2 rejects an unoffered known ServerHello extension");
    run_case(static_cast<tls_extension_type_t>(0xfafa), true, true, "TLS 1.2 accepts an offered unknown ServerHello extension");
    run_case(static_cast<tls_extension_type_t>(0xfafb), false, false, "TLS 1.2 rejects an unoffered unknown ServerHello extension");
}

static void test_tls_clienthello_extension_offer_capture() {
    // Scenario under test: retain the exact extension types from the current ClientHello.
    // Action: serialize and parse a ClientHello containing known, unknown, and suppressed extensions.
    // Expected: only wire-present extensions are recorded, SCSV permits renegotiation_info, and selection preserves the offer.
    _test_case.begin("ClientHello extension offer capture preserves only wire-present extension types");

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0xc02f);
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    client_hello->get_extensions().add(static_cast<tls_extension_type_t>(0xfafa), from_client, client_hello, nullptr);
    // The fixture explicitly suppresses this TLS 1.3-only extension. The one-RTT
    // extension writer must omit it without invoking its TLS 1.3 binder serializer.
    client_hello->get_extensions().add(tls_extension_type_t::pre_shared_key, from_client, client_hello, [](tls_extension* extension) -> return_t {
        static_cast<tls_extension_client_psk*>(extension)->set_suppressed(true);
        return errorcode_t::success;
    });
    auto suppressed_psk = static_cast<tls_extension_client_psk*>(client_hello->get_extensions().get(tls_extension_type_t::pre_shared_key));
    _test_case.assert(nullptr != suppressed_psk, __FUNCTION__, "attach the configured PSK extension before testing the writer's suppression behavior");
    if (nullptr != suppressed_psk) {
        _test_case.assert(suppressed_psk->is_suppressed(), __FUNCTION__, "mark the TLS 1.3-only PSK extension as suppressed in the TLS 1.2 fixture");
    }

    tls_record_handshake client_record(&client);
    client_record << client_hello;
    binary_t wire;
    return_t ret = client_record.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize the ClientHello with a suppressed PSK extension");
    if (errorcode_t::success != ret) {
        return;
    }

    auto& client_offer = client.get_tls_protection().get_protection_context();
    _test_case.assert(client_offer.has_client_hello_extension_offer(), __FUNCTION__, "mark the serialized ClientHello offer as observed");
    _test_case.assert(client_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::extended_master_secret)), __FUNCTION__,
                      "record the emitted known EMS extension");
    _test_case.assert(client_offer.is_client_hello_extension_type_offered(0xfafa), __FUNCTION__, "record the emitted unknown extension type");
    _test_case.assert(false == client_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::pre_shared_key)), __FUNCTION__,
                      "do not record a configured extension omitted from the serialized ClientHello");
    _test_case.assert(client_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::renegotiation_info)), __FUNCTION__,
                      "allow the RFC 5746 renegotiation_info response authorized by the automatically added SCSV");

    tls_session server;
    server.set_type(session_type_t::tls);
    tls_records incoming;
    ret = incoming.read(&server, from_client, wire);
    _test_case.test(ret, __FUNCTION__, "parse the serialized ClientHello at the server");
    if (errorcode_t::success != ret) {
        return;
    }
    auto& server_offer = server.get_tls_protection().get_protection_context();
    _test_case.assert(server_offer.has_client_hello_extension_offer(), __FUNCTION__, "mark the received ClientHello offer as observed");
    _test_case.assert(server_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::extended_master_secret)), __FUNCTION__,
                      "record the received known EMS extension");
    _test_case.assert(server_offer.is_client_hello_extension_type_offered(0xfafa), __FUNCTION__, "record the received unknown extension type");
    _test_case.assert(false == server_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::pre_shared_key)), __FUNCTION__,
                      "do not record the suppressed PSK extension at the server");
    _test_case.assert(server_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::renegotiation_info)), __FUNCTION__,
                      "record the SCSV-authorized renegotiation_info response exception at the server");
    _test_case.assert(1 == server.get_keyvalue().get(session_tls12_secure_renegotiation_offered), __FUNCTION__,
                      "retain the initial ClientHello SCSV secure-renegotiation signal on the server");

    server.get_tls_protection().set_tls_version(tls1_2);
    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    server_hello->set_random(binary_t(32, 0x5a));
    ret = server_hello->set_cipher_suite(0xc02f);
    _test_case.test(ret, __FUNCTION__, "select the cipher suite offered by the SCSV-bearing ClientHello");
    if (errorcode_t::success == ret) {
        tls_record_handshake server_record(&server);
        server_record << server_hello;
        binary_t server_hello_wire;
        ret = server_record.write(from_server, server_hello_wire);
        _test_case.test(ret, __FUNCTION__, "serialize the TLS 1.2 ServerHello response to the initial SCSV");
        if (errorcode_t::success == ret) {
            size_t extension_offset = 0;
            bool extension_field_present = false;
            bool parsed = test_get_hello_extensions_offset(server_hello_wire, 0x02, extension_offset, extension_field_present);
            _test_case.assert(parsed && extension_field_present, __FUNCTION__, "locate the serialized ServerHello extension vector");
            bool renegotiation_info_present = false;
            if (parsed && extension_field_present) {
                size_t extension_length = test_read_u16(server_hello_wire, extension_offset);
                size_t pos = extension_offset + sizeof(uint16);
                size_t end = pos + extension_length;
                while (pos + 2 * sizeof(uint16) <= end) {
                    uint16 extension_type = test_read_u16(server_hello_wire, pos);
                    uint16 length = test_read_u16(server_hello_wire, pos + sizeof(uint16));
                    pos += 2 * sizeof(uint16);
                    if (length > end - pos) {
                        break;
                    }
                    if (static_cast<uint16>(tls_extension_type_t::renegotiation_info) == extension_type) {
                        renegotiation_info_present = true;
                    }
                    pos += length;
                }
            }
            _test_case.assert(renegotiation_info_present, __FUNCTION__, "emit renegotiation_info in ServerHello when the initial ClientHello used SCSV");
        }
    } else {
        server_hello->release();
    }

    tls_session selection_session;
    selection_session.set_type(session_type_t::tls);
    auto& selection_context = selection_session.get_tls_protection().get_protection_context();
    selection_context.begin_client_hello_extension_offer();
    selection_context.add_client_hello_extension_type(0xfafa);
    selection_context.begin_client_hello_extension_offer();
    selection_context.add_client_hello_extension_type(0xfafb);
    _test_case.assert(false == selection_context.is_client_hello_extension_type_offered(0xfafa), __FUNCTION__,
                      "replace the previous ClientHello offer on a new handshake");
    selection_context.add_cipher_suite(0x1301).add_supported_version(tls1_3);
    auto peer_offer = selection_context;
    ret = selection_context.select_from(peer_offer, &selection_session, tls1_3, tls1_3);
    _test_case.test(ret, __FUNCTION__, "select negotiated capabilities from the ClientHello offer");
    _test_case.assert(selection_context.get0_cipher_suite() == 0x1301, __FUNCTION__, "select the offered TLS 1.3 cipher suite");
    _test_case.assert(selection_context.get0_supported_version() == tls1_3, __FUNCTION__, "select the offered TLS 1.3 version");
    _test_case.assert(selection_context.has_client_hello_extension_offer() && selection_context.is_client_hello_extension_type_offered(0xfafb), __FUNCTION__,
                      "preserve the current ClientHello extension offer while select_from clears derived negotiation state");

    selection_context.begin_client_hello_extension_offer();
    selection_context.add_client_hello_extension_type(0xfafc);
    selection_session.reset_session_status();
    _test_case.assert(false == selection_context.has_client_hello_extension_offer(), __FUNCTION__,
                      "clear the previous ClientHello extension offer after a fatal handshake reset");
    _test_case.assert(false == selection_context.is_client_hello_extension_type_offered(0xfafc), __FUNCTION__,
                      "do not expose stale extension types after a fatal handshake reset");

    selection_context.begin_client_hello_extension_offer();
    _test_case.assert(selection_context.has_client_hello_extension_offer(), __FUNCTION__, "retain the observed marker for a present empty ClientHello extension vector");
    _test_case.assert(false == selection_context.is_client_hello_extension_type_offered(0xfafb), __FUNCTION__,
                      "distinguish an observed empty extension offer from an unobserved offer");

    tls_session refusal_session;
    auto& refusal_context = refusal_session.get_tls_protection().get_protection_context();
    refusal_context.begin_client_hello_extension_offer();
    refusal_context.add_client_hello_extension_type(0xfafd);
    refusal_session.restore_session_after_renegotiation_refusal();
    _test_case.assert(refusal_context.has_client_hello_extension_offer() && refusal_context.is_client_hello_extension_type_offered(0xfafd), __FUNCTION__,
                      "preserve the established connection's ClientHello offer when renegotiation is refused");
}

void testcase_gpt_negotiation_extensions() {
    // Validate the ClientHello offer and the corresponding ServerHello response.
    test_tls12_serverhello_writer_extension_offer_validation();
    test_tls12_serverhello_extension_offer_validation();
    test_tls_clienthello_extension_offer_capture();
}
