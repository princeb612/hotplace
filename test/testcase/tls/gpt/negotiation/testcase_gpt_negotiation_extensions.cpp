/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_extensions.cpp
 * @author GPT
 * @desc   TLS ClientHello extension-offer capture and ALPN server-response validation tests.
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
    // Scenario under test: retain the exact extension types and ALPN protocol list from the current ClientHello.
    // Action: serialize and parse a ClientHello containing known, unknown, ALPN, and suppressed extensions.
    // Expected: only wire-present extensions and ALPN values are retained, SCSV permits renegotiation_info, and selection preserves the offer.
    _test_case.begin("ClientHello extension offer capture preserves wire-present types and ALPN values");

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);
    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0xc02f);
    client_hello->get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, client_hello, nullptr);
    const binary_t expected_alpn_offer{2, 'h', '2', 1, 'x'};
    client_hello->get_extensions().add(tls_extension_type_t::application_layer_protocol_negotiation, from_client, client_hello,
                                       [&](tls_extension* extension) -> return_t {
                                           static_cast<tls_extension_alpn*>(extension)->set_protocols(expected_alpn_offer);
                                           return errorcode_t::success;
                                       });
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
    _test_case.assert(client_offer.get_client_hello_alpn_protocols() == expected_alpn_offer, __FUNCTION__, "retain the exact emitted ALPN ProtocolNameList");
    _test_case.assert(client_offer.is_client_hello_extension_type_offered(0xfafa), __FUNCTION__, "record the emitted unknown extension type");
    _test_case.assert(false == client_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::pre_shared_key)), __FUNCTION__,
                      "do not record a configured extension omitted from the serialized ClientHello");
    _test_case.assert(client_offer.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::renegotiation_info)), __FUNCTION__,
                      "allow the RFC 5746 renegotiation_info response authorized by the automatically added SCSV");

    tls_session server;
    server.set_type(session_type_t::tls);
    server.get_tls_protection().set_tls_version(tls1_2);
    server.get_keyvalue().set(session_conf_no_strict_alpn, 1);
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
    _test_case.assert(server_offer.get_client_hello_alpn_protocols() == expected_alpn_offer, __FUNCTION__, "retain the exact received ALPN ProtocolNameList");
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
    selection_context.set_client_hello_alpn_protocols(expected_alpn_offer);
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
    _test_case.assert(selection_context.get_client_hello_alpn_protocols() == expected_alpn_offer, __FUNCTION__, "preserve the ALPN offer across select_from");

    selection_context.begin_client_hello_extension_offer();
    selection_context.add_client_hello_extension_type(0xfafc);
    selection_session.reset_session_status();
    _test_case.assert(false == selection_context.has_client_hello_extension_offer(), __FUNCTION__,
                      "clear the previous ClientHello extension offer after a fatal handshake reset");
    _test_case.assert(false == selection_context.is_client_hello_extension_type_offered(0xfafc), __FUNCTION__,
                      "do not expose stale extension types after a fatal handshake reset");
    _test_case.assert(selection_context.get_client_hello_alpn_protocols().empty(), __FUNCTION__, "clear the ALPN offer after a fatal handshake reset");

    selection_context.set_client_hello_alpn_protocols(expected_alpn_offer);
    selection_context.begin_client_hello_extension_offer();
    _test_case.assert(selection_context.has_client_hello_extension_offer(), __FUNCTION__, "retain the observed marker for a present empty ClientHello extension vector");
    _test_case.assert(selection_context.get_client_hello_alpn_protocols().empty(), __FUNCTION__, "clear the previous ALPN list when a new ClientHello offer begins");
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

static bool test_mutate_tls13_signature_algorithms_cert_vector(binary_t& wire, uint16 declared_length) {
    size_t extension_offset = 0;
    bool field_present = false;
    if (false == test_get_hello_extensions_offset(wire, 0x01, extension_offset, field_present) || (false == field_present)) {
        return false;
    }

    size_t pos = extension_offset + sizeof(uint16);
    const size_t end = pos + test_read_u16(wire, extension_offset);
    while ((pos + 2 * sizeof(uint16)) <= end) {
        const uint16 type = test_read_u16(wire, pos);
        const uint16 length = test_read_u16(wire, pos + sizeof(uint16));
        const size_t body = pos + 2 * sizeof(uint16);
        if (length > end - body) {
            return false;
        }
        if (static_cast<uint16>(tls_extension_type_t::signature_algorithms_cert) == type) {
            if (length < sizeof(uint16)) {
                return false;
            }
            wire[body] = static_cast<uint8>(declared_length >> 8);
            wire[body + 1] = static_cast<uint8>(declared_length);
            return true;
        }
        pos = body + length;
    }
    return false;
}

static return_t test_build_tls13_signature_algorithms_cert_client_hello(tls_session& client, binary_t& wire) {
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite(0x1301);
    hello->get_extensions().add(tls_extension_type_t::signature_algorithms_cert, from_client, hello, [](tls_extension* extension) -> return_t {
        static_cast<tls_extension_signature_algorithms_cert*>(extension)->add(tls_sigscheme_t::rsa_pkcs1_sha256);
        return errorcode_t::success;
    });
    tls_record_handshake record(&client);
    record << hello;
    return record.write(from_client, wire);
}

static bool test_mutate_alpn_protocol_name_list(binary_t& wire, uint8 protocol_length) {
    size_t extension_offset = 0;
    bool field_present = false;
    if (false == test_get_hello_extensions_offset(wire, 0x01, extension_offset, field_present) || (false == field_present)) {
        return false;
    }

    size_t pos = extension_offset + sizeof(uint16);
    const size_t end = pos + test_read_u16(wire, extension_offset);
    while ((pos + 2 * sizeof(uint16)) <= end) {
        const uint16 type = test_read_u16(wire, pos);
        const uint16 length = test_read_u16(wire, pos + sizeof(uint16));
        const size_t body = pos + 2 * sizeof(uint16);
        if (length > end - body) {
            return false;
        }
        if (static_cast<uint16>(tls_extension_type_t::application_layer_protocol_negotiation) == type) {
            if (length < 3) {
                return false;
            }
            // Keep the enclosing extension and ProtocolNameList lengths intact.
            // Mutate only the first ProtocolName length byte in production-generated wire.
            wire[body + sizeof(uint16)] = protocol_length;
            return true;
        }
        pos = body + length;
    }
    return false;
}

static return_t test_build_alpn_client_hello(tls_version_t version, binary_t& wire) {
    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(version);
    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite((tls1_3 == version) ? 0x1301 : 0xc02f);
    hello->get_extensions().add(tls_extension_type_t::application_layer_protocol_negotiation, from_client, hello, [](tls_extension* extension) -> return_t {
        static_cast<tls_extension_alpn*>(extension)->set_protocols(binary_t{2, 'h', '2', 1, 'x'});
        return errorcode_t::success;
    });
    tls_record_handshake record(&client);
    record << hello;
    return record.write(from_client, wire);
}

static return_t test_write_client_hello_alpn_offer(tls_session& client, tls_version_t version, const binary_t& offered, bool include_alpn, binary_t& wire) {
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(version);
    auto hello = new tls_handshake_client_hello(&client);
    hello->add_ciphersuite((tls1_3 == version) ? 0x1301 : 0xc02f);
    if (include_alpn) {
        hello->get_extensions().add(tls_extension_type_t::application_layer_protocol_negotiation, from_client, hello, [&](tls_extension* extension) -> return_t {
            static_cast<tls_extension_alpn*>(extension)->set_protocols(offered);
            return errorcode_t::success;
        });
    }
    tls_record_handshake record(&client);
    record << hello;
    return record.write(from_client, wire);
}

static return_t test_write_server_alpn_selection(tls_version_t version, const binary_t& selected, binary_t& wire) {
    tls_session server;
    server.set_type(session_type_t::tls);
    server.get_tls_protection().set_tls_version(version);

    tls_handshake* response = nullptr;
    if (tls1_2 == version) {
        auto server_hello = new tls_handshake_server_hello(&server);
        server_hello->set_version(tls1_2);
        server_hello->set_random(binary_t(32, 0x5a));
        return_t ret = server_hello->set_cipher_suite(0xc02f);
        if (errorcode_t::success != ret) {
            server_hello->release();
            return ret;
        }
        response = server_hello;
    } else {
        response = new tls_handshake_encrypted_extensions(&server);
    }

    response->get_extensions().add(tls_extension_type_t::application_layer_protocol_negotiation, from_server, response, [&](tls_extension* extension) -> return_t {
        static_cast<tls_extension_alpn*>(extension)->set_protocols(selected);
        return errorcode_t::success;
    });
    return_t ret = response->get_extensions().write(from_server, wire);
    response->release();
    return ret;
}

static void test_tls_client_alpn_selection_validation() {
    // Scenario: a server acknowledges ALPN with a selected protocol.
    // Action: parse production-generated ALPN response-extension bytes under the ServerHello (TLS 1.2)
    //         or EncryptedExtensions (TLS 1.3) handshake context and compare with the ClientHello offer.
    // Expected: accept exactly one offered protocol; reject malformed, unoffered, unsolicited, or multi-entry selections.
    const binary_t offered{2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    const binary_t selected_h2{2, 'h', '2'};
    const binary_t selected_http11{8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    const binary_t unoffered{6, 's', 'p', 'd', 'y', '/', '3'};
    const binary_t multiple_selection{2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    const binary_t zero_length_selection{0};
    const binary_t truncated_selection{5, 'h', '2'};

    const auto run_case = [&](tls_version_t version, const binary_t& client_offer, bool include_alpn, const binary_t& server_selection, bool expected_success,
                              const char* label) -> void {
        _test_case.begin(label);
        tls_session client;
        binary_t client_hello_wire;
        return_t ret = test_write_client_hello_alpn_offer(client, version, client_offer, include_alpn, client_hello_wire);
        _test_case.test(ret, __FUNCTION__, "serialize the client's ClientHello and capture its exact ALPN offer");
        if (errorcode_t::success != ret) {
            return;
        }

        const auto& context = client.get_tls_protection().get_protection_context();
        _test_case.assert(
            context.is_client_hello_extension_type_offered(static_cast<uint16>(tls_extension_type_t::application_layer_protocol_negotiation)) == include_alpn,
            __FUNCTION__, "record whether ALPN was present in the serialized ClientHello");
        _test_case.assert(context.get_client_hello_alpn_protocols() == (include_alpn ? client_offer : binary_t()), __FUNCTION__,
                          "retain only the ALPN ProtocolNameList actually offered by this ClientHello");

        binary_t server_response_wire;
        ret = test_write_server_alpn_selection(version, server_selection, server_response_wire);
        _test_case.test(ret, __FUNCTION__, "serialize a production ALPN response extension in the correct server handshake context");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_handshake* response = (tls1_2 == version) ? static_cast<tls_handshake*>(new tls_handshake_server_hello(&client))
                                                      : static_cast<tls_handshake*>(new tls_handshake_encrypted_extensions(&client));
        auto extension = new tls_extension_alpn(response);
        size_t pos = 0;
        ret = extension->read(from_server, server_response_wire.data(), server_response_wire.size(), pos);
        extension->release();
        response->release();

        if (expected_success) {
            _test_case.test(ret, __FUNCTION__, "accept the server's single ALPN selection from the ClientHello offer");
            _test_case.assert(pos == server_response_wire.size(), __FUNCTION__, "consume the complete ALPN response extension");
            _test_case.assert(client.get_tls_protection().get_secrets().get(tls_secret_t::alpn) == server_selection, __FUNCTION__,
                              "publish the selected protocol only after validating the server response");
        } else {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject an ALPN response that is not a single offered protocol");
            std::set<tls_alertdesc_t> alerts;
            const size_t count = test_collect_fatal_alerts(client, from_server, alerts);
            _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                              "queue exactly one fatal illegal_parameter for an invalid server ALPN selection");
            _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "terminate the handshake after an invalid server ALPN selection");
            _test_case.assert(client.get_tls_protection().get_secrets().get(tls_secret_t::alpn).empty(), __FUNCTION__, "do not publish an invalid ALPN selection");
        }
    };

    for (auto version : {tls1_2, tls1_3}) {
        run_case(version, offered, true, selected_http11, true,
                 (tls1_2 == version) ? "TLS 1.2 client accepts a later offered ALPN selection" : "TLS 1.3 client accepts a later offered ALPN selection");
        run_case(version, selected_h2, true, unoffered, false,
                 (tls1_2 == version) ? "TLS 1.2 client rejects an unoffered ALPN selection" : "TLS 1.3 client rejects an unoffered ALPN selection");
        run_case(version, binary_t(), false, selected_h2, false,
                 (tls1_2 == version) ? "TLS 1.2 client rejects an unsolicited ALPN acknowledgement" : "TLS 1.3 client rejects an unsolicited ALPN acknowledgement");
        run_case(version, offered, true, multiple_selection, false,
                 (tls1_2 == version) ? "TLS 1.2 client rejects a multi-entry ALPN server selection" : "TLS 1.3 client rejects a multi-entry ALPN server selection");
        run_case(version, offered, true, zero_length_selection, false,
                 (tls1_2 == version) ? "TLS 1.2 client rejects a zero-length server ProtocolName" : "TLS 1.3 client rejects a zero-length server ProtocolName");
        run_case(version, offered, true, truncated_selection, false,
                 (tls1_2 == version) ? "TLS 1.2 client rejects a truncated server ProtocolName" : "TLS 1.3 client rejects a truncated server ProtocolName");
    }
}

static void test_tls_alpn_malformed_protocol_name_lists() {
    // Scenario: a peer sends a malformed ALPN ProtocolNameList in ClientHello.
    // Action: start with production-generated valid wire and mutate only the first ProtocolName length byte.
    // Expected: reject zero-length and truncated entries with exactly one fatal decode_error.
    const auto run_case = [](tls_version_t version, uint8 protocol_length, const char* label) -> void {
        _test_case.begin(label);
        binary_t wire;
        return_t ret = test_build_alpn_client_hello(version, wire);
        _test_case.test(ret, __FUNCTION__, "serialize a valid ClientHello containing a production-generated ALPN extension");
        if (errorcode_t::success != ret) {
            return;
        }

        const bool mutated = test_mutate_alpn_protocol_name_list(wire, protocol_length);
        _test_case.assert(mutated, __FUNCTION__, "locate the ALPN extension and mutate its first ProtocolName length");
        if (false == mutated) {
            return;
        }

        tls_session server;
        server.set_type(session_type_t::tls);
        server.get_tls_protection().set_tls_version(version);
        tls_records incoming;
        ret = incoming.read(&server, from_client, wire);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject the malformed ALPN ProtocolNameList");
        std::set<tls_alertdesc_t> alerts;
        const size_t count = test_collect_fatal_alerts(server, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}), __FUNCTION__,
                          "queue exactly one fatal decode_error for the malformed ALPN ProtocolNameList");
        _test_case.assert(0 == server.get_session_status(), __FUNCTION__, "terminate the handshake after the malformed ALPN list");
    };

    run_case(tls1_2, 0, "TLS 1.2 ClientHello rejects a zero-length ALPN ProtocolName");
    run_case(tls1_2, 5, "TLS 1.2 ClientHello rejects a truncated ALPN ProtocolName");
    run_case(tls1_3, 0, "TLS 1.3 ClientHello rejects a zero-length ALPN ProtocolName");
    run_case(tls1_3, 5, "TLS 1.3 ClientHello rejects a truncated ALPN ProtocolName");
}

static void test_tls13_signature_algorithms_cert_malformed_vectors() {
    // Scenario: the peer sends a malformed SignatureSchemeList in ClientHello.
    // Action: vary the declared vector length without changing the enclosing extension framing.
    // Expected: reject zero, odd, and overlong vectors with exactly one fatal decode_error.
    const auto run_case = [](uint16 declared_length, const char* label) -> void {
        _test_case.begin(label);
        tls_session client;
        binary_t wire;
        return_t ret = test_build_tls13_signature_algorithms_cert_client_hello(client, wire);
        _test_case.test(ret, __FUNCTION__, "construct a valid ClientHello before mutating its certificate-signature vector");
        if (errorcode_t::success != ret) {
            return;
        }
        const bool mutated = test_mutate_tls13_signature_algorithms_cert_vector(wire, declared_length);
        _test_case.assert(mutated, __FUNCTION__, "locate and mutate only the signature_algorithms_cert vector length");
        if (false == mutated) {
            return;
        }

        tls_session server;
        server.set_type(session_type_t::tls);
        tls_records incoming;
        ret = incoming.read(&server, from_client, wire);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject the malformed SignatureSchemeList");
        std::set<tls_alertdesc_t> alerts;
        const size_t count = test_collect_fatal_alerts(server, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}), __FUNCTION__,
                          "queue exactly one fatal decode_error for the malformed vector");
    };

    run_case(0, "signature_algorithms_cert rejects an empty SignatureSchemeList");
    run_case(1, "signature_algorithms_cert rejects an odd SignatureSchemeList length");
    run_case(4, "signature_algorithms_cert rejects a declared vector longer than its payload");
}

static void test_tls13_signature_algorithms_cert_offer_and_policy() {
    // Scenario: signature_algorithms_cert constrains certificate signatures independently
    // from signature_algorithms, which remains the CertificateVerify offer.
    _test_case.begin("TLS 1.3 signature_algorithms_cert is retained independently and permits certificate-only RSA PKCS1");

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_3);
    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0x1301);
    client_hello->get_extensions().add(tls_extension_type_t::signature_algorithms, from_client, client_hello, [](tls_extension* extension) -> return_t {
        auto algorithms = static_cast<tls_extension_signature_algorithms*>(extension);
        algorithms->add(static_cast<tls_sigscheme_t>(0x0804));
        return errorcode_t::success;
    });
    client_hello->get_extensions().add(tls_extension_type_t::signature_algorithms_cert, from_client, client_hello, [](tls_extension* extension) -> return_t {
        auto algorithms = static_cast<tls_extension_signature_algorithms_cert*>(extension);
        algorithms->add(static_cast<tls_sigscheme_t>(0x0401));
        return errorcode_t::success;
    });

    tls_record_handshake outgoing(&client);
    outgoing << client_hello;
    binary_t wire;
    return_t ret = outgoing.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello with separate handshake and certificate signature offers");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session server;
    server.set_type(session_type_t::tls);
    tls_records incoming;
    ret = incoming.read(&server, from_client, wire);
    _test_case.test(ret, __FUNCTION__, "parse ClientHello and dispatch signature_algorithms_cert to its typed codec");
    if (errorcode_t::success != ret) {
        return;
    }

    auto& context = server.get_tls_protection().get_protection_context();
    const auto rsa_pkcs1_sha256 = static_cast<tls_sigscheme_t>(0x0401);
    const auto rsa_pss_rsae_sha256 = static_cast<tls_sigscheme_t>(0x0804);
    _test_case.assert(context.has_certificate_signature_algorithms(), __FUNCTION__, "retain the presence of the ClientHello certificate-signature extension");
    _test_case.assert(context.is_certificate_signature_algorithm_offered(rsa_pkcs1_sha256), __FUNCTION__, "retain RSA PKCS1 SHA-256 in the certificate-signature offer");
    _test_case.assert(false == context.is_signature_algorithm_offered(rsa_pkcs1_sha256), __FUNCTION__,
                      "do not merge certificate-signature schemes into CertificateVerify offers");
    _test_case.assert(context.is_signature_algorithm_offered(rsa_pss_rsae_sha256), __FUNCTION__, "retain the independent RSA-PSS CertificateVerify offer");
    _test_case.assert(context.is_certificate_signature_algorithm_compatible(rsa_pkcs1_sha256, kty_rsa, 0, true), __FUNCTION__,
                      "allow RSA PKCS1 SHA-256 for a TLS 1.3 certificate signature");
    _test_case.assert(false == context.is_signature_algorithm_compatible(rsa_pkcs1_sha256, kty_rsa, 0, true), __FUNCTION__,
                      "continue to forbid RSA PKCS1 SHA-256 for TLS 1.3 CertificateVerify");

    _test_case.begin("TLS 1.3 absent signature_algorithms_cert falls back to signature_algorithms");
    tls_session fallback;
    auto& fallback_context = fallback.get_tls_protection().get_protection_context();
    fallback_context.add_signature_algorithm(rsa_pss_rsae_sha256);
    _test_case.assert(false == fallback_context.has_certificate_signature_algorithms(), __FUNCTION__,
                      "distinguish an absent certificate-signature extension from an explicit offer");
    _test_case.assert(fallback_context.is_certificate_signature_algorithm_offered(rsa_pss_rsae_sha256), __FUNCTION__,
                      "apply the RFC fallback to the signature_algorithms offer when signature_algorithms_cert is absent");
}

void testcase_gpt_negotiation_extensions() {
    // Validate the ClientHello offer and the corresponding ServerHello response.
    test_tls12_serverhello_writer_extension_offer_validation();
    test_tls12_serverhello_extension_offer_validation();
    test_tls_clienthello_extension_offer_capture();
    test_tls13_signature_algorithms_cert_offer_and_policy();
    test_tls13_signature_algorithms_cert_malformed_vectors();
    test_tls_alpn_malformed_protocol_name_lists();
    test_tls_client_alpn_selection_validation();
}
