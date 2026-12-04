/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_selection.cpp
 * @author GPT
 * @desc   TLS ClientHello extension offers, TLS 1.2 cipher-suite, and compression-method selection tests.
 */

#include "testcase_gpt_common.hpp"

static bool test_rewrite_client_hello_cipher_suites(binary_t& message, const binary_t& suites, uint16 declared_length) {
    if ((message.size() < 9) || (0x16 != message[0]) || (0x01 != message[5])) {
        return false;
    }

    size_t pos = 9 + 2 + 32;
    if (pos >= message.size()) {
        return false;
    }
    size_t session_id_length = message[pos++];
    if (session_id_length > message.size() - pos) {
        return false;
    }
    pos += session_id_length;
    if (message.size() - pos < sizeof(uint16)) {
        return false;
    }

    size_t length_offset = pos;
    size_t old_length = test_read_u16(message, length_offset);
    size_t suites_offset = length_offset + sizeof(uint16);
    if (old_length > message.size() - suites_offset) {
        return false;
    }
    size_t old_end = suites_offset + old_length;
    int delta = static_cast<int>(suites.size()) - static_cast<int>(old_length);
    int new_handshake_length = static_cast<int>(test_read_u24(message, 6)) + delta;
    int new_record_length = static_cast<int>(test_read_u16(message, 3)) + delta;
    if ((new_handshake_length < 0) || (new_handshake_length > 0xffffff) || (new_record_length < 0) || (new_record_length > 0xffff)) {
        return false;
    }

    message.erase(message.begin() + suites_offset, message.begin() + old_end);
    message.insert(message.begin() + suites_offset, suites.begin(), suites.end());
    test_write_u16(message, length_offset, declared_length);
    test_write_u24(message, 6, static_cast<uint32>(new_handshake_length));
    test_write_u16(message, 3, static_cast<uint16>(new_record_length));
    return true;
}

static bool test_rewrite_client_hello_compression_methods(binary_t& message, const binary_t& methods) {
    if ((message.size() < 9) || (0x16 != message[0]) || (0x01 != message[5]) || (test_read_u16(message, 3) != message.size() - 5) ||
        (test_read_u24(message, 6) != message.size() - 9) || (methods.size() > 0xff)) {
        return false;
    }

    size_t pos = 9 + 2 + 32;
    if (pos >= message.size()) {
        return false;
    }
    size_t session_id_length = message[pos++];
    if (session_id_length > message.size() - pos) {
        return false;
    }
    pos += session_id_length;
    if (message.size() - pos < sizeof(uint16)) {
        return false;
    }

    size_t cipher_suites_length = test_read_u16(message, pos);
    pos += sizeof(uint16);
    if (cipher_suites_length > message.size() - pos) {
        return false;
    }
    pos += cipher_suites_length;
    if (pos >= message.size()) {
        return false;
    }

    size_t compression_methods_length_offset = pos++;
    size_t old_length = message[compression_methods_length_offset];
    if (old_length > message.size() - pos) {
        return false;
    }
    size_t old_end = pos + old_length;
    int delta = static_cast<int>(methods.size()) - static_cast<int>(old_length);
    int new_handshake_length = static_cast<int>(test_read_u24(message, 6)) + delta;
    int new_record_length = static_cast<int>(test_read_u16(message, 3)) + delta;
    if ((new_handshake_length < 0) || (new_handshake_length > 0xffffff) || (new_record_length < 0) || (new_record_length > 0xffff)) {
        return false;
    }

    message.erase(message.begin() + pos, message.begin() + old_end);
    message.insert(message.begin() + pos, methods.begin(), methods.end());
    message[compression_methods_length_offset] = static_cast<byte_t>(methods.size());
    test_write_u24(message, 6, static_cast<uint32>(new_handshake_length));
    test_write_u16(message, 3, static_cast<uint16>(new_record_length));
    return true;
}

static bool test_get_hello_extensions_offset(const binary_t& message, uint8 handshake_type, size_t& extension_offset, bool& field_present) {
    field_present = false;
    if ((message.size() < 9) || (0x16 != message[0]) || (handshake_type != message[5]) || (test_read_u16(message, 3) != message.size() - 5) ||
        (test_read_u24(message, 6) != message.size() - 9)) {
        return false;
    }

    const size_t handshake_end = message.size();
    size_t pos = 9 + 2 + 32;
    if (pos >= handshake_end) {
        return false;
    }
    size_t session_id_length = message[pos++];
    if (session_id_length > handshake_end - pos) {
        return false;
    }
    pos += session_id_length;

    if (0x01 == handshake_type) {
        if (handshake_end - pos < sizeof(uint16)) {
            return false;
        }
        size_t cipher_suites_length = test_read_u16(message, pos);
        pos += sizeof(uint16);
        if (cipher_suites_length > handshake_end - pos) {
            return false;
        }
        pos += cipher_suites_length;
        if (pos >= handshake_end) {
            return false;
        }
        size_t compression_methods_length = message[pos++];
        if (compression_methods_length > handshake_end - pos) {
            return false;
        }
        pos += compression_methods_length;
    } else if (0x02 == handshake_type) {
        if (handshake_end - pos < 3) {
            return false;
        }
        pos += 3;  // cipher_suite and compression_method
    } else {
        return false;
    }

    extension_offset = pos;
    if (pos == handshake_end) {
        return true;  // optional field is absent
    }
    if (handshake_end - pos < sizeof(uint16)) {
        return false;
    }
    field_present = true;
    return true;
}

static bool test_replace_hello_extensions_with_empty_vector(binary_t& message, uint8 handshake_type) {
    size_t extension_offset = 0;
    bool field_present = false;
    if (false == test_get_hello_extensions_offset(message, handshake_type, extension_offset, field_present)) {
        return false;
    }

    if (field_present) {
        size_t old_tail_size = message.size() - extension_offset;
        size_t record_length = test_read_u16(message, 3);
        size_t handshake_length = test_read_u24(message, 6);
        message.erase(message.begin() + extension_offset, message.end());
        message.push_back(0);
        message.push_back(0);
        test_write_u16(message, 3, static_cast<uint16>(record_length - old_tail_size + sizeof(uint16)));
        test_write_u24(message, 6, static_cast<uint32>(handshake_length - old_tail_size + sizeof(uint16)));
    } else {
        message.push_back(0);
        message.push_back(0);
        test_write_u16(message, 3, static_cast<uint16>(test_read_u16(message, 3) + sizeof(uint16)));
        test_write_u24(message, 6, test_read_u24(message, 6) + sizeof(uint16));
    }
    return true;
}

static return_t test_build_tls12_server_hello_with_empty_extensions(tls_session& client, tls_session& server, binary_t& wire) {
    client.set_type(session_type_t::tls);
    binary_t client_hello_wire;
    return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }

    // Remove the automatically offered SCSV so the focused ServerHello
    // fixture does not require the independent RFC 5746 renegotiation_info response.
    bool rewritten = test_rewrite_client_hello_cipher_suites(client_hello_wire, binary_t{0xc0, 0x2f}, 2);
    if (false == rewritten) {
        return errorcode_t::bad_format;
    }

    server.set_type(session_type_t::tls);
    tls_records client_records;
    ret = client_records.read(&server, from_client, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }
    server.get_tls_protection().set_tls_version(tls1_2);
    server.get_keyvalue().set(session_tls12_secure_renegotiation_offered, 0);

    auto hello = new tls_handshake_server_hello(&server);
    hello->set_version(tls1_2);
    ret = hello->set_cipher_suite(0xc02f);
    if (errorcode_t::success != ret) {
        delete hello;
        return ret;
    }
    hello->set_random(binary_t(32, 0x5a));

    tls_record_handshake record(&server);
    record << hello;
    ret = record.write(from_server, wire);
    if (errorcode_t::success != ret) {
        return ret;
    }
    return test_replace_hello_extensions_with_empty_vector(wire, 0x02) ? errorcode_t::success : errorcode_t::bad_format;
}

static return_t test_build_tls12_server_hello_for_cipher_suite(tls_session& client, tls_session& server, uint16 selected_cipher_suite, binary_t& wire,
                                                               uint16 additional_offered_cipher_suite = 0, bool bypass_selection_setter = false,
                                                               bool use_name_setter = false) {
    client.set_type(session_type_t::tls);
    client.get_tls_protection().set_tls_version(tls1_2);

    // Seed a stale suite to verify that ClientHello processing replaces the
    // previous offer rather than accepting a suite from an earlier handshake.
    client.get_tls_protection().get_protection_context().add_cipher_suite(0xc030);

    auto client_hello = new tls_handshake_client_hello(&client);
    client_hello->add_ciphersuite(0xc02f);
    if (0 != additional_offered_cipher_suite) {
        client_hello->add_ciphersuite(additional_offered_cipher_suite);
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
    server.get_tls_protection().get_protection_context().add_cipher_suite(0xc030);
    tls_records incoming_client_hello;
    ret = incoming_client_hello.read(&server, from_client, client_hello_wire);
    if (errorcode_t::success != ret) {
        return ret;
    }

    auto server_hello = new tls_handshake_server_hello(&server);
    server_hello->set_version(tls1_2);
    if (bypass_selection_setter) {
        // Exercise do_write_body() independently of both validating setter overloads.
        server.get_tls_protection().set_cipher_suite(selected_cipher_suite);
    } else if (use_name_setter) {
        ret = server_hello->set_cipher_suite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
    } else {
        ret = server_hello->set_cipher_suite(selected_cipher_suite);
    }
    if (errorcode_t::success != ret) {
        delete server_hello;
        return ret;
    }
    server_hello->set_random(binary_t(32, 0x5a));

    tls_record_handshake server_record(&server);
    server_record << server_hello;
    return server_record.write(from_server, wire);
}

static void test_tls12_serverhello_cipher_suite_selection() {
    // Scenario under test: TLS 1.2 ServerHello cipher-suite selection.
    // Action: accept an offered suite, reject a server writer's unoffered selection,
    //         and reject a peer's unoffered selection before committing it.
    // Expected: the selected suite must belong to the exact current ClientHello offer.
    _test_case.begin("TLS 1.2 ServerHello cipher_suite must be selected from the current ClientHello offer");

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc02f, wire);
        _test_case.test(ret, __FUNCTION__, "write a ServerHello selecting the single offered cipher suite");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept a ServerHello selecting the offered cipher suite");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete valid ServerHello");
        _test_case.assert(0xc02f == client.get_tls_protection().get_cipher_suite(), __FUNCTION__, "commit the offered cipher suite after successful parsing");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc030, wire, 0xc030);
        _test_case.test(ret, __FUNCTION__, "allow selection of a later suite that is also present in the current ClientHello offer");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept a ServerHello selecting the second offered cipher suite");
        _test_case.assert(0xc030 == client.get_tls_protection().get_cipher_suite(), __FUNCTION__, "commit the second offered cipher suite after successful parsing");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc030, wire);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject an unoffered local suite through the numeric selection setter");
        _test_case.assert(0xc030 != server.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                          "do not commit an unoffered local suite when numeric selection is rejected");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc030, wire, 0, false, true);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject an unoffered local suite through the name-based selection setter");
        _test_case.assert(0xc030 != server.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                          "do not commit an unoffered local suite when name-based selection is rejected");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc030, wire, 0, true);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject an unoffered suite in the ServerHello writer even when the setter is bypassed");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no ServerHello bytes for an unoffered local suite");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_for_cipher_suite(client, server, 0xc02f, wire);
        _test_case.test(ret, __FUNCTION__, "construct a valid ServerHello before mutating its selected suite");
        if (errorcode_t::success != ret) {
            return;
        }

        size_t extension_offset = 0;
        bool field_present = false;
        bool parsed_offset = test_get_hello_extensions_offset(wire, 0x02, extension_offset, field_present);
        _test_case.assert(parsed_offset && (extension_offset >= 3), __FUNCTION__,
                          "locate the ServerHello cipher_suite field before its compression and extension fields");
        if (false == parsed_offset || (extension_offset < 3)) {
            return;
        }
        test_write_u16(wire, extension_offset - 3, 0xc030);

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ServerHello selecting a supported but unoffered cipher suite");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(client, from_server, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                          "queue exactly one fatal illegal_parameter for an unoffered cipher suite");
        _test_case.assert(0xc030 != client.get_tls_protection().get_cipher_suite(), __FUNCTION__,
                          "do not commit the unoffered cipher suite before rejecting ServerHello");
        _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "terminate the failed handshake after rejecting the unoffered cipher suite");
    }

    {
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);
        protection.get_protection_context().add_cipher_suite(0xc02f).add_cipher_suite(0xc030);
        server.get_keyvalue().set(session_tls_version, tls1_2);
        server.update_session_status(session_status_client_hello);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        auto server_hello = new tls_handshake_server_hello(&server);
        return_t ret = server_hello->set_cipher_suite(0xc030);
        _test_case.test(ret, __FUNCTION__, "select an offered TLS 1.2 suite before ServerHello serialization");
        _test_case.assert(0xc030 == protection.get_cipher_suite(), __FUNCTION__, "stage the selected suite before serialization");

        // This extension is invalid because the ClientHello did not offer
        // secure renegotiation. The failure occurs after suite selection.
        server_hello->get_extensions().add(new tls_extension_renegotiation_info(server_hello));
        tls_record_handshake record(&server);
        record << server_hello;
        binary_t wire;
        ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject the invalid ServerHello extension");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no ServerHello bytes after the writer failure");
        _test_case.assert(0xc02f == protection.get_cipher_suite(), __FUNCTION__, "restore the prior cipher suite when ServerHello serialization fails");
        _test_case.assert(tls1_2 == server.get_keyvalue().get(session_tls_version), __FUNCTION__,
                          "preserve the prior session TLS-version marker after ServerHello serialization fails");
    }

    {
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);
        protection.get_protection_context().add_cipher_suite(0xc02f).add_cipher_suite(0xc030);
        server.get_keyvalue().set(session_tls_version, tls1_2);

        auto server_hello = new tls_handshake_server_hello(&server);
        return_t ret = server_hello->set_cipher_suite(0xc030);
        _test_case.test(ret, __FUNCTION__, "stage an offered TLS 1.2 suite before a ServerHello precondition failure");
        tls_record_handshake record(&server);
        record << server_hello;
        binary_t wire;
        ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject ServerHello when the ClientHello handshake state is absent");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no bytes when ServerHello preprocessing fails");
        _test_case.assert(0xc02f == protection.get_cipher_suite(), __FUNCTION__, "restore the prior cipher suite when ServerHello preprocessing fails");
        _test_case.assert(tls1_2 == server.get_keyvalue().get(session_tls_version), __FUNCTION__,
                          "preserve the prior session TLS-version marker after preprocessing fails");
    }

    {
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        protection.set_tls_version(tls1_2);
        protection.set_cipher_suite(0xc02f);
        protection.set_flow(tls_flow_t::renegotiation);
        protection.get_protection_context().add_cipher_suite(0xc02f).add_cipher_suite(0xc030);
        server.get_keyvalue().set(session_tls_version, tls1_2);
        server.update_session_status(session_status_client_hello);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        auto server_hello = new tls_handshake_server_hello(&server);
        return_t ret = server_hello->set_cipher_suite(0xc030);
        _test_case.test(ret, __FUNCTION__, "stage an offered TLS 1.2 suite before a ServerHello postprocessing failure");
        if (errorcode_t::success != ret) {
            return;
        }

        // The renegotiation writer has no secure-renegotiation binding to
        // serialize. The failure is deliberately deferred to ServerHello
        // postprocessing, after the suite setter has staged the new choice.
        tls_record_handshake record(&server);
        record << server_hello;
        binary_t wire;
        ret = record.write(from_server, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__,
                          "reject a TLS 1.2 renegotiation ServerHello without renegotiation_info during postprocessing");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(server, from_server, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::missing_extension}), __FUNCTION__,
                          "queue exactly one fatal missing_extension for the invalid renegotiation ServerHello");
        _test_case.assert(0xc02f == protection.get_cipher_suite(), __FUNCTION__, "restore the prior cipher suite when ServerHello postprocessing fails");
        _test_case.assert(tls1_2 == server.get_keyvalue().get(session_tls_version), __FUNCTION__,
                          "preserve the prior session TLS-version marker after ServerHello postprocessing fails");
    }
}

static void test_tls_serverhello_scsv_only_offer_cannot_select_suite() {
    // Scenario under test: the ClientHello contains only TLS_EMPTY_RENEGOTIATION_INFO_SCSV.
    // Action: ensure the SCSV is not treated as an offered negotiable cipher suite.
    // Expected: reject a ServerHello selection on receive and write paths.
    _test_case.begin("SCSV-only ClientHello cannot authorize a ServerHello cipher suite");

    tls_session builder(session_type_t::tls);
    binary_t client_hello;
    return_t ret = test_client_supportedversion_clienthello(&builder, tls1_2, tls1_3, client_hello);
    _test_case.test(ret, __FUNCTION__, "construct a TLS 1.2/1.3 ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    bool rewritten = test_rewrite_client_hello_cipher_suites(client_hello, binary_t{0x00, 0xff}, 2);
    _test_case.assert(rewritten, __FUNCTION__, "rewrite cipher_suites to contain only TLS_EMPTY_RENEGOTIATION_INFO_SCSV");
    if (false == rewritten) {
        return;
    }

    tls_session client_session(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    tls_records client_hello_records;
    ret = client_hello_records.read(&client_session, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "process an SCSV-only ClientHello");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_session server_session(session_type_t::tls);
    server_session.get_tls_protection().set_tls_version(tls1_2);
    tls_records server_client_hello_records;
    ret = server_client_hello_records.read(&server_session, from_client, client_hello);
    _test_case.test(ret, __FUNCTION__, "process the same SCSV-only ClientHello on the server");
    if (errorcode_t::success != ret) {
        return;
    }

    tls_handshake_server_hello local_hello(&server_session);
    local_hello.set_version(tls1_2);
    ret = local_hello.set_cipher_suite(0xc02f);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject a local cipher-suite selection when the effective offer is empty");

    server_session.get_tls_protection().set_cipher_suite(0xc02f);
    auto bypassed_hello = new tls_handshake_server_hello(&server_session);
    bypassed_hello->set_version(tls1_2);
    bypassed_hello->set_random(binary_t(32, 0x5a));
    tls_record_handshake server_record(&server_session);
    server_record << bypassed_hello;
    binary_t server_wire;
    ret = server_record.write(from_server, server_wire);
    _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "retain the empty-effective-offer guard when bypassing both selection setters");
    _test_case.assert(server_wire.empty(), __FUNCTION__, "emit no ServerHello bytes for the SCSV-only offer");

    size_t client_hello_pos = 9 + 2 + 32;
    uint8 session_id_len = client_hello[client_hello_pos++];
    binary_t session_id(client_hello.begin() + client_hello_pos, client_hello.begin() + client_hello_pos + session_id_len);

    binary_t body;
    body.push_back(0x03);
    body.push_back(0x03);              // TLS 1.2 ServerHello version
    body.resize(body.size() + 32, 0);  // random
    body.push_back(session_id_len);
    body.insert(body.end(), session_id.begin(), session_id.end());
    body.push_back(0xc0);
    body.push_back(0x2f);  // supported TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, but not offered
    body.push_back(0);     // null compression; extensions omitted

    binary_t handshake;
    handshake.push_back(0x02);  // server_hello
    handshake.push_back(static_cast<byte_t>(body.size() >> 16));
    handshake.push_back(static_cast<byte_t>(body.size() >> 8));
    handshake.push_back(static_cast<byte_t>(body.size()));
    handshake.insert(handshake.end(), body.begin(), body.end());

    binary_t server_hello;
    server_hello.push_back(0x16);
    server_hello.push_back(0x03);
    server_hello.push_back(0x03);
    server_hello.push_back(static_cast<byte_t>(handshake.size() >> 8));
    server_hello.push_back(static_cast<byte_t>(handshake.size()));
    server_hello.insert(server_hello.end(), handshake.begin(), handshake.end());

    tls_records records;
    ret = records.read(&client_session, from_server, server_hello);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a supported but unoffered suite after processing an SCSV-only ClientHello");
    std::set<tls_alertdesc_t> alerts;
    size_t count = test_collect_fatal_alerts(client_session, from_server, alerts);
    _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                      "queue exactly one fatal illegal_parameter for the unoffered suite");
    _test_case.assert(0xc02f != client_session.get_tls_protection().get_cipher_suite(), __FUNCTION__, "do not commit a suite when the ClientHello offered only the SCSV");
}

static void test_tls12_compression_method_selection() {
    // Scenario under test: TLS 1.2 compression-method offer and selection.
    // Action: require null in ClientHello and reject a ServerHello selection outside the offer.
    // Expected: accept an offer containing null; reject an offer without it and a non-null server selection.
    _test_case.begin("TLS 1.2 compression-method selection must match the ClientHello offer");

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello with null compression");
        if (errorcode_t::success != ret) {
            return;
        }

        size_t extension_offset = 0;
        bool field_present = false;
        bool parsed_offset = test_get_hello_extensions_offset(wire, 0x01, extension_offset, field_present);
        _test_case.assert(parsed_offset && (extension_offset >= 2) && (1 == wire[extension_offset - 2]) && (0 == wire[extension_offset - 1]), __FUNCTION__,
                          "ClientHello writer offers exactly null compression");
        bool rewritten = test_rewrite_client_hello_compression_methods(wire, binary_t{0x01, 0x00});
        _test_case.assert(rewritten, __FUNCTION__, "construct a ClientHello offering another method followed by null");
        if (false == rewritten) {
            return;
        }

        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.test(ret, __FUNCTION__, "accept a ClientHello whose compression_methods includes null after another method");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello before removing null compression");
        if (errorcode_t::success != ret) {
            return;
        }
        bool rewritten = test_rewrite_client_hello_compression_methods(wire, binary_t{0x01});
        _test_case.assert(rewritten, __FUNCTION__, "construct a ClientHello that offers only an unsupported compression method");
        if (false == rewritten) {
            return;
        }

        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "fail when the ClientHello offers no supported compression method");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(server, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::handshake_failure}), __FUNCTION__,
                          "queue exactly one fatal handshake_failure when null compression is absent");
        _test_case.assert(0 == server.get_session_status(), __FUNCTION__, "terminate the handshake after no common compression method");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_client_supportedversion_clienthello(&client, tls1_2, tls1_2, wire);
        _test_case.test(ret, __FUNCTION__, "construct a ClientHello before emptying compression_methods");
        if (errorcode_t::success != ret) {
            return;
        }
        bool rewritten = test_rewrite_client_hello_compression_methods(wire, binary_t());
        _test_case.assert(rewritten, __FUNCTION__, "construct an empty compression_methods vector");
        if (false == rewritten) {
            return;
        }

        tls_records records;
        ret = records.read(&server, from_client, wire);
        _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject an empty compression_methods vector");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(server, from_client, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::decode_error}), __FUNCTION__,
                          "queue exactly one fatal decode_error for an empty compression_methods vector");
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_with_empty_extensions(client, server, wire);
        _test_case.test(ret, __FUNCTION__, "construct a valid ServerHello that selects null compression");
        if (errorcode_t::success != ret) {
            return;
        }

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept a ServerHello that selects the offered null compression method");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    {
        tls_session client;
        tls_session server;
        binary_t wire;
        return_t ret = test_build_tls12_server_hello_with_empty_extensions(client, server, wire);
        _test_case.test(ret, __FUNCTION__, "construct a ServerHello that selects null compression");
        if (errorcode_t::success != ret) {
            return;
        }

        size_t extension_offset = 0;
        bool field_present = false;
        bool parsed_offset = test_get_hello_extensions_offset(wire, 0x02, extension_offset, field_present);
        _test_case.assert(parsed_offset && (extension_offset >= 1) && (0 == wire[extension_offset - 1]), __FUNCTION__, "ServerHello writer selects null compression");
        if (false == parsed_offset) {
            return;
        }
        wire[extension_offset - 1] = 0x01;

        tls_record_handshake incoming(&client);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a ServerHello that selects unoffered compression");
        std::set<tls_alertdesc_t> alerts;
        size_t count = test_collect_fatal_alerts(client, from_server, alerts);
        _test_case.assert((1 == count) && (alerts == std::set<tls_alertdesc_t>{tls_alertdesc_t::illegal_parameter}), __FUNCTION__,
                          "queue exactly one fatal illegal_parameter for an unoffered compression method");
        _test_case.assert(0 == client.get_session_status(), __FUNCTION__, "terminate the handshake after an unoffered compression selection");
    }
}

static void test_tls12_cipher_suite_selection_checks_signature_algorithms() {
    // Scenario under test: TLS 1.2 candidate cipher suites must have a server signing identity compatible with the peer's signature_algorithms offer.
    // Action: vary RSA/ECDSA signing identities, offered schemes, and authentication families before cipher-suite selection.
    // Expected: retain only suites for which a compatible signing identity and offered signature scheme exist.
    _test_case.begin("TLS 1.2 cipher-suite selection checks the ClientHello signature_algorithms offer");

    hotplace::crypto::EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    hotplace::crypto::EVP_PKEY_ptr pkey;
    EVP_PKEY* generated_key = nullptr;
    bool key_generated = (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen.get())) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) &&
                         (1 == EVP_PKEY_keygen(keygen.get(), &generated_key));
    pkey.reset(generated_key);
    _test_case.assert(key_generated, __FUNCTION__, "generate an RSA certificate key");
    if (false == key_generated) {
        return;
    }

    hotplace::crypto::EVP_PKEY_CTX_ptr ec_keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    hotplace::crypto::EVP_PKEY_ptr ec_pkey;
    EVP_PKEY* generated_ec_key = nullptr;
    bool ec_key_generated = (nullptr != ec_keygen) && (1 == EVP_PKEY_keygen_init(ec_keygen.get())) &&
                            (1 == EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ec_keygen.get(), NID_X9_62_prime256v1)) &&
                            (1 == EVP_PKEY_keygen(ec_keygen.get(), &generated_ec_key));
    ec_pkey.reset(generated_ec_key);
    _test_case.assert(ec_key_generated, __FUNCTION__, "generate a P-256 ECDSA certificate key");
    if (false == ec_key_generated) {
        return;
    }

    auto tlsadvisor = tls_advisor::get_instance();
    auto& certs = tlsadvisor->get_certs();
    struct cert_store_scope_t {
        hotplace::crypto::crypto_key& keys;
        hotplace::crypto::crypto_key saved;
        explicit cert_store_scope_t(hotplace::crypto::crypto_key& store) : keys(store), saved(store) { keys.clear(); }
        ~cert_store_scope_t() {
            keys.clear();
            keys = saved;
        }
    } cert_store_scope(certs);
    return_t add_ret = certs.add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(add_ret, __FUNCTION__, "install an isolated RSA certificate key for cipher-suite selection");
    if (errorcode_t::success != add_ret) {
        return;
    }
    return_t add_ec_ret = certs.add(ec_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(add_ec_ret, __FUNCTION__, "install an isolated ECDSA certificate key for cipher-suite selection");
    if (errorcode_t::success != add_ec_ret) {
        return;
    }

    const auto run_case = [&](uint16 cipher_suite, bool offer, tls_sigscheme_t scheme, bool expected_success, const char* label) -> void {
        _test_case.begin(label);
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& context = session.get_tls_protection().get_protection_context();
        context.add_cipher_suite(cipher_suite).add_supported_version(tls1_2);
        if (offer) {
            context.add_signature_algorithm(scheme);
        }

        uint16 selected_suite = 0;
        tls_version_t selected_version = tls_version_t{};
        return_t ret = session.get_tls_protection().negotiate(&session, tls1_2, tls1_2, selected_suite, selected_version);
        if (expected_success) {
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "select a suite with a compatible signature scheme or RFC default");
            _test_case.assert(cipher_suite == selected_suite && tls1_2 == selected_version, __FUNCTION__, "commit the compatible TLS 1.2 cipher suite");
            _test_case.assert(offer == context.has_signature_algorithms(), __FUNCTION__, "preserve the current ClientHello extension-presence state");
            if (offer) {
                _test_case.assert(context.is_signature_algorithm_offered(scheme), __FUNCTION__, "preserve the peer signature-scheme list after negotiation");
            }
        } else {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a cipher suite with no compatible offered signature scheme");
            _test_case.assert(0 == selected_suite, __FUNCTION__, "do not select a cipher suite that cannot satisfy the signature offer");
        }
    };

    run_case(0xc02f, true, tls_sigscheme_t::rsa_pkcs1_sha256, true, "TLS 1.2 selects ECDHE_RSA when RSA/SHA-256 was offered");
    run_case(0xc02f, true, tls_sigscheme_t::rsa_pss_rsae_sha256, true, "TLS 1.2 selects ECDHE_RSA when RSA-PSS/RSAE/SHA-256 was offered");
    run_case(0xc02f, true, tls_sigscheme_t::ecdsa_secp256r1_sha256, false, "TLS 1.2 rejects ECDHE_RSA when only ECDSA/SHA-256 was offered");
    run_case(0xc02f, false, tls_sigscheme_t::unknown, false, "TLS 1.2 rejects authenticated ECDHE_RSA when signature_algorithms is omitted");
    run_case(0xc02b, true, tls_sigscheme_t::ecdsa_secp256r1_sha256, true, "TLS 1.2 selects ECDHE_ECDSA when ECDSA/P-256/SHA-256 was offered");
    run_case(0xc02b, true, tls_sigscheme_t::rsa_pkcs1_sha256, false, "TLS 1.2 rejects ECDHE_ECDSA when only RSA/SHA-256 was offered");
    run_case(0xc02b, true, tls_sigscheme_t::rsa_pss_rsae_sha256, false, "TLS 1.2 rejects ECDHE_ECDSA when only RSA-PSS/RSAE/SHA-256 was offered");
    run_case(0xc02b, false, tls_sigscheme_t::unknown, false, "TLS 1.2 rejects authenticated ECDHE_ECDSA when signature_algorithms is omitted");

    {
        _test_case.begin("TLS 1.2 ServerHello composer omits unoffered renegotiation_info");
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& protection = server.get_tls_protection();
        auto& context = protection.get_protection_context();
        context.begin_client_hello_extension_offer();
        context.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::signature_algorithms));
        context.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::supported_groups));
        context.add_cipher_suite(0xc02f)
            .add_supported_version(tls1_2)
            .add_supported_group(tls_group_t::secp256r1)
            .add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        server.get_keyvalue().set(session_tls_version, tls1_2);
        server.get_keyvalue().set(session_tls12_secure_renegotiation_offered, 0);
        server.update_session_status(session_status_client_hello);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        tls_handshake* hello = nullptr;
        return_t ret = tls_composer::construct_server_hello(&hello, &server, nullptr, tls1_2, tls1_2);
        _test_case.test(ret, __FUNCTION__, "compose a TLS 1.2 ServerHello for a peer that did not signal RFC 5746");
        if (errorcode_t::success == ret) {
            tls_record_handshake record(&server);
            record << hello;
            binary_t wire;
            ret = record.write(from_server, wire);
            _test_case.test(ret, __FUNCTION__, "serialize the ServerHello without renegotiation_info");
            if (errorcode_t::success == ret) {
                size_t extension_offset = 0;
                bool field_present = false;
                bool parsed = test_get_hello_extensions_offset(wire, 0x02, extension_offset, field_present);
                _test_case.assert(parsed, __FUNCTION__, "locate the ServerHello extension vector");
                bool renegotiation_info_present = false;
                if (parsed && field_present) {
                    uint16 extension_length = test_read_u16(wire, extension_offset);
                    size_t pos = extension_offset + sizeof(uint16);
                    size_t end = pos + extension_length;
                    while (pos + 2 * sizeof(uint16) <= end) {
                        uint16 extension_type = test_read_u16(wire, pos);
                        uint16 length = test_read_u16(wire, pos + sizeof(uint16));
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
                _test_case.assert(false == renegotiation_info_present, __FUNCTION__,
                                  "do not send renegotiation_info when the ClientHello omitted both the extension and SCSV");
            }
        } else if (nullptr != hello) {
            delete hello;
        }
    }

    // A server may keep its signing identity in the session-local key store.
    // Candidate-suite filtering must inspect the same local identity sources
    // that the Certificate and ServerKeyExchange writers later select from.
    certs.clear();
    _test_case.begin("TLS 1.2 cipher-suite selection considers session-local signing keys");
    tls_session local_identity_session;
    local_identity_session.set_type(session_type_t::tls);
    auto& local_identity_protection = local_identity_session.get_tls_protection();
    auto& local_identity_context = local_identity_protection.get_protection_context();
    local_identity_context.add_cipher_suite(0xc02f).add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    return_t local_key_add = local_identity_protection.get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(local_key_add, __FUNCTION__, "register the RSA signing key in the session-local identity store");
    if (errorcode_t::success == local_key_add) {
        uint16 local_selected_suite = 0;
        tls_version_t local_selected_version = tls_version_t{};
        return_t local_negotiate = local_identity_protection.negotiate(&local_identity_session, tls1_2, tls1_2, local_selected_suite, local_selected_version);
        _test_case.assert(errorcode_t::success == local_negotiate, __FUNCTION__, "select ECDHE_RSA using the session-local RSA signing key");
        _test_case.assert((0xc02f == local_selected_suite) && (tls1_2 == local_selected_version), __FUNCTION__,
                          "commit the TLS 1.2 suite supported by the session-local identity");
    }

    // A compatible global key must remain selectable when a same-type local
    // key shadows it by lookup order but cannot satisfy the offered curve.
    _test_case.begin("TLS 1.2 identity selection falls back to a compatible global key");
    hotplace::crypto::EVP_PKEY_CTX_ptr ec384_keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    hotplace::crypto::EVP_PKEY_ptr ec384_pkey;
    EVP_PKEY* generated_ec384_key = nullptr;
    bool ec384_key_generated = (nullptr != ec384_keygen) && (1 == EVP_PKEY_keygen_init(ec384_keygen.get())) &&
                               (1 == EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ec384_keygen.get(), NID_secp384r1)) &&
                               (1 == EVP_PKEY_keygen(ec384_keygen.get(), &generated_ec384_key));
    ec384_pkey.reset(generated_ec384_key);
    _test_case.assert(ec384_key_generated, __FUNCTION__, "generate a P-384 session-local ECDSA key");
    if (ec384_key_generated) {
        return_t global_ec_key_add = certs.add(ec_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        _test_case.test(global_ec_key_add, __FUNCTION__, "register a P-256 global ECDSA signing key");
        if (errorcode_t::success == global_ec_key_add) {
            tls_session shadowed_identity_session;
            shadowed_identity_session.set_type(session_type_t::tls);
            auto& shadowed_protection = shadowed_identity_session.get_tls_protection();
            auto& shadowed_context = shadowed_protection.get_protection_context();
            shadowed_context.add_cipher_suite(0xc02b).add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256);
            return_t local_ec_key_add = shadowed_protection.get_key().add(ec384_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
            _test_case.test(local_ec_key_add, __FUNCTION__, "register a curve-incompatible P-384 local ECDSA signing key");
            if (errorcode_t::success == local_ec_key_add) {
                uint16 shadowed_selected_suite = 0;
                tls_version_t shadowed_selected_version = tls_version_t{};
                return_t shadowed_negotiate =
                    shadowed_protection.negotiate(&shadowed_identity_session, tls1_2, tls1_2, shadowed_selected_suite, shadowed_selected_version);
                _test_case.assert(errorcode_t::success == shadowed_negotiate, __FUNCTION__, "retain ECDHE_ECDSA when a compatible global identity is available");
                _test_case.assert((0xc02b == shadowed_selected_suite) && (tls1_2 == shadowed_selected_version), __FUNCTION__,
                                  "select the TLS 1.2 suite supported by the global P-256 identity");
                if (errorcode_t::success == shadowed_negotiate) {
                    // The negotiation helper returns the selected suite but does not commit
                    // it to tls_protection; identity selection reads the committed suite.
                    shadowed_protection.set_cipher_suite(shadowed_selected_suite);
                    tls_signature_identity_t selected_identity;
                    return_t identity_ret = tlsadvisor->select_tls12_server_signature_identity(&shadowed_identity_session, selected_identity);
                    _test_case.assert(errorcode_t::success == identity_ret, __FUNCTION__, "select the compatible global identity instead of the incompatible local key");
                    _test_case.assert((errorcode_t::success != identity_ret) || (ec_pkey.get() == selected_identity.private_key), __FUNCTION__,
                                      "bind the selected signature identity to the compatible P-256 key");
                }
            }
        }
    }

    // When both stores contain compatible identities, preserve the established
    // session-local-before-global preference.
    _test_case.begin("TLS 1.2 identity selection prefers a compatible session-local key");
    hotplace::crypto::EVP_PKEY_CTX_ptr local_ec_keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    hotplace::crypto::EVP_PKEY_ptr local_ec_pkey;
    EVP_PKEY* generated_local_ec_key = nullptr;
    bool local_ec_key_generated = (nullptr != local_ec_keygen) && (1 == EVP_PKEY_keygen_init(local_ec_keygen.get())) &&
                                  (1 == EVP_PKEY_CTX_set_ec_paramgen_curve_nid(local_ec_keygen.get(), NID_X9_62_prime256v1)) &&
                                  (1 == EVP_PKEY_keygen(local_ec_keygen.get(), &generated_local_ec_key));
    local_ec_pkey.reset(generated_local_ec_key);
    _test_case.assert(local_ec_key_generated, __FUNCTION__, "generate a distinct session-local P-256 ECDSA signing key");
    if (local_ec_key_generated) {
        tls_session local_preferred_session;
        local_preferred_session.set_type(session_type_t::tls);
        auto& local_preferred_protection = local_preferred_session.get_tls_protection();
        auto& local_preferred_context = local_preferred_protection.get_protection_context();
        local_preferred_context.add_cipher_suite(0xc02b).add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256);
        local_preferred_protection.set_cipher_suite(0xc02b);
        return_t local_preferred_add = local_preferred_protection.get_key().add(local_ec_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        _test_case.test(local_preferred_add, __FUNCTION__, "register the compatible P-256 key in the session-local identity store");
        if (errorcode_t::success == local_preferred_add) {
            tls_signature_identity_t local_preferred_identity;
            return_t local_preferred_ret = tlsadvisor->select_tls12_server_signature_identity(&local_preferred_session, local_preferred_identity);
            _test_case.assert(errorcode_t::success == local_preferred_ret, __FUNCTION__, "select a compatible session-local identity");
            _test_case.assert((errorcode_t::success != local_preferred_ret) || (local_ec_pkey.get() == local_preferred_identity.private_key), __FUNCTION__,
                              "prefer the compatible session-local key over the compatible global key");
        }
    }

    // A session-local key unrelated to the server Certificate identity must not
    // make an authenticated server cipher suite eligible.
    _test_case.begin("TLS 1.2 cipher-suite selection ignores unrelated session-local signing keys");
    tls_session unrelated_identity_session;
    unrelated_identity_session.set_type(session_type_t::tls);
    auto& unrelated_identity_protection = unrelated_identity_session.get_tls_protection();
    auto& unrelated_identity_context = unrelated_identity_protection.get_protection_context();
    unrelated_identity_context.add_cipher_suite(0xc02f).add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);
    return_t unrelated_key_add = unrelated_identity_protection.get_key().add(pkey.get(), "tls-ig-50-unrelated-session-signing-key", crypto_use_t::use_sig, true);
    _test_case.test(unrelated_key_add, __FUNCTION__, "register a non-server session-local RSA signing key");
    if (errorcode_t::success == unrelated_key_add) {
        uint16 unrelated_selected_suite = 0;
        tls_version_t unrelated_selected_version = tls_version_t{};
        return_t unrelated_negotiate =
            unrelated_identity_protection.negotiate(&unrelated_identity_session, tls1_2, tls1_2, unrelated_selected_suite, unrelated_selected_version);
        _test_case.assert(errorcode_t::handshake_failure == unrelated_negotiate, __FUNCTION__, "do not select ECDHE_RSA from an unrelated session-local RSA key");
        _test_case.assert(0 == unrelated_selected_suite, __FUNCTION__, "leave the suite unselected when no server signing identity is available");
    }

    // The global certificate store is also an identity source, not a generic
    // collection of arbitrary signing keys. Its candidates must use the same
    // server-private-key identifier and signing usage as identity selection.
    _test_case.begin("TLS 1.2 cipher-suite selection ignores unrelated global signing keys");
    return_t unrelated_global_key_add = certs.add(pkey.get(), "tls-ig-50-unrelated-global-signing-key", crypto_use_t::use_sig, true);
    _test_case.test(unrelated_global_key_add, __FUNCTION__, "register a non-server global RSA signing key");
    if (errorcode_t::success == unrelated_global_key_add) {
        tls_session unrelated_global_identity_session;
        unrelated_global_identity_session.set_type(session_type_t::tls);
        auto& unrelated_global_protection = unrelated_global_identity_session.get_tls_protection();
        auto& unrelated_global_context = unrelated_global_protection.get_protection_context();
        unrelated_global_context.add_cipher_suite(0xc02f).add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::rsa_pss_rsae_sha256);

        uint16 unrelated_global_selected_suite = 0;
        tls_version_t unrelated_global_selected_version = tls_version_t{};
        return_t unrelated_global_negotiate =
            unrelated_global_protection.negotiate(&unrelated_global_identity_session, tls1_2, tls1_2, unrelated_global_selected_suite, unrelated_global_selected_version);
        _test_case.assert(errorcode_t::handshake_failure == unrelated_global_negotiate, __FUNCTION__, "do not select ECDHE_RSA from an unrelated global RSA key");
        _test_case.assert(0 == unrelated_global_selected_suite, __FUNCTION__, "leave the suite unselected when the global server signing identity is unavailable");
    }
}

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
        delete server_hello;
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
        delete server_hello;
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
    // The configured PSK extension is suppressed by the TLS 1.2 one-RTT writer.
    client_hello->get_extensions().add(tls_extension_type_t::pre_shared_key, from_client, client_hello, nullptr);
    _test_case.assert(nullptr != client_hello->get_extensions().get(tls_extension_type_t::pre_shared_key), __FUNCTION__,
                      "attach the configured PSK extension before testing the writer's suppression behavior");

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
        delete server_hello;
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

void testcase_gpt_negotiation_selection() {
    test_tls12_serverhello_writer_extension_offer_validation();
    test_tls12_serverhello_extension_offer_validation();
    test_tls_clienthello_extension_offer_capture();
    test_tls12_cipher_suite_selection_checks_signature_algorithms();
    test_tls12_serverhello_cipher_suite_selection();
    test_tls_serverhello_scsv_only_offer_cannot_select_suite();
    test_tls12_compression_method_selection();
}
