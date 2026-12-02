/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_selection.cpp
 * @author GPT
 * @desc   TLS 1.2 cipher-suite and compression-method selection tests.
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

void testcase_gpt_negotiation_selection() {
    test_tls12_serverhello_cipher_suite_selection();
    test_tls_serverhello_scsv_only_offer_cannot_select_suite();
    test_tls12_compression_method_selection();
}
