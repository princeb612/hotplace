/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_selection.cpp
 * @author GPT
 * @desc   TLS 1.2/1.3 cipher-suite and compression-method selection tests.
 */

#include <list>
#include <vector>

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

    binary_stream rewritten;
    rewritten.set_endian(true)
        .append(message.data(), 3)
        .append(static_cast<uint16>(new_record_length))
        .append(message.data() + 5, 1)
        .append24(static_cast<uint32>(new_handshake_length))
        .append(message.data() + 9, length_offset - 9)
        .append(declared_length)
        .append(suites)
        .append(message.data() + old_end, message.size() - old_end);
    message = rewritten.get();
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

    binary_stream rewritten;
    rewritten.set_endian(true)
        .append(message.data(), 3)
        .append(static_cast<uint16>(new_record_length))
        .append(message.data() + 5, 1)
        .append24(static_cast<uint32>(new_handshake_length))
        .append(message.data() + 9, compression_methods_length_offset - 9)
        .append(static_cast<uint8>(methods.size()))
        .append(methods)
        .append(message.data() + old_end, message.size() - old_end);
    message = rewritten.get();
    return true;
}

static bool test_replace_hello_extensions_with_empty_vector(binary_t& message, uint8 handshake_type) {
    size_t extension_offset = 0;
    bool field_present = false;
    if (false == test_get_hello_extensions_offset(message, handshake_type, extension_offset, field_present)) {
        return false;
    }

    size_t record_length = test_read_u16(message, 3);
    size_t handshake_length = test_read_u24(message, 6);
    binary_stream rewritten;
    rewritten.set_endian(true).append(message.data(), 3);
    if (field_present) {
        size_t old_tail_size = message.size() - extension_offset;
        rewritten.append(static_cast<uint16>(record_length - old_tail_size + sizeof(uint16)))
            .append(message.data() + 5, 1)
            .append24(static_cast<uint32>(handshake_length - old_tail_size + sizeof(uint16)))
            .append(message.data() + 9, extension_offset - 9)
            .append(static_cast<uint16>(0));
    } else {
        rewritten.append(static_cast<uint16>(record_length + sizeof(uint16)))
            .append(message.data() + 5, 1)
            .append24(static_cast<uint32>(handshake_length + sizeof(uint16)))
            .append(message.data() + 9, message.size() - 9)
            .append(static_cast<uint16>(0));
    }
    message = rewritten.get();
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
        hello->release();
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
        server_hello->release();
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
        binary_stream rewritten;
        rewritten.set_endian(true)
            .append(wire.data(), extension_offset - 3)
            .append(static_cast<uint16>(0xc030))
            .append(wire.data() + extension_offset - 1, wire.size() - (extension_offset - 1));
        wire = rewritten.get();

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

    binary_stream body_builder;
    body_builder.set_endian(true)
        .append(uint16(0x0303))  // TLS 1.2 ServerHello version
        .append_n(32, 0x00)      // random
        .append(session_id_len)
        .append(session_id)
        .append(uint16(0xc02f))  // supported TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, but not offered
        .append(uint8(0));       // null compression; extensions omitted
    const binary_t& body = body_builder.get();

    binary_stream handshake_builder;
    handshake_builder.set_endian(true)
        .append(uint8(0x02))  // server_hello
        .append24(t_narrow_cast<uint32>(body.size()))
        .append(body);
    const binary_t& handshake = handshake_builder.get();

    binary_stream server_hello_builder;
    server_hello_builder.set_endian(true)
        .append(uint8(0x16))  // handshake record
        .append(uint16(0x0303))
        .append(t_narrow_cast<uint16>(handshake.size()))
        .append(handshake);
    binary_t server_hello = server_hello_builder.get();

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
        const bool rewritten = test_replace_wire_bytes(wire, extension_offset - 1, binary_t{0x01});
        _test_case.assert(rewritten, __FUNCTION__, "rewrite the ServerHello compression byte with binary_stream");
        if (false == rewritten) {
            return;
        }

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

    EVP_PKEY_CTX_ptr keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    EVP_PKEY_ptr pkey;
    EVP_PKEY* generated_key = nullptr;
    bool key_generated = (nullptr != keygen) && (1 == EVP_PKEY_keygen_init(keygen.get())) && (1 == EVP_PKEY_CTX_set_rsa_keygen_bits(keygen.get(), 2048)) &&
                         (1 == EVP_PKEY_keygen(keygen.get(), &generated_key));
    pkey.reset(generated_key);
    _test_case.assert(key_generated, __FUNCTION__, "generate an RSA certificate key");
    if (false == key_generated) {
        return;
    }

    EVP_PKEY_CTX_ptr ec_keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    EVP_PKEY_ptr ec_pkey;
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
        crypto_key& keys;
        crypto_key saved;
        explicit cert_store_scope_t(crypto_key& store) : keys(store), saved(store) { keys.clear(); }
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
        // Scenario under test: `label` identifies one TLS 1.2 cipher-suite authentication
        // family and its current signature_algorithms offer (or omitted-extension default).
        // Action: negotiate with a fresh session and the isolated RSA/ECDSA signing-key store.
        // Expected: select only a suite whose authentication key and signature scheme satisfy the offer.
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

    const auto run_preference_case = [&](const std::list<uint16>& suites, const std::list<tls_sigscheme_t>& schemes, uint16 expected_suite, const char* label) -> void {
        // Scenario under test: RFC 9325 TLS 1.2 server cipher-suite preference.
        // Action: negotiate the supplied peer order against the isolated RSA/ECDSA identity store.
        // Expected: stronger AES-256 suites win; ECDHE_RSA_AES128_GCM wins over weaker suites,
        //           while equal-strength ECDHE_ECDSA_AES128_GCM and incompatible RSA offers retain their proper boundaries.
        _test_case.begin(label);
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& context = session.get_tls_protection().get_protection_context();
        for (const auto& suite : suites) {
            context.add_cipher_suite(suite);
        }
        context.add_supported_version(tls1_2);
        for (const auto& scheme : schemes) {
            context.add_signature_algorithm(scheme);
        }

        uint16 selected_suite = 0;
        tls_version_t selected_version = tls_version_t{};
        return_t ret = session.get_tls_protection().negotiate(&session, tls1_2, tls1_2, selected_suite, selected_version);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "negotiate a compatible offered TLS 1.2 cipher suite");
        _test_case.assert((expected_suite == selected_suite) && (tls1_2 == selected_version), __FUNCTION__,
                          "select the suite required by the server preference without inventing an offer");
    };

    const auto run_etm_case = [&](const std::list<uint16>& suites, bool offer_etm, uint16 expected_suite, bool expected_success, const char* label) -> void {
        // Scenario under test: TLS 1.2 CBC suites require a successful EtM negotiation.
        // Action: negotiate the supplied CBC/AEAD offer with and without the EtM extension.
        // Expected: skip CBC without EtM, fall back to AEAD when available, and retain CBC when EtM is offered.
        _test_case.begin(label);
        tls_session session;
        session.set_type(session_type_t::tls);
        auto& context = session.get_tls_protection().get_protection_context();
        for (const auto& suite : suites) {
            context.add_cipher_suite(suite);
        }
        context.add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        session.get_keyvalue().set(session_encrypt_then_mac, offer_etm ? 1 : 0);

        uint16 selected_suite = 0;
        tls_version_t selected_version = tls_version_t{};
        return_t ret = session.get_tls_protection().negotiate(&session, tls1_2, tls1_2, selected_suite, selected_version);
        if (expected_success) {
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "negotiate a TLS 1.2 suite under the EtM offer policy");
            _test_case.assert((expected_suite == selected_suite) && (tls1_2 == selected_version), __FUNCTION__,
                              "select only a suite eligible under the EtM offer policy");
        } else {
            _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "fail when only CBC suites are offered without EtM");
            _test_case.assert(0 == selected_suite, __FUNCTION__, "leave the cipher suite unselected when CBC is ineligible");
        }
    };

    run_preference_case({0xc027, 0xc02f}, {tls_sigscheme_t::rsa_pkcs1_sha256}, 0xc02f, "TLS 1.2 server prefers ECDHE_RSA_AES128_GCM over an earlier weaker CBC suite");
    run_preference_case({0xc02f, 0xc030}, {tls_sigscheme_t::rsa_pkcs1_sha256}, 0xc030, "TLS 1.2 server prefers offered ECDHE_RSA_AES256_GCM over ECDHE_RSA_AES128_GCM");
    run_preference_case({0xc02b, 0xc02f, 0xc027}, {tls_sigscheme_t::ecdsa_secp256r1_sha256, tls_sigscheme_t::rsa_pkcs1_sha256}, 0xc02b,
                        "TLS 1.2 server preserves peer order between equal-strength ECDHE AES128 GCM suites");
    run_preference_case({0xc027, 0xc02f, 0xc02b}, {tls_sigscheme_t::ecdsa_secp256r1_sha256}, 0xc02b,
                        "TLS 1.2 server does not force RSA when its signature scheme is incompatible");
    {
        cert_store_scope_t ecdsa_only_scope(certs);
        return_t ecdsa_only_add = certs.add(ec_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        _test_case.test(ecdsa_only_add, __FUNCTION__, "install only an ECDSA server signing identity");
        if (errorcode_t::success == ecdsa_only_add) {
            run_preference_case({0xc027, 0xc02f, 0xc02b}, {tls_sigscheme_t::ecdsa_secp256r1_sha256}, 0xc02b,
                                "TLS 1.2 server does not force RSA when only an ECDSA identity is available");
        }
    }
    run_etm_case({0xc027, 0xc02f}, false, 0xc02f, true, "TLS 1.2 server falls back to offered AEAD when CBC is offered without EtM");
    run_etm_case({0xc027}, false, 0, false, "TLS 1.2 server rejects a CBC-only offer without EtM");
    run_etm_case({0xc027}, true, 0xc027, true, "TLS 1.2 server may select CBC when EtM is offered");
    run_preference_case({0xc02b, 0xc02c}, {tls_sigscheme_t::ecdsa_secp256r1_sha256}, 0xc02c, "TLS 1.2 server prefers offered ECDHE_ECDSA_AES256_GCM over AES128 GCM");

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
            hello->release();
        }
    }

    {
        _test_case.begin("TLS 1.2 CBC ServerHello echoes an offered Encrypt-then-MAC extension");
        tls_session server;
        server.set_type(session_type_t::tls);
        auto& context = server.get_tls_protection().get_protection_context();
        context.begin_client_hello_extension_offer();
        context.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::signature_algorithms));
        context.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::supported_groups));
        context.add_client_hello_extension_type(static_cast<uint16>(tls_extension_type_t::encrypt_then_mac));
        context.add_cipher_suite(0xc027)
            .add_supported_version(tls1_2)
            .add_supported_group(tls_group_t::secp256r1)
            .add_signature_algorithm(tls_sigscheme_t::rsa_pkcs1_sha256);
        server.get_tls_protection().set_tls_version(tls1_2);
        server.get_keyvalue().set(session_tls_version, tls1_2);
        server.get_keyvalue().set(session_encrypt_then_mac, 1);
        server.get_keyvalue().set(session_tls12_secure_renegotiation_offered, 0);
        server.update_session_status(session_status_client_hello);
        server.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);

        tls_handshake* hello = nullptr;
        return_t ret = tls_composer::construct_server_hello(&hello, &server, nullptr, tls1_2, tls1_2);
        _test_case.test(ret, __FUNCTION__, "compose a TLS 1.2 ServerHello for a CBC offer with EtM");
        if (errorcode_t::success == ret) {
            tls_record_handshake record(&server);
            record << hello;
            binary_t wire;
            ret = record.write(from_server, wire);
            _test_case.test(ret, __FUNCTION__, "serialize the CBC ServerHello and its EtM response extension");
            if (errorcode_t::success == ret) {
                size_t extension_offset = 0;
                bool field_present = false;
                bool parsed = test_get_hello_extensions_offset(wire, 0x02, extension_offset, field_present);
                _test_case.assert(parsed && field_present, __FUNCTION__, "locate the ServerHello extension vector");
                bool etm_present = false;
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
                        if (static_cast<uint16>(tls_extension_type_t::encrypt_then_mac) == extension_type) {
                            etm_present = true;
                        }
                        pos += length;
                    }
                }
                _test_case.assert(etm_present, __FUNCTION__, "echo Encrypt-then-MAC when selecting an eligible CBC suite");
                _test_case.assert(1 == server.get_keyvalue().get(session_encrypt_then_mac), __FUNCTION__, "retain EtM as the negotiated CBC record-protection mode");
            }
        } else if (nullptr != hello) {
            hello->release();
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

    // A session-local key from another authentication family must not shadow
    // a compatible global identity for the offered ECDSA signature scheme.
    _test_case.begin("TLS 1.2 identity selection falls back to a compatible global key");
    return_t global_ec_key_add = certs.add(ec_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
    _test_case.test(global_ec_key_add, __FUNCTION__, "register a P-256 global ECDSA signing key");
    if (errorcode_t::success == global_ec_key_add) {
        tls_session shadowed_identity_session;
        shadowed_identity_session.set_type(session_type_t::tls);
        auto& shadowed_protection = shadowed_identity_session.get_tls_protection();
        auto& shadowed_context = shadowed_protection.get_protection_context();
        shadowed_context.add_cipher_suite(0xc02b).add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256);
        return_t local_incompatible_key_add = shadowed_protection.get_key().add(pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        _test_case.test(local_incompatible_key_add, __FUNCTION__, "register an RSA local signing key that cannot satisfy the ECDSA scheme");
        if (errorcode_t::success == local_incompatible_key_add) {
            uint16 shadowed_selected_suite = 0;
            tls_version_t shadowed_selected_version = tls_version_t{};
            return_t shadowed_negotiate = shadowed_protection.negotiate(&shadowed_identity_session, tls1_2, tls1_2, shadowed_selected_suite, shadowed_selected_version);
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

    // A P-384 ECDSA key remains compatible with TLS 1.2 ECDSA/SHA-256. When both
    // stores contain compatible identities, preserve session-local precedence.
    _test_case.begin("TLS 1.2 identity selection prefers a compatible session-local key");
    EVP_PKEY_CTX_ptr local_ec_keygen(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    EVP_PKEY_ptr local_ec_pkey;
    EVP_PKEY* generated_local_ec_key = nullptr;
    bool local_ec_key_generated = (nullptr != local_ec_keygen) && (1 == EVP_PKEY_keygen_init(local_ec_keygen.get())) &&
                                  (1 == EVP_PKEY_CTX_set_ec_paramgen_curve_nid(local_ec_keygen.get(), NID_secp384r1)) &&
                                  (1 == EVP_PKEY_keygen(local_ec_keygen.get(), &generated_local_ec_key));
    local_ec_pkey.reset(generated_local_ec_key);
    _test_case.assert(local_ec_key_generated, __FUNCTION__, "generate a session-local P-384 ECDSA signing key");
    if (local_ec_key_generated) {
        tls_session local_preferred_session;
        local_preferred_session.set_type(session_type_t::tls);
        auto& local_preferred_protection = local_preferred_session.get_tls_protection();
        auto& local_preferred_context = local_preferred_protection.get_protection_context();
        local_preferred_context.add_cipher_suite(0xc02b).add_supported_version(tls1_2).add_signature_algorithm(tls_sigscheme_t::ecdsa_secp256r1_sha256);
        local_preferred_protection.set_cipher_suite(0xc02b);
        return_t local_preferred_add = local_preferred_protection.get_key().add(local_ec_pkey.get(), KID_TLS_SERVER_CERTIFICATE_PRIVATE, crypto_use_t::use_sig, true);
        _test_case.test(local_preferred_add, __FUNCTION__, "register the compatible P-384 key in the session-local identity store");
        if (errorcode_t::success == local_preferred_add) {
            tls_signature_identity_t local_preferred_identity;
            return_t local_preferred_ret = tlsadvisor->select_tls12_server_signature_identity(&local_preferred_session, local_preferred_identity);
            _test_case.assert(errorcode_t::success == local_preferred_ret, __FUNCTION__, "select a compatible session-local identity");
            _test_case.assert((errorcode_t::success != local_preferred_ret) || (local_ec_pkey.get() == local_preferred_identity.private_key), __FUNCTION__,
                              "prefer the compatible P-384 session-local key over the global P-256 key");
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

void testcase_gpt_negotiation_groups();
void testcase_gpt_negotiation_extensions();

static void test_tls12_client_hello_cipher_suite_order() {
    _test_case.begin("TLS 1.2 ClientHello prefers ECDHE_RSA AES-128-GCM without changing TLS 1.3 order");

    tls_advisor* advisor = tls_advisor::get_instance();
    advisor->set_default_ciphersuites();
    advisor->set_default_tls_groups();

    tls_session session;
    tls_handshake* handshake = nullptr;
    return_t ret = errorcode_t::success;
    __try2 {
        ret = tls_composer::construct_client_hello(&handshake, &session, nullptr, tls1_2, tls1_3);
        _test_case.test(ret, __FUNCTION__, "construct the default TLS 1.2 / TLS 1.3 ClientHello");
        if (errorcode_t::success != ret) {
            __leave2;
        }

        _test_case.assert(nullptr != handshake, __FUNCTION__, "return the constructed ClientHello");
        if (nullptr == handshake) {
            __leave2;
        }

        auto client_hello = static_cast<tls_handshake_client_hello*>(handshake);
        const auto& offered = client_hello->get_cipher_suites();
        std::vector<uint16> offered_tls13;
        uint16 first_tls12 = 0;
        size_t preferred_count = 0;
        for (auto code : offered) {
            const tls_cipher_suite_t* hint = advisor->hintof_cipher_suite(code);
            if (nullptr != hint) {
                if (tls1_3 == hint->spec) {
                    offered_tls13.push_back(code);
                } else if (tls1_2 == hint->spec) {
                    if (0 == first_tls12) {
                        first_tls12 = code;
                    }
                }
            }
            if (0xc02f == code) {
                ++preferred_count;
            }
        }

        const std::vector<uint16> expected_tls13 = {0x1301, 0x1302, 0x1303, 0x1304, 0x1305};
        _test_case.assert(expected_tls13 == offered_tls13, __FUNCTION__, "preserve the existing TLS 1.3 cipher-suite order");
        _test_case.assert(0xc02f == first_tls12, __FUNCTION__, "place ECDHE_RSA AES-128-GCM first among TLS 1.2 cipher suites");
        _test_case.assert(1 == preferred_count, __FUNCTION__, "retain exactly one occurrence of the preferred TLS 1.2 suite");
    }
    __finally2 {
        if (nullptr != handshake) {
            handshake->release();
        }
    }
}

class testable_rfc10015_selection_server_hello : public tls_handshake_server_hello {
   public:
    using tls_handshake_server_hello::do_write_body;
    using tls_handshake_server_hello::tls_handshake_server_hello;
};

static void test_rfc10015_static_rsa_cipher_suites_are_rejected() {
    // Scenario: RFC 10015 Table 4 RSA and RSA_PSK suites are presented through numeric offers or direct server state.
    // Action: attempt TLS 1.2 and DTLS 1.2 ClientHello serialization and final ServerHello writing for every Table 4 codepoint.
    // Expected: no deprecated suite is emitted or selected; ECDHE_RSA remains eligible.
    _test_case.begin("RFC 10015 Table 4 static RSA and RSA_PSK cipher suites are not offered or selected");

    static const uint16 table4_cipher_suites[] = {
        0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0006, 0x0007, 0x0008, 0x0009, 0x000a, 0x002e, 0x002f, 0x0035, 0x003b, 0x003c, 0x003d, 0x0041, 0x0084,
        0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x009c, 0x009d, 0x00ac, 0x00ad, 0x00b6, 0x00b7, 0x00b8, 0x00b9, 0x00ba, 0x00c0, 0xc03c, 0xc03d, 0xc050,
        0xc051, 0xc068, 0xc069, 0xc06e, 0xc06f, 0xc07a, 0xc07b, 0xc092, 0xc093, 0xc098, 0xc099, 0xc09c, 0xc09d, 0xc0a0, 0xc0a1, 0xccae,
    };

    auto rejects_client_offer = [](session_type_t type, tls_version_t version, uint16 cipher_suite) -> bool {
        tls_session client;
        client.set_type(type);
        client.get_tls_protection().set_tls_version(version);

        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(cipher_suite);
        tls_record_handshake record(&client);
        record << hello;

        binary_t wire;
        return_t ret = record.write(from_client, wire);
        return (errorcode_t::bad_request == ret) && wire.empty();
    };

    for (const auto cipher_suite : table4_cipher_suites) {
        _test_case.assert(rejects_client_offer(session_type_t::tls, tls1_2, cipher_suite), __FUNCTION__,
                          "reject every RFC 10015 Table 4 suite from a TLS 1.2 ClientHello");
    }
    for (const auto cipher_suite : table4_cipher_suites) {
        _test_case.assert(rejects_client_offer(session_type_t::dtls, dtls1_2, cipher_suite), __FUNCTION__,
                          "reject every RFC 10015 Table 4 suite from a DTLS 1.2 ClientHello");
    }

    auto rejects_mixed_version_offer = [](session_type_t type, tls_version_t high_version, tls_version_t low_version, uint16 cipher_suite) -> bool {
        tls_session client;
        client.set_type(type);
        client.get_tls_protection().set_tls_version(high_version);

        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(cipher_suite);
        auto versions = new tls_extension_client_supported_versions(hello);
        versions->add(high_version).add(low_version);
        hello->get_extensions().add(versions);

        tls_record_handshake record(&client);
        record << hello;
        binary_t wire;
        return_t ret = record.write(from_client, wire);
        return (errorcode_t::bad_request == ret) && wire.empty();
    };
    _test_case.assert(rejects_mixed_version_offer(session_type_t::tls, tls1_3, tls1_2, 0x002f), __FUNCTION__,
                      "apply the Table 4 prohibition when a mixed TLS 1.2 / TLS 1.3 offer can negotiate TLS 1.2");
    _test_case.assert(rejects_mixed_version_offer(session_type_t::dtls, dtls1_3, dtls1_2, 0x00ac), __FUNCTION__,
                      "apply the Table 4 prohibition when a mixed DTLS 1.2 / DTLS 1.3 offer can negotiate DTLS 1.2");

    {
        tls_session client;
        client.set_type(session_type_t::tls);
        client.get_tls_protection().set_tls_version(tls1_2);
        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        tls_record_handshake record(&client);
        record << hello;
        binary_t wire;
        return_t ret = record.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "retain TLS 1.2 ECDHE_RSA client offer");
        _test_case.assert(errorcode_t::success == ret && (false == wire.empty()), __FUNCTION__,
                          "do not classify RSA authentication with ephemeral ECDHE as static RSA key exchange");
    }

    static const struct {
        session_type_t type;
        tls_version_t version;
        const char* transport_name;
    } server_transports[] = {
        {session_type_t::tls, tls1_2, "TLS 1.2"},
        {session_type_t::dtls, dtls1_2, "DTLS 1.2"},
    };

    for (const auto& transport : server_transports) {
        tls_session server;
        server.set_type(transport.type);
        server.get_tls_protection().set_tls_version(transport.version);
        server.get_keyvalue().set(session_debug_deprecated_ciphersuite, 1);

        auto numeric_hello = new tls_handshake_server_hello(&server);
        return_t ret = numeric_hello->set_cipher_suite(0x002f);
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject static RSA through the numeric %s ServerHello setter despite the diagnostic override",
                          transport.transport_name);
        numeric_hello->release();

        auto name_hello = new tls_handshake_server_hello(&server);
        ret = name_hello->set_cipher_suite("TLS_RSA_PSK_WITH_AES_128_GCM_SHA256");
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject RSA_PSK through the name-based %s ServerHello setter despite the diagnostic override",
                          transport.transport_name);
        name_hello->release();
    }

    for (const auto& transport : server_transports) {
        for (const auto cipher_suite : table4_cipher_suites) {
            tls_session server;
            server.set_type(transport.type);
            auto& protection = server.get_tls_protection();
            protection.set_tls_version(transport.version);
            protection.set_cipher_suite(cipher_suite);  // bypass both ServerHello setter overloads
            server.get_keyvalue().set(session_debug_deprecated_ciphersuite, 1);

            testable_rfc10015_selection_server_hello hello(&server);
            hello.set_version(transport.version);
            hello.set_random(binary_t(32, 0x5a));
            binary_t body;
            return_t ret = hello.do_write_body(from_server, body);
            _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__,
                              "reject static RSA and RSA_PSK in the final %s ServerHello writer when protection state is set directly", transport.transport_name);
            _test_case.assert(body.empty(), __FUNCTION__, "emit no ServerHello body for an RFC 10015 Table 4 suite (%s)", transport.transport_name);
        }
    }
}

static void test_rfc10015_static_ecdh_cipher_suites_are_rejected() {
    // Scenario: RFC 10015 Table 2 static ECDH suites are supplied through the raw numeric offer and selection paths.
    // Action: serialize TLS 1.2 / DTLS 1.2 ClientHello messages and attempt ServerHello selection, including direct protection-state mutation.
    // Expected: reject all Table 2 suites even with the diagnostic override; preserve ECDHE_RSA and ECDHE_ECDSA.
    _test_case.begin("RFC 10015 Table 2 static ECDH cipher suites are not offered or selected");

    static const uint16 table2_cipher_suites[] = {
        0xc001, 0xc002, 0xc003, 0xc004, 0xc005, 0xc00b, 0xc00c, 0xc00d, 0xc00e, 0xc00f, 0xc015, 0xc016, 0xc017, 0xc018, 0xc019,
    };

    auto rejects_client_offer = [](session_type_t type, tls_version_t version, uint16 cipher_suite) -> bool {
        tls_session client;
        client.set_type(type);
        client.get_tls_protection().set_tls_version(version);

        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(cipher_suite);
        tls_record_handshake record(&client);
        record << hello;

        binary_t wire;
        return_t ret = record.write(from_client, wire);
        return (errorcode_t::bad_request == ret) && wire.empty();
    };

    auto tlsadvisor = tls_advisor::get_instance();
    for (const auto cipher_suite : table2_cipher_suites) {
        _test_case.assert(tlsadvisor->is_rfc10015_static_ecdh_cipher_suite(cipher_suite), __FUNCTION__, "classify RFC 10015 Table 2 suite 0x%04x as static ECDH",
                          cipher_suite);
        _test_case.assert(rejects_client_offer(session_type_t::tls, tls1_2, cipher_suite), __FUNCTION__,
                          "reject every RFC 10015 Table 2 suite from a TLS 1.2 ClientHello");
        _test_case.assert(rejects_client_offer(session_type_t::dtls, dtls1_2, cipher_suite), __FUNCTION__,
                          "reject every RFC 10015 Table 2 suite from a DTLS 1.2 ClientHello");
    }

    auto rejects_mixed_version_offer = [](session_type_t type, tls_version_t high_version, tls_version_t low_version, uint16 cipher_suite) -> bool {
        tls_session client;
        client.set_type(type);
        client.get_tls_protection().set_tls_version(high_version);

        auto hello = new tls_handshake_client_hello(&client);
        hello->add_ciphersuite(cipher_suite);
        auto versions = new tls_extension_client_supported_versions(hello);
        versions->add(high_version).add(low_version);
        hello->get_extensions().add(versions);

        tls_record_handshake record(&client);
        record << hello;
        binary_t wire;
        return_t ret = record.write(from_client, wire);
        return (errorcode_t::bad_request == ret) && wire.empty();
    };
    _test_case.assert(rejects_mixed_version_offer(session_type_t::tls, tls1_3, tls1_2, 0xc004), __FUNCTION__,
                      "apply the Table 2 policy when a mixed TLS 1.2 / TLS 1.3 offer can negotiate TLS 1.2");
    _test_case.assert(rejects_mixed_version_offer(session_type_t::dtls, dtls1_3, dtls1_2, 0xc018), __FUNCTION__,
                      "apply the Table 2 policy when a mixed DTLS 1.2 / DTLS 1.3 offer can negotiate DTLS 1.2");

    static const uint16 positive_control_cipher_suites[] = {0xc02b, 0xc02f};
    static const struct {
        session_type_t type;
        tls_version_t version;
    } client_transports[] = {
        {session_type_t::tls, tls1_2},
        {session_type_t::dtls, dtls1_2},
    };
    for (const auto cipher_suite : positive_control_cipher_suites) {
        _test_case.assert(false == tlsadvisor->is_rfc10015_static_ecdh_cipher_suite(cipher_suite), __FUNCTION__,
                          "do not classify ECDHE positive-control suite 0x%04x as static ECDH", cipher_suite);
        for (const auto& transport : client_transports) {
            tls_session client;
            client.set_type(transport.type);
            client.get_tls_protection().set_tls_version(transport.version);
            auto hello = new tls_handshake_client_hello(&client);
            hello->add_ciphersuite(cipher_suite);
            tls_record_handshake record(&client);
            record << hello;
            binary_t wire;
            return_t ret = record.write(from_client, wire);
            _test_case.assert(errorcode_t::success == ret && (false == wire.empty()), __FUNCTION__,
                              "preserve ECDHE_ECDSA / ECDHE_RSA positive controls for TLS 1.2 and DTLS 1.2");
        }
    }

    static const struct {
        session_type_t type;
        tls_version_t version;
        const char* transport_name;
    } server_transports[] = {
        {session_type_t::tls, tls1_2, "TLS 1.2"},
        {session_type_t::dtls, dtls1_2, "DTLS 1.2"},
    };

    for (const auto& transport : server_transports) {
        for (const auto cipher_suite : table2_cipher_suites) {
            tls_session server;
            server.set_type(transport.type);
            server.get_tls_protection().set_tls_version(transport.version);
            server.get_keyvalue().set(session_debug_deprecated_ciphersuite, 1);

            auto hello = new tls_handshake_server_hello(&server);
            return_t ret = hello->set_cipher_suite(cipher_suite);
            _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__,
                              "reject Table 2 suite 0x%04x through the numeric %s ServerHello setter despite the diagnostic override", cipher_suite,
                              transport.transport_name);
            hello->release();

            auto name_hello = new tls_handshake_server_hello(&server);
            auto cipher_suite_name = tlsadvisor->nameof_tls_cipher_suite(cipher_suite);
            ret = name_hello->set_cipher_suite(cipher_suite_name.c_str());
            _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__,
                              "reject Table 2 suite 0x%04x through the name-based %s ServerHello setter despite the diagnostic override", cipher_suite,
                              transport.transport_name);
            name_hello->release();
        }
    }

    {
        tls_session server;
        server.set_type(session_type_t::tls);
        server.get_tls_protection().set_tls_version(tls1_2);
        server.get_keyvalue().set(session_debug_deprecated_ciphersuite, 1);
        auto hello = new tls_handshake_server_hello(&server);
        return_t ret = hello->set_cipher_suite("TLS_ECDH_RSA_WITH_AES_128_CBC_SHA");
        _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__, "reject static ECDH through the name-based ServerHello setter");
        hello->release();
    }

    for (const auto& transport : server_transports) {
        for (const auto cipher_suite : table2_cipher_suites) {
            tls_session server;
            server.set_type(transport.type);
            auto& protection = server.get_tls_protection();
            protection.set_tls_version(transport.version);
            protection.set_cipher_suite(cipher_suite);  // bypass both ServerHello setter overloads
            server.get_keyvalue().set(session_debug_deprecated_ciphersuite, 1);

            testable_rfc10015_selection_server_hello hello(&server);
            hello.set_version(transport.version);
            hello.set_random(binary_t(32, 0x5a));
            binary_t body;
            return_t ret = hello.do_write_body(from_server, body);
            _test_case.assert(errorcode_t::bad_request == ret, __FUNCTION__,
                              "reject Table 2 suite 0x%04x in the final %s ServerHello writer after direct protection-state mutation", cipher_suite,
                              transport.transport_name);
            _test_case.assert(body.empty(), __FUNCTION__, "emit no ServerHello body for a Table 2 suite (%s)", transport.transport_name);
        }
    }

    for (const auto cipher_suite : {static_cast<uint16>(0xc02b), static_cast<uint16>(0xc02f)}) {
        for (const auto& transport : server_transports) {
            tls_session server;
            server.set_type(transport.type);
            server.get_tls_protection().set_tls_version(transport.version);
            server.get_keyvalue().set(session_debug_deprecated_ciphersuite, 1);
            auto hello = new tls_handshake_server_hello(&server);
            return_t ret = hello->set_cipher_suite(cipher_suite);
            _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "preserve ECDHE_ECDSA / ECDHE_RSA server selection for %s", transport.transport_name);
            hello->release();
        }
    }
}

static void test_psk_hash_does_not_override_cipher_suite_preference() {
    // Scenario under test: TLS 1.3 PSK hash mismatch does not override cipher-suite preference.
    // Action: negotiate with a verified SHA-256 PSK and SHA-384-first client preference.
    // Expected: preserve the client's first offered TLS 1.3 cipher suite even when its hash differs from the PSK.
    _test_case.begin("TLS 1.3 PSK hash mismatch does not override cipher-suite preference");

    auto run_case = [](bool psk_selected, uint16& selected_suite) -> return_t {
        tls_session session;
        auto& protection = session.get_tls_protection();
        auto& context = protection.get_protection_context();

        // The server follows the client's cipher-suite order. A PSK with a
        // different hash is declined later when composing ServerHello.
        context.add_cipher_suite(0x1302).add_cipher_suite(0x1301).add_supported_version(tls1_3);

        const tls_cipher_suite_t* sha256_suite = tls_advisor::get_instance()->hintof_cipher_suite(0x1301);
        if (nullptr == sha256_suite) {
            return errorcode_t::not_found;
        }
        session.get_keyvalue().set(session_server_psk_selected_identity, psk_selected ? 0 : 0xffff);
        session.get_keyvalue().set(session_client_psk_hash, static_cast<uint16>(sha256_suite->mac));

        tls_version_t selected_version = tls_version_t{};
        return protection.negotiate(&session, tls1_3, tls1_3, selected_suite, selected_version);
    };

    uint16 selected_suite = 0;
    return_t ret = run_case(true, selected_suite);
    _test_case.test(ret, __FUNCTION__, "negotiate with a verified SHA-256 PSK and SHA-384-first client preference");
    _test_case.assert(0x1302 == selected_suite, __FUNCTION__, "preserve the client's first offered TLS 1.3 cipher suite even when its hash differs from the PSK");

    selected_suite = 0;
    ret = run_case(false, selected_suite);
    _test_case.test(ret, __FUNCTION__, "negotiate without a selected PSK");
    _test_case.assert(0x1302 == selected_suite, __FUNCTION__, "preserve ordinary client cipher-suite preference when no PSK was selected");
}

void testcase_gpt_negotiation_selection() {
    // Validate extension-offer invariants before TLS 1.2 selection policy.
    testcase_gpt_negotiation_extensions();

    // Continue with TLS 1.2 compression and cipher-suite selection policy.
    test_tls12_compression_method_selection();
    test_tls12_serverhello_cipher_suite_selection();
    test_rfc10015_static_rsa_cipher_suites_are_rejected();
    test_rfc10015_static_ecdh_cipher_suites_are_rejected();
    test_tls_serverhello_scsv_only_offer_cannot_select_suite();
    test_tls12_cipher_suite_selection_checks_signature_algorithms();
    // The default ClientHello promotes the recommended TLS 1.2 suite without changing TLS 1.3 order.
    test_tls12_client_hello_cipher_suite_order();
    // TLS 1.3 suite order remains independent from the hash attached to a selected PSK.
    test_psk_hash_does_not_override_cipher_suite_preference();

    // Finish with TLS 1.2/1.3 supported-group eligibility and PQC negotiation.
    testcase_gpt_negotiation_groups();
}
