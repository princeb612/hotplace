/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_extended_master_secret.cpp
 * @author GPT
 * @desc   TLS 1.2 Extended Master Secret extension wire and handshake-context validation.
 */

#include "testcase_gpt_common.hpp"

void test_tls12_extended_master_secret_extension_wire_validation() {
    // Scenario under test: RFC 7627 EMS extension wire shape and handshake context.
    // Action: parse valid empty ClientHello/ServerHello extensions and malformed variants.
    // Expected: accept only the empty extension in its two permitted TLS 1.2 handshake messages.

    _test_case.begin("TLS 1.2 Extended Master Secret extension wire validation");

    const binary_t ems_extension{0x00, 0x17, 0x00, 0x00};

    tls_session client_session;
    client_session.set_type(session_type_t::tls);
    client_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello client_hello(&client_session);
    return_t ret = client_hello.get_extensions().read(&client_hello, from_client, ems_extension);
    _test_case.test(ret, __FUNCTION__, "accept an empty EMS extension in ClientHello");

    tls_session server_session;
    server_session.set_type(session_type_t::tls);
    server_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_server_hello server_hello(&server_session);
    ret = server_hello.get_extensions().read(&server_hello, from_server, ems_extension);
    _test_case.test(ret, __FUNCTION__, "accept an empty EMS extension in ServerHello");

    tls_session client_write_session;
    client_write_session.set_type(session_type_t::tls);
    client_write_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello outgoing_client_hello(&client_write_session);
    outgoing_client_hello.get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, &outgoing_client_hello);
    binary_t client_wire;
    ret = outgoing_client_hello.get_extensions().write(from_client, client_wire);
    _test_case.test(ret, __FUNCTION__, "serialize an empty EMS extension in ClientHello");
    _test_case.assert(ems_extension == client_wire, __FUNCTION__, "encode the exact RFC 7627 EMS extension bytes");

    tls_session server_write_session;
    server_write_session.set_type(session_type_t::tls);
    server_write_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_server_hello outgoing_server_hello(&server_write_session);
    outgoing_server_hello.get_extensions().add(tls_extension_type_t::extended_master_secret, from_server, &outgoing_server_hello);
    binary_t server_wire;
    ret = outgoing_server_hello.get_extensions().write(from_server, server_wire);
    _test_case.test(ret, __FUNCTION__, "serialize an empty EMS extension in ServerHello");
    _test_case.assert(ems_extension == server_wire, __FUNCTION__, "encode the exact RFC 7627 EMS acknowledgement bytes");

    tls_session malformed_session;
    malformed_session.set_type(session_type_t::tls);
    malformed_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello malformed_client_hello(&malformed_session);
    const binary_t non_empty_ems_extension{0x00, 0x17, 0x00, 0x01, 0x00};
    ret = malformed_client_hello.get_extensions().read(&malformed_client_hello, from_client, non_empty_ems_extension);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject non-empty EMS extension_data");
    size_t decode_error_count = test_count_fatal_alert(malformed_session, from_client, tls_alertdesc_t::decode_error);
    _test_case.assert(1 == decode_error_count, __FUNCTION__, "queue exactly one fatal decode_error for non-empty EMS extension_data");

    tls_session malformed_server_session;
    malformed_server_session.set_type(session_type_t::tls);
    malformed_server_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_server_hello malformed_server_hello(&malformed_server_session);
    ret = malformed_server_hello.get_extensions().read(&malformed_server_hello, from_server, non_empty_ems_extension);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject non-empty EMS extension_data in ServerHello");
    size_t server_decode_error_count = test_count_fatal_alert(malformed_server_session, from_server, tls_alertdesc_t::decode_error);
    _test_case.assert(1 == server_decode_error_count, __FUNCTION__, "queue exactly one fatal decode_error for non-empty ServerHello EMS extension_data");

    tls_session context_session;
    context_session.set_type(session_type_t::tls);
    context_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_key_exchange client_key_exchange(&context_session);
    ret = client_key_exchange.get_extensions().read(&client_key_exchange, from_client, ems_extension);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject EMS in ClientKeyExchange");
    size_t illegal_parameter_count = test_count_fatal_alert(context_session, from_client, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue exactly one fatal illegal_parameter for EMS in an invalid handshake context");

    tls_session client_direction_session;
    client_direction_session.set_type(session_type_t::tls);
    client_direction_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello wrong_direction_client_hello(&client_direction_session);
    ret = wrong_direction_client_hello.get_extensions().read(&wrong_direction_client_hello, from_server, ems_extension);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject ClientHello EMS received in the server direction");
    size_t client_direction_alert_count = test_count_fatal_alert(client_direction_session, from_server, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == client_direction_alert_count, __FUNCTION__, "queue exactly one fatal illegal_parameter for ClientHello EMS in the wrong direction");

    tls_session server_direction_session;
    server_direction_session.set_type(session_type_t::tls);
    server_direction_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_server_hello wrong_direction_server_hello(&server_direction_session);
    ret = wrong_direction_server_hello.get_extensions().read(&wrong_direction_server_hello, from_client, ems_extension);
    _test_case.assert(errorcode_t::bad_format == ret, __FUNCTION__, "reject ServerHello EMS received in the client direction");
    size_t server_direction_alert_count = test_count_fatal_alert(server_direction_session, from_client, tls_alertdesc_t::illegal_parameter);
    _test_case.assert(1 == server_direction_alert_count, __FUNCTION__, "queue exactly one fatal illegal_parameter for ServerHello EMS in the wrong direction");

    tls_session write_session;
    write_session.set_type(session_type_t::tls);
    write_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_key_exchange invalid_write(&write_session);
    invalid_write.get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, &invalid_write);
    binary_t invalid_wire;
    ret = invalid_write.get_extensions().write(from_client, invalid_wire);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize EMS outside ClientHello or ServerHello");
    _test_case.assert(invalid_wire.empty(), __FUNCTION__, "do not emit bytes for an EMS extension in an invalid context");

    tls_session wrong_client_write_session;
    wrong_client_write_session.set_type(session_type_t::tls);
    wrong_client_write_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_client_hello wrong_client_write(&wrong_client_write_session);
    wrong_client_write.get_extensions().add(tls_extension_type_t::extended_master_secret, from_client, &wrong_client_write);
    binary_t wrong_client_wire;
    ret = wrong_client_write.get_extensions().write(from_server, wrong_client_wire);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize ClientHello EMS in the server direction");
    _test_case.assert(wrong_client_wire.empty(), __FUNCTION__, "do not emit ClientHello EMS bytes in the wrong direction");

    tls_session wrong_server_write_session;
    wrong_server_write_session.set_type(session_type_t::tls);
    wrong_server_write_session.get_tls_protection().set_tls_version(tls1_2);
    tls_handshake_server_hello wrong_server_write(&wrong_server_write_session);
    wrong_server_write.get_extensions().add(tls_extension_type_t::extended_master_secret, from_server, &wrong_server_write);
    binary_t wrong_server_wire;
    ret = wrong_server_write.get_extensions().write(from_client, wrong_server_wire);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize ServerHello EMS in the client direction");
    _test_case.assert(wrong_server_wire.empty(), __FUNCTION__, "do not emit ServerHello EMS bytes in the wrong direction");
}

void testcase_gpt_extended_master_secret() { test_tls12_extended_master_secret_extension_wire_validation(); }
