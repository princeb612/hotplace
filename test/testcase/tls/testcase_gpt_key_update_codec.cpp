/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_key_update.cpp
 * @author GPT
 * @desc   TLS 1.3 KeyUpdate payload, directional traffic-key rotation, response ordering, and transcript-continuity tests.
 */

#include "testcase_gpt_common.hpp"
void test_tls13_key_update_payload_codec() {
    // Scenario under test: TLS 1.3 KeyUpdate request_update payload encoding.
    // Action: serialize both permitted values and attempt an out-of-range local value.
    // Expected: encode 0 and 1 exactly, and reject other values without output.
    _test_case.begin("TLS 1.3 KeyUpdate payload codec");

    tls_session writer;
    writer.set_type(session_type_t::tls);
    writer.get_tls_protection().set_tls_version(tls1_3);
    writer.update_session_status(session_status_server_finished);

    tls_handshake_builder builder;
    tls_handshake* base = builder.set(tls_handshake_type_t::key_update).set(&writer).build();
    auto update = dynamic_cast<tls_handshake_key_update*>(base);
    _test_case.assert(nullptr != update, __FUNCTION__, "dispatch KeyUpdate to its typed handshake class");
    if (nullptr != update) {
        for (uint8 request_update = 0; request_update <= 1; ++request_update) {
            update->set_request_update(request_update);
            binary_t wire;
            return_t ret = update->write(from_server, wire);
            _test_case.test(ret, __FUNCTION__, "serialize a valid request_update value");
            const binary_t expected{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, request_update};
            _test_case.assert(expected == wire, __FUNCTION__, "encode request_update as the single-byte KeyUpdate body");
        }
        update->set_request_update(2);
        binary_t invalid_wire;
        return_t ret = update->write(from_server, invalid_wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject an invalid local request_update value");
        _test_case.assert(invalid_wire.empty(), __FUNCTION__, "emit no partial handshake for an invalid local value");
        update->release();
    }

    for (uint8 request_update = 0; request_update <= 1; ++request_update) {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);
        const binary_t wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, request_update};
        size_t pos = 0;
        tls_handshake* decoded = tls_handshake::read(&reader, from_server, wire.data(), wire.size(), pos);
        auto parsed = dynamic_cast<tls_handshake_key_update*>(decoded);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "parse a valid request_update value through the handshake builder");
        if (nullptr != parsed) {
            _test_case.assert(request_update == parsed->get_request_update(), __FUNCTION__, "retain the decoded request_update value");
            _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete KeyUpdate message");
            parsed->release();
        }
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);
        const binary_t wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x02};
        size_t pos = 0;
        tls_handshake* decoded = tls_handshake::read(&reader, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == decoded, __FUNCTION__, "reject request_update values other than zero or one");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                          "queue exactly one fatal illegal_parameter for an invalid request_update value");
    }

    for (const binary_t& wire : {binary_t{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x00},
                                 binary_t{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x02, 0x00, 0x00}}) {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);
        size_t pos = 0;
        tls_handshake* decoded = tls_handshake::read(&reader, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == decoded, __FUNCTION__, "reject a KeyUpdate body whose length is not exactly one");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::decode_error), __FUNCTION__,
                          "queue exactly one fatal decode_error for an invalid body length");
    }
}

void test_tls13_key_update_finished_prerequisite() {
    // Scenario under test: TLS 1.3 KeyUpdate sender-Finished and protocol-version prerequisites.
    // Action: parse and serialize KeyUpdate before and after the sender's Finished across TLS, DTLS, and QUIC sessions.
    // Expected: accept only TLS 1.3 KeyUpdate after the Finished message from the actual sender.
    _test_case.begin("TLS 1.3 KeyUpdate sender Finished prerequisite");

    const binary_t wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00};

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        size_t pos = 0;
        tls_handshake* decoded = tls_handshake::read(&reader, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == decoded, __FUNCTION__, "reject peer KeyUpdate before server Finished");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message before server Finished");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);
        size_t pos = 0;
        tls_handshake* decoded = tls_handshake::read(&reader, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != decoded, __FUNCTION__, "accept server KeyUpdate after server Finished");
        if (nullptr != decoded) {
            decoded->release();
        }
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);
        size_t pos = 0;
        tls_handshake* decoded = tls_handshake::read(&reader, from_client, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == decoded, __FUNCTION__, "do not use server Finished as the client sender prerequisite");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "require the Finished bit for the actual sender direction");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        tls_handshake_key_update update(&writer);
        binary_t output;
        return_t ret = update.write(from_server, output);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "refuse local KeyUpdate before server Finished");
        _test_case.assert(output.empty(), __FUNCTION__, "write no KeyUpdate bytes before server Finished");

        writer.update_session_status(session_status_server_finished);
        ret = update.write(from_server, output);
        _test_case.test(ret, __FUNCTION__, "allow local KeyUpdate after server Finished");
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "serialize KeyUpdate after the sender Finished prerequisite");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::dtls);
        reader.get_tls_protection().set_tls_version(dtls1_3);
        reader.update_session_status(session_status_server_finished);
        // DTLS Handshake uses the 12-byte message header (including sequence
        // and fragment fields), not the four-byte TLS Handshake header.
        const binary_t dtls_wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00};
        size_t pos = 0;
        tls_handshake* decoded = tls_handshake::read(&reader, from_server, dtls_wire.data(), dtls_wire.size(), pos);
        _test_case.assert(nullptr == decoded, __FUNCTION__, "reject DTLS 1.3 KeyUpdate until ACK-gated epoch transitions are supported");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for unsupported DTLS 1.3 KeyUpdate");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::dtls);
        writer.get_tls_protection().set_tls_version(dtls1_3);
        writer.update_session_status(session_status_server_finished);
        tls_handshake_key_update update(&writer);
        binary_t output;
        return_t ret = update.write(from_server, output);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "refuse DTLS 1.3 KeyUpdate without epoch/ACK lifecycle support");
        _test_case.assert(output.empty(), __FUNCTION__, "write no DTLS 1.3 KeyUpdate bytes while unsupported");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_2);
        reader.update_session_status(session_status_server_finished);
        size_t pos = 0;
        tls_handshake* decoded = tls_handshake::read(&reader, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == decoded, __FUNCTION__, "reject KeyUpdate in TLS 1.2");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue unexpected_message for KeyUpdate outside TLS 1.3");
    }

    {
        tls_session writer(session_type_t::quic);
        writer.get_tls_protection().set_tls_version(tls1_3);
        writer.update_session_status(session_status_server_finished);
        tls_handshake_key_update update(&writer);
        binary_t output;
        return_t ret = update.write(from_server, output);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "do not serialize TLS KeyUpdate in QUIC");
        _test_case.assert(output.empty(), __FUNCTION__, "leave QUIC output untouched");
    }
}
