/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_key_update_record.cpp
 * @author GPT
 * @desc   TLS 1.3 KeyUpdate record-finality and protected-record receive framing.
 */

#include <utility>

#include "testcase_gpt_common.hpp"
static void configure_tls13_key_update_record_endpoint(tls_session& session) {
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    auto& secrets = protection.get_secrets();
    secrets.assign(tls_secret_t::s_ap_traffic, binary_t(32, 0x33));
    secrets.assign(tls_secret_t::application_server_key, binary_t(16, 0x55));
    secrets.assign(tls_secret_t::application_server_iv, binary_t(12, 0x66));
    session.update_session_status(static_cast<session_status_t>(session_status_server_hello | session_status_server_finished));
    session.get_session_info(from_server).begin_protection();
}

class tls13_key_update_record_fixture : public tls_record_application_data {
   public:
    tls13_key_update_record_fixture(tls_session* session, const binary_t& handshake_payload)
        : tls_record_application_data(session), _handshake_payload(handshake_payload) {}

   protected:
    virtual return_t do_write_body(tls_direction_t, binary_t& bin) override {
        binary_stream builder(_handshake_payload);
        builder.set_endian(true).append(uint8(tls_content_type_t::handshake));
        bin = std::move(builder.get());
        return errorcode_t::success;
    }

   private:
    binary_t _handshake_payload;
};
void test_tls13_key_update_record_boundary() {
    // Scenario under test: TLS 1.3 KeyUpdate must be the final handshake message in its record.
    // Action: test valid, coalesced, truncated, and writer-side post-KeyUpdate handshake payloads.
    // Expected: accept one complete record-final KeyUpdate and reject invalid coalescing or truncation.
    _test_case.begin("TLS 1.3 KeyUpdate record boundary");

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);

        const binary_t wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00};
        tls_handshakes handshakes;
        size_t pos = 0;
        return_t ret = handshakes.read(&reader, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept a KeyUpdate ending exactly at the record boundary");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete record payload");
        _test_case.assert(1 == handshakes.size(), __FUNCTION__, "publish the valid KeyUpdate message");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);

        const binary_t wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00,
                            static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00};
        tls_handshakes handshakes;
        size_t pos = 0;
        return_t ret = handshakes.read(&reader, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a coalesced second KeyUpdate");
        _test_case.assert(0 == handshakes.size(), __FUNCTION__, "do not publish either KeyUpdate from an invalid record");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for a coalesced KeyUpdate");
    }

    {
        tls_session reader;
        reader.set_type(session_type_t::tls);
        reader.get_tls_protection().set_tls_version(tls1_3);
        reader.update_session_status(session_status_server_finished);

        // The record layer must reassemble fragments before invoking tls_handshakes::read().
        // This direct parser test supplies a truncated buffer, not a fragmented wire exchange.
        const binary_t wire{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x02, 0x00};
        tls_handshakes handshakes;
        size_t pos = 0;
        return_t ret = handshakes.read(&reader, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a truncated KeyUpdate buffer at the complete-message parser boundary");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for the truncated parser input");
    }

    {
        tls_session writer;
        writer.set_type(session_type_t::tls);
        writer.get_tls_protection().set_tls_version(tls1_3);
        // tls_record_application_data requires ServerHello before protected
        // TLS 1.3 records, while KeyUpdate itself requires sender Finished.
        writer.update_session_status(static_cast<session_status_t>(session_status_server_hello | session_status_server_finished));

        // TLS 1.3 protected Handshake messages use the application_data
        // record wrapper, so exercise the production writer path here.
        tls_record_application_data record(&writer);
        record.add(tls_handshake_type_t::key_update, &writer, [](tls_handshake* handshake) -> return_t {
            auto update = dynamic_cast<tls_handshake_key_update*>(handshake);
            if (nullptr == update) {
                return errorcode_t::invalid_parameter;
            }
            update->set_request_update(0);
            return errorcode_t::success;
        });
        // tls_handshakes is distinct by message type, so use a different
        // post-handshake message to exercise the KeyUpdate record-final rule.
        record.add(tls_handshake_type_t::new_session_ticket, &writer);

        binary_t output;
        return_t ret = record.write(from_server, output);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "refuse to serialize a handshake after KeyUpdate in the same record");
        _test_case.assert(output.empty(), __FUNCTION__, "emit no record bytes when KeyUpdate is not record-final");
    }
}

void test_tls13_key_update_protected_record_receive_boundary() {
    // Scenario under test: protected TLS 1.3 KeyUpdate record boundaries and handshake-fragment reassembly.
    // Action: read valid, coalesced, and fragmented protected KeyUpdate records.
    // Expected: publish only a complete record-final KeyUpdate and reject a following handshake message.
    _test_case.begin("TLS 1.3 protected KeyUpdate receive record boundary");

    const binary_t valid_key_update{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01, 0x00};
    const binary_t coalesced_key_update{static_cast<byte_t>(tls_handshake_type_t::key_update),         0x00, 0x00, 0x01, 0x00,
                                        static_cast<byte_t>(tls_handshake_type_t::new_session_ticket), 0x00, 0x00, 0x00};
    const binary_t first_key_update_fragment{static_cast<byte_t>(tls_handshake_type_t::key_update), 0x00, 0x00, 0x01};
    const binary_t final_key_update_fragment{0x00};

    {
        tls_session writer;
        configure_tls13_key_update_record_endpoint(writer);
        tls13_key_update_record_fixture outgoing(&writer, valid_key_update);
        binary_t wire;
        return_t ret = outgoing.write(from_server, wire);
        _test_case.test(ret, __FUNCTION__, "encrypt a valid record-final KeyUpdate");

        tls_session reader;
        configure_tls13_key_update_record_endpoint(reader);
        tls_record_application_data incoming(&reader);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept a protected KeyUpdate ending at the record boundary");
        _test_case.assert(wire.size() == pos, __FUNCTION__, "consume the complete protected record");
        _test_case.assert(1 == incoming.get_handshakes().size(), __FUNCTION__, "publish the protected KeyUpdate");
    }

    {
        tls_session writer;
        configure_tls13_key_update_record_endpoint(writer);
        tls13_key_update_record_fixture outgoing(&writer, coalesced_key_update);
        binary_t wire;
        return_t ret = outgoing.write(from_server, wire);
        _test_case.test(ret, __FUNCTION__, "encrypt a KeyUpdate followed by another handshake message");

        tls_session reader;
        configure_tls13_key_update_record_endpoint(reader);
        tls_record_application_data incoming(&reader);
        size_t pos = 0;
        ret = incoming.read(from_server, wire.data(), wire.size(), pos);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject a protected record with a handshake after KeyUpdate");
        _test_case.assert(0 == incoming.get_handshakes().size(), __FUNCTION__, "publish no handshake from an invalid KeyUpdate record");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for a coalesced handshake");
    }

    {
        tls_session writer;
        configure_tls13_key_update_record_endpoint(writer);
        tls13_key_update_record_fixture first_outgoing(&writer, first_key_update_fragment);
        binary_t first_wire;
        return_t ret = first_outgoing.write(from_server, first_wire);
        _test_case.test(ret, __FUNCTION__, "encrypt the first fragment of a KeyUpdate");

        tls_session reader;
        configure_tls13_key_update_record_endpoint(reader);
        tls_record_application_data first_incoming(&reader);
        size_t first_pos = 0;
        ret = first_incoming.read(from_server, first_wire.data(), first_wire.size(), first_pos);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "retain an incomplete protected KeyUpdate fragment");
        _test_case.assert(0 == first_incoming.get_handshakes().size(), __FUNCTION__, "do not publish an incomplete KeyUpdate");
        _test_case.assert(first_key_update_fragment.size() == reader.get_session_info(from_server).get_handshake_fragment().size(), __FUNCTION__,
                          "retain the KeyUpdate fragment for the next record");

        tls13_key_update_record_fixture final_outgoing(&writer, final_key_update_fragment);
        binary_t final_wire;
        ret = final_outgoing.write(from_server, final_wire);
        _test_case.test(ret, __FUNCTION__, "encrypt the final KeyUpdate fragment at the record boundary");

        tls_record_application_data final_incoming(&reader);
        size_t final_pos = 0;
        ret = final_incoming.read(from_server, final_wire.data(), final_wire.size(), final_pos);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "complete and accept a fragmented KeyUpdate");
        _test_case.assert(1 == final_incoming.get_handshakes().size(), __FUNCTION__, "publish the complete KeyUpdate only after reassembly");
        _test_case.assert(reader.get_session_info(from_server).get_handshake_fragment().empty(), __FUNCTION__, "clear the fragment after complete KeyUpdate parsing");
        _test_case.assert(0 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "do not queue an alert for a valid KeyUpdate fragmented across consecutive records");
    }
}
