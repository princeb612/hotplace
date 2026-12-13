/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_renegotiation_ccs.cpp
 * @author GPT
 * @desc   TLS 1.2 renegotiation CCS transitions, pending-key activation, and independent directional cipher-suite changes.
 */

#include <algorithm>
#include <functional>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"
#include "testcase_gpt_renegotiation_negotiation_helpers.hpp"

void test_tls12_renegotiation_ccs_transition() {
    // Scenario under test: a TLS 1.2 renegotiation derives new traffic keys while the existing directional keys remain active until CCS.
    // Scenario: a secure TLS 1.2 renegotiation has derived new keys, but both
    // traffic directions are still protected by their previously active keys.
    // Action: process client and server CCS records separately on writer and
    // reader sessions, including a failed activation case.
    // Expected: each direction installs its pending key and resets its record
    // sequence only at its own CCS; a failed activation preserves the old key.
    // RFC 5746 + RFC 5246 §7.1: the old directional keys remain active until
    // that direction's CCS installs its pending renegotiation key block.
    _test_case.begin("TLS 1.2 renegotiation CCS activates pending directional keys");

    const binary_t ccs_wire{0x14, 0x03, 0x03, 0x00, 0x01, 0x01};

    binary_t client_ccs_wire;
    binary_t server_ccs_wire;
    {
        tls_session writer;
        return_t setup_ret = test_configure_tls12_renegotiation_ccs_session(writer);
        _test_case.test(setup_ret, __FUNCTION__, "derive the pending renegotiation key block without replacing active keys");
        const binary_t pending_client_key = writer.get_tls_protection().get_secrets().get(tls_secret_t::client_key_renegotiation);
        const binary_t pending_server_key = writer.get_tls_protection().get_secrets().get(tls_secret_t::server_key_renegotiation);
        _test_case.assert(16 == pending_client_key.size() && 16 == pending_server_key.size(), __FUNCTION__, "derive both AES-128 directional renegotiation keys");
        _test_case.assert(binary_t(16, 0x11) == writer.get_tls_protection().get_secrets().get(tls_secret_t::client_key), __FUNCTION__,
                          "keep the active client key unchanged while deriving pending keys");
        _test_case.assert(binary_t(16, 0x12) == writer.get_tls_protection().get_secrets().get(tls_secret_t::server_key), __FUNCTION__,
                          "keep the active server key unchanged while deriving pending keys");
        writer.set_recordno(from_client, 101);
        writer.set_recordno(from_server, 103);
        tls_record_change_cipher_spec ccs(&writer);

        return_t ret = ccs.write(from_client, client_ccs_wire);
        _test_case.test(ret, __FUNCTION__, "write the client renegotiation CCS");
        _test_case.assert((client_ccs_wire.size() > ccs_wire.size()) && (0x14 == client_ccs_wire[0]), __FUNCTION__,
                          "encrypt the client CCS under the old client write state");
        _test_case.assert(pending_client_key == writer.get_tls_protection().get_secrets().get(tls_secret_t::client_key), __FUNCTION__,
                          "activate the derived client write key at client CCS");
        _test_case.assert(binary_t(16, 0x12) == writer.get_tls_protection().get_secrets().get(tls_secret_t::server_key), __FUNCTION__,
                          "preserve the old server write key until server CCS");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "reset only the client record sequence at renegotiation CCS");
        _test_case.assert(103 == writer.get_recordno(from_server), __FUNCTION__, "preserve the server record sequence until its CCS");
        _test_case.assert(1 == writer.get_session_info(from_client).get_keyvalue().get(session_tls12_renegotiation_ccs), __FUNCTION__,
                          "remember that the client direction has switched");

        writer.update_session_status(session_status_client_finished);
        ret = ccs.write(from_server, server_ccs_wire);
        _test_case.test(ret, __FUNCTION__, "write the server renegotiation CCS after Client Finished");
        _test_case.assert((server_ccs_wire.size() > ccs_wire.size()) && (0x14 == server_ccs_wire[0]), __FUNCTION__,
                          "encrypt the server CCS under the old server write state");
        _test_case.assert(pending_server_key == writer.get_tls_protection().get_secrets().get(tls_secret_t::server_key), __FUNCTION__,
                          "activate the derived server write key at server CCS");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "reset the server record sequence at its CCS");
        binary_t duplicate_wire;
        _test_case.assert(errorcode_t::unexpected == ccs.write(from_client, duplicate_wire), __FUNCTION__, "reject a duplicate client CCS in one renegotiation");
    }

    {
        tls_session reader;
        return_t setup_ret = test_configure_tls12_renegotiation_ccs_session(reader);
        _test_case.test(setup_ret, __FUNCTION__, "derive the matching pending read key block");
        const binary_t pending_client_key = reader.get_tls_protection().get_secrets().get(tls_secret_t::client_key_renegotiation);
        const binary_t pending_server_key = reader.get_tls_protection().get_secrets().get(tls_secret_t::server_key_renegotiation);
        reader.set_recordno(from_client, 101);
        reader.set_recordno(from_server, 103);
        tls_record_change_cipher_spec ccs(&reader);
        size_t pos = 0;
        return_t ret = ccs.read(from_client, client_ccs_wire.data(), client_ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the client renegotiation CCS under the old client read state");
        _test_case.assert(client_ccs_wire.size() == pos, __FUNCTION__, "consume the encrypted client CCS");
        _test_case.assert(pending_client_key == reader.get_tls_protection().get_secrets().get(tls_secret_t::client_key), __FUNCTION__,
                          "activate the derived client read key at client CCS");
        _test_case.assert(103 == reader.get_recordno(from_server), __FUNCTION__, "preserve the server read sequence until its CCS");

        reader.update_session_status(session_status_client_finished);
        pos = 0;
        ret = ccs.read(from_server, server_ccs_wire.data(), server_ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the server renegotiation CCS under the old server read state");
        _test_case.assert(server_ccs_wire.size() == pos, __FUNCTION__, "consume the encrypted server CCS");
        _test_case.assert(pending_server_key == reader.get_tls_protection().get_secrets().get(tls_secret_t::server_key), __FUNCTION__,
                          "activate the derived server read key at server CCS");
        _test_case.assert(0 == reader.get_recordno(from_server), __FUNCTION__, "reset the server read sequence at its CCS");
    }
    {
        tls_session reader;
        return_t setup_ret = test_configure_tls12_renegotiation_ccs_session(reader);
        _test_case.test(setup_ret, __FUNCTION__, "prepare a renegotiation CCS receiver with active and pending keys");
        reader.get_tls_protection().set_cipher_suite(0);
        reader.get_session_info(from_client).reset_protection();
        const binary_t plaintext_ccs{0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
        tls_record_change_cipher_spec ccs(&reader);
        size_t pos = 0;
        return_t ret = ccs.read(from_client, plaintext_ccs.data(), plaintext_ccs.size(), pos);
        _test_case.assert(errorcode_t::internal_error == ret, __FUNCTION__, "report an internal error when CCS has no negotiated cipher suite");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::internal_error), __FUNCTION__,
                          "queue fatal internal_error for missing CCS cipher-suite state");
        _test_case.assert(binary_t(16, 0x11) == reader.get_tls_protection().get_secrets().get(tls_secret_t::client_key), __FUNCTION__,
                          "leave the active client key unchanged when CCS activation cannot proceed");
        _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "do not reset the client record sequence when CCS activation fails");
    }
}

void test_tls12_directional_cipher_suite_switch_at_ccs() {
    // Scenario: TLS 1.2 renegotiation negotiates a new cipher suite while the
    // client-to-server and server-to-client directions still use their old keys.
    // Action: write and read each peer's ChangeCipherSpec independently.
    // Expected: each direction switches to its pending cipher suite and resets
    // its record sequence only when that direction's CCS is processed.
    _test_case.begin("TLS 1.2 renegotiation selects and activates cipher suites independently by direction");

    binary_t client_ccs_wire;
    binary_t server_ccs_wire;
    {
        tls_session writer;
        return_t ret = configure_tls12_directional_renegotiation_ccs_session(writer);
        _test_case.test(ret, __FUNCTION__, "derive the pending AES-128-GCM renegotiation key block");
        if (errorcode_t::success != ret) {
            return;
        }

        auto& protection = writer.get_tls_protection();
        _test_case.assert(0xc030 == protection.get_cipher_suite(&writer, from_client), __FUNCTION__, "select the active client-direction cipher suite independently");
        _test_case.assert(0xc02c == protection.get_cipher_suite(&writer, from_server), __FUNCTION__, "select the active server-direction cipher suite independently");

        writer.set_recordno(from_client, 101);
        writer.set_recordno(from_server, 103);
        tls_record_change_cipher_spec ccs(&writer);
        ret = ccs.write(from_client, client_ccs_wire);
        _test_case.test(ret, __FUNCTION__, "write client CCS using the old client-direction protection state");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0xc02f == protection.get_cipher_suite(&writer, from_client), __FUNCTION__,
                          "switch the client direction from its old suite to the newly negotiated suite at client CCS");
        _test_case.assert(0xc02c == protection.get_cipher_suite(&writer, from_server), __FUNCTION__, "preserve the distinct old server-direction suite until server CCS");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "reset only the client record sequence at client CCS");
        _test_case.assert(103 == writer.get_recordno(from_server), __FUNCTION__, "preserve the server record sequence until server CCS");

        writer.update_session_status(session_status_client_finished);
        ret = ccs.write(from_server, server_ccs_wire);
        _test_case.test(ret, __FUNCTION__, "write server CCS using the still-active server-direction protection state");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(0xc02f == protection.get_cipher_suite(&writer, from_server), __FUNCTION__,
                          "activate the newly negotiated server-direction suite at server CCS");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "reset the server record sequence only at server CCS");
    }

    {
        tls_session reader;
        return_t ret = configure_tls12_directional_renegotiation_ccs_session(reader);
        _test_case.test(ret, __FUNCTION__, "derive matching pending read keys for directional CCS validation");
        if (errorcode_t::success != ret) {
            return;
        }
        reader.set_recordno(from_client, 101);
        reader.set_recordno(from_server, 103);
        tls_record_change_cipher_spec ccs(&reader);
        size_t pos = 0;
        ret = ccs.read(from_client, client_ccs_wire.data(), client_ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "decrypt client CCS with the old client-direction cipher suite");
        _test_case.assert(client_ccs_wire.size() == pos, __FUNCTION__, "consume complete client CCS record");
        _test_case.assert(0xc02f == reader.get_tls_protection().get_cipher_suite(&reader, from_client), __FUNCTION__,
                          "switch client read suite after successfully reading client CCS");
        _test_case.assert(0xc02c == reader.get_tls_protection().get_cipher_suite(&reader, from_server), __FUNCTION__,
                          "keep the distinct server read suite unchanged after client CCS");

        reader.update_session_status(session_status_client_finished);
        pos = 0;
        ret = ccs.read(from_server, server_ccs_wire.data(), server_ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "decrypt server CCS with the old server-direction cipher suite");
        _test_case.assert(server_ccs_wire.size() == pos, __FUNCTION__, "consume complete server CCS record");
        _test_case.assert(0xc02f == reader.get_tls_protection().get_cipher_suite(&reader, from_server), __FUNCTION__,
                          "switch server read suite only after successfully reading server CCS");
    }
}
