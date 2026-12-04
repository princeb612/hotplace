/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_key_exchange.cpp
 * @author GPT
 * @desc   TLS 1.2 ClientKeyExchange postprocess and key-schedule failure handling.
 */

#include "testcase_gpt_common.hpp"

void test_tls12_client_key_exchange_postprocess_failure() {
    // Scenario under test: TLS 1.2 ClientKeyExchange key-schedule failure.
    // Action: process a structurally valid ClientKeyExchange without the negotiated
    //         key-exchange keys required to derive the pre-master secret.
    // Expected: propagate the calculation error, send fatal internal_error, and
    //           do not advance the handshake state.

    class testable_client_key_exchange : public tls_handshake_client_key_exchange {
       public:
        using tls_handshake_client_key_exchange::tls_handshake_client_key_exchange;

        return_t prepare_header(const byte_t* stream, size_t size) {
            size_t pos = 0;
            return do_read_header(from_client, stream, size, pos);
        }

        return_t run_postprocess(const byte_t* stream, size_t size) { return do_postprocess(from_client, tls_io_operation_t::read, stream, size); }
    };

    _test_case.begin("TLS 1.2 ClientKeyExchange postprocess failure");

    // A transcript hash cannot be created before a cipher suite selects its hash.
    // The protection API must report that condition instead of silently succeeding.
    tls_session no_suite_session;
    no_suite_session.set_type(session_type_t::tls);
    no_suite_session.get_tls_protection().set_tls_version(tls1_2);
    const byte_t transcript_probe[] = {static_cast<byte_t>(tls_handshake_type_t::client_hello)};
    return_t transcript_ret = no_suite_session.get_tls_protection().update_transcript_hash(&no_suite_session, transcript_probe, sizeof(transcript_probe));
    _test_case.assert(errorcode_t::not_supported == transcript_ret, __FUNCTION__, "report unavailable transcript hash when no cipher suite is selected");
    binary_t transcript_digest;
    transcript_ret = no_suite_session.get_tls_protection().calc_transcript_hash(&no_suite_session, transcript_probe, sizeof(transcript_probe), transcript_digest);
    _test_case.assert(errorcode_t::not_supported == transcript_ret, __FUNCTION__, "propagate transcript update failure from calc_transcript_hash");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    session.update_session_status(session_status_server_hello_done);

    const binary_t client_key_exchange_message{
        static_cast<byte_t>(tls_handshake_type_t::client_key_exchange),
        0x00,
        0x00,
        0x00,
    };
    testable_client_key_exchange client_key_exchange(&session);
    return_t ret = client_key_exchange.prepare_header(client_key_exchange_message.data(), client_key_exchange_message.size());
    _test_case.test(ret, __FUNCTION__, "parse the ClientKeyExchange handshake header");

    ret = client_key_exchange.run_postprocess(client_key_exchange_message.data(), client_key_exchange_message.size());
    _test_case.assert(errorcode_t::not_found == ret, __FUNCTION__, "propagate missing key-exchange material instead of reporting success");
    _test_case.assert(0 == session.get_session_status(), __FUNCTION__, "do not advance ClientKeyExchange status after key-schedule failure");

    size_t internal_error_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::internal_error);
    _test_case.assert(1 == internal_error_count, __FUNCTION__, "queue exactly one fatal internal_error for local key-schedule failure");
}

void testcase_gpt_key_exchange() { test_tls12_client_key_exchange_postprocess_failure(); }
