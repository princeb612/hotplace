/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_psk_hrr_binder_transcript.cpp
 * @author GPT
 * @desc   TLS 1.3 PSK binder transcript prefix and independent binder validation after HelloRetryRequest.
 */

#include <algorithm>
#include <chrono>
#include <utility>

#include "testcase_gpt_common.hpp"

static void test_tls13_psk_binder_hrr_transcript() {
    // Scenario under test: TLS 1.3 ClientHello2 PSK binder transcript after HRR.
    // Action: reset the transcript before the HRR prefix.
    // Expected: resolve the TLS_AES_128_GCM_SHA256 cipher suite.
    _test_case.begin("TLS 1.3 ClientHello2 PSK binder transcript after HRR");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::hello_retry_request);

    openssl_digest digest;
    binary_t client_hello1_hash(32, 0x11);
    binary_t synthetic_message_hash;
    synthetic_message_hash << uint8(tls_handshake_type_t::message_hash) << uint24_t(32) << client_hello1_hash;
    const binary_t hello_retry_request = {0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0xaa, 0xbb};
    binary_stream transcript_prefix_builder(synthetic_message_hash);
    transcript_prefix_builder.append(hello_retry_request);
    binary_t transcript_prefix = transcript_prefix_builder.get();

    return_t ret = protection.reset_transcript_hash(&session);
    _test_case.test(ret, __FUNCTION__, "reset the transcript before the HRR prefix");
    ret = protection.update_transcript_hash(&session, transcript_prefix.data(), transcript_prefix.size());
    _test_case.test(ret, __FUNCTION__, "seed the transcript with message_hash and HelloRetryRequest");
    // calc_context_hash rebuilds the binder transcript with the PSK hash from
    // this canonical prefix; the live transcript remains on the HRR suite hash.
    protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, transcript_prefix);

    // This buffer ends immediately before the binders vector length field.
    const binary_t truncated_client_hello2 = {0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0xcc, 0xdd};
    auto tlsadvisor = tls_advisor::get_instance();
    const tls_cipher_suite_t* suite = tlsadvisor->hintof_cipher_suite(0x1301);
    if (nullptr == suite) {
        _test_case.assert(false, __FUNCTION__, "resolve the TLS_AES_128_GCM_SHA256 cipher suite");
        return;
    }
    binary_t actual_binder_hash;
    ret = protection.calc_context_hash(&session, suite->mac, truncated_client_hello2.data(), truncated_client_hello2.size(), actual_binder_hash);
    _test_case.test(ret, __FUNCTION__, "calculate ClientHello2 binder hash using the existing HRR transcript");

    binary_stream expected_transcript_builder(transcript_prefix);
    expected_transcript_builder.append(truncated_client_hello2);
    binary_t expected_transcript = expected_transcript_builder.get();
    binary_t expected_binder_hash;
    ret = digest.digest("sha256", expected_transcript, expected_binder_hash);
    _test_case.test(ret, __FUNCTION__, "calculate the expected message_hash, HRR, and truncated ClientHello2 digest");
    _test_case.assert(expected_binder_hash == actual_binder_hash, __FUNCTION__, "include the HRR transcript prefix in the ClientHello2 binder hash");

    const binary_t resumption_psk(32, 0x11);
    binary_t empty;
    binary_t empty_hash;
    ret = digest.digest("sha256", empty, empty_hash);
    _test_case.test(ret, __FUNCTION__, "derive the empty transcript hash for the resumption binder key");
    protection.get_secrets().assign(tls_secret_t::resumption_early, resumption_psk);
    protection.get_secrets().assign(tls_secret_t::empty_hash, empty_hash);

    const binary_t expected_binder = base16_decode_rfc("9bf67dcb83f8988a0f1f92a9909855b2bfa508deb36f33e01e758f3cc56b4808");

    // Each component of the HRR binder transcript is independently
    // authenticated: the synthetic message_hash (ClientHello1), the HRR,
    // and the truncated ClientHello2. Mutating any one must change the
    // transcript hash and make the original binder fail verification.
    const std::array<size_t, 3> transcript_mutation_offsets = {
        static_cast<size_t>(sizeof(tls_handshake_t)),  // message_hash payload
        transcript_prefix.size() - 1,                  // HRR body
        truncated_client_hello2.size() - 1             // ClientHello2
    };
    for (size_t component = 0; component < transcript_mutation_offsets.size(); ++component) {
        binary_t mutated_prefix = transcript_prefix;
        binary_t mutated_client_hello2 = truncated_client_hello2;
        if (0 == component) {
            mutated_prefix[transcript_mutation_offsets[component]] ^= 0x01;
        } else if (1 == component) {
            mutated_prefix[transcript_mutation_offsets[component]] ^= 0x01;
        } else {
            mutated_client_hello2[transcript_mutation_offsets[component]] ^= 0x01;
        }

        protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, mutated_prefix);
        binary_t mutated_binder_hash;
        ret = protection.calc_context_hash(&session, suite->mac, mutated_client_hello2.data(), mutated_client_hello2.size(), mutated_binder_hash);
        _test_case.test(ret, __FUNCTION__, "recalculate the binder hash after mutating one HRR transcript component");
        _test_case.assert(mutated_binder_hash != expected_binder_hash, __FUNCTION__, "detect mutation of ClientHello1, HRR, or ClientHello2 in the binder transcript");

        protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, transcript_prefix);
        if (errorcode_t::success == ret) {
            ret = protection.calc_psk(&session, mutated_binder_hash, expected_binder);
            _test_case.assert(errorcode_t::mismatch == ret, __FUNCTION__, "reject the original binder when any HRR transcript component changes");
        }
    }

    // Verify the binder itself against an independent known-answer value for
    // this synthetic message_hash || HRR || truncated ClientHello2 transcript.
    binary_t actual_binder;
    ret = protection.calc_psk_binder(&session, actual_binder_hash, actual_binder);
    _test_case.test(ret, __FUNCTION__, "calculate the ClientHello2 PSK binder after HRR");
    _test_case.assert(expected_binder == actual_binder, __FUNCTION__, "match the expected ClientHello2 binder after HRR");

    ret = protection.calc_psk(&session, actual_binder_hash, expected_binder);
    _test_case.test(ret, __FUNCTION__, "validate the ClientHello2 binder after HRR");
    const std::array<size_t, 3> modified_offsets = {0, expected_binder.size() / 2, expected_binder.size() - 1};
    for (size_t offset : modified_offsets) {
        binary_t modified_binder = expected_binder;
        modified_binder[offset] ^= 0x01;
        ret = protection.calc_psk(&session, actual_binder_hash, modified_binder);
        _test_case.assert(errorcode_t::mismatch == ret, __FUNCTION__, "reject a modified ClientHello2 binder at every tested offset");
    }

    auto transcript = protection.get_transcript_hash();
    binary_t preserved_transcript_hash;
    if (transcript) {
        transcript->digest(preserved_transcript_hash);
        transcript->release();
    }
    binary_t expected_prefix_hash;
    ret = digest.digest("sha256", transcript_prefix, expected_prefix_hash);
    _test_case.test(ret, __FUNCTION__, "calculate the expected HRR prefix digest");
    _test_case.assert(expected_prefix_hash == preserved_transcript_hash, __FUNCTION__, "leave the live transcript unchanged while calculating the binder hash");
}

void testcase_gpt_psk_hrr_binder_transcript() { test_tls13_psk_binder_hrr_transcript(); }
