/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_record.cpp
 * @author GPT
 * @desc   TLS and DTLS record testcase dispatcher.
 */

void testcase_gpt_record_protection_basics();
void testcase_gpt_record_cbc_mte();
void testcase_gpt_record_protection_limits();
void testcase_gpt_record_limits();
void testcase_gpt_record_dtls();
void testcase_gpt_record_fragmentation();
void testcase_gpt_record_transport();

void testcase_gpt_record() {
    // Basic directional state and record framing.
    testcase_gpt_record_protection_basics();

    // TLS 1.2 CBC protection and timing diagnostics.
    testcase_gpt_record_cbc_mte();

    // TLS 1.3 inner-plaintext and key-usage boundaries.
    testcase_gpt_record_protection_limits();

    // Negotiated TLS record limits and DTLS record publication.
    testcase_gpt_record_limits();
    testcase_gpt_record_dtls();

    // Multi-record handshake integration and interleaving rejection.
    testcase_gpt_record_fragmentation();

    // Socket/publisher callback failure propagation.
    testcase_gpt_record_transport();
}
