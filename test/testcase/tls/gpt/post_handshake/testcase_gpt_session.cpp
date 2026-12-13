/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_session.cpp
 * @author GPT
 * @desc   Ordered dispatcher for TLS session-retention testcase scenarios.
 */

#include "testcase_gpt_common.hpp"

void test_tls_lightweight_session_default_retains_full_secret_store();
void test_tls13_lightweight_session_compacts_transient_secrets();
void test_tls12_lightweight_session_preserves_active_record_material();
void test_trial_server_socket_builder_enables_lightweight_sessions();

void testcase_gpt_session() {
    // Start with the default retention policy, then inspect TLS-version-specific compaction.
    test_tls_lightweight_session_default_retains_full_secret_store();
    test_tls13_lightweight_session_compacts_transient_secrets();
    test_tls12_lightweight_session_preserves_active_record_material();

    // Finish with the integrated Trial server-builder policy and direct-socket contrast.
    test_trial_server_socket_builder_enables_lightweight_sessions();
}
