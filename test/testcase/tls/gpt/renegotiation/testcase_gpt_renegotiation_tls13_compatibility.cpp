/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_renegotiation_tls13_compatibility.cpp
 * @author GPT
 * @desc   TLS 1.3 compatibility check that ignores the legacy TLS 1.2 renegotiation option.
 */

#include <algorithm>
#include <functional>
#include <thread>
#include <utility>

#include "testcase_gpt_common.hpp"
#include "testcase_gpt_renegotiation_negotiation_helpers.hpp"

void test_tls13_renegotiation_option_is_ignored() {
    // Scenario under test: enabling the TLS 1.2 renegotiation option must not change TLS 1.3 ClientHello or handshake behavior.
    // Scenario: a TLS 1.3 client has the legacy TLS 1.2 renegotiation option
    // enabled in its configuration.
    // Action: serialize a TLS 1.3 ClientHello and inspect the resulting flow
    // and extension set.
    // Expected: the TLS 1.2 option does not add renegotiation_info or change
    // the ordinary TLS 1.3 handshake flow; this test does not attempt a
    // post-handshake renegotiation exchange.
    _test_case.begin("TLS 1.2 renegotiation option does not enable renegotiation in TLS 1.3");

    tls_session client;
    client.get_tls_protection().set_tls_version(tls1_3);
    client.get_keyvalue().set(session_tls_version, tls1_3);
    client.get_keyvalue().set(session_conf_enable_tls12_renegotiation, 1);

    tls_handshake_client_hello hello(&client);
    hello.add_ciphersuite(0x1301);
    auto versions = new tls_extension_client_supported_versions(&hello);
    versions->add(tls1_3);
    hello.get_extensions().add(versions);

    binary_t wire;
    return_t ret = hello.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "write an ordinary TLS 1.3 ClientHello with the TLS 1.2 renegotiation option set");
    if (errorcode_t::success == ret) {
        _test_case.assert(tls_flow_t::one_rtt == client.get_tls_protection().get_flow(), __FUNCTION__, "keep the ordinary TLS 1.3 handshake flow");
        _test_case.assert(nullptr == hello.get_extensions().get(tls_extension_type_t::renegotiation_info), __FUNCTION__,
                          "do not add the TLS 1.2 renegotiation_info extension to TLS 1.3");
    }
}
