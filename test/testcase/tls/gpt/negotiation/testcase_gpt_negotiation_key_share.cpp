/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_negotiation_key_share.cpp
 * @author GPT
 * @desc   TLS key-share generation, peer-key validation, and active/passive ServerHello parsing tests.
 */

#include <algorithm>

#include "testcase_gpt_common.hpp"

class testable_client_key_share : public tls_extension_client_key_share {
   public:
    using tls_extension_client_key_share::do_write_body;
    using tls_extension_client_key_share::tls_extension_client_key_share;
};

class testable_server_key_share : public tls_extension_server_key_share {
   public:
    using tls_extension_server_key_share::do_read_body;
    using tls_extension_server_key_share::do_write_body;
    using tls_extension_server_key_share::tls_extension_server_key_share;
};

static void test_tls13_client_key_share_enforces_ecdh_minimum_strength() {
    // Scenario under test: direct key-share construction must not bypass the RFC 9325 ECDH group floor.
    // Action: attempt a 192-bit group, then generate a share for the exactly 224-bit boundary group.
    // Expected: reject the weak group and serialize only the eligible boundary group.
    _test_case.begin("TLS 1.3 key_share rejects ECDH groups below 224 bits");

    tls_session client;
    client.set_type(session_type_t::tls);
    tls_handshake_client_hello hello(&client);
    testable_client_key_share extension(&hello);

    return_t ret = extension.add(tls_group_t::secp192r1);
    _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "reject direct key-share generation for a sub-224-bit ECDH group");

    auto& protection_context = client.get_tls_protection().get_protection_context();
    protection_context.add_keyshare_group(tls_group_t::secp192r1);
    binary_t rejected_body{0xAA};
    ret = extension.do_write_body(from_client, rejected_body);
    _test_case.assert(errorcode_t::not_supported == ret, __FUNCTION__, "reject a weak group injected directly into key-share state");
    _test_case.assert((1 == rejected_body.size()) && (0xAA == rejected_body[0]), __FUNCTION__, "preserve output when a weak key-share group is rejected");
    protection_context.clear_keyshare_groups();

    ret = extension.add(tls_group_t::secp224r1);
    _test_case.test(ret, __FUNCTION__, "generate key material for the exactly 224-bit secp224r1 group");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_t body;
    ret = extension.do_write_body(from_client, body);
    _test_case.test(ret, __FUNCTION__, "serialize the eligible 224-bit ClientHello key share");
    if (errorcode_t::success == ret) {
        _test_case.assert((body.size() > 6) && (test_read_u16(body, 0) == body.size() - sizeof(uint16)), __FUNCTION__, "encode one complete key_share vector");
        _test_case.assert(tls_group_t::secp224r1 == static_cast<tls_group_t>(test_read_u16(body, sizeof(uint16))), __FUNCTION__,
                          "serialize secp224r1 and no sub-224-bit group");
    }
}

static void test_tls13_server_key_share_rejects_forced_weak_group() {
    // Scenario under test: a server-side forced-group override must not bypass the RFC 9325 minimum.
    // Action: force a 192-bit ECDH group while composing the ServerHello key_share extension.
    // Expected: fail the handshake with fatal handshake_failure before serializing a weak group.
    _test_case.begin("TLS 1.3 ServerHello rejects a forced ECDH group below 224 bits");

    tls_session server;
    server.set_type(session_type_t::tls);
    server.get_keyvalue().set(session_conf_enforce_key_share_group, static_cast<uint16>(tls_group_t::secp192r1));
    tls_handshake_server_hello hello(&server);
    testable_server_key_share extension(&hello);

    binary_t body{0xAA};
    return_t ret = extension.do_write_body(from_server, body);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a forced sub-224-bit ServerHello group");
    _test_case.assert((1 == body.size()) && (0xAA == body[0]), __FUNCTION__, "leave the output buffer untouched after rejecting the weak group");
    _test_case.assert(1 == test_count_fatal_alert(server, from_server, tls_alertdesc_t::handshake_failure), __FUNCTION__,
                      "queue exactly one fatal handshake_failure alert");

    const size_t weak_share_size = 49;
    binary_stream server_hello_builder;
    server_hello_builder.set_endian(true)
        .append(static_cast<uint16>(tls_extension_type_t::key_share))
        .append(static_cast<uint16>(4 + weak_share_size))
        .append(static_cast<uint16>(tls_group_t::secp192r1))
        .append(static_cast<uint16>(weak_share_size))
        .append_n(weak_share_size, 0x00);
    binary_t server_hello_wire = server_hello_builder.get();

    tls_session client;
    client.set_type(session_type_t::tls);
    client.get_tls_protection().get_protection_context().add_supported_group(tls_group_t::secp192r1).add_keyshare_group(tls_group_t::secp192r1);
    tls_handshake_server_hello client_hello(&client);
    testable_server_key_share peer_server_share(&client_hello);
    size_t server_hello_pos = 0;
    ret = peer_server_share.read(from_server, server_hello_wire.data(), server_hello_wire.size(), server_hello_pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a peer ServerHello carrying a sub-224-bit ECDH share");
    _test_case.assert(1 == test_count_fatal_alert(client, from_server, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                      "queue fatal illegal_parameter for a weak peer ServerHello group");

    binary_stream hrr_builder;
    hrr_builder.set_endian(true)
        .append(static_cast<uint16>(tls_extension_type_t::key_share))
        .append(static_cast<uint16>(sizeof(uint16)))
        .append(static_cast<uint16>(tls_group_t::secp192r1));
    binary_t hrr_wire = hrr_builder.get();
    tls_session hrr_client;
    hrr_client.set_type(session_type_t::tls);
    hrr_client.get_tls_protection().get_protection_context().add_supported_group(tls_group_t::secp192r1);
    tls_handshake_server_hello hrr_hello(&hrr_client);
    testable_server_key_share peer_hrr_share(&hrr_hello);
    size_t hrr_pos = 0;
    ret = peer_hrr_share.read(from_server, hrr_wire.data(), hrr_wire.size(), hrr_pos);
    _test_case.assert(errorcode_t::handshake_failure == ret, __FUNCTION__, "reject a HelloRetryRequest selecting a sub-224-bit ECDH group");
    _test_case.assert(1 == test_count_fatal_alert(hrr_client, from_server, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                      "queue fatal illegal_parameter for a weak HRR selected group");
}

static void test_tls13_client_key_share_writer_propagates_missing_key() {
    // Scenario under test: the ClientHello key_share context references a group without generated private material.
    // Action: serialize the key_share extension directly with an empty session key store.
    // Expected: propagate the key lookup failure and leave the caller's output untouched.
    _test_case.begin("TLS 1.3 ClientHello key_share writer propagates missing private key material");

    tls_session client;
    client.set_type(session_type_t::tls);
    tls_handshake_client_hello hello(&client);
    testable_client_key_share keyshare(&hello);
    client.get_tls_protection().get_protection_context().add_keyshare_group(tls_group_t::x25519);

    binary_stream output_sentinel;
    output_sentinel.set_endian(true).append(static_cast<byte_t>(0xAA));
    binary_t wire = output_sentinel.get();
    return_t ret = keyshare.do_write_body(from_client, wire);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject serialization when the selected group's private key is missing");
    _test_case.assert((1 == wire.size()) && (0xAA == wire[0]), __FUNCTION__, "preserve the output buffer when key-share generation fails");
}

static void test_tls13_ec_peer_key_import_rejects_invalid_point() {
    // Scenario under test: an uncompressed EC peer key has the expected length and point prefix but is not on the curve.
    // Action: import the point through the shared EC keychain helper without any private-key material.
    // Expected: reject the failed point decode instead of storing an empty or invalid EC public key.
    _test_case.begin("TLS EC public-key import rejects an invalid uncompressed point");

    uint32 nid = 0;
    auto advisor = crypto_advisor::get_instance();
    return_t ret = advisor->nidof_ec_curve("secp256r1", nid);
    _test_case.test(ret, __FUNCTION__, "resolve the secp256r1 curve identifier");
    if (errorcode_t::success != ret) {
        return;
    }

    crypto_key storage;
    crypto_keychain keychain;
    binary_stream invalid_point_builder;
    invalid_point_builder.set_endian(true).append(static_cast<byte_t>(0x04)).append_n(2 * 32, 0x00);
    const binary_t invalid_point = invalid_point_builder.get();
    ret = keychain.add_ec_uncompressed(&storage, nid, invalid_point, binary_t(), keydesc("invalid-peer"));
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject an uncompressed point that is not on secp256r1");
}

static void test_tls13_ffdhe_clienthello_rejects_out_of_range_peer_value() {
    // Scenario under test: a ClientHello carries an FFDHE public value outside RFC 7919 Section 5.1's range.
    // Action: parse a correctly framed ffdhe2048 KeyShareEntry with Y = 1.
    // Expected: reject the peer value and queue exactly one fatal illegal_parameter alert.
    _test_case.begin("TLS 1.3 ClientHello rejects an out-of-range FFDHE peer value");

    const auto group = tls_group_t::ffdhe2048;
    auto advisor = crypto_advisor::get_instance();
    const hint_group_t* hint = advisor->hintof_tls_group(group);
    _test_case.assert(nullptr != hint, __FUNCTION__, "resolve the ffdhe2048 group parameters");
    if (nullptr == hint) {
        return;
    }

    binary_t invalid_share(hint->first.keysize, 0);
    invalid_share.back() = 1;

    binary_stream wire_builder;
    wire_builder.set_endian(true)
        .append(static_cast<uint16>(tls_extension_type_t::key_share))
        .append(static_cast<uint16>(2 + 4 + invalid_share.size()))
        .append(static_cast<uint16>(4 + invalid_share.size()))
        .append(static_cast<uint16>(group))
        .append(static_cast<uint16>(invalid_share.size()))
        .append(invalid_share);
    binary_t wire = wire_builder.get();

    tls_session session;
    session.set_type(session_type_t::tls);
    session.get_tls_protection().set_tls_version(tls1_3);
    session.get_tls_protection().get_protection_context().add_supported_group(group);
    tls_handshake_client_hello hello(&session);
    tls_extension_client_key_share extension(&hello);

    size_t pos = 0;
    return_t ret = extension.read(from_client, wire.data(), wire.size(), pos);
    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject Y = 1 while parsing the ClientHello key_share extension");
    _test_case.assert(1 == test_count_fatal_alert(session, from_client, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                      "queue exactly one fatal illegal_parameter for the invalid FFDHE peer value");
}

static void test_tls13_xdh_rejects_all_zero_shared_secret() {
    // Scenario under test: X25519/X448 accepts a correctly sized all-zero raw peer key encoding.
    // Action: import that peer key and attempt agreement with a generated local private key.
    // Expected: reject the all-zero shared secret and expose no output bytes on failure.
    _test_case.begin("TLS X25519 and X448 reject all-zero shared secrets");

    auto verify_all_zero_peer = [&](tls_group_t group) {
        auto advisor = crypto_advisor::get_instance();
        const hint_group_t* hint = advisor->hintof_tls_group(group);
        _test_case.assert(nullptr != hint, __FUNCTION__, "resolve the XDH named-group parameters");
        if (nullptr == hint) {
            return;
        }

        crypto_key local_keys;
        crypto_keyexchange keyex(group);
        binary_t local_share;
        return_t ret = keyex.keygen(&local_keys, "local", local_share);
        _test_case.test(ret, __FUNCTION__, "generate the local XDH key pair");
        if (errorcode_t::success != ret) {
            return;
        }

        binary_t all_zero_peer_share(hint->first.keysize, 0);
        crypto_key peer_keys;
        ret = keyex.keystore(group, &peer_keys, "peer", all_zero_peer_share);
        _test_case.test(ret, __FUNCTION__, "import the correctly sized all-zero XDH peer public value");
        if (errorcode_t::success != ret) {
            return;
        }

        binary_t shared_secret(1, 0xA5);
        ret = keyex.exchange(group, &local_keys, &peer_keys, "local", "peer", "peer", shared_secret);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject XDH agreement when the derived shared secret is all zero");
        _test_case.assert(shared_secret.empty(), __FUNCTION__, "leave no shared-secret output after failed XDH agreement");
    };

    verify_all_zero_peer(tls_group_t::x25519);
    verify_all_zero_peer(tls_group_t::x448);
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
static void test_tls13_serverhello_requires_private_key_unless_passive_capture() {
    // Scenario under test: a PQC ServerHello share is parsed without the ClientHello private key.
    // Action: parse the same structurally valid share in an ordinary session and a passive capture session.
    // Expected: active processing fails closed; passive capture retains the share without deriving a secret.
    _test_case.begin("TLS 1.3 PQC ServerHello requires private key unless passive capture is enabled");

    const auto group = tls_group_t::mlkem512;
    auto advisor = crypto_advisor::get_instance();
    const hint_group_t* hint = advisor->hintof_tls_group(group);
    _test_case.assert(nullptr != hint, __FUNCTION__, "resolve the ML-KEM-512 group parameters");
    if (nullptr == hint) {
        return;
    }

    size_t key_share_size = (kty_mlkem == hint->first.kty) ? hint->first.capsulesize + hint->second.keysize : hint->first.keysize + hint->second.capsulesize;
    _test_case.assert((0 < key_share_size) && (key_share_size <= 0xffff), __FUNCTION__, "resolve a valid ML-KEM-512 ciphertext size");
    if ((0 == key_share_size) || (key_share_size > 0xffff)) {
        return;
    }

    tls_session active_session;
    active_session.set_type(session_type_t::tls);
    active_session.get_tls_protection().get_protection_context().add_supported_group(group).add_keyshare_group(group);
    tls_handshake_server_hello active_hello(&active_session);
    tls_extension_server_key_share active_extension(&active_hello);
    binary_stream wire_builder;
    wire_builder.set_endian(true)
        .append(static_cast<uint16>(tls_extension_type_t::key_share))
        .append(static_cast<uint16>(4 + key_share_size))
        .append(static_cast<uint16>(group))
        .append(static_cast<uint16>(key_share_size))
        .append_n(key_share_size, 0);
    binary_t wire = wire_builder.get();
    size_t active_pos = 0;
    return_t active_ret = active_extension.read(from_server, wire.data(), wire.size(), active_pos);
    _test_case.assert(errorcode_t::invalid_context == active_ret, __FUNCTION__, "reject an active handshake that lacks the required ClientHello private key");
    _test_case.assert(1 == test_count_fatal_alert(active_session, from_server, tls_alertdesc_t::internal_error), __FUNCTION__,
                      "queue one fatal internal_error for the missing active-handshake key");

    tls_session passive_session;
    passive_session.set_type(session_type_t::tls);
    passive_session.get_keyvalue().set(session_conf_replay_pcap, 1);
    passive_session.get_tls_protection().get_protection_context().add_supported_group(group).add_keyshare_group(group);
    tls_handshake_server_hello passive_hello(&passive_session);
    tls_extension_server_key_share passive_extension(&passive_hello);
    size_t passive_pos = 0;
    return_t passive_ret = passive_extension.read(from_server, wire.data(), wire.size(), passive_pos);
    _test_case.test(passive_ret, __FUNCTION__, "accept a structurally valid PQC share in explicit passive-capture mode");
    _test_case.assert(wire.size() == passive_pos, __FUNCTION__, "consume the complete ServerHello key_share extension");
    _test_case.assert(passive_session.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret).empty(), __FUNCTION__,
                      "do not synthesize a shared secret when passive capture has no private key");
    _test_case.assert(0 == test_count_fatal_alerts(passive_session, from_server), __FUNCTION__,
                      "do not queue a fatal alert for a passive capture without local key material");

    binary_stream malformed_wire_builder;
    malformed_wire_builder.set_endian(true)
        .append(static_cast<uint16>(tls_extension_type_t::key_share))
        .append(static_cast<uint16>(3 + key_share_size))
        .append(static_cast<uint16>(group))
        .append(static_cast<uint16>(key_share_size - 1))
        .append_n(key_share_size - 1, 0);
    binary_t malformed_wire = malformed_wire_builder.get();
    tls_session malformed_session;
    malformed_session.set_type(session_type_t::tls);
    malformed_session.get_keyvalue().set(session_conf_replay_pcap, 1);
    malformed_session.get_tls_protection().get_protection_context().add_supported_group(group).add_keyshare_group(group);
    tls_handshake_server_hello malformed_hello(&malformed_session);
    tls_extension_server_key_share malformed_extension(&malformed_hello);
    size_t malformed_pos = 0;
    return_t malformed_ret = malformed_extension.read(from_server, malformed_wire.data(), malformed_wire.size(), malformed_pos);
    _test_case.assert(errorcode_t::bad_data == malformed_ret, __FUNCTION__, "reject a truncated-size ML-KEM share in passive-capture mode");
    _test_case.assert(1 == test_count_fatal_alert(malformed_session, from_server, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                      "queue fatal illegal_parameter for an invalid PQC key-share length");
}

static void test_tls13_passive_hybrid_serverhello_validates_classical_component() {
    // Scenario under test: passive capture has no private key for hybrid decapsulation.
    // Action: parse a hybrid ServerHello share with a valid and then an invalid EC component.
    // Expected: validate the available public component without deriving or synthesizing a shared secret.
    _test_case.begin("TLS 1.3 passive hybrid ServerHello validates its classical public component");

    const auto group = tls_group_t::secp256r1mlkem768;
    auto advisor = crypto_advisor::get_instance();
    const hint_group_t* hint = advisor->hintof_tls_group(group);
    _test_case.assert((nullptr != hint) && (kty_ec == hint->first.kty) && (kty_mlkem == hint->second.kty), __FUNCTION__,
                      "resolve the EC-plus-ML-KEM hybrid group layout");
    if ((nullptr == hint) || (kty_ec != hint->first.kty) || (kty_mlkem != hint->second.kty)) {
        return;
    }

    crypto_key peer_keys;
    crypto_keyexchange ec_exchange(tls_group_t::secp256r1);
    binary_t ec_share;
    return_t ret = ec_exchange.keygen(&peer_keys, "peer", ec_share);
    _test_case.test(ret, __FUNCTION__, "generate and serialize a valid P-256 peer public point");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(hint->first.keysize == ec_share.size(), __FUNCTION__, "match the hybrid EC component length");
    if (hint->first.keysize != ec_share.size()) {
        return;
    }

    binary_stream valid_share_builder;
    valid_share_builder.set_endian(true).append(ec_share).append_n(hint->second.capsulesize, 0x00);
    binary_t valid_share = valid_share_builder.get();
    auto make_serverhello_wire = [&](tls_group_t wire_group, const binary_t& share) {
        binary_stream wire_builder;
        wire_builder.set_endian(true)
            .append(static_cast<uint16>(tls_extension_type_t::key_share))
            .append(static_cast<uint16>(4 + share.size()))
            .append(static_cast<uint16>(wire_group))
            .append(static_cast<uint16>(share.size()))
            .append(share);
        return wire_builder.get();
    };

    tls_session valid_session;
    valid_session.set_type(session_type_t::tls);
    valid_session.get_keyvalue().set(session_conf_replay_pcap, 1);
    valid_session.get_tls_protection().get_protection_context().add_supported_group(group).add_keyshare_group(group);
    tls_handshake_server_hello valid_hello(&valid_session);
    tls_extension_server_key_share valid_extension(&valid_hello);
    binary_t valid_wire = make_serverhello_wire(group, valid_share);
    size_t valid_pos = 0;
    ret = valid_extension.read(from_server, valid_wire.data(), valid_wire.size(), valid_pos);
    _test_case.test(ret, __FUNCTION__, "accept a correctly encoded hybrid share in passive-capture mode");
    _test_case.assert(valid_wire.size() == valid_pos, __FUNCTION__, "consume the complete valid hybrid ServerHello share");
    _test_case.assert(valid_session.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret).empty(), __FUNCTION__,
                      "do not derive a hybrid shared secret in passive-capture mode");
    _test_case.assert(0 == test_count_fatal_alerts(valid_session, from_server), __FUNCTION__, "do not queue a fatal alert for a valid classical component");

    binary_t invalid_share = valid_share;
    std::fill(invalid_share.begin(), invalid_share.begin() + hint->first.keysize, 0);
    invalid_share[0] = 0x04;
    tls_session invalid_session;
    invalid_session.set_type(session_type_t::tls);
    invalid_session.get_keyvalue().set(session_conf_replay_pcap, 1);
    invalid_session.get_tls_protection().get_protection_context().add_supported_group(group).add_keyshare_group(group);
    tls_handshake_server_hello invalid_hello(&invalid_session);
    tls_extension_server_key_share invalid_extension(&invalid_hello);
    binary_t invalid_wire = make_serverhello_wire(group, invalid_share);
    size_t invalid_pos = 0;
    ret = invalid_extension.read(from_server, invalid_wire.data(), invalid_wire.size(), invalid_pos);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a correctly sized hybrid share with an invalid EC point");
    _test_case.assert(1 == test_count_fatal_alert(invalid_session, from_server, tls_alertdesc_t::illegal_parameter), __FUNCTION__,
                      "queue one fatal illegal_parameter for the invalid hybrid EC point");

    const auto x25519_group = tls_group_t::x25519mlkem768;
    const hint_group_t* x25519_hint = advisor->hintof_tls_group(x25519_group);
    _test_case.assert((nullptr != x25519_hint) && (kty_mlkem == x25519_hint->first.kty) && (kty_okp == x25519_hint->second.kty), __FUNCTION__,
                      "resolve the ML-KEM-plus-X25519 hybrid group layout");
    if ((nullptr == x25519_hint) || (kty_mlkem != x25519_hint->first.kty) || (kty_okp != x25519_hint->second.kty)) {
        return;
    }

    crypto_key x25519_peer_keys;
    crypto_keyexchange x25519_exchange(tls_group_t::x25519);
    binary_t x25519_share;
    ret = x25519_exchange.keygen(&x25519_peer_keys, "peer", x25519_share);
    _test_case.test(ret, __FUNCTION__, "generate and serialize a valid X25519 public component");
    if (errorcode_t::success != ret) {
        return;
    }

    binary_stream x25519_hybrid_share_builder;
    x25519_hybrid_share_builder.set_endian(true).append_n(x25519_hint->first.capsulesize, 0).append(x25519_share);
    binary_t x25519_hybrid_share = x25519_hybrid_share_builder.get();
    tls_session x25519_session;
    x25519_session.set_type(session_type_t::tls);
    x25519_session.get_keyvalue().set(session_conf_replay_pcap, 1);
    x25519_session.get_tls_protection().get_protection_context().add_supported_group(x25519_group).add_keyshare_group(x25519_group);
    tls_handshake_server_hello x25519_hello(&x25519_session);
    tls_extension_server_key_share x25519_extension(&x25519_hello);
    binary_t x25519_wire = make_serverhello_wire(x25519_group, x25519_hybrid_share);
    size_t x25519_pos = 0;
    ret = x25519_extension.read(from_server, x25519_wire.data(), x25519_wire.size(), x25519_pos);
    _test_case.test(ret, __FUNCTION__, "validate the X25519 component at the ML-KEM ciphertext offset");
    _test_case.assert(x25519_wire.size() == x25519_pos, __FUNCTION__, "consume the complete X25519MLKEM768 ServerHello share");
    _test_case.assert(x25519_session.get_tls_protection().get_secrets().get(tls_secret_t::shared_secret).empty(), __FUNCTION__,
                      "do not derive an X25519MLKEM768 shared secret in passive-capture mode");
    _test_case.assert(0 == test_count_fatal_alerts(x25519_session, from_server), __FUNCTION__, "do not queue a fatal alert for a correctly sized raw X25519 component");
}
#endif

void testcase_gpt_negotiation_key_share() {
    // Enforce the ECDH strength floor before validating key-generation/import and peer-key paths.
    test_tls13_client_key_share_enforces_ecdh_minimum_strength();
    test_tls13_server_key_share_rejects_forced_weak_group();
    test_tls13_client_key_share_writer_propagates_missing_key();
    test_tls13_ec_peer_key_import_rejects_invalid_point();
    test_tls13_ffdhe_clienthello_rejects_out_of_range_peer_value();
    test_tls13_xdh_rejects_all_zero_shared_secret();
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    // Finish with active-handshake and passive-capture PQC ServerHello parsing.
    test_tls13_serverhello_requires_private_key_unless_passive_capture();
    test_tls13_passive_hybrid_serverhello_validates_classical_component();
#endif
}
