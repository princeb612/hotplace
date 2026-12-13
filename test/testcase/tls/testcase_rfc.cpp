/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_rfc.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 * @remarks
 *
 * Revision History
 * Date         Name                Description
 *
 */

#include "sample.hpp"
#include "testcase_gpt_common.hpp"

void test_client_supportedversion() {
    _test_case.begin("supportedversion");
    struct testvector {
        tls_version_t climinspec;
        tls_version_t climaxspec;
        tls_version_t svrminspec;
        tls_version_t svrmaxspec;
        return_t rc;
        tls_version_t expect;
    } table[] = {
        {tls1_2, tls1_3, tls1_2, tls1_3, errorcode_t::success, tls1_3},      {tls1_2, tls1_2, tls1_2, tls1_3, errorcode_t::success, tls1_2},
        {tls1_2, tls1_3, tls1_2, tls1_2, errorcode_t::success, tls1_2},      {tls1_3, tls1_3, tls1_2, tls1_2, errorcode_t::low_version, unknown},
        {tls1_2, tls1_2, tls1_3, tls1_3, errorcode_t::low_version, unknown},
    };

    for (const auto& entry : table) {
        tls_session clisession;
        tls_session svrsession;
        binary_t bin;

        auto ret = test_client_supportedversion_clienthello(&clisession, entry.climinspec, entry.climaxspec, bin);
        _test_case.test(ret, __FUNCTION__, "send clienthello");
        if (errorcode_t::success != ret) {
            break;
        }

        tls_records records;
        ret = records.read(&svrsession, from_client, bin);
        _test_case.test(ret, __FUNCTION__, "read clienthello");
        if (errorcode_t::success != ret) {
            break;
        }

        tls_version_t server_version = tls_version_t{};
        ret = test_client_supportedversion_serverhello(&svrsession, entry.svrminspec, entry.svrmaxspec, server_version);
        _test_case.assert(entry.rc == ret, __FUNCTION__, "negotiate supported version");
        _test_case.assert(entry.expect == server_version, __FUNCTION__, "expect");
    }
}

static void test_rfc9258_imported_psk_derivation() {
    _test_case.begin("RFC 9258 ImportedIdentity and imported PSK derivation");

    tls_external_psk epsk;
    epsk.identity = {0x01, 0x02, 0x03};
    epsk.psk.assign(32, 0x0b);
    epsk.hash = crypto::hash_algorithm_t::sha2_256;
    binary_t context = {0x04, 0x05};

    tls_imported_psk imported;
    return_t ret = tls_psk_importer::derive(epsk, context, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha384, imported);
    _test_case.test(ret, __FUNCTION__, "derive an imported PSK using the EPSK hash and target HKDF-SHA384");

    const binary_t expected_identity = {0x00, 0x03, 0x01, 0x02, 0x03, 0x00, 0x02, 0x04, 0x05, 0x03, 0x04, 0x00, 0x02};
    const binary_t expected_psk = {
        0x2d, 0x53, 0x27, 0x51, 0x13, 0x3b, 0xd2, 0x4d, 0xaf, 0x22, 0xc3, 0x76, 0x1a, 0xa5, 0xb5, 0xf6, 0x30, 0x0f, 0x70, 0x64, 0x29, 0x9e, 0x9c, 0x28,
        0x14, 0x6b, 0x79, 0xfd, 0x60, 0x70, 0x83, 0x4d, 0x9e, 0x42, 0x85, 0x13, 0xc9, 0x77, 0x74, 0xaf, 0xc4, 0x59, 0xfc, 0x2a, 0x32, 0x3c, 0x08, 0xf3,
    };
    _test_case.assert(expected_identity == imported.identity, __FUNCTION__, "serialize ImportedIdentity in RFC 9258 network-byte order");
    _test_case.assert(expected_psk == imported.psk, __FUNCTION__, "match the SHA-256 EPSK / HKDF-SHA384 target known-answer result");
    _test_case.assert((tls_version_t::tls1_3 == imported.target_protocol) && (tls_psk_importer_kdf_t::hkdf_sha384 == imported.target_kdf) &&
                          (crypto::hash_algorithm_t::sha2_384 == imported.target_hash) && (48 == imported.psk.size()),
                      __FUNCTION__, "retain target protocol, KDF, and target hash metadata");

    tls_imported_psk dtls_imported;
    ret = tls_psk_importer::derive(epsk, context, tls_version_t::dtls1_3, tls_psk_importer_kdf_t::hkdf_sha384, dtls_imported);
    _test_case.test(ret, __FUNCTION__, "derive the DTLS 1.3 imported PSK");
    const binary_t expected_dtls_identity = {0x00, 0x03, 0x01, 0x02, 0x03, 0x00, 0x02, 0x04, 0x05, 0xfe, 0xfc, 0x00, 0x02};
    const binary_t expected_dtls_psk = {
        0xb2, 0x2c, 0x96, 0x8c, 0xd5, 0xbe, 0x64, 0xdc, 0x1a, 0x09, 0xf4, 0x7d, 0xec, 0xc1, 0x8e, 0x0b, 0xd3, 0xa2, 0x6c, 0x11, 0x7c, 0xde, 0xd9, 0x02,
        0xfa, 0xe6, 0x40, 0xc6, 0x30, 0xa8, 0x27, 0x5c, 0xc2, 0xef, 0xcf, 0x52, 0x98, 0xeb, 0x91, 0x4b, 0x6b, 0xa7, 0xdf, 0x3b, 0x64, 0xbe, 0x24, 0x7e,
    };
    _test_case.assert(expected_dtls_identity == dtls_imported.identity, __FUNCTION__, "encode the DTLS 1.3 target protocol identifier");
    _test_case.assert(expected_dtls_psk == dtls_imported.psk, __FUNCTION__, "use the DTLS 1.3 HKDF label prefix");

    tls_external_psk reverse_hash_epsk = epsk;
    reverse_hash_epsk.hash = crypto::hash_algorithm_t::sha2_384;
    reverse_hash_epsk.psk.assign(48, 0x0c);
    tls_imported_psk reverse_hash_imported;
    ret = tls_psk_importer::derive(reverse_hash_epsk, context, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha256, reverse_hash_imported);
    _test_case.test(ret, __FUNCTION__, "derive with SHA-384 EPSK and target HKDF-SHA256");
    _test_case.assert((32 == reverse_hash_imported.psk.size()) && (crypto::hash_algorithm_t::sha2_256 == reverse_hash_imported.target_hash), __FUNCTION__,
                      "use the target KDF output length independently of the EPSK hash");

    tls_external_psk invalid_epsk = epsk;
    invalid_epsk.identity.clear();
    ret = tls_psk_importer::derive(invalid_epsk, context, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha256, reverse_hash_imported);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject an empty external identity");

    ret = tls_psk_importer::derive(epsk, context, tls_version_t::tls1_2, tls_psk_importer_kdf_t::hkdf_sha256, reverse_hash_imported);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject importing for TLS 1.2");

    ret = tls_psk_importer::derive(epsk, context, tls_version_t::tls1_3, static_cast<tls_psk_importer_kdf_t>(0xffff), reverse_hash_imported);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject an unregistered target KDF");
}

static void test_clear_secret(binary_t& buffer) {
    volatile byte_t* data = buffer.data();
    for (size_t i = 0; i < buffer.size(); ++i) {
        data[i] = 0;
    }
    buffer.clear();
}

static void test_rfc9258_imported_psk_binder() {
    _test_case.begin("RFC 9258 imported PSK imp binder");

    tls_session session;
    auto& protection = session.get_tls_protection();
    binary_t imported_psk(32, 0x0b);
    binary_t early_secret;
    return_t ret = protection.calc_resumption_early_secret(imported_psk, crypto::hash_algorithm_t::sha2_256, early_secret);
    _test_case.test(ret, __FUNCTION__, "derive the imported PSK early secret");
    protection.get_secrets().assign(tls_secret_t::resumption_early, early_secret);

    binary_t binder_hash(32, 0xa5);
    binary_t binder;
    ret = protection.calc_psk_binder(&session, crypto::hash_algorithm_t::sha2_256, binder_hash, binder, false, true);
    _test_case.test(ret, __FUNCTION__, "derive the imported PSK binder using the imp binder label");

    const binary_t expected_binder = {
        0x92, 0x69, 0x54, 0x78, 0x04, 0xf6, 0xf6, 0xaf, 0x6b, 0x6d, 0x93, 0x16, 0xbf, 0x74, 0x80, 0x77,
        0x55, 0x26, 0xd6, 0xcd, 0xf5, 0x9e, 0x07, 0x8d, 0xe7, 0x1e, 0x40, 0xa0, 0xcf, 0xdf, 0x8c, 0x50,
    };
    _test_case.assert(expected_binder == binder, __FUNCTION__, "match the TLS 1.3 RFC 9258 imported binder label KAT");

    tls_session dtls_session(session_type_t::dtls);
    auto& dtls_protection = dtls_session.get_tls_protection();
    binary_t dtls_early_secret;
    ret = dtls_protection.calc_resumption_early_secret(imported_psk, crypto::hash_algorithm_t::sha2_256, dtls_early_secret);
    _test_case.test(ret, __FUNCTION__, "derive the DTLS imported PSK early secret");
    dtls_protection.get_secrets().assign(tls_secret_t::resumption_early, dtls_early_secret);
    binary_t dtls_binder;
    ret = dtls_protection.calc_psk_binder(&dtls_session, crypto::hash_algorithm_t::sha2_256, binder_hash, dtls_binder, false, true);
    _test_case.test(ret, __FUNCTION__, "derive the DTLS 1.3 imported PSK binder");
    const binary_t expected_dtls_binder = {
        0xe8, 0xf9, 0x4b, 0xa2, 0x33, 0xf2, 0x63, 0x93, 0xac, 0x2e, 0x3d, 0x8c, 0x1e, 0x42, 0x8a, 0x43,
        0x8d, 0xac, 0xab, 0xbb, 0x96, 0x4e, 0xea, 0x51, 0x6d, 0x1f, 0x88, 0x7e, 0x4d, 0x7c, 0x3a, 0x15,
    };
    _test_case.assert(expected_dtls_binder == dtls_binder, __FUNCTION__, "use the DTLS 1.3 dtls13 label prefix");

    binary_t verified_binder = binder;
    ret = protection.calc_psk(&session, crypto::hash_algorithm_t::sha2_256, binder_hash, verified_binder, false, true);
    _test_case.test(ret, __FUNCTION__, "verify an imported PSK binder");

    // Compare the PSK-kind-specific labels before the rejected-candidate
    // cleanup below retires the imported candidate's Early Secret.
    binary_t external_binder;
    ret = protection.calc_psk_binder(&session, crypto::hash_algorithm_t::sha2_256, binder_hash, external_binder, true, false);
    _test_case.test(ret, __FUNCTION__, "derive the ordinary external PSK binder for label separation");
    _test_case.assert(expected_binder != external_binder, __FUNCTION__, "keep imp binder distinct from ext binder");

    verified_binder.front() ^= 0x01;
    ret = protection.calc_psk(&session, crypto::hash_algorithm_t::sha2_256, binder_hash, verified_binder, false, true);
    _test_case.assert(errorcode_t::mismatch == ret, __FUNCTION__, "reject an altered imported PSK binder");
    auto& mismatch_secrets = protection.get_secrets();
    _test_case.assert(mismatch_secrets.get(tls_secret_t::resumption_early).empty() && mismatch_secrets.get(tls_secret_t::resumption_binder_hash).empty() &&
                          mismatch_secrets.get(tls_secret_t::resumption_binder_key).empty() && mismatch_secrets.get(tls_secret_t::resumption_finished_key).empty() &&
                          mismatch_secrets.get(tls_secret_t::resumption_finished).empty(),
                      __FUNCTION__, "securely clear rejected PSK early secret and binder diagnostics");

    test_clear_secret(imported_psk);
    test_clear_secret(early_secret);
    test_clear_secret(dtls_early_secret);
    test_clear_secret(binder);
    test_clear_secret(dtls_binder);
    test_clear_secret(verified_binder);
    test_clear_secret(external_binder);
}

static void test_rfc9258_imported_psk_clienthello() {
    _test_case.begin("RFC 9258 imported PSK ClientHello and server binder validation");

    tls_external_psk epsk;
    epsk.identity = {0x21, 0x22, 0x23};
    epsk.psk.assign(32, 0x6a);
    epsk.hash = crypto::hash_algorithm_t::sha2_256;

    tls_imported_psk imported;
    return_t ret = tls_psk_importer::derive(epsk, binary_t{0x45, 0x46}, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha256, imported);
    _test_case.test(ret, __FUNCTION__, "derive an imported PSK for the ClientHello path");
    if (errorcode_t::success != ret) {
        test_clear_secret(epsk.psk);
        return;
    }

    tls_session client_session;
    tls_session server_session;
    ret = client_session.store_imported_psk(imported);
    _test_case.test(ret, __FUNCTION__, "provision the imported PSK on the client");
    ret = server_session.store_imported_psk(imported);
    _test_case.test(ret, __FUNCTION__, "provision the imported PSK on the server");

    // Deliberately provision a non-imported identity collision on the server.
    // The imp binder must select the imported credential after the external
    // candidate's binder fails for the same wire identity.
    tls_external_psk collision;
    collision.identity = imported.identity;
    collision.psk.assign(32, 0x7b);
    collision.hash = imported.target_hash;
    ret = server_session.store_external_psk(collision);
    _test_case.test(ret, __FUNCTION__, "provision a colliding ordinary external PSK on the server");

    auto client_hello = new tls_handshake_client_hello(&client_session);
    client_hello->set_random(binary_t(32, 0x42));
    client_hello->set_session_id(binary_t());
    ret = client_hello->add_ciphersuite(0x1301);  // TLS_AES_128_GCM_SHA256
    _test_case.test(ret, __FUNCTION__, "offer a TLS 1.3 cipher suite matching the imported target hash");

    auto supported_versions = new tls_extension_client_supported_versions(client_hello);
    supported_versions->add(tls1_3);
    client_hello->get_extensions().add(supported_versions);

    auto psk_modes = new tls_extension_psk_key_exchange_modes(client_hello);
    psk_modes->add(0);  // psk_ke
    client_hello->get_extensions().add(psk_modes);

    auto psk_extension = new tls_extension_client_psk(client_hello);
    client_hello->get_extensions().add(psk_extension);

    tls_record_handshake client_record(&client_session);
    client_record.add(client_hello);
    binary_t wire;
    ret = client_record.write(from_client, wire);
    _test_case.test(ret, __FUNCTION__, "serialize ClientHello with the imported PSK identity and imp binder");

    if (errorcode_t::success == ret) {
        auto offered = client_session.get_offered_psks();
        _test_case.assert((1 == offered.size()) && offered.front().imported && (offered.front().imported_psk.identity == imported.identity), __FUNCTION__,
                          "retain the imported credential in the emitted identity snapshot");
        for (auto& entry : offered) {
            test_clear_secret(entry.imported_psk.psk);
        }

        tls_record_handshake server_record(&server_session);
        size_t pos = 0;
        ret = server_record.read(from_client, wire.data(), wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "accept ClientHello after imported binder collision fallback");
        _test_case.assert(0 == server_session.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__, "select the imported PSK at identity zero");
        _test_case.assert(0 == server_session.get_keyvalue().get(session_server_psk_is_resumption), __FUNCTION__, "record imported PSK as non-resumption provenance");

        // A bad binder after the non-imported identity collision fallback must
        // clear the provisional imported Early Secret and binder diagnostics.
        tls_session failed_server_session;
        return_t failed_setup = failed_server_session.store_imported_psk(imported);
        _test_case.test(failed_setup, __FUNCTION__, "provision imported PSK for the invalid-binder case");
        if (errorcode_t::success == failed_setup) {
            failed_setup = failed_server_session.store_external_psk(collision);
            _test_case.test(failed_setup, __FUNCTION__, "provision colliding external PSK for the invalid-binder case");
        }
        if (errorcode_t::success == failed_setup) {
            binary_t invalid_wire = wire;
            if (false == invalid_wire.empty()) {
                invalid_wire.back() ^= 0x01;
                tls_record_handshake failed_server_record(&failed_server_session);
                size_t failed_pos = 0;
                return_t failed_ret = failed_server_record.read(from_client, invalid_wire.data(), invalid_wire.size(), failed_pos);
                _test_case.assert(errorcode_t::handshake_failure == failed_ret, __FUNCTION__, "reject an invalid imported PSK binder after identity-collision fallback");
                auto& failed_secrets = failed_server_session.get_tls_protection().get_secrets();
                _test_case.assert(failed_secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                                  "clear the provisional imported Early Secret after binder failure");
                _test_case.assert(failed_secrets.get(tls_secret_t::resumption_binder_hash).empty() && failed_secrets.get(tls_secret_t::resumption_binder_key).empty() &&
                                      failed_secrets.get(tls_secret_t::resumption_finished_key).empty() && failed_secrets.get(tls_secret_t::resumption_finished).empty(),
                                  __FUNCTION__, "clear imported binder-derived secrets after binder failure");
                _test_case.assert(0 == failed_server_session.get_keyvalue().get(session_server_psk_cipher_suite) &&
                                      0xffff == failed_server_session.get_keyvalue().get(session_server_psk_selected_identity),
                                  __FUNCTION__, "clear provisional PSK selection metadata after binder failure");
            } else {
                _test_case.assert(false, __FUNCTION__, "retain serialized ClientHello bytes for the invalid-binder case");
            }
        }
    }

    // Exercise an identity collision whose ordinary external PSK uses
    // SHA-384 while the imported identity targets SHA-256. The first candidate
    // derives a SHA-384 Early Secret but cannot match the 32-byte imported binder;
    // the imported retry must replace it and select the SHA-256 suite.
    tls_external_psk hash_collision;
    hash_collision.identity = imported.identity;
    hash_collision.psk.assign(48, 0x7c);
    hash_collision.hash = crypto::hash_algorithm_t::sha2_384;
    tls_session hash_client_session;
    tls_session hash_server_session;
    return_t hash_ret = hash_client_session.store_imported_psk(imported);
    _test_case.test(hash_ret, __FUNCTION__, "provision imported PSK for cross-hash identity collision");
    if (errorcode_t::success == hash_ret) {
        hash_ret = hash_server_session.store_imported_psk(imported);
        _test_case.test(hash_ret, __FUNCTION__, "provision server imported PSK for cross-hash identity collision");
    }
    if (errorcode_t::success == hash_ret) {
        hash_ret = hash_server_session.store_external_psk(hash_collision);
        _test_case.test(hash_ret, __FUNCTION__, "provision SHA-384 ordinary PSK with the imported identity");
    }
    if (errorcode_t::success == hash_ret) {
        auto hash_client_hello = new tls_handshake_client_hello(&hash_client_session);
        hash_client_hello->set_random(binary_t(32, 0x43));
        hash_client_hello->set_session_id(binary_t());
        hash_ret = hash_client_hello->add_ciphersuite(0x1301);  // TLS_AES_128_GCM_SHA256
        _test_case.test(hash_ret, __FUNCTION__, "offer SHA-256 suite for the imported PSK");
        if (errorcode_t::success == hash_ret) {
            hash_ret = hash_client_hello->add_ciphersuite(0x1302);  // TLS_AES_256_GCM_SHA384
            _test_case.test(hash_ret, __FUNCTION__, "also offer SHA-384 suite for the colliding ordinary PSK");
        }

        auto hash_supported_versions = new tls_extension_client_supported_versions(hash_client_hello);
        hash_supported_versions->add(tls1_3);
        hash_client_hello->get_extensions().add(hash_supported_versions);
        auto hash_psk_modes = new tls_extension_psk_key_exchange_modes(hash_client_hello);
        hash_psk_modes->add(0);  // psk_ke
        hash_client_hello->get_extensions().add(hash_psk_modes);
        auto hash_psk_extension = new tls_extension_client_psk(hash_client_hello);
        hash_client_hello->get_extensions().add(hash_psk_extension);

        tls_record_handshake hash_client_record(&hash_client_session);
        hash_client_record.add(hash_client_hello);
        binary_t hash_wire;
        if (errorcode_t::success == hash_ret) {
            hash_ret = hash_client_record.write(from_client, hash_wire);
            _test_case.test(hash_ret, __FUNCTION__, "serialize imported SHA-256 binder with both hash suites offered");
        }
        if (errorcode_t::success == hash_ret) {
            tls_record_handshake hash_server_record(&hash_server_session);
            size_t hash_pos = 0;
            hash_ret = hash_server_record.read(from_client, hash_wire.data(), hash_wire.size(), hash_pos);
            _test_case.test(hash_ret, __FUNCTION__, "retry imported PSK after SHA-384 identity-collision candidate");
            _test_case.assert(0x1301 == hash_server_session.get_keyvalue().get(session_server_psk_cipher_suite), __FUNCTION__,
                              "select the imported PSK's SHA-256 cipher suite after cross-hash fallback");
            _test_case.assert(0 == hash_server_session.get_keyvalue().get(session_server_psk_selected_identity), __FUNCTION__,
                              "retain the imported identity index after cross-hash fallback");
        }
    }
    test_clear_secret(hash_collision.psk);

    // Reuse the same ClientHello and PSK extension after changing the
    // configured credential. The extension must retire its prior binder copy
    // before retaining the new identity's PSK.
    tls_imported_psk replacement;
    return_t reuse_ret = tls_psk_importer::derive(epsk, binary_t{0x47}, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha256, replacement);
    _test_case.test(reuse_ret, __FUNCTION__, "derive a replacement imported PSK for ClientHello object reuse");
    if (errorcode_t::success == reuse_ret) {
        client_session.remove_imported_psk(imported.identity);
        reuse_ret = client_session.store_imported_psk(replacement);
        _test_case.test(reuse_ret, __FUNCTION__, "replace the client-side imported PSK before reserialization");
        if (errorcode_t::success == reuse_ret) {
            binary_t reused_wire;
            reuse_ret = client_record.write(from_client, reused_wire);
            _test_case.test(reuse_ret, __FUNCTION__, "serialize ClientHello again using the same PSK extension object");
            if (errorcode_t::success == reuse_ret) {
                const auto& reused_binder_psks = psk_extension->get_binder_psks();
                const auto& reused_identities = psk_extension->get_identities();
                _test_case.assert((1 == reused_binder_psks.size()) && (reused_binder_psks.front() == replacement.psk), __FUNCTION__,
                                  "retain only the replacement binder PSK after extension-object reuse");
                _test_case.assert((1 == reused_identities.size()) && (reused_identities.front() == replacement.identity), __FUNCTION__,
                                  "replace the prior wire identity when reserializing the same ClientHello");
            }
        }
    }
    test_clear_secret(replacement.psk);

    test_clear_secret(epsk.psk);
    test_clear_secret(imported.psk);
    test_clear_secret(collision.psk);
}

static void test_rfc9258_imported_psk_hrr_order() {
    _test_case.begin("RFC 9258 imported PSK HRR hash filtering and identity order");

    tls_external_psk epsk;
    epsk.identity = {0x31, 0x32, 0x33};
    epsk.psk.assign(32, 0x6d);
    epsk.hash = crypto::hash_algorithm_t::sha2_256;

    tls_imported_psk imported_sha384;
    tls_imported_psk imported_sha256_first;
    tls_imported_psk imported_sha256_second;
    tls_imported_psk replacement_sha256;
    return_t ret = tls_psk_importer::derive(epsk, binary_t{0x51}, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha384, imported_sha384);
    _test_case.test(ret, __FUNCTION__, "derive an imported PSK with SHA-384 target hash");
    if (errorcode_t::success == ret) {
        ret = tls_psk_importer::derive(epsk, binary_t{0x52}, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha256, imported_sha256_first);
        _test_case.test(ret, __FUNCTION__, "derive the first imported PSK with SHA-256 target hash");
    }
    if (errorcode_t::success == ret) {
        ret = tls_psk_importer::derive(epsk, binary_t{0x53}, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha256, imported_sha256_second);
        _test_case.test(ret, __FUNCTION__, "derive the second imported PSK with SHA-256 target hash");
    }
    if (errorcode_t::success == ret) {
        ret = tls_psk_importer::derive(epsk, binary_t{0x54}, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha256, replacement_sha256);
        _test_case.test(ret, __FUNCTION__, "derive a replacement imported PSK after ClientHello1");
    }

    if (errorcode_t::success == ret) {
        tls_session client_session;
        ret = client_session.store_imported_psk(imported_sha384);
        _test_case.test(ret, __FUNCTION__, "provision the SHA-384 imported PSK");
        if (errorcode_t::success == ret) {
            ret = client_session.store_imported_psk(imported_sha256_first);
            _test_case.test(ret, __FUNCTION__, "provision the first SHA-256 imported PSK");
        }
        if (errorcode_t::success == ret) {
            ret = client_session.store_imported_psk(imported_sha256_second);
            _test_case.test(ret, __FUNCTION__, "provision the second SHA-256 imported PSK");
        }

        if (errorcode_t::success == ret) {
            auto client_hello1 = new tls_handshake_client_hello(&client_session);
            client_hello1->set_random(binary_t(32, 0x61));
            client_hello1->set_session_id(binary_t());
            ret = client_hello1->add_ciphersuite(0x1301);  // TLS_AES_128_GCM_SHA256
            _test_case.test(ret, __FUNCTION__, "offer the SHA-256 cipher suite in ClientHello1");
            if (errorcode_t::success == ret) {
                ret = client_hello1->add_ciphersuite(0x1302);  // TLS_AES_256_GCM_SHA384
                _test_case.test(ret, __FUNCTION__, "offer the SHA-384 cipher suite in ClientHello1");
            }

            if (errorcode_t::success == ret) {
                auto supported_versions = new tls_extension_client_supported_versions(client_hello1);
                supported_versions->add(tls1_3);
                client_hello1->get_extensions().add(supported_versions);

                auto psk_modes = new tls_extension_psk_key_exchange_modes(client_hello1);
                psk_modes->add(0);  // psk_ke
                client_hello1->get_extensions().add(psk_modes);

                auto psk_extension1 = new tls_extension_client_psk(client_hello1);
                client_hello1->get_extensions().add(psk_extension1);

                tls_record_handshake client_record1(&client_session);
                client_record1.add(client_hello1);
                binary_t wire1;
                ret = client_record1.write(from_client, wire1);
                _test_case.test(ret, __FUNCTION__, "serialize ClientHello1 with mixed-hash imported PSKs");

                if (errorcode_t::success == ret) {
                    auto original_offer = client_session.get_offered_psks();
                    std::vector<binary_t> expected_sha256_identities;
                    for (const auto& offered : original_offer) {
                        if (offered.imported && (crypto::hash_algorithm_t::sha2_256 == offered.imported_psk.target_hash)) {
                            expected_sha256_identities.emplace_back(offered.imported_psk.identity);
                        }
                    }
                    _test_case.assert((3 == original_offer.size()) && (2 == expected_sha256_identities.size()), __FUNCTION__,
                                      "retain all three original identities and identify two SHA-256 entries");

                    // Simulate application provisioning changes between ClientHello1 and ClientHello2.
                    // HRR must use the original emitted snapshot, not this replacement store state.
                    client_session.remove_imported_psk(imported_sha384.identity);
                    client_session.remove_imported_psk(imported_sha256_first.identity);
                    client_session.remove_imported_psk(imported_sha256_second.identity);
                    ret = client_session.store_imported_psk(replacement_sha256);
                    _test_case.test(ret, __FUNCTION__, "replace the mutable store with a new SHA-256 identity");

                    auto& protection = client_session.get_tls_protection();
                    bool hrr_transcript_ready = false;
                    protection.set_cipher_suite(0x1301);

                    // Build the RFC 8446 HRR transcript prefix from the exact
                    // ClientHello1 handshake message and a valid TLS 1.3 HRR.
                    // This keeps the binder path realistic without requiring a
                    // second endpoint to drive the full handshake in this
                    // identity-order regression.
                    const binary_t& client_hello1_message = protection.get_secrets().get(tls_secret_t::client_hello);
                    _test_case.assert(false == client_hello1_message.empty(), __FUNCTION__,
                                      "retain the serialized ClientHello1 handshake message for the HRR transcript");
                    if (false == client_hello1_message.empty()) {
                        crypto::transcript_hash_builder transcript_builder;
                        auto transcript = transcript_builder.set(crypto::hash_algorithm_t::sha2_256).build();
                        binary_t client_hello1_hash;
                        bool client_hello1_hash_ready = false;
                        if (nullptr != transcript) {
                            ret = transcript->digest(client_hello1_message, client_hello1_hash);
                            transcript->release();
                            client_hello1_hash_ready = (errorcode_t::success == ret);
                        } else {
                            _test_case.assert(false, __FUNCTION__, "create the SHA-256 transcript hash context");
                        }
                        _test_case.test(ret, __FUNCTION__, "hash ClientHello1 with the HRR-selected SHA-256 algorithm");

                        if ((errorcode_t::success == ret) && client_hello1_hash_ready) {
                            binary_t hrr_transcript_prefix;
                            hrr_transcript_prefix << uint8(tls_handshake_type_t::message_hash) << uint24_t(static_cast<uint32>(client_hello1_hash.size()))
                                                  << client_hello1_hash;

                            // ServerHello with the fixed HRR random, selected
                            // TLS_AES_128_GCM_SHA256 suite, and supported_versions=TLS 1.3.
                            const byte_t hrr_message[] = {
                                0x02, 0x00, 0x00, 0x2e, 0x03, 0x03, 0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c,
                                0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
                                0xc8, 0xa8, 0x33, 0x9c, 0x00, 0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
                            };
                            hrr_transcript_prefix.insert(hrr_transcript_prefix.end(), hrr_message, hrr_message + sizeof(hrr_message));
                            protection.get_secrets().assign(tls_secret_t::hello_retry_request_transcript_prefix, hrr_transcript_prefix);
                            ret = protection.reset_transcript_hash(&client_session);
                            if (errorcode_t::success == ret) {
                                ret = protection.update_transcript_hash(&client_session, hrr_transcript_prefix.data(), hrr_transcript_prefix.size());
                            }
                            _test_case.test(ret, __FUNCTION__, "seed the ClientHello2 transcript with message_hash and HelloRetryRequest");
                            hrr_transcript_ready = (errorcode_t::success == ret);
                        }
                    }

                    protection.set_flow(tls_flow_t::hello_retry_request);

                    if ((errorcode_t::success == ret) && hrr_transcript_ready) {
                        auto client_hello2 = new tls_handshake_client_hello(&client_session);
                        client_hello2->set_random(binary_t(32, 0x62));
                        client_hello2->set_session_id(binary_t());
                        ret = client_hello2->add_ciphersuite(0x1301);
                        _test_case.test(ret, __FUNCTION__, "retain the HRR-selected SHA-256 suite in ClientHello2");
                        if (errorcode_t::success == ret) {
                            ret = client_hello2->add_ciphersuite(0x1302);
                            _test_case.test(ret, __FUNCTION__, "retain the other TLS 1.3 suite in ClientHello2");
                        }

                        if (errorcode_t::success == ret) {
                            auto supported_versions2 = new tls_extension_client_supported_versions(client_hello2);
                            supported_versions2->add(tls1_3);
                            client_hello2->get_extensions().add(supported_versions2);

                            auto psk_modes2 = new tls_extension_psk_key_exchange_modes(client_hello2);
                            psk_modes2->add(0);
                            client_hello2->get_extensions().add(psk_modes2);

                            auto psk_extension2 = new tls_extension_client_psk(client_hello2);
                            client_hello2->get_extensions().add(psk_extension2);

                            tls_record_handshake client_record2(&client_session);
                            client_record2.add(client_hello2);
                            binary_t wire2;
                            ret = client_record2.write(from_client, wire2);
                            _test_case.test(ret, __FUNCTION__, "serialize ClientHello2 from the original HRR offer snapshot");

                            if (errorcode_t::success == ret) {
                                _test_case.assert(expected_sha256_identities == psk_extension2->get_identities(), __FUNCTION__,
                                                  "filter by the HRR-selected hash while preserving original identity order");

                                const auto& imported_flags = psk_extension2->get_binder_imported_psk_flags();
                                const auto& binder_suites = psk_extension2->get_binder_cipher_suites();
                                bool binder_mapping_matches =
                                    (expected_sha256_identities.size() == imported_flags.size()) && (expected_sha256_identities.size() == binder_suites.size());
                                for (size_t i = 0; i < imported_flags.size() && i < binder_suites.size(); ++i) {
                                    binder_mapping_matches = binder_mapping_matches && (1 == imported_flags[i]) && (0x1301 == binder_suites[i]);
                                }
                                _test_case.assert(binder_mapping_matches, __FUNCTION__, "keep imported binder metadata aligned with each filtered identity");

                                auto second_offer = client_session.get_offered_psks();
                                bool snapshot_matches = (expected_sha256_identities.size() == second_offer.size());
                                for (size_t i = 0; i < second_offer.size() && i < expected_sha256_identities.size(); ++i) {
                                    snapshot_matches =
                                        snapshot_matches && second_offer[i].imported && (second_offer[i].imported_psk.identity == expected_sha256_identities[i]);
                                }
                                _test_case.assert(snapshot_matches, __FUNCTION__, "retain the filtered ClientHello2 identity-to-credential index mapping");
                                for (auto& offered : second_offer) {
                                    test_clear_secret(offered.ticket.psk);
                                    test_clear_secret(offered.external_psk.psk);
                                    test_clear_secret(offered.imported_psk.psk);
                                }
                            }
                        }
                    }

                    for (auto& offered : original_offer) {
                        test_clear_secret(offered.ticket.psk);
                        test_clear_secret(offered.external_psk.psk);
                        test_clear_secret(offered.imported_psk.psk);
                    }
                }
            }
        }
    }

    test_clear_secret(epsk.psk);
    test_clear_secret(imported_sha384.psk);
    test_clear_secret(imported_sha256_first.psk);
    test_clear_secret(imported_sha256_second.psk);
    test_clear_secret(replacement_sha256.psk);
}

static void test_rfc9258_clienthello_write_rollback() {
    _test_case.begin("RFC 9258 ClientHello write failure rolls back imported PSK state");

    tls_external_psk epsk;
    epsk.identity = {0x41, 0x42, 0x43};
    epsk.psk.assign(32, 0x6c);
    epsk.hash = crypto::hash_algorithm_t::sha2_256;

    tls_imported_psk imported;
    return_t ret = tls_psk_importer::derive(epsk, binary_t{0x61}, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha256, imported);
    _test_case.test(ret, __FUNCTION__, "derive an imported PSK for the ClientHello rollback case");
    if (errorcode_t::success == ret) {
        tls_session client_session;
        ret = client_session.store_imported_psk(imported);
        _test_case.test(ret, __FUNCTION__, "provision the imported PSK");

        if (errorcode_t::success == ret) {
            auto client_hello1 = new tls_handshake_client_hello(&client_session);
            client_hello1->set_random(binary_t(32, 0x71));
            client_hello1->set_session_id(binary_t());
            ret = client_hello1->add_ciphersuite(0x1301);
            _test_case.test(ret, __FUNCTION__, "offer the SHA-256 TLS 1.3 cipher suite");
            if (errorcode_t::success == ret) {
                auto supported_versions = new tls_extension_client_supported_versions(client_hello1);
                supported_versions->add(tls1_3);
                client_hello1->get_extensions().add(supported_versions);

                auto psk_modes = new tls_extension_psk_key_exchange_modes(client_hello1);
                psk_modes->add(0);  // psk_ke
                client_hello1->get_extensions().add(psk_modes);

                auto psk_extension = new tls_extension_client_psk(client_hello1);
                client_hello1->get_extensions().add(psk_extension);

                tls_record_handshake client_record1(&client_session);
                client_record1.add(client_hello1);
                binary_t wire1;
                ret = client_record1.write(from_client, wire1);
                _test_case.test(ret, __FUNCTION__, "serialize the first ClientHello and calculate its imported binder");

                if (errorcode_t::success == ret) {
                    auto& protection = client_session.get_tls_protection();
                    auto& secrets = protection.get_secrets();
                    _test_case.assert(false == secrets.get(tls_secret_t::resumption_early).empty(), __FUNCTION__,
                                      "retain identity zero's Early Secret for the HRR retry");
                    _test_case.assert(
                        false == secrets.get(tls_secret_t::resumption_binder_hash).empty() && false == secrets.get(tls_secret_t::resumption_binder_key).empty() &&
                            false == secrets.get(tls_secret_t::resumption_finished_key).empty() && false == secrets.get(tls_secret_t::resumption_finished).empty(),
                        __FUNCTION__, "retain the first ClientHello binder diagnostics before the retry");

                    auto& session_kv = client_session.get_keyvalue();
                    session_kv.set(session_server_psk_selected_identity, 0);
                    session_kv.set(session_server_psk_cipher_suite, 0x1301);
                    session_kv.set(session_server_psk_key_exchange_mode, 1);
                    session_kv.set(session_server_psk_ticket_cipher_suite, 0x1301);
                    session_kv.set(session_server_psk_is_resumption, 1);
                    session_kv.set(session_client_psk_identity_count, 1);
                    session_kv.set(session_client_cert_with_extern_psk_negotiated, 1);

                    // Deliberately enter HRR without its transcript prefix. ClientHello2
                    // serialization reaches binder transcript calculation and fails.
                    protection.set_cipher_suite(0x1301);
                    protection.set_flow(tls_flow_t::hello_retry_request);
                    secrets.erase_secure(tls_secret_t::hello_retry_request_transcript_prefix);

                    auto client_hello2 = new tls_handshake_client_hello(&client_session);
                    client_hello2->set_random(binary_t(32, 0x72));
                    client_hello2->set_session_id(binary_t());
                    ret = client_hello2->add_ciphersuite(0x1301);
                    _test_case.test(ret, __FUNCTION__, "retain the HRR-selected cipher suite");
                    if (errorcode_t::success == ret) {
                        auto supported_versions2 = new tls_extension_client_supported_versions(client_hello2);
                        supported_versions2->add(tls1_3);
                        client_hello2->get_extensions().add(supported_versions2);

                        auto psk_modes2 = new tls_extension_psk_key_exchange_modes(client_hello2);
                        psk_modes2->add(0);
                        client_hello2->get_extensions().add(psk_modes2);

                        auto psk_extension2 = new tls_extension_client_psk(client_hello2);
                        client_hello2->get_extensions().add(psk_extension2);

                        tls_record_handshake client_record2(&client_session);
                        client_record2.add(client_hello2);
                        binary_t wire2;
                        ret = client_record2.write(from_client, wire2);
                        _test_case.assert(errorcode_t::not_found == ret, __FUNCTION__, "reject ClientHello2 when the HRR transcript prefix is unavailable");

                        _test_case.assert(secrets.get(tls_secret_t::resumption_early).empty() && secrets.get(tls_secret_t::resumption_binder_hash).empty() &&
                                              secrets.get(tls_secret_t::resumption_binder_key).empty() && secrets.get(tls_secret_t::resumption_finished_key).empty() &&
                                              secrets.get(tls_secret_t::resumption_finished).empty(),
                                          __FUNCTION__, "securely retire provisional PSK and binder state after the failed write");
                        auto failed_offer = client_session.get_offered_psks();
                        _test_case.assert(failed_offer.empty(), __FUNCTION__, "clear the ClientHello PSK snapshot after the failed write");
                        for (auto& offered : failed_offer) {
                            test_clear_secret(offered.ticket.psk);
                            test_clear_secret(offered.external_psk.psk);
                            test_clear_secret(offered.imported_psk.psk);
                        }
                        _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__, "reset the abandoned HRR flow after the failed ClientHello write");
                        _test_case.assert((0xffff == session_kv.get(session_server_psk_selected_identity)) && (0 == session_kv.get(session_server_psk_cipher_suite)) &&
                                              (0xffff == session_kv.get(session_server_psk_key_exchange_mode)) &&
                                              (0 == session_kv.get(session_server_psk_ticket_cipher_suite)) && (0 == session_kv.get(session_server_psk_is_resumption)) &&
                                              (0 == session_kv.get(session_client_psk_identity_count)) &&
                                              (0 == session_kv.get(session_client_cert_with_extern_psk_negotiated)),
                                          __FUNCTION__, "clear provisional PSK selection and certificate-profile metadata");

                        if (errorcode_t::not_found == ret) {
                            // Start a fresh ClientHello1, then force ClientHello2's
                            // body writer to fail before do_postprocess() can run.
                            auto client_hello3 = new tls_handshake_client_hello(&client_session);
                            client_hello3->set_random(binary_t(32, 0x73));
                            client_hello3->set_session_id(binary_t());
                            ret = client_hello3->add_ciphersuite(0x1301);
                            _test_case.test(ret, __FUNCTION__, "start a new ClientHello1 for the body-write failure case");
                            if (errorcode_t::success == ret) {
                                auto supported_versions3 = new tls_extension_client_supported_versions(client_hello3);
                                supported_versions3->add(tls1_3);
                                client_hello3->get_extensions().add(supported_versions3);

                                auto psk_modes3 = new tls_extension_psk_key_exchange_modes(client_hello3);
                                psk_modes3->add(0);
                                client_hello3->get_extensions().add(psk_modes3);

                                auto psk_extension3 = new tls_extension_client_psk(client_hello3);
                                client_hello3->get_extensions().add(psk_extension3);

                                tls_record_handshake client_record3(&client_session);
                                client_record3.add(client_hello3);
                                binary_t wire3;
                                ret = client_record3.write(from_client, wire3);
                                _test_case.test(ret, __FUNCTION__, "serialize a fresh ClientHello1 before the body-write failure");
                            }

                            if (errorcode_t::success == ret) {
                                _test_case.assert(
                                    false == secrets.get(tls_secret_t::resumption_early).empty() && false == secrets.get(tls_secret_t::resumption_binder_key).empty(),
                                    __FUNCTION__, "retain provisional imported-PSK state before the body-write failure");

                                session_kv.set(session_server_psk_selected_identity, 0);
                                session_kv.set(session_server_psk_cipher_suite, 0x1301);
                                session_kv.set(session_server_psk_key_exchange_mode, 1);
                                session_kv.set(session_server_psk_ticket_cipher_suite, 0x1301);
                                session_kv.set(session_server_psk_is_resumption, 1);
                                session_kv.set(session_client_psk_identity_count, 1);
                                session_kv.set(session_client_cert_with_extern_psk_negotiated, 1);

                                protection.set_cipher_suite(0x1301);
                                protection.set_flow(tls_flow_t::hello_retry_request);
                                auto client_hello4 = new tls_handshake_client_hello(&client_session);
                                client_hello4->set_random(binary_t(32, 0x74));
                                client_hello4->set_session_id(binary_t(33, 0x74));
                                ret = client_hello4->add_ciphersuite(0x1301);
                                _test_case.test(ret, __FUNCTION__, "prepare ClientHello2 with an invalid legacy_session_id length");
                                if (errorcode_t::success == ret) {
                                    auto supported_versions4 = new tls_extension_client_supported_versions(client_hello4);
                                    supported_versions4->add(tls1_3);
                                    client_hello4->get_extensions().add(supported_versions4);

                                    auto psk_modes4 = new tls_extension_psk_key_exchange_modes(client_hello4);
                                    psk_modes4->add(0);
                                    client_hello4->get_extensions().add(psk_modes4);

                                    auto psk_extension4 = new tls_extension_client_psk(client_hello4);
                                    client_hello4->get_extensions().add(psk_extension4);

                                    tls_record_handshake client_record4(&client_session);
                                    client_record4.add(client_hello4);
                                    binary_t wire4;
                                    ret = client_record4.write(from_client, wire4);
                                    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__,
                                                      "reject the oversized legacy_session_id in ClientHello2's body writer");

                                    _test_case.assert(secrets.get(tls_secret_t::resumption_early).empty() && secrets.get(tls_secret_t::resumption_binder_hash).empty() &&
                                                          secrets.get(tls_secret_t::resumption_binder_key).empty() &&
                                                          secrets.get(tls_secret_t::resumption_finished_key).empty() &&
                                                          secrets.get(tls_secret_t::resumption_finished).empty(),
                                                      __FUNCTION__, "clear PSK and binder state when ClientHello body serialization fails");
                                    auto failed_body_offer = client_session.get_offered_psks();
                                    _test_case.assert(failed_body_offer.empty(), __FUNCTION__, "clear the prior ClientHello PSK snapshot when body serialization fails");
                                    for (auto& offered : failed_body_offer) {
                                        test_clear_secret(offered.ticket.psk);
                                        test_clear_secret(offered.external_psk.psk);
                                        test_clear_secret(offered.imported_psk.psk);
                                    }
                                    _test_case.assert(tls_flow_t::one_rtt == protection.get_flow(), __FUNCTION__,
                                                      "reset the abandoned HRR flow after the body-write failure");
                                    _test_case.assert(
                                        (0xffff == session_kv.get(session_server_psk_selected_identity)) && (0 == session_kv.get(session_server_psk_cipher_suite)) &&
                                            (0xffff == session_kv.get(session_server_psk_key_exchange_mode)) &&
                                            (0 == session_kv.get(session_server_psk_ticket_cipher_suite)) && (0 == session_kv.get(session_server_psk_is_resumption)) &&
                                            (0 == session_kv.get(session_client_psk_identity_count)) &&
                                            (0 == session_kv.get(session_client_cert_with_extern_psk_negotiated)),
                                        __FUNCTION__, "clear PSK selection/profile metadata after body serialization fails");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    test_clear_secret(epsk.psk);
    test_clear_secret(imported.psk);
}

static void test_rfc9258_imported_psk_store() {
    _test_case.begin("RFC 9258 imported PSK store and session API");

    tls_external_psk epsk;
    epsk.identity = {0x11, 0x22, 0x33};
    epsk.psk.assign(32, 0x5a);
    epsk.hash = crypto::hash_algorithm_t::sha2_256;

    tls_imported_psk imported;
    return_t ret = tls_psk_importer::derive(epsk, binary_t{0x44}, tls_version_t::tls1_3, tls_psk_importer_kdf_t::hkdf_sha384, imported);
    _test_case.test(ret, __FUNCTION__, "derive an imported credential for store tests");
    if (errorcode_t::success != ret) {
        test_clear_secret(epsk.psk);
        return;
    }

    tls_imported_psk_store store;
    ret = store.store(imported);
    _test_case.test(ret, __FUNCTION__, "store a valid imported PSK");

    tls_imported_psk found;
    _test_case.assert(store.find(imported.identity, found), __FUNCTION__, "find by serialized ImportedIdentity");
    _test_case.assert((found.identity == imported.identity) && (found.psk == imported.psk) && (found.target_protocol == imported.target_protocol) &&
                          (found.target_kdf == imported.target_kdf) && (found.target_hash == imported.target_hash),
                      __FUNCTION__, "preserve imported identity, key, and target metadata");

    auto snapshot = store.get();
    _test_case.assert(1 == snapshot.size(), __FUNCTION__, "return an independently owned store snapshot");

    tls_imported_psk replacement = imported;
    replacement.psk.assign(48, 0x6b);
    ret = store.store(replacement);
    _test_case.test(ret, __FUNCTION__, "replace the existing identity");
    test_clear_secret(found.psk);
    found.psk.assign(48, 0x3c);
    _test_case.assert(store.find(imported.identity, found) && (found.psk == replacement.psk), __FUNCTION__,
                      "replace a previously populated lookup output without retaining its old PSK");
    auto after_replace = store.get();
    _test_case.assert(1 == after_replace.size(), __FUNCTION__, "keep one active record for a given identity");

    tls_imported_psk invalid = imported;
    invalid.target_hash = crypto::hash_algorithm_t::sha2_256;
    ret = store.store(invalid);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject target KDF/hash metadata mismatch");
    invalid.target_hash = imported.target_hash;
    invalid.target_protocol = tls_version_t::tls1_2;
    ret = store.store(invalid);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject imported PSKs for TLS 1.2");
    invalid.target_protocol = imported.target_protocol;
    invalid.identity.back() ^= 0x01;
    ret = store.store(invalid);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject identity metadata that disagrees with the imported record");
    invalid.identity = imported.identity;
    invalid.identity.pop_back();
    ret = store.store(invalid);
    _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "reject a truncated ImportedIdentity structure");

    tls_session session;
    ret = session.store_imported_psk(imported);
    _test_case.test(ret, __FUNCTION__, "provision imported PSK through the session API");
    tls_imported_psk session_found;
    _test_case.assert(session.find_imported_psk(imported.identity, session_found), __FUNCTION__, "find imported PSK through the session API");
    _test_case.assert(session_found.psk == imported.psk, __FUNCTION__, "return the provisioned imported key");
    auto session_snapshot = session.get_imported_psks();
    _test_case.assert(1 == session_snapshot.size() && (session_snapshot.front().psk == imported.psk), __FUNCTION__, "return an independently owned session snapshot");

    tls13_offered_psk offered_imported;
    offered_imported.imported = true;
    offered_imported.imported_psk = imported;
    session.set_offered_psks(std::vector<tls13_offered_psk>{offered_imported});
    auto offered_snapshot = session.get_offered_psks();
    _test_case.assert((1 == offered_snapshot.size()) && offered_snapshot.front().imported && (offered_snapshot.front().imported_psk.identity == imported.identity) &&
                          (offered_snapshot.front().imported_psk.psk == imported.psk),
                      __FUNCTION__, "retain imported PSK type and key in the emitted-offer snapshot");
    session.set_offered_psks(std::vector<tls13_offered_psk>());

    tls_imported_psk dtls_imported;
    ret = tls_psk_importer::derive(epsk, binary_t{0x45}, tls_version_t::dtls1_3, tls_psk_importer_kdf_t::hkdf_sha256, dtls_imported);
    _test_case.test(ret, __FUNCTION__, "derive a DTLS 1.3 imported PSK for a typed session");
    tls_session dtls_session(session_type_t::dtls);
    ret = dtls_session.store_imported_psk(dtls_imported);
    _test_case.test(ret, __FUNCTION__, "provision an imported PSK through a typed DTLS session");
    tls_imported_psk dtls_found;
    _test_case.assert(dtls_session.find_imported_psk(dtls_imported.identity, dtls_found), __FUNCTION__, "find imported PSK in a typed DTLS session");

    tls_external_psk ordinary;
    ordinary.identity = imported.identity;
    ordinary.psk.assign(32, 0x7c);
    ordinary.hash = crypto::hash_algorithm_t::sha2_256;
    ret = session.store_external_psk(ordinary);
    _test_case.test(ret, __FUNCTION__, "store an ordinary external PSK with the same identity bytes");
    tls_external_psk ordinary_found;
    _test_case.assert(session.find_external_psk(imported.identity, ordinary_found), __FUNCTION__, "find ordinary external PSK independently");
    _test_case.assert(session_found.psk != ordinary_found.psk, __FUNCTION__, "keep imported and ordinary PSK stores separate");
    test_clear_secret(ordinary_found.psk);
    ordinary_found.psk.assign(32, 0x3d);
    _test_case.assert(session.find_external_psk(imported.identity, ordinary_found) && (ordinary_found.psk == ordinary.psk), __FUNCTION__,
                      "replace a previously populated external-PSK lookup output");
    session.remove_external_psk(imported.identity);
    _test_case.assert(false == session.find_external_psk(imported.identity, ordinary_found), __FUNCTION__, "return false for a removed external PSK");
    _test_case.assert(ordinary_found.psk.empty(), __FUNCTION__, "clear a previously populated external-PSK output on lookup miss");

    auto shared_store = std::make_shared<tls_imported_psk_store>();
    tls_session shared_session_a;
    tls_session shared_session_b;
    shared_session_a.set_imported_psk_store(shared_store);
    shared_session_b.set_imported_psk_store(shared_store);
    ret = shared_session_a.store_imported_psk(imported);
    _test_case.test(ret, __FUNCTION__, "provision into a shared imported PSK store");
    tls_imported_psk shared_found;
    _test_case.assert(shared_session_b.find_imported_psk(imported.identity, shared_found), __FUNCTION__, "share imported PSK lookup across sessions");
    shared_session_b.remove_imported_psk(imported.identity);
    _test_case.assert(false == shared_session_a.find_imported_psk(imported.identity, shared_found), __FUNCTION__, "remove imported PSK from shared store");
    _test_case.assert(shared_found.psk.empty(), __FUNCTION__, "clear a previously populated imported-PSK output on lookup miss");

    test_clear_secret(epsk.psk);
    test_clear_secret(imported.psk);
    test_clear_secret(found.psk);
    for (auto& entry : snapshot) {
        test_clear_secret(entry.psk);
    }
    for (auto& entry : after_replace) {
        test_clear_secret(entry.psk);
    }
    test_clear_secret(replacement.psk);
    test_clear_secret(invalid.psk);
    for (auto& entry : session_snapshot) {
        test_clear_secret(entry.psk);
    }
    for (auto& entry : offered_snapshot) {
        test_clear_secret(entry.imported_psk.psk);
    }
    test_clear_secret(offered_imported.imported_psk.psk);
    test_clear_secret(dtls_imported.psk);
    test_clear_secret(dtls_found.psk);
    test_clear_secret(session_found.psk);
    test_clear_secret(ordinary.psk);
    test_clear_secret(ordinary_found.psk);
    test_clear_secret(shared_found.psk);
}

void testcase_rfc() {
    test_client_supportedversion();
    test_rfc9258_imported_psk_derivation();
    test_rfc9258_imported_psk_binder();
    test_rfc9258_imported_psk_clienthello();
    test_rfc9258_imported_psk_hrr_order();
    test_rfc9258_clienthello_write_rollback();
    test_rfc9258_imported_psk_store();
}
