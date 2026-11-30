/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_record.cpp
 * @author GPT
 * @desc   TLS and DTLS record framing, protection, size-limit, and AEAD boundary tests.
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

#include "testcase_gpt_common.hpp"

static void test_configure_tls12_cbc_mte_session(tls_session& session) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc027);  // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
    protection.get_secrets().assign(tls_secret_t::client_key, binary_t(16, 0x31));
    protection.get_secrets().assign(tls_secret_t::client_mac_key, binary_t(32, 0x52));
    session.get_keyvalue().set(session_encrypt_then_mac, 0);
}

static return_t test_build_tls12_cbc_mte_record(tls_session& session, const binary_t& content, const binary_t& padding, const binary_t& iv, binary_t& wire,
                                                bool corrupt_mac = false, uint64 record_no = 0) {
    auto& protection = session.get_tls_protection();
    const binary_t& enckey = protection.get_secrets().get(tls_secret_t::client_key);
    const binary_t& mackey = protection.get_secrets().get(tls_secret_t::client_mac_key);

    binary_t aad;
    binary_append(aad, record_no, hton64);
    binary_append(aad, uint8(0x17));
    binary_append(aad, uint16(0x0303), hton16);  // application_data || TLS 1.2
    crypto_hmac_builder builder;
    crypto_hmac* hmac = builder.set(hash_algorithm_t::sha2_256).set(mackey).build();
    if (nullptr == hmac) {
        return errorcode_t::not_supported;
    }

    binary_t mac;
    hmac->update(aad).update(static_cast<uint16>(content.size()), hton16).update(content).finalize(mac);
    hmac->release();
    if (corrupt_mac && false == mac.empty()) {
        mac[0] ^= 0x01;
    }

    binary_t raw;
    binary_append(raw, content);
    binary_append(raw, mac);
    binary_append(raw, padding);

    openssl_crypt crypt;
    crypt_context_t* handle = nullptr;
    binary_t ciphertext;
    return_t ret = crypt.open(&handle, crypt_algorithm_t::aes128, crypt_mode_t::cbc, enckey, iv);
    if (errorcode_t::success == ret) {
        ret = crypt.set(handle, crypt_ctrl_t::padding, 0);
    }
    if (errorcode_t::success == ret) {
        ret = crypt.encrypt(handle, raw, ciphertext);
    }
    if (nullptr != handle) {
        crypt.close(handle);
    }
    if (errorcode_t::success != ret) {
        return ret;
    }

    binary_t fragment = iv;
    fragment.insert(fragment.end(), ciphertext.begin(), ciphertext.end());
    const uint16 fragment_size = static_cast<uint16>(fragment.size());
    wire = binary_t{0x17, 0x03, 0x03, static_cast<byte_t>(fragment_size >> 8), static_cast<byte_t>(fragment_size)};
    wire.insert(wire.end(), fragment.begin(), fragment.end());
    return errorcode_t::success;
}

static return_t test_build_tls12_cbc_mte_raw_record(tls_session& session, const binary_t& raw, const binary_t& iv, binary_t& wire) {
    const binary_t& enckey = session.get_tls_protection().get_secrets().get(tls_secret_t::client_key);
    openssl_crypt crypt;
    crypt_context_t* handle = nullptr;
    binary_t ciphertext;
    return_t ret = crypt.open(&handle, crypt_algorithm_t::aes128, crypt_mode_t::cbc, enckey, iv);
    if (errorcode_t::success == ret) {
        ret = crypt.set(handle, crypt_ctrl_t::padding, 0);
    }
    if (errorcode_t::success == ret) {
        ret = crypt.encrypt(handle, raw, ciphertext);
    }
    if (nullptr != handle) {
        crypt.close(handle);
    }
    if (errorcode_t::success != ret) {
        return ret;
    }

    binary_t fragment = iv;
    fragment.insert(fragment.end(), ciphertext.begin(), ciphertext.end());
    const uint16 fragment_size = static_cast<uint16>(fragment.size());
    wire = binary_t{0x17, 0x03, 0x03, static_cast<byte_t>(fragment_size >> 8), static_cast<byte_t>(fragment_size)};
    wire.insert(wire.end(), fragment.begin(), fragment.end());
    return errorcode_t::success;
}

static void test_configure_tls12_ccs_session(tls_session& session) {
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    protection.get_secrets().assign(tls_secret_t::client_key, binary_t(16, 0x11));
    protection.get_secrets().assign(tls_secret_t::client_iv, binary_t(4, 0x21));
    protection.get_secrets().assign(tls_secret_t::server_key, binary_t(16, 0x12));
    protection.get_secrets().assign(tls_secret_t::server_iv, binary_t(4, 0x22));
    session.get_keyvalue().set(session_tls_version, tls1_2);
    session.update_session_status(session_status_server_key_exchange);
    session.update_session_status(session_status_client_key_exchange);
}

static void test_tls12_ccs_sequence_reset() {
    // Scenario under test: TLS 1.2 ChangeCipherSpec resets only the newly activated directional record sequence.
    // RFC 5246 §6.1: each directional connection state starts with sequence number zero.
    // Action: activate the client and server TLS 1.2 write/read states through CCS.
    // Expected: reset only the direction whose new protection state is activated.
    _test_case.begin("TLS 1.2 CCS resets directional record sequence numbers");

    const binary_t ccs_wire{0x14, 0x03, 0x03, 0x00, 0x01, 0x01};

    {
        tls_session writer;
        test_configure_tls12_ccs_session(writer);
        writer.set_recordno(from_client, 17);
        writer.set_recordno(from_server, 29);

        tls_record_change_cipher_spec ccs(&writer);
        binary_t client_wire;
        return_t ret = ccs.write(from_client, client_wire);
        _test_case.test(ret, __FUNCTION__, "write the initial client CCS");
        _test_case.assert(ccs_wire == client_wire, __FUNCTION__, "serialize a plaintext TLS 1.2 CCS record");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "reset the client write sequence at its CCS transition");
        _test_case.assert(29 == writer.get_recordno(from_server), __FUNCTION__, "preserve the independent server write sequence");
        _test_case.assert(writer.get_session_info(from_client).apply_protection(), __FUNCTION__, "activate client write protection after CCS");
        _test_case.assert(0xc02f == writer.get_session_info(from_client).get_active_cipher_suite(), __FUNCTION__, "activate the client cipher suite at its CCS");
        _test_case.assert(0 == writer.get_session_info(from_server).get_active_cipher_suite(), __FUNCTION__, "leave the server cipher suite unchanged until its CCS");

        writer.update_session_status(session_status_client_finished);
        writer.set_recordno(from_server, 31);
        binary_t server_wire;
        ret = ccs.write(from_server, server_wire);
        _test_case.test(ret, __FUNCTION__, "write the initial server CCS after Client Finished");
        _test_case.assert(ccs_wire == server_wire, __FUNCTION__, "serialize the server CCS as plaintext");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "reset the server write sequence at its CCS transition");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "preserve the already-reset client write sequence");
        _test_case.assert(0xc02f == writer.get_session_info(from_server).get_active_cipher_suite(), __FUNCTION__, "activate the server cipher suite at its CCS");
    }

    {
        tls_session reader;
        test_configure_tls12_ccs_session(reader);
        reader.set_recordno(from_client, 37);
        reader.set_recordno(from_server, 43);

        tls_record_change_cipher_spec ccs(&reader);
        size_t pos = 0;
        return_t ret = ccs.read(from_client, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the initial client CCS");
        _test_case.assert(ccs_wire.size() == pos, __FUNCTION__, "consume the complete client CCS record");
        _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "reset the client read sequence at its CCS transition");
        _test_case.assert(43 == reader.get_recordno(from_server), __FUNCTION__, "preserve the independent server read sequence");
        _test_case.assert(reader.get_session_info(from_client).apply_protection(), __FUNCTION__, "activate client read protection after CCS");
        _test_case.assert(0xc02f == reader.get_session_info(from_client).get_active_cipher_suite(), __FUNCTION__, "activate the inbound client cipher suite at its CCS");

        reader.update_session_status(session_status_client_finished);
        pos = 0;
        ret = ccs.read(from_server, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the initial server CCS after Client Finished");
        _test_case.assert(ccs_wire.size() == pos, __FUNCTION__, "consume the complete server CCS record");
        _test_case.assert(0 == reader.get_recordno(from_server), __FUNCTION__, "reset the server read sequence at its CCS transition");
        _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "preserve the already-reset client read sequence");
        _test_case.assert(0xc02f == reader.get_session_info(from_server).get_active_cipher_suite(), __FUNCTION__, "activate the inbound server cipher suite at its CCS");

        reader.set_recordno(from_client, 53);
        pos = 0;
        ret = ccs.read(from_client, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject an unauthenticated duplicate client CCS under active protection");
        _test_case.assert(0 != reader.get_recordno(from_client), __FUNCTION__, "do not reset the sequence number on a rejected second CCS");
        _test_case.assert(1 == test_count_fatal_alerts(reader, from_client), __FUNCTION__,
                          "queue one fatal alert for a duplicate CCS that fails active-state authentication");
    }

    {
        tls_session writer;
        test_configure_tls12_ccs_session(writer);
        writer.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
        writer.set_recordno(from_client, 61);
        writer.set_recordno(from_server, 67);

        tls_record_change_cipher_spec ccs(&writer);
        binary_t server_wire;
        return_t ret = ccs.write(from_server, server_wire);
        _test_case.test(ret, __FUNCTION__, "write the server CCS first in an abbreviated TLS 1.2 handshake");
        _test_case.assert(ccs_wire == server_wire, __FUNCTION__, "serialize the abbreviated server CCS as plaintext");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "reset the abbreviated server write sequence");
        _test_case.assert(61 == writer.get_recordno(from_client), __FUNCTION__, "preserve the client write sequence until its CCS");

        writer.update_session_status(session_status_server_finished);
        binary_t client_wire;
        ret = ccs.write(from_client, client_wire);
        _test_case.test(ret, __FUNCTION__, "write the client CCS after Server Finished in an abbreviated handshake");
        _test_case.assert(ccs_wire == client_wire, __FUNCTION__, "serialize the abbreviated client CCS as plaintext");
        _test_case.assert(0 == writer.get_recordno(from_client), __FUNCTION__, "reset the abbreviated client write sequence");
        _test_case.assert(0 == writer.get_recordno(from_server), __FUNCTION__, "preserve the already-reset server write sequence");
    }

    {
        tls_session reader;
        test_configure_tls12_ccs_session(reader);
        reader.get_keyvalue().set(session_tls1_2_ticket_resumed, 1);
        reader.set_recordno(from_client, 71);
        reader.set_recordno(from_server, 73);

        tls_record_change_cipher_spec ccs(&reader);
        size_t pos = 0;
        return_t ret = ccs.read(from_server, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the server CCS first in an abbreviated TLS 1.2 handshake");
        _test_case.assert(ccs_wire.size() == pos, __FUNCTION__, "consume the abbreviated server CCS record");
        _test_case.assert(0 == reader.get_recordno(from_server), __FUNCTION__, "reset the abbreviated server read sequence");
        _test_case.assert(71 == reader.get_recordno(from_client), __FUNCTION__, "preserve the client read sequence until its CCS");

        reader.update_session_status(session_status_server_finished);
        pos = 0;
        ret = ccs.read(from_client, ccs_wire.data(), ccs_wire.size(), pos);
        _test_case.test(ret, __FUNCTION__, "read the client CCS after Server Finished in an abbreviated handshake");
        _test_case.assert(ccs_wire.size() == pos, __FUNCTION__, "consume the abbreviated client CCS record");
        _test_case.assert(0 == reader.get_recordno(from_client), __FUNCTION__, "reset the abbreviated client read sequence");
        _test_case.assert(0 == reader.get_recordno(from_server), __FUNCTION__, "preserve the already-reset server read sequence");
    }
}

static void test_tls12_cbc_mte_padding_validation() {
    // Scenario under test: TLS 1.2 CBC MtE validates the complete TLS padding field.
    // Action: authenticate a record whose first padding byte is wrong while its final 15 bytes look like valid EVP PKCS#7 padding.
    // Expected: perform MAC work, reject the malformed TLS padding, expose no plaintext, and queue one fatal bad_record_mac.
    _test_case.begin("TLS 1.2 CBC MtE validates all padding bytes");

    const binary_t content(16, 0x41);
    const binary_t iv(16, 0x42);
    const binary_t valid_padding(16, 0x0f);

    {
        tls_session reader;
        test_configure_tls12_cbc_mte_session(reader);
        binary_t wire;
        return_t ret = test_build_tls12_cbc_mte_record(reader, content, valid_padding, iv, wire);
        _test_case.test(ret, __FUNCTION__, "build a valid TLS CBC MtE record");

        binary_t plaintext;
        ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.test(ret, __FUNCTION__, "accept a record with a complete valid TLS padding field");
        _test_case.assert(content == plaintext, __FUNCTION__, "recover the exact authenticated content");
    }

    {
        tls_session reader;
        test_configure_tls12_cbc_mte_session(reader);
        binary_t invalid_padding = valid_padding;
        invalid_padding[0] = 0x00;  // The final byte still says 16 padding bytes of value 0x0f.
        binary_t wire;
        return_t ret = test_build_tls12_cbc_mte_record(reader, content, invalid_padding, iv, wire);
        _test_case.test(ret, __FUNCTION__, "build an authenticated record with one malformed TLS padding byte");

        binary_t plaintext;
        ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__,
                          "reject the malformed TLS padding even though EVP PKCS#7 would strip its final 15 bytes");
        _test_case.assert(plaintext.empty(), __FUNCTION__, "do not expose plaintext from a record with invalid padding");
        size_t fatal_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::bad_record_mac);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue exactly one fatal bad_record_mac");
    }

    {
        tls_session reader;
        test_configure_tls12_cbc_mte_session(reader);
        // The final byte claims 15 padding bytes, but the preceding bytes retain 0x0f.
        // Build the MAC over 17 content bytes so only the TLS padding field is invalid.
        const binary_t content_with_terminal_mismatch(17, 0x41);
        binary_t invalid_terminal_padding(15, 0x0f);
        invalid_terminal_padding.back() = 0x0e;
        binary_t wire;
        return_t ret = test_build_tls12_cbc_mte_record(reader, content_with_terminal_mismatch, invalid_terminal_padding, iv, wire);
        _test_case.test(ret, __FUNCTION__, "build a record with a malformed final padding_length byte and valid MAC");

        binary_t plaintext;
        ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject a final padding_length byte inconsistent with the preceding padding bytes");
        _test_case.assert(plaintext.empty(), __FUNCTION__, "do not expose plaintext when the final padding byte is malformed");
        size_t fatal_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::bad_record_mac);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue one fatal bad_record_mac for a malformed final padding byte");
    }

    {
        tls_session reader;
        test_configure_tls12_cbc_mte_session(reader);
        const binary_t iv(16, 0x42);
        const binary_t partial_ciphertext(15, 0x73);
        binary_t wire{0x17, 0x03, 0x03, 0x00, 0x1f};  // 16-byte IV plus a non-block-aligned 15-byte ciphertext.
        wire.insert(wire.end(), iv.begin(), iv.end());
        wire.insert(wire.end(), partial_ciphertext.begin(), partial_ciphertext.end());

        binary_t plaintext;
        return_t ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject non-block-aligned CBC ciphertext as a structural error");
        _test_case.assert(plaintext.empty(), __FUNCTION__, "do not expose plaintext from a structurally invalid record");
        size_t fatal_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::bad_record_mac);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "map a structural CBC failure to one fatal bad_record_mac");
    }

    {
        tls_session reader;
        test_configure_tls12_cbc_mte_session(reader);
        const binary_t short_raw(16, 0x33);  // One block is shorter than MAC plus the minimum TLS padding field.
        binary_t wire;
        return_t ret = test_build_tls12_cbc_mte_raw_record(reader, short_raw, iv, wire);
        _test_case.test(ret, __FUNCTION__, "build a block-aligned record shorter than the MAC and padding");

        binary_t plaintext;
        ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject a record too short to contain a MAC and TLS padding");
        _test_case.assert(plaintext.empty(), __FUNCTION__, "do not expose plaintext from a short record");
        size_t fatal_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::bad_record_mac);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue one fatal bad_record_mac for a short record");
    }

    {
        tls_session reader;
        test_configure_tls12_cbc_mte_session(reader);
        binary_t excessive_padding(16, 0xff);  // padding_length 255 exceeds the available plaintext.
        binary_t wire;
        return_t ret = test_build_tls12_cbc_mte_record(reader, content, excessive_padding, iv, wire);
        _test_case.test(ret, __FUNCTION__, "build a record with an excessive TLS padding length");

        binary_t plaintext;
        ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject padding that extends before the available plaintext");
        _test_case.assert(plaintext.empty(), __FUNCTION__, "do not expose plaintext from an over-padded record");
        size_t fatal_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::bad_record_mac);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue one fatal bad_record_mac for excessive padding");
    }

    {
        tls_session reader;
        test_configure_tls12_cbc_mte_session(reader);
        binary_t wire;
        return_t ret = test_build_tls12_cbc_mte_record(reader, content, valid_padding, iv, wire, true);
        _test_case.test(ret, __FUNCTION__, "build a record with valid padding and an invalid MAC");

        binary_t plaintext;
        ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "reject a record with an invalid MAC");
        _test_case.assert(plaintext.empty(), __FUNCTION__, "do not expose plaintext from an unauthenticated record");
        size_t fatal_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::bad_record_mac);
        _test_case.assert(1 == fatal_count, __FUNCTION__, "queue one fatal bad_record_mac for an invalid MAC");
    }

    {
        tls_session reader;
        test_configure_tls12_cbc_mte_session(reader);
        binary_t maximum_padding(256, 0xff);
        binary_t wire;
        return_t ret = test_build_tls12_cbc_mte_record(reader, content, maximum_padding, iv, wire);
        _test_case.test(ret, __FUNCTION__, "build a record with the maximum 256-byte TLS padding field");

        binary_t plaintext;
        ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.test(ret, __FUNCTION__, "accept the maximum legal TLS padding field");
        _test_case.assert(content == plaintext, __FUNCTION__, "recover the exact content after extended TLS padding");
    }
}

static void test_tls12_cbc_mte_one_byte_padding_boundary() {
    // Scenario under test: TLS CBC MtE emits the required one-byte padding field without an extra PKCS#7 block.
    // Action: encrypt 15 bytes with AES-128-CBC and a 32-byte SHA-256 MAC, leaving exactly one padding byte.
    // Expected: wire fragment contains one IV block plus exactly three ciphertext blocks and round-trips with a peer.
    _test_case.begin("TLS 1.2 CBC MtE one-byte padding boundary");

    tls_session writer;
    tls_session reader;
    test_configure_tls12_cbc_mte_session(writer);
    test_configure_tls12_cbc_mte_session(reader);

    const binary_t content(15, 0x43);
    const binary_t additional{0x17, 0x03, 0x03, 0x00, 0x00};
    binary_t fragment;
    binary_t tag;
    return_t ret = writer.get_tls_protection().encrypt(&writer, from_client, content, fragment, additional, tag);
    _test_case.test(ret, __FUNCTION__, "encrypt a record whose TLS padding length is exactly one byte");
    _test_case.assert(tag.empty(), __FUNCTION__, "keep the MtE MAC nested inside the ciphertext");
    _test_case.assert(64 == fragment.size(), __FUNCTION__, "emit a 16-byte IV and exactly 48 bytes of CBC ciphertext");

    if (errorcode_t::success == ret) {
        const uint16 fragment_size = static_cast<uint16>(fragment.size());
        binary_t wire{0x17, 0x03, 0x03, static_cast<byte_t>(fragment_size >> 8), static_cast<byte_t>(fragment_size)};
        wire.insert(wire.end(), fragment.begin(), fragment.end());

        binary_t plaintext;
        ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.test(ret, __FUNCTION__, "decrypt the one-byte-padding boundary record");
        _test_case.assert(content == plaintext, __FUNCTION__, "preserve exact plaintext across the block boundary");
    }
}

static void test_tls13_aes_gcm_key_usage_boundaries(const char* function_name) {
    // Scenario under test: TLS 1.3 AES-GCM per-key record and plaintext-byte limits.
    // Action: exercise the AES-128-GCM record ceiling, AES-128-GCM byte ceiling, and AES-256-GCM record ceiling.
    // Expected: reserve the fatal-alert margin and reject application records beyond the configured usage boundary.
    constexpr uint64 aes_max_records = 23726566ULL;
    constexpr uint64 aes_max_plaintext = 388736063996ULL;
    const binary_t plaintext{'x', (byte_t)tls_content_type_t::application_data};
    {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer);
        test_configure_tls13_inner_plaintext_session(reader);
        writer.set_recordno(from_client, aes_max_records - 3);
        reader.set_recordno(from_client, aes_max_records - 3);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.test(ret, function_name, "allow the final AES-GCM application record while reserving one alert slot");
        if (errorcode_t::success == ret) {
            uint64 writer_recordno = writer.get_recordno(from_client);
            _test_case.assert((aes_max_records - 2) == writer_recordno, function_name, "leave an alert record and one additional safety record unused");
            auto& writer_usage = writer.get_session_info(from_client).get_keyvalue();
            uint64 writer_usage_bytes = writer_usage.get(session_tls13_key_usage_bytes);
            _test_case.assert(plaintext.size() == writer_usage_bytes, function_name, "account the complete TLSInnerPlaintext bytes encrypted under the key");

            tls_records records;
            ret = records.read(&reader, from_client, wire);
            _test_case.test(ret, function_name, "receiver accepts a valid record at the sender's usage boundary");
            uint64 reader_recordno = reader.get_recordno(from_client);
            _test_case.assert((aes_max_records - 2) == reader_recordno, function_name, "receiver advances its sequence without enforcing sender usage limits");

            test_tls13_inner_plaintext_writer blocked(&writer);
            binary_t blocked_wire;
            ret = blocked.write_inner_plaintext(from_client, plaintext, blocked_wire);
            _test_case.assert(errorcode_t::exceed == ret && blocked_wire.empty(), function_name, "do not emit a record beyond the AES-GCM usage limit");
            writer_recordno = writer.get_recordno(from_client);
            _test_case.assert((aes_max_records - 2) == writer_recordno, function_name, "do not advance the record number after limit rejection");

            test_tls13_inner_plaintext_writer blocked_again(&writer);
            binary_t blocked_again_wire;
            ret = blocked_again.write_inner_plaintext(from_client, plaintext, blocked_again_wire);
            _test_case.assert(errorcode_t::exceed == ret && blocked_again_wire.empty(), function_name, "keep the exhausted key from encrypting additional data");

            size_t fatal_count = test_count_fatal_alert(writer, from_client, tls_alertdesc_t::internal_error);
            _test_case.assert(1 == fatal_count, function_name, "queue one fatal internal_error when the key usage limit is reached");
            uint32 writer_status = writer.get_session_status();
            _test_case.assert((session_status_server_hello & writer_status) != 0, function_name, "preserve handshake state so the queued fatal alert can be sent");

            const binary_t alert_plaintext{2, (byte_t)tls_alertdesc_t::internal_error, (byte_t)tls_content_type_t::alert};
            test_tls13_inner_plaintext_writer alert_record(&writer);
            binary_t alert_wire;
            ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
            _test_case.test(ret, function_name, "allow the reserved fatal Alert record while staying below the ceiling");
            writer_recordno = writer.get_recordno(from_client);
            _test_case.assert((aes_max_records - 1) == writer_recordno, function_name, "send the fatal Alert while remaining strictly below the record ceiling");
        }
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        auto& usage = writer.get_session_info(from_client).get_keyvalue();
        usage.set(session_tls13_key_usage_bytes, aes_max_plaintext - 6 - plaintext.size());

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.test(ret, function_name, "allow plaintext usage up to the reserved fatal-alert boundary");
        uint64 usage_bytes = usage.get(session_tls13_key_usage_bytes);
        _test_case.assert((aes_max_plaintext - 6) == usage_bytes, function_name, "leave the fatal-alert reserve and a further safety margin");

        test_tls13_inner_plaintext_writer blocked(&writer);
        binary_t blocked_wire;
        ret = blocked.write_inner_plaintext(from_client, plaintext, blocked_wire);
        _test_case.assert(errorcode_t::exceed == ret && blocked_wire.empty(), function_name, "reject the byte-limit crossing before encryption");
        usage_bytes = usage.get(session_tls13_key_usage_bytes);
        _test_case.assert((aes_max_plaintext - 6) == usage_bytes, function_name, "do not account plaintext from a rejected encryption attempt");

        const binary_t alert_plaintext{2, (byte_t)tls_alertdesc_t::internal_error, (byte_t)tls_content_type_t::alert};
        test_tls13_inner_plaintext_writer alert_record(&writer);
        binary_t alert_wire;
        ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
        _test_case.test(ret, function_name, "allow the fatal Alert to consume the reserved plaintext bytes");
        usage_bytes = usage.get(session_tls13_key_usage_bytes);
        _test_case.assert((aes_max_plaintext - 3) == usage_bytes, function_name, "send the fatal Alert while remaining below the plaintext ceiling");
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        writer.get_tls_protection().set_cipher_suite(0x1302);
        writer.set_recordno(from_client, aes_max_records - 2);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret && wire.empty(), function_name, "refuse AES-256-GCM encryption at its per-key record boundary");
    }
}

static void test_tls13_ccm_and_aes256_key_usage_boundaries(const char* function_name) {
    // Scenario under test: TLS 1.3 AES-CCM and AES-256-GCM per-key usage limits.
    // Action: exercise record-count and plaintext-byte ceilings for both AEAD families.
    // Expected: reject the first record or byte beyond each cipher suite's usage budget.
    constexpr uint64 aes_max_plaintext = 388736063996ULL;
    constexpr uint64 ccm_max_records = (1ULL << 21);
    constexpr uint64 ccm_max_plaintext = (1ULL << 35);
    const binary_t plaintext{'x', (byte_t)tls_content_type_t::application_data};
    {
        const uint16 ccm_suites[] = {0x1304, 0x1305};
        for (size_t i = 0; i < 2; ++i) {
            tls_session writer;
            test_configure_tls13_inner_plaintext_session(writer);
            writer.get_tls_protection().set_cipher_suite(ccm_suites[i]);
            writer.set_recordno(from_client, ccm_max_records - 2);

            test_tls13_inner_plaintext_writer record(&writer);
            binary_t wire;
            return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
            _test_case.assert(errorcode_t::exceed == ret && wire.empty(), function_name, "refuse AES-CCM encryption at its per-key record boundary");
        }
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        writer.get_tls_protection().set_cipher_suite(0x1302);
        auto& usage = writer.get_session_info(from_client).get_keyvalue();
        usage.set(session_tls13_key_usage_bytes, aes_max_plaintext - 6 - plaintext.size());

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.test(ret, function_name, "allow AES-256-GCM plaintext usage up to its reserved-alert boundary");
        uint64 usage_bytes = usage.get(session_tls13_key_usage_bytes);
        _test_case.assert((aes_max_plaintext - 6) == usage_bytes, function_name, "apply the AES-256-GCM per-key plaintext-byte ceiling");

        test_tls13_inner_plaintext_writer blocked(&writer);
        binary_t blocked_wire;
        ret = blocked.write_inner_plaintext(from_client, plaintext, blocked_wire);
        _test_case.assert(errorcode_t::exceed == ret && blocked_wire.empty(), function_name, "do not encrypt beyond the AES-256-GCM byte limit");
    }

    {
        const uint16 ccm_suites[] = {0x1304, 0x1305};
        for (size_t i = 0; i < 2; ++i) {
            tls_session writer;
            test_configure_tls13_inner_plaintext_session(writer);
            writer.get_tls_protection().set_cipher_suite(ccm_suites[i]);
            auto& usage = writer.get_session_info(from_client).get_keyvalue();
            usage.set(session_tls13_key_usage_bytes, ccm_max_plaintext - 6 - plaintext.size());

            test_tls13_inner_plaintext_writer record(&writer);
            binary_t wire;
            return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
            _test_case.test(ret, function_name, "allow AES-CCM plaintext usage up to its reserved-alert boundary");
            uint64 usage_bytes = usage.get(session_tls13_key_usage_bytes);
            _test_case.assert((ccm_max_plaintext - 6) == usage_bytes, function_name, "apply the AES-CCM per-key plaintext-byte ceiling");

            test_tls13_inner_plaintext_writer blocked(&writer);
            binary_t blocked_wire;
            ret = blocked.write_inner_plaintext(from_client, plaintext, blocked_wire);
            _test_case.assert(errorcode_t::exceed == ret && blocked_wire.empty(), function_name, "do not encrypt beyond the AES-CCM byte limit");
        }
    }
}

static void test_tls13_chacha_early_data_and_directional_usage_limits(const char* function_name) {
    // Scenario under test: TLS 1.3 ChaCha20, early-data, and directional key-usage limits.
    // Action: test sequence exhaustion, non-updatable 0-RTT exhaustion, and key-change counter resets.
    // Expected: reserve the fatal-alert margin, require closure for exhausted early-data keys, and reset only the changed direction.
    constexpr uint64 aes_max_records = 23726566ULL;
    const binary_t plaintext{'x', (byte_t)tls_content_type_t::application_data};
    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        writer.get_tls_protection().set_cipher_suite(0x1303);
        writer.set_recordno(from_client, (~static_cast<uint64>(0)) - 2);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret && wire.empty(), function_name, "refuse application encryption before the 64-bit record sequence wraps");

        const binary_t alert_plaintext{2, (byte_t)tls_alertdesc_t::internal_error, (byte_t)tls_content_type_t::alert};
        test_tls13_inner_plaintext_writer alert_record(&writer);
        binary_t alert_wire;
        ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
        _test_case.test(ret, function_name, "allow the reserved ChaCha20-Poly1305 Alert sequence without approaching wrap");
        uint64 writer_recordno = writer.get_recordno(from_client);
        _test_case.assert((~static_cast<uint64>(0)) - 1 == writer_recordno, function_name, "stop before the ChaCha20 sequence reaches its terminal value");
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        auto& protection = writer.get_tls_protection();
        protection.set_flow(tls_flow_t::zero_rtt);
        const binary_t key(16, 0x31);
        const binary_t iv(12, 0x42);
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, key);
        protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, iv);
        writer.reset_session_status();
        writer.update_session_status(session_status_client_hello);
        writer.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
        writer.get_session_info(from_client).begin_protection();
        writer.set_recordno(from_client, aes_max_records - 2);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        return_t ret = record.write_inner_plaintext(from_client, plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret && wire.empty(), function_name, "do not rely on KeyUpdate for non-updatable early data");

        const binary_t alert_plaintext{2, (byte_t)tls_alertdesc_t::internal_error, (byte_t)tls_content_type_t::alert};
        test_tls13_inner_plaintext_writer alert_record(&writer);
        binary_t alert_wire;
        ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
        _test_case.assert(errorcode_t::exceed == ret && alert_wire.empty(), function_name, "require transport closure when early-data key usage is exhausted");
    }

    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        auto& client_usage = session.get_session_info(from_client).get_keyvalue();
        auto& server_usage = session.get_session_info(from_server).get_keyvalue();
        client_usage.set(session_tls13_key_usage_bytes, 99);
        server_usage.set(session_tls13_key_usage_bytes, 77);
        session.reset_recordno(from_client);
        uint64 reset_client_usage_bytes = client_usage.get(session_tls13_key_usage_bytes);
        uint64 unchanged_server_usage_bytes = server_usage.get(session_tls13_key_usage_bytes);
        _test_case.assert(0 == reset_client_usage_bytes, function_name, "reset byte accounting for the direction whose traffic key changed");
        _test_case.assert(77 == unchanged_server_usage_bytes, function_name, "preserve the opposite direction's independent key usage counter");
        session.reset_recordno(from_server);
        uint64 reset_server_usage_bytes = server_usage.get(session_tls13_key_usage_bytes);
        _test_case.assert(0 == reset_server_usage_bytes, function_name, "reset byte accounting when the opposite directional key changes");
    }
}

static void test_tls13_key_usage_limits() {
    // Scenario under test: TLS 1.3 per-key AEAD usage limits.
    // Action: check AES-GCM, AES-CCM, ChaCha20, early-data, and directional reset boundaries.
    // Expected: enforce record and plaintext-byte ceilings while preserving the fatal-alert reserve.
    _test_case.begin("TLS 1.3 per-key AEAD usage limits");

    test_tls13_aes_gcm_key_usage_boundaries(__FUNCTION__);
    test_tls13_ccm_and_aes256_key_usage_boundaries(__FUNCTION__);
    test_tls13_chacha_early_data_and_directional_usage_limits(__FUNCTION__);
}

static void test_tls13_inner_plaintext_padding_and_content_type() {
    // Scenario under test: TLS 1.3 TLSInnerPlaintext padding and content type.
    // Action: accept Application Data with multiple zero padding octets.
    // Expected: remove all padding and the inner content type.
    _test_case.begin("TLS 1.3 TLSInnerPlaintext padding and content type");

    {
        tls_session reader;
        tls_records records;
        const binary_t plaintext{'p', 'i', 'n', 'g', 0x00, 0x00, (byte_t)tls_content_type_t::application_data, 0x00, 0x00, 0x00};
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept Application Data with multiple zero padding octets");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            const binary_t expected{'p', 'i', 'n', 'g', 0x00, 0x00};
            _test_case.assert(expected == decoded->get_binary(), __FUNCTION__, "remove all padding and the inner content type");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded Application Data record is available");
        }
    }

    {
        tls_session reader;
        tls_records records;
        const binary_t plaintext{(byte_t)tls_content_type_t::application_data};
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept zero-length Application Data content");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(decoded->get_binary().empty(), __FUNCTION__, "deliver empty Application Data content");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded empty Application Data record is available");
        }
    }

    {
        tls_session reader;
        tls_records records;
        binary_t plaintext(16384, 0x41);
        plaintext.push_back((byte_t)tls_content_type_t::application_data);
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept maximum TLSInnerPlaintext application content at 2^14+1");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(16384 == decoded->get_binary().size(), __FUNCTION__, "deliver maximum application content");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded maximum Application Data record is available");
        }
    }

    {
        tls_session reader;
        tls_records records;
        binary_t plaintext{(byte_t)tls_content_type_t::application_data};
        plaintext.insert(plaintext.end(), 16384, 0x00);
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept maximum TLSInnerPlaintext padding at 2^14+1");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(decoded->get_binary().empty(), __FUNCTION__, "strip maximum zero padding after empty content");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded maximum-padding Application Data record is available");
        }
    }

    {
        tls_session reader;
        tls_records records;
        const binary_t plaintext{(byte_t)tls_alertlevel_t::warning, (byte_t)tls_alertdesc_t::close_notify, (byte_t)tls_content_type_t::alert, 0x00, 0x00};
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.test(ret, __FUNCTION__, "accept one Alert message followed by zero padding");
        _test_case.assert(0 != (reader.get_session_status() & session_status_client_close_notified), __FUNCTION__, "dispatch only the two-byte Alert content");
    }

    {
        tls_session handshake_writer;
        handshake_writer.get_tls_protection().set_tls_version(tls1_3);
        handshake_writer.get_tls_protection().set_cipher_suite(0x1301);
        handshake_writer.update_session_status(session_status_client_hello);
        handshake_writer.update_session_status(session_status_server_hello);
        handshake_writer.update_session_status(session_status_encrypted_extensions);
        tls_handshake_certificate_request request(&handshake_writer);
        auto algorithms = new tls_extension_signature_algorithms(&request);
        algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
        request.get_extensions().add(algorithms);

        binary_t handshake_message;
        return_t ret = request.write(from_server, handshake_message);
        _test_case.test(ret, __FUNCTION__, "construct a valid CertificateRequest Handshake message");
        if (errorcode_t::success != ret) {
            return;
        }

        binary_t plaintext = handshake_message;
        plaintext.push_back((byte_t)tls_content_type_t::handshake);
        plaintext.push_back(0x00);
        plaintext.push_back(0x00);

        tls_session record_writer;
        test_configure_tls13_inner_plaintext_session(record_writer, false, false);
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(reader, false, false);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_encrypted_extensions);

        test_tls13_inner_plaintext_writer record(&record_writer);
        binary_t wire;
        ret = record.write_inner_plaintext(from_server, plaintext, wire);
        tls_records records;
        if (errorcode_t::success == ret) {
            ret = records.read(&reader, from_server, wire);
        }
        _test_case.test(ret, __FUNCTION__, "accept a Handshake message followed by zero padding");
        if (errorcode_t::success == ret && records.size()) {
            auto decoded = (tls_record_application_data*)records.getat(0);
            _test_case.assert(1 == decoded->get_handshakes().size(), __FUNCTION__, "remove padding before Handshake parser dispatch");
        } else {
            _test_case.assert(false, __FUNCTION__, "decoded Handshake record is available");
        }
    }

    const auto reject = [](const char* label, const binary_t& plaintext, tls_alertdesc_t expected_alert = tls_alertdesc_t::unexpected_message) {
        tls_session reader;
        tls_records records;
        return_t ret = test_read_tls13_inner_plaintext(plaintext, from_client, reader, records);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "%s: reject malformed TLSInnerPlaintext", label);
        uint64 recordno_after_read = reader.get_session_info(from_client).get_recordno();
        _test_case.assert(1 == recordno_after_read, __FUNCTION__, "%s: authenticate the record before rejecting its empty or malformed TLSInnerPlaintext", label);

        size_t fatal_alert_count = 0;
        std::set<tls_alertdesc_t> fatal_alerts;
        fatal_alert_count = test_collect_fatal_alerts(reader, from_client, fatal_alerts);
        _test_case.assert(1 == fatal_alert_count && fatal_alerts == std::set<tls_alertdesc_t>{expected_alert}, __FUNCTION__, "%s: queue exactly one expected fatal alert",
                          label);
        _test_case.assert(0 == reader.get_session_status(), __FUNCTION__, "%s: reset session state", label);
    };

    reject("empty decrypted plaintext", binary_t());
    reject("all-zero decrypted plaintext", binary_t{0x00, 0x00, 0x00, 0x00});
    reject("unknown inner content type", binary_t{0x99}, tls_alertdesc_t::illegal_parameter);
    reject("protected ChangeCipherSpec content type", binary_t{0x14});
    reject("empty Alert content", binary_t{(byte_t)tls_content_type_t::alert});
    reject("truncated Alert content", binary_t{(byte_t)tls_alertlevel_t::warning, (byte_t)tls_content_type_t::alert});
    reject("coalesced Alert messages", binary_t{(byte_t)tls_alertlevel_t::warning, (byte_t)tls_alertdesc_t::close_notify, (byte_t)tls_alertlevel_t::warning,
                                                (byte_t)tls_alertdesc_t::close_notify, (byte_t)tls_content_type_t::alert});
    reject("empty Handshake content", binary_t{(byte_t)tls_content_type_t::handshake});
}

static void test_tls13_pha_response_reassembles_fragmented_handshake_messages() {
    // Objective: reassemble a TLS 1.3 PHA Certificate message split across protected Handshake records.
    // Inputs/preconditions: an independent one-RTT writer and a reader with one pending PHA request.
    // Execution: split the Certificate once inside its four-byte handshake header and once inside its body.
    // Expected: retain each incomplete prefix without parsing it, then parse the exact Certificate once the suffix arrives.
    // Exclusions: outbound handshake fragmentation, Alert/CCS interruption, and socket orchestration.
    _test_case.begin("TLS 1.3 PHA response reassembles fragmented protected Handshake messages");

    const binary_t request_context{0x51, 0x52};
    const binary_t certificate_message{(byte_t)tls_handshake_type_t::certificate, 0x00, 0x00, 0x06, 0x02, 0x51, 0x52, 0x00, 0x00, 0x00};

    auto run_split = [&](size_t split) -> void {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        test_configure_tls13_inner_plaintext_session(reader, true, true);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_encrypted_extensions);
        bool request_registered = reader.register_certificate_request_context(request_context, true);
        _test_case.assert(request_registered, __FUNCTION__, "register the independent pending PHA request context");

        binary_t first_plaintext(certificate_message.begin(), certificate_message.begin() + split);
        first_plaintext.push_back((byte_t)tls_content_type_t::handshake);
        binary_t second_plaintext(certificate_message.begin() + split, certificate_message.end());
        second_plaintext.push_back((byte_t)tls_content_type_t::handshake);

        test_tls13_inner_plaintext_writer first_record(&writer);
        binary_t first_wire;
        return_t ret = first_record.write_inner_plaintext(from_client, first_plaintext, first_wire);
        _test_case.test(ret, __FUNCTION__, "construct the first authenticated fragment");

        tls_records first_records;
        if (errorcode_t::success == ret) {
            ret = first_records.read(&reader, from_client, first_wire);
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept and retain an incomplete authenticated Handshake fragment");
        _test_case.assert(false == reader.is_pha_certificate_response_active(), __FUNCTION__, "do not activate the PHA response before the Certificate is complete");
        _test_case.assert(false == reader.pha_certificate_response_has_certificate(), __FUNCTION__, "do not publish Certificate state from an incomplete message");
        _test_case.assert(first_plaintext.size() - 1 == reader.get_session_info(from_client).get_handshake_fragment().size(), __FUNCTION__,
                          "retain exactly the incomplete handshake prefix without its inner content type");

        test_tls13_inner_plaintext_writer second_record(&writer);
        binary_t second_wire;
        ret = second_record.write_inner_plaintext(from_client, second_plaintext, second_wire);
        _test_case.test(ret, __FUNCTION__, "construct the completing authenticated fragment");

        tls_records second_records;
        if (errorcode_t::success == ret) {
            ret = second_records.read(&reader, from_client, second_wire);
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "parse the reassembled Certificate after its final fragment arrives");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "activate the PHA response only after the complete Certificate is parsed");
        _test_case.assert(reader.is_expected_pha_certificate_response_message(tls_handshake_type_t::finished), __FUNCTION__,
                          "advance the empty-certificate PHA response to Finished exactly once");
        _test_case.assert(false == reader.pha_certificate_response_has_certificate(), __FUNCTION__, "preserve the empty-certificate response state");
        _test_case.assert(reader.has_pending_certificate_request_context(request_context), __FUNCTION__,
                          "retain the matching request until the PHA Finished is verified");
        _test_case.assert(reader.get_session_info(from_client).get_handshake_fragment().empty(), __FUNCTION__, "clear the consumed handshake fragment");
        _test_case.assert(2 == reader.get_recordno(from_client), __FUNCTION__, "authenticate and consume both protected records");
        _test_case.assert(0 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "do not reject a valid cross-record PHA Certificate fragment");
    };

    run_split(2);
    run_split(7);

    // A fragmented PHA Certificate has started the client's response even
    // though the Certificate parser cannot activate response state yet.
    {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        test_configure_tls13_inner_plaintext_session(reader, true, true);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_encrypted_extensions);
        bool request_registered = reader.register_certificate_request_context(request_context, true);
        _test_case.assert(request_registered, __FUNCTION__, "register the pending request for the interrupted-fragment case");

        const binary_t first_fragment{(byte_t)tls_handshake_type_t::certificate, 0x00, (byte_t)tls_content_type_t::handshake};
        test_tls13_inner_plaintext_writer handshake_record(&writer);
        binary_t handshake_wire;
        return_t ret = handshake_record.write_inner_plaintext(from_client, first_fragment, handshake_wire);
        _test_case.test(ret, __FUNCTION__, "construct a partial PHA Certificate record");

        tls_records handshake_records;
        if (errorcode_t::success == ret) {
            ret = handshake_records.read(&reader, from_client, handshake_wire);
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "retain the partial PHA Certificate before application data arrives");
        _test_case.assert(2 == reader.get_session_info(from_client).get_handshake_fragment().size(), __FUNCTION__,
                          "retain the incomplete Certificate header before the interleaving attempt");

        tls_record_application_data application_record(&writer, std::string("interleaved"));
        binary_t application_wire;
        ret = application_record.write(from_client, application_wire);
        _test_case.test(ret, __FUNCTION__, "construct authenticated Application Data after the first Certificate fragment");

        tls_records application_records;
        if (errorcode_t::success == ret) {
            ret = application_records.read(&reader, from_client, application_wire);
        }
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject Application Data before the fragmented PHA Certificate is complete");
        _test_case.assert(0 == application_records.size(), __FUNCTION__, "do not publish interleaved Application Data");
        _test_case.assert(reader.get_session_info(from_client).get_handshake_fragment().empty(), __FUNCTION__,
                          "discard the incomplete handshake after the fatal interleaving error");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for interleaving during Certificate fragmentation");
    }
}

static void test_tls13_pha_response_rejects_interleaved_client_application_data() {
    // Objective: enforce RFC 8446 4.6.2 consecutive-on-the-wire client PHA response messages at the protected-record layer.
    // Inputs/preconditions: independent TLS 1.3 one-RTT peers with completed initial handshakes and an active PHA response.
    // Execution: attempt client Application Data serialization and process a valid client Application Data record at the peer.
    // Expected: reject both directions of the client Application Data record path with fatal unexpected_message and expose no plaintext.
    // Exclusions: server-to-client application data, alert handling, and transport/socket orchestration.
    _test_case.begin("TLS 1.3 PHA response rejects interleaved client Application Data records");

    const binary_t request_context{0x51, 0x52};
    auto configure_active_pha = [&](tls_session& session) -> void {
        test_configure_tls13_inner_plaintext_session(session, true, true);
        session.set_pha_certificate_response(request_context, true);
        session.mark_pha_certificate_response_certificate_verified();
    };

    {
        tls_session writer;
        configure_active_pha(writer);
        tls_record_application_data outgoing(&writer, std::string("interleaved"));
        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "refuse outbound client Application Data during an active PHA response");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no client Application Data record between PHA response messages");
        _test_case.assert(1 == test_count_fatal_alert(writer, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for outbound interleaving");
    }

    {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        configure_active_pha(reader);
        tls_record_application_data outgoing(&writer, std::string("interleaved"));
        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "construct an authenticated client Application Data record independently of the active peer response");
        tls_records incoming;
        if (errorcode_t::success == ret) {
            ret = incoming.read(&reader, from_client, wire);
        }
        _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject inbound client Application Data while the peer PHA response is active");
        _test_case.assert(1 == reader.get_recordno(from_client), __FUNCTION__, "authenticate the record before rejecting its interleaved application content");
        _test_case.assert(0 == incoming.size(), __FUNCTION__, "do not publish interleaved application plaintext to the caller");
        _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "queue exactly one fatal unexpected_message for inbound interleaving");
    }

    {
        tls_session writer;
        tls_session reader;
        configure_active_pha(writer);
        configure_active_pha(reader);
        tls_record_application_data outgoing(&writer, std::string("server-data"));
        binary_t wire;
        return_t ret = outgoing.write(from_server, wire);
        _test_case.test(ret, __FUNCTION__, "allow independent server Application Data while client PHA response is pending");
        tls_records incoming;
        if (errorcode_t::success == ret) {
            ret = incoming.read(&reader, from_server, wire);
        }
        _test_case.test(ret, __FUNCTION__, "accept server Application Data without interrupting the client's response stream");
        _test_case.assert(0 == test_count_fatal_alert(reader, from_server, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                          "do not apply the client-only consecutive-response rule to server Application Data");
    }
}

static void test_tls_record_size_limits() {
    // Action: Action: construct TLS records at and beyond the plaintext and ciphertext size ceilings.
    // Scenario under test: TLS record plaintext and ciphertext size limits.
    // Expected: allow TLS 1.3 plaintext header length at 2^14.
    _test_case.begin("TLS record plaintext and ciphertext size limits");

    // Inbound TLS 1.3: plaintext records are limited to 2^14; protected records to 2^14+256.
    {
        tls_session session;
        return_t ret = test_read_tls_record_header_size(tls1_3, false, 16384, session);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "allow TLS 1.3 plaintext header length at 2^14");
        ret = test_read_tls_record_header_size(tls1_3, false, 16385, session);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject TLS 1.3 plaintext fragment above 2^14");
    }
    {
        tls_session session;
        return_t ret = test_read_tls_record_header_size(tls1_3, true, 16640, session);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "allow TLS 1.3 ciphertext header length at 2^14+256");
        ret = test_read_tls_record_header_size(tls1_3, true, 16641, session);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject TLS 1.3 ciphertext fragment above 2^14+256");
        size_t fatal_alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::record_overflow);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal record_overflow alert");
    }

    // Exercise the complete tls_records receive entry point. The oversized
    // TLSCiphertext length must be rejected from its header before body parsing.
    {
        tls_session session;
        tls_records records;
        return_t ret = test_read_tls_record_fragment_size(tls1_3, true, 16641, session, records);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject oversized TLS 1.3 ciphertext through tls_records::read");
        _test_case.assert(0 == records.size(), __FUNCTION__, "do not publish a record rejected by the receive path");

        size_t fatal_alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::record_overflow);
        _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal record_overflow alert through the receive path");
    }

    // Inbound TLS 1.2 retains its 2^14 plaintext and 2^14+2048 ciphertext limits.
    {
        tls_session session;
        return_t ret = test_read_tls_record_header_size(tls1_2, false, 16384, session);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "allow TLS 1.2 plaintext header length at 2^14");
        ret = test_read_tls_record_header_size(tls1_2, false, 16385, session);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject TLS 1.2 plaintext fragment above 2^14");
    }
    {
        tls_session session;
        return_t ret = test_read_tls_record_header_size(tls1_2, true, 18432, session);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "allow TLS 1.2 ciphertext header length at 2^14+2048");
        ret = test_read_tls_record_header_size(tls1_2, true, 18433, session);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject TLS 1.2 ciphertext fragment above 2^14+2048");
    }

    // Exercise the normal do_write_header() path as well as the raw header helper.
    // A size-validation error must be returned to the caller, not silently discarded.
    return_t write_ret = test_write_tls_record_header_path(tls1_3, 16384);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "propagate TLS 1.3 plaintext boundary through record writer");
    write_ret = test_write_tls_record_header_path(tls1_3, 16385);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "propagate TLS 1.3 plaintext size rejection through record writer");
    write_ret = test_write_tls_record_header_path(tls1_2, 16384);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "propagate TLS 1.2 plaintext boundary through record writer");
    write_ret = test_write_tls_record_header_path(tls1_2, 16385);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "propagate TLS 1.2 plaintext size rejection through record writer");

    // Outbound record serialization uses the matching negotiated-version and protection-state limit.
    write_ret = test_write_tls_record_fragment_size(tls1_3, false, 16384);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "write TLS 1.3 plaintext fragment at 2^14");
    write_ret = test_write_tls_record_fragment_size(tls1_3, false, 16385);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "reject TLS 1.3 plaintext fragment above 2^14");
    write_ret = test_write_tls_record_fragment_size(tls1_3, true, 16640);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "write TLS 1.3 ciphertext fragment at 2^14+256");
    write_ret = test_write_tls_record_fragment_size(tls1_3, true, 16641);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "reject TLS 1.3 ciphertext fragment above 2^14+256");

    write_ret = test_write_tls_record_fragment_size(tls1_2, false, 16384);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "write TLS 1.2 plaintext fragment at 2^14");
    write_ret = test_write_tls_record_fragment_size(tls1_2, false, 16385);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "reject TLS 1.2 plaintext fragment above 2^14");
    write_ret = test_write_tls_record_fragment_size(tls1_2, true, 18432);
    _test_case.assert(errorcode_t::success == write_ret, __FUNCTION__, "write TLS 1.2 ciphertext fragment at 2^14+2048");
    write_ret = test_write_tls_record_fragment_size(tls1_2, true, 18433);
    _test_case.assert(errorcode_t::exceed == write_ret, __FUNCTION__, "reject TLS 1.2 ciphertext fragment above 2^14+2048");

    // DTLS 1.2 uses the same negotiated plaintext limit; oversized inbound records may be rejected with record_overflow.
    {
        tls_session session(session_type_t::dtls);
        session.get_tls_protection().set_tls_version(tls_version_t::dtls1_2);
        session.get_session_info(from_client).begin_protection();
        session.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        test_tls_record_size_probe record(&session);
        return_t ret = record.validate_plaintext_size(from_client, 64);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept DTLS 1.2 plaintext at negotiated receive limit");
        ret = record.validate_plaintext_size(from_client, 65);
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject DTLS 1.2 plaintext above negotiated receive limit");
        size_t overflow_alert_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::record_overflow);
        _test_case.assert(1 == overflow_alert_count, __FUNCTION__, "queue fatal record_overflow for oversized DTLS 1.2 plaintext");
    }

    // DTLS 1.3 carries TLSInnerPlaintext, including the inner content type, through dtls13_ciphertext.
    {
        class dtls13_size_probe : public dtls13_ciphertext {
           public:
            explicit dtls13_size_probe(tls_session* session) : dtls13_ciphertext(tls_content_type_t::application_data, session) {}
            return_t write_inner(tls_direction_t dir, const binary_t& plaintext, binary_t& record) { return do_write_header(dir, record, plaintext); }
        };
        tls_session session(session_type_t::dtls);
        session.get_tls_protection().set_tls_version(tls_version_t::dtls1_3);
        session.get_session_info(from_client).begin_protection();
        session.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        dtls13_size_probe record(&session);
        binary_t wire;
        return_t ret = record.write_inner(from_client, binary_t(65, 0x5a), wire);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject DTLS 1.3 TLSInnerPlaintext above peer receive limit before encryption");
        _test_case.assert(wire.empty(), __FUNCTION__, "emit no DTLS 1.3 bytes when record_size_limit is exceeded");
    }

    // TLS 1.2 has no record compression path in this implementation, so its encryption input is TLSPlaintext.
    {
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_2);
        binary_t plaintext(16385, 0x01);
        binary_t ciphertext;
        binary_t additional;
        binary_t tag;
        return_t ret = session.get_tls_protection().encrypt(&session, from_client, plaintext, ciphertext, additional, tag);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject TLS 1.2 plaintext above 2^14 before encryption");
    }

    // The encryption input is TLSInnerPlaintext in TLS 1.3, including type and padding.
    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        test_tls_record_size_probe record(&session);
        binary_t wire;
        binary_t inner_plaintext(16385, 0x01);
        return_t ret = record.write_inner_plaintext(from_client, inner_plaintext, wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "encrypt TLSInnerPlaintext at 2^14+1");
        inner_plaintext.push_back(0x01);
        wire.clear();
        ret = record.write_inner_plaintext(from_client, inner_plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject TLSInnerPlaintext above 2^14+1");
    }
}

static void test_dtls_record_publisher_segment_boundary() {
    // Action: Action: publish DTLS records around the configured datagram segment boundary.
    // Scenario under test: DTLS record publisher segment boundary.
    // Expected: reject a record larger than the datagram segment target.
    _test_case.begin("DTLS record publisher segment boundary");

    {
        tls_session session(session_type_t::dtls);
        auto& publisher = session.get_dtls_record_publisher();
        publisher.set_segment_size(1);

        tls_records records;
        records.add(tls_content_type_t::change_cipher_spec, &session);

        size_t callback_count = 0;
        return_t ret = records.write(&session, from_client, [&](tls_session*, binary_t&) { ++callback_count; });
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject a record larger than the datagram segment target");
        _test_case.assert(0 == callback_count, __FUNCTION__, "do not publish an empty or oversized datagram");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& publisher = session.get_dtls_record_publisher();
        publisher.set_segment_size(1);

        tls_records records;
        records.add(tls_content_type_t::change_cipher_spec, &session);

        size_t callback_count = 0;
        return_t ret = publisher.publish(records.getat(0), from_client, [&](tls_session*, binary_t&) { ++callback_count; });
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject an oversized record on the single-record callback path");
        _test_case.assert(0 == callback_count, __FUNCTION__, "do not publish an oversized single-record datagram");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& publisher = session.get_dtls_record_publisher();
        publisher.set_segment_size(14);  // DTLS 1.2 header (13) + ChangeCipherSpec (1)

        tls_records records;
        records.add(tls_content_type_t::change_cipher_spec, &session);

        size_t callback_count = 0;
        size_t datagram_size = 0;
        return_t ret = records.write(&session, from_client, [&](tls_session*, binary_t& bin) {
            ++callback_count;
            datagram_size = bin.size();
        });
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "allow a datagram exactly at the segment target");
        _test_case.assert(1 == callback_count && 14 == datagram_size, __FUNCTION__, "publish one exact-boundary DTLS datagram");
    }
}

static void test_dtls_record_publisher_pmtu_api() {
    // Action: Action: query PMTU and record-header expansion before and after protection.
    // Scenario under test: DTLS record publisher PMTU API.
    // Expected: report legacy DTLS record header expansion before protection.
    _test_case.begin("DTLS record publisher PMTU API");

    {
        tls_session session(session_type_t::dtls);
        auto& publisher = session.get_dtls_record_publisher();
        size_t expansion = 0;
        return_t ret = publisher.get_record_expansion(from_client, 120, expansion);
        _test_case.assert(errorcode_t::success == ret && sizeof(dtls_header) == expansion, __FUNCTION__, "report legacy DTLS record header expansion before protection");
        _test_case.assert(0 == publisher.get_pmtu_estimate(), __FUNCTION__, "report unknown PMTU estimate as zero");
        auto fragment_size = publisher.get_fragment_size();
        auto segment_size = publisher.get_max_size();
        publisher.set_pmtu_estimate(1500);
        _test_case.assert(1500 == publisher.get_pmtu_estimate(), __FUNCTION__, "expose the transport-provided PMTU estimate");
        _test_case.assert(fragment_size == publisher.get_fragment_size() && segment_size == publisher.get_max_size(), __FUNCTION__,
                          "do not change fragment or segment targets when PMTU estimate changes");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_2);
        protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 120, expansion);
        _test_case.assert(errorcode_t::success == ret && 37 == expansion, __FUNCTION__, "include DTLS 1.2 GCM explicit nonce, tag and record header");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_2);
        protection.set_cipher_suite(0xcca8);  // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 120, expansion);
        _test_case.assert(errorcode_t::success == ret && 29 == expansion, __FUNCTION__, "include DTLS 1.2 ChaCha20-Poly1305 tag without an explicit nonce");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_3);
        protection.set_cipher_suite(0x1301);  // TLS_AES_128_GCM_SHA256
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 120, expansion);
        _test_case.assert(errorcode_t::success == ret && 22 == expansion, __FUNCTION__, "include DTLS 1.3 inner content type, conservative unified header and tag");
    }
    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_3);
        protection.set_cipher_suite(0x1305);  // TLS_AES_128_CCM_8_SHA256
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 2, expansion);
        _test_case.assert(errorcode_t::success == ret && 19 == expansion, __FUNCTION__, "include DTLS 1.3 padding needed for a short CCM_8 ciphertext sample");
        ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 7, expansion);
        _test_case.assert(errorcode_t::success == ret && 14 == expansion, __FUNCTION__, "do not add DTLS 1.3 padding when the CCM_8 sample is exactly 16 bytes");
    }

    {
        tls_session session(session_type_t::dtls);
        auto& protection = session.get_tls_protection();
        protection.set_tls_version(tls_version_t::dtls1_2);
        protection.set_cipher_suite(0xc013);  // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        session.get_session_info(from_client).begin_protection();

        size_t expansion = 0;
        return_t ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 32, expansion);
        _test_case.assert(errorcode_t::success == ret && 61 == expansion, __FUNCTION__, "calculate DTLS 1.2 CBC MAC-then-encrypt padding expansion");

        session.get_keyvalue().set(session_encrypt_then_mac, 1);
        ret = session.get_dtls_record_publisher().get_record_expansion(from_client, 32, expansion);
        _test_case.assert(errorcode_t::success == ret && 65 == expansion, __FUNCTION__, "calculate DTLS 1.2 CBC encrypt-then-MAC padding expansion");
    }
}

static void test_dtls13_plaintext_content_type_demux() {
    // Action: Action: create DTLS 1.3 plaintext records for each permitted content type and invalid types.
    // Scenario under test: DTLS 1.3 plaintext content-type demultiplexing.
    // Expected: allow plaintext alert, handshake, and ACK record builders.
    _test_case.begin("DTLS 1.3 plaintext content-type demultiplexing");

    const tls_content_type_t allowed[] = {
        tls_content_type_t::alert,
        tls_content_type_t::handshake,
        tls_content_type_t::ack,
    };
    tls_session session(session_type_t::dtls);
    session.get_tls_protection().set_tls_version(tls_version_t::dtls1_3);

    for (auto type : allowed) {
        tls_record_builder builder;
        auto record = builder.set(&session).set(type).build();
        _test_case.assert(nullptr != record, __FUNCTION__, "allow plaintext alert, handshake, and ACK record builders");
        if (record) {
            record->release();
        }
    }

    {
        tls_record_builder builder;
        auto record = builder.set(&session).set(static_cast<tls_content_type_t>(0x20)).build();
        _test_case.assert((nullptr != record) && (nullptr != dynamic_cast<dtls13_ciphertext*>(record)), __FUNCTION__,
                          "dispatch DTLS 1.3 unified-header values to the protected record parser");
        if (record) {
            record->release();
        }
    }

    {
        binary_t truncated_header{0x20};
        tls_records records;
        return_t ret = records.read(&session, from_server, truncated_header);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a truncated DTLS 1.3 unified header");
    }

    {
        tls_session legacy_session(session_type_t::dtls);
        legacy_session.get_tls_protection().set_tls_version(tls_version_t::dtls1_2);
        tls_record_builder builder;
        auto record = builder.set(&legacy_session).set(static_cast<tls_content_type_t>(0x20)).build();
        _test_case.assert((nullptr != record) && (nullptr == dynamic_cast<dtls13_ciphertext*>(record)), __FUNCTION__,
                          "do not dispatch reserved high-bit values to the DTLS 1.3 parser for DTLS 1.2");
        if (record) {
            record->release();
        }

        binary_t reserved_datagram{0x20, 0xfe, 0xfd,  // reserved unified-header range is not a DTLS 1.2 content type
                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00};
        tls_records records;
        return_t ret = records.read(&legacy_session, from_server, reserved_datagram);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject the DTLS 1.3 reserved unified-header range in DTLS 1.2");
    }

    // RFC 9147 §4.1: non-plaintext values must use the 001 unified-header prefix; RFC 9853 requires RRC to be protected.
    const uint8 forbidden[] = {
        static_cast<uint8>(tls_content_type_t::change_cipher_spec),
        static_cast<uint8>(tls_content_type_t::application_data),
        static_cast<uint8>(tls_content_type_t::heartbeat),
        static_cast<uint8>(tls_content_type_t::tls12_cid),
        static_cast<uint8>(tls_content_type_t::return_routability_check),
        0x1f,
        0x40,
        0xff,
    };
    for (auto type : forbidden) {
        binary_t datagram{
            type, 0xfe, 0xfc,                    // legacy record header: content type, version
            0x00, 0x00,                          // epoch
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // sequence number
            0x00, 0x01,                          // fragment length
            0x00                                 // one-byte body
        };
        tls_records records;
        return_t ret = records.read(&session, from_server, datagram);
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject plaintext content types other than alert, handshake, and ACK in DTLS 1.3");
    }
}

static void test_dtls13_minimum_ciphertext_sample() {
    // Action: Action: serialize short DTLS 1.3 ciphertext and inspect minimum sample padding.
    // Scenario under test: DTLS 1.3 minimum ciphertext sample and padding.
    // Expected: write a short DTLS 1.3 CCM_8 record with required padding.
    _test_case.begin("DTLS 1.3 minimum ciphertext sample and padding");

    class dtls13_padding_probe : public dtls13_ciphertext {
       public:
        explicit dtls13_padding_probe(tls_session* session) : dtls13_ciphertext(tls_content_type_t::alert, session) {}

        return_t write_inner(tls_direction_t dir, const binary_t& inner, binary_t& wire) { return do_write_header(dir, wire, inner); }

        return_t read_inner(tls_direction_t dir, const binary_t& wire, size_t start = 0) {
            size_t pos = start;
            return_t ret = do_read_header(dir, wire.data(), wire.size(), pos);
            if (errorcode_t::success == ret) {
                ret = do_read_body(dir, wire.data(), wire.size(), pos);
            }
            return ret;
        }
    };

    tls_session writer(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(writer);
    dtls13_padding_probe outgoing(&writer);

    binary_t inner;
    inner.push_back(static_cast<byte_t>(tls_alertlevel_t::fatal));
    inner.push_back(static_cast<byte_t>(tls_alertdesc_t::internal_error));
    inner.push_back(static_cast<byte_t>(tls_content_type_t::alert));

    binary_t wire;
    return_t ret = outgoing.write_inner(from_client, inner, wire);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "write a short DTLS 1.3 CCM_8 record with required padding");
    _test_case.assert(20 == wire.size() && 16 == test_read_u16(wire, 2), __FUNCTION__, "pad ciphertext plus tag to a 16-byte header-protection sample");

    tls_session limited_writer(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(limited_writer);
    limited_writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 3);
    dtls13_padding_probe limited_outgoing(&limited_writer);
    binary_t limited_wire;
    ret = limited_outgoing.write_inner(from_client, inner, limited_wire);
    _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "apply the peer record_size_limit after required DTLS 1.3 padding");

    for (size_t content_size = 0; content_size < 8; ++content_size) {
        tls_session loop_writer(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(loop_writer);
        dtls13_padding_probe loop_outgoing(&loop_writer);
        binary_t loop_inner(content_size + 1, 0x55);
        loop_inner.back() = static_cast<byte_t>(tls_content_type_t::alert);
        binary_t loop_wire;
        ret = loop_outgoing.write_inner(from_client, loop_inner, loop_wire);
        _test_case.assert(errorcode_t::success == ret && 16 == test_read_u16(loop_wire, 2), __FUNCTION__,
                          "pad every CCM_8 inner plaintext that would produce a sample shorter than 16 bytes");
    }

    tls_session exact_writer(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(exact_writer);
    dtls13_padding_probe exact_outgoing(&exact_writer);
    binary_t exact_inner(8, 0x55);
    exact_inner.back() = static_cast<byte_t>(tls_content_type_t::alert);
    binary_t exact_wire;
    ret = exact_outgoing.write_inner(from_client, exact_inner, exact_wire);
    _test_case.assert(errorcode_t::success == ret && 20 == exact_wire.size() && 16 == test_read_u16(exact_wire, 2), __FUNCTION__,
                      "leave an exact 16-byte ciphertext sample unpadded");

    tls_session above_writer(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(above_writer);
    dtls13_padding_probe above_outgoing(&above_writer);
    binary_t above_inner(9, 0x55);
    above_inner.back() = static_cast<byte_t>(tls_content_type_t::alert);
    binary_t above_wire;
    ret = above_outgoing.write_inner(from_client, above_inner, above_wire);
    _test_case.assert(errorcode_t::success == ret && 21 == above_wire.size() && 17 == test_read_u16(above_wire, 2), __FUNCTION__,
                      "leave a ciphertext sample larger than 16 bytes unpadded");

    binary_t with_trailing{0xa1, 0xb2, 0xc3};
    binary_append(with_trailing, wire);
    binary_append(with_trailing, binary_t(16, 0x5a));

    tls_session reader(session_type_t::dtls);
    test_configure_dtls13_ccm8_session(reader);
    dtls13_padding_probe incoming(&reader);
    ret = incoming.read_inner(from_client, with_trailing, 3);
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "decrypt only the current record when trailing datagram bytes exist");

    size_t alert_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::internal_error);
    _test_case.assert(1 == alert_count, __FUNCTION__, "strip zero padding and recover the inner alert content type");

    binary_t invalid_fixed_bits = wire;
    invalid_fixed_bits[0] = 0xff;
    ret = incoming.read_inner(from_client, invalid_fixed_bits);
    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject a DTLS 1.3 unified header whose leading three bits are not 001");

    binary_t truncated_record = wire;
    truncated_record[2] = 0;
    truncated_record[3] = 17;
    ret = incoming.read_inner(from_client, truncated_record);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a declared DTLS 1.3 ciphertext length that extends beyond the datagram");

    // Heartbeat and RRC are optional and are not negotiated by this test profile.
    const uint8 unsupported_inner_types[] = {
        static_cast<uint8>(tls_content_type_t::change_cipher_spec),
        static_cast<uint8>(tls_content_type_t::heartbeat),
        static_cast<uint8>(tls_content_type_t::tls12_cid),
        static_cast<uint8>(tls_content_type_t::return_routability_check),
    };
    for (auto type : unsupported_inner_types) {
        tls_session invalid_writer(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(invalid_writer);
        dtls13_padding_probe invalid_outgoing(&invalid_writer);
        binary_t invalid_inner{type};
        binary_t invalid_wire;
        ret = invalid_outgoing.write_inner(from_client, invalid_inner, invalid_wire);

        tls_session invalid_reader(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(invalid_reader);
        dtls13_padding_probe invalid_incoming(&invalid_reader);
        if (errorcode_t::success == ret) {
            ret = invalid_incoming.read_inner(from_client, invalid_wire);
        }
        _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject unsupported authenticated DTLS 1.3 inner content types");
    }

    for (size_t sample_size = 0; sample_size < 16; ++sample_size) {
        binary_t malformed{0xa1, 0xb2, 0xc3};
        binary_append(malformed, binary_t(wire.begin(), wire.begin() + 4));
        malformed.resize(3 + 4 + sample_size, 0x5a);
        malformed[5] = static_cast<byte_t>((sample_size >> 8) & 0xff);
        malformed[6] = static_cast<byte_t>(sample_size & 0xff);
        binary_append(malformed, binary_t(16, 0x5a));

        tls_session short_reader(session_type_t::dtls);
        test_configure_dtls13_ccm8_session(short_reader);
        dtls13_padding_probe short_incoming(&short_reader);
        ret = short_incoming.read_inner(from_client, malformed, 3);
        _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject every ciphertext sample shorter than 16 bytes even when trailing datagram bytes exist");
    }
}

static void test_tls_record_size_limit_extension() {
    // Scenario under test: TLS record_size_limit extension negotiation and enforcement.
    // Action: serialize record_size_limit in ClientHello.
    // Expected: encode extension type and uint16 limit.
    _test_case.begin("TLS record_size_limit extension negotiation and enforcement");

    {
        tls_session session;
        tls_handshake_client_hello handshake(&session);
        tls_extension_record_size_limit extension(&handshake);
        extension.set_record_size_limit(1024);
        binary_t wire;
        return_t ret = extension.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, "serialize record_size_limit in ClientHello");
        _test_case.assert(binary_t({0x00, 0x1c, 0x00, 0x02, 0x04, 0x00}) == wire, __FUNCTION__, "encode extension type and uint16 limit");
        _test_case.assert(1024 == session.get_session_info(from_client).get_keyvalue().get(session_record_size_limit), __FUNCTION__,
                          "retain the local receive limit for the advertised direction");

        tls_session peer_session;
        tls_handshake_client_hello peer_handshake(&peer_session);
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&peer_handshake, from_client, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "parse record_size_limit extension");
        if (parsed) {
            auto typed = (tls_extension_record_size_limit*)parsed;
            _test_case.assert(1024 == typed->get_record_size_limit(), __FUNCTION__, "recover advertised record size limit");
            parsed->release();
        }
        _test_case.assert(1024 == peer_session.get_session_info(from_client).get_keyvalue().get(session_record_size_limit), __FUNCTION__,
                          "retain the peer receive limit for the advertised direction");
    }

    {
        tls_session session;
        tls_handshake_client_hello handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x00, 0x3f};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_client, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject record_size_limit below 64");
        size_t illegal_parameter_count = test_count_fatal_alert(session, from_client, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue fatal illegal_parameter for limit below 64");
    }

    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        tls_handshake_encrypted_extensions handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x04, 0x00};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject unsolicited server record_size_limit response");
        size_t unsupported_extension_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::unsupported_extension);
        _test_case.assert(1 == unsupported_extension_count, __FUNCTION__, "queue fatal unsupported_extension when client did not offer record_size_limit");
    }

    {
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_2);
        tls_handshake_encrypted_extensions handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x04, 0x00};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr == parsed, __FUNCTION__, "reject record_size_limit in TLS 1.2 EncryptedExtensions context");
        size_t illegal_parameter_count = test_count_fatal_alert(session, from_server, tls_alertdesc_t::illegal_parameter);
        _test_case.assert(1 == illegal_parameter_count, __FUNCTION__, "queue fatal illegal_parameter for invalid EncryptedExtensions context");
    }

    {
        tls_session session;
        session.get_tls_protection().set_tls_version(tls1_2);
        session.get_session_info(from_client).get_keyvalue().set(session_record_size_limit, 1024);
        tls_handshake_server_hello handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x04, 0x00};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept TLS 1.2 ServerHello response after client offer");
        if (parsed) {
            parsed->release();
        }
        _test_case.assert(1024 == session.get_session_info(from_server).get_keyvalue().get(session_record_size_limit), __FUNCTION__,
                          "retain server receive limit from TLS 1.2 ServerHello");
    }

    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        session.get_session_info(from_client).get_keyvalue().set(session_record_size_limit, 1024);
        tls_handshake_encrypted_extensions handshake(&session);
        binary_t wire{0x00, 0x1c, 0x00, 0x02, 0x04, 0x00};
        size_t pos = 0;
        tls_extension* parsed = tls_extension::read(&handshake, from_server, wire.data(), wire.size(), pos);
        _test_case.assert(nullptr != parsed, __FUNCTION__, "accept EncryptedExtensions record_size_limit after client offer");
        if (parsed) {
            parsed->release();
        }
        _test_case.assert(1024 == session.get_session_info(from_server).get_keyvalue().get(session_record_size_limit), __FUNCTION__,
                          "retain server receive limit from EncryptedExtensions");
    }

    {
        tls_session session;
        test_configure_tls13_inner_plaintext_session(session);
        tls_handshake_encrypted_extensions handshake(&session);
        tls_extension_record_size_limit extension(&handshake);
        extension.set_record_size_limit(1024);
        binary_t wire;
        return_t ret = extension.write(from_server, wire);
        _test_case.assert(errorcode_t::invalid_parameter == ret, __FUNCTION__, "do not emit unsolicited server record_size_limit response");
    }

    {
        tls_session writer;
        test_configure_tls13_inner_plaintext_session(writer);
        writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        binary_t boundary_plaintext(64, 0x01);
        return_t ret = record.write_inner_plaintext(from_client, boundary_plaintext, wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "allow outbound TLSInnerPlaintext at negotiated receive limit");
        wire.clear();
        binary_t inner_plaintext(65, 0x01);
        ret = record.write_inner_plaintext(from_client, inner_plaintext, wire);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "reject outbound TLSInnerPlaintext above peer receive limit");
    }

    {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer);
        test_configure_tls13_inner_plaintext_session(reader);
        reader.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);

        test_tls13_inner_plaintext_writer record(&writer);
        binary_t wire;
        binary_t boundary_plaintext(64, 0x5a);
        boundary_plaintext.back() = (byte_t)tls_content_type_t::application_data;
        return_t ret = record.write_inner_plaintext(from_client, boundary_plaintext, wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "construct inbound TLSInnerPlaintext at local receive limit");
        tls_records boundary_records;
        if (errorcode_t::success == ret) {
            ret = boundary_records.read(&reader, from_client, wire);
        }
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "accept inbound TLSInnerPlaintext at local receive limit");

        tls_session oversized_writer;
        tls_session oversized_reader;
        test_configure_tls13_inner_plaintext_session(oversized_writer);
        test_configure_tls13_inner_plaintext_session(oversized_reader);
        oversized_reader.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, 64);
        test_tls13_inner_plaintext_writer oversized_record(&oversized_writer);
        wire.clear();
        binary_t inner_plaintext(65, 0x01);
        ret = oversized_record.write_inner_plaintext(from_client, inner_plaintext, wire);
        _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "construct peer record above local receive limit");

        tls_records records;
        if (errorcode_t::success == ret) {
            ret = records.read(&oversized_reader, from_client, wire);
        }
        _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject inbound TLSInnerPlaintext above local receive limit");
        size_t record_overflow_count = test_count_fatal_alert(oversized_reader, from_client, tls_alertdesc_t::record_overflow);
        _test_case.assert(1 == record_overflow_count, __FUNCTION__, "queue fatal record_overflow for inbound negotiated-limit violation");
    }
}

static void test_tls13_rejects_truncated_aead_record_before_tag_extraction() {
    // Action: Action: feed protected TLS 1.3 records shorter than the AEAD authentication tag.
    // Scenario under test: TLS 1.3 rejects truncated AEAD records before extracting the tag.
    // Expected: return bad_data when the record is shorter than its AEAD tag.
    _test_case.begin("TLS 1.3 rejects truncated AEAD records before extracting the tag");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_3);
    protection.set_cipher_suite(0x1301);
    protection.set_flow(tls_flow_t::one_rtt);
    protection.get_secrets().assign(tls_secret_t::handshake_client_key, binary_t(16, 0x41));
    protection.get_secrets().assign(tls_secret_t::handshake_client_iv, binary_t(12, 0x42));

    // The TLS header declares five body bytes; AES-GCM needs at least a
    // complete 16-byte authentication tag before decryption can be attempted.
    const binary_t truncated_record = {0x17, 0x03, 0x03, 0x00, 0x05, 0x70, 0x69, 0x6e, 0x67, 0x17};
    binary_t plaintext;
    return_t ret = protection.decrypt_aead(&session, from_client, truncated_record.data(), truncated_record.size(), 0, plaintext, protection_space_t::tls,
                                           decrypt_alert_policy_t::suppress);

    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "return bad_data when the record is shorter than its AEAD tag");
    _test_case.assert(plaintext.empty(), __FUNCTION__, "do not produce plaintext from a truncated record");
    uint64 recordno_after_truncated_record = session.get_session_info(from_client).get_recordno();
    _test_case.assert(0 == recordno_after_truncated_record, __FUNCTION__, "do not consume a record number when tag extraction is impossible");
    size_t fatal_alert_count = test_count_fatal_alerts(session, from_client);
    _test_case.assert(0 == fatal_alert_count, __FUNCTION__, "do not report an authentication failure before attempting AEAD");

    // An all-zero tag is not an authenticated empty TLSInnerPlaintext. The
    // record-layer integration test covers a valid tag over an empty plaintext;
    // this low-level trial-decrypt case remains an authentication failure.
    // Keep one encrypted byte so this case exercises an ordinary failed
    // AEAD authentication, independently of the empty-plaintext edge case.
    binary_t invalid_tag_record = {0x17, 0x03, 0x03, 0x00, 0x11, 0x70};
    invalid_tag_record.insert(invalid_tag_record.end(), 16, 0);
    ret = protection.decrypt_aead(&session, from_client, invalid_tag_record.data(), invalid_tag_record.size(), 0, plaintext, protection_space_t::tls,
                                  decrypt_alert_policy_t::suppress);
    _test_case.assert(errorcode_t::verification_failure == ret, __FUNCTION__, "propagate the AEAD authentication failure for an invalid TLS 1.3 tag");
    _test_case.assert(plaintext.empty(), __FUNCTION__, "do not expose plaintext when trial authentication fails");

    // The overload that receives AAD separately must validate the trailing tag
    // before extracting it from the record buffer.
    binary_t aad = {0x17, 0x03, 0x03, 0x00, 0x05};
    auto recordno_before_truncated_aad = session.get_session_info(from_client).get_recordno();
    ret = protection.decrypt(&session, from_client, truncated_record.data(), truncated_record.size(), 0, plaintext, aad);
    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject a record too short for separately supplied AAD and tag");
    uint64 recordno_after_truncated_aad = session.get_session_info(from_client).get_recordno();
    _test_case.assert(recordno_before_truncated_aad == recordno_after_truncated_aad, __FUNCTION__,
                      "do not consume a record number when separately supplied AAD leaves no room for the tag");

    // The explicit-AAD/tag overload must reject an inverted range before
    // forming stream + pos or computing size - pos.
    binary_t tag(16, 0);
    ret = protection.decrypt(&session, from_client, truncated_record.data(), 0, 1, plaintext, aad, tag);
    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject size smaller than pos in the explicit-tag overload");
}

static void test_tls12_rejects_truncated_aead_explicit_nonce() {
    // Action: Action: feed protected TLS 1.2 records shorter than the explicit nonce field.
    // Scenario under test: TLS 1.2 rejects truncated AEAD explicit nonces before reading them.
    // Expected: reject ciphertext shorter than the TLS 1.2 explicit nonce.
    _test_case.begin("TLS 1.2 rejects truncated AEAD explicit nonces before reading them");

    tls_session session;
    session.set_type(session_type_t::tls);
    auto& protection = session.get_tls_protection();
    protection.set_tls_version(tls1_2);
    protection.set_cipher_suite(0xc02f);  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (supported)

    // TLS 1.2 AES-GCM carries an 8-byte explicit nonce before the encrypted
    // fragment. The AEAD tag is supplied separately by this overload.
    binary_t truncated_ciphertext(7, 0x5a);
    binary_t aad(13, 0);
    binary_t tag(16, 0);
    binary_t plaintext;
    return_t ret = protection.decrypt(&session, from_client, truncated_ciphertext.data(), truncated_ciphertext.size(), 0, plaintext, aad, tag);

    _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "reject ciphertext shorter than the TLS 1.2 explicit nonce");
    _test_case.assert(plaintext.empty(), __FUNCTION__, "do not produce plaintext from a truncated explicit nonce");
    uint64 recordno_after_truncated_nonce = session.get_session_info(from_client).get_recordno();
    _test_case.assert(0 == recordno_after_truncated_nonce, __FUNCTION__, "do not consume a record number when the explicit nonce is truncated");
}

static void test_tls13_early_data_limit_excludes_padding() {
    // Action: Action: compare padded TLSInnerPlaintext records with their application-data byte counts.
    // Scenario under test: the NewSessionTicket early-data limit counts
    // Application Data plaintext, excluding TLSInnerPlaintext type and padding.
    // Expected: padded records consume only their application content bytes.
    _test_case.begin("TLS 1.3 early-data limit excludes TLSInnerPlaintext padding");

    tls_session writer;
    tls_session reader;
    writer.set_type(session_type_t::tls);
    reader.set_type(session_type_t::tls);

    const binary_t key(16, 0x31);
    const binary_t iv(12, 0x42);
    auto& writer_protection = writer.get_tls_protection();
    writer_protection.set_tls_version(tls1_3);
    writer_protection.set_cipher_suite(0x1301);
    writer_protection.set_flow(tls_flow_t::zero_rtt);
    writer_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, key);
    writer_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, iv);
    // A client 0-RTT record is sent before ServerHello and uses the
    // client early traffic secret. Keep the global and client-direction
    // handshake state at ClientHello so key selection matches c_e_traffic.
    writer.update_session_status(session_status_client_hello);
    writer.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    writer.get_session_info(from_client).begin_protection();

    auto& reader_protection = reader.get_tls_protection();
    reader_protection.set_tls_version(tls1_3);
    reader_protection.set_cipher_suite(0x1301);
    reader_protection.set_flow(tls_flow_t::zero_rtt);
    reader_protection.get_secrets().assign(tls_secret_t::c_e_traffic_key, key);
    reader_protection.get_secrets().assign(tls_secret_t::c_e_traffic_iv, iv);
    reader.update_session_status(session_status_client_hello);
    reader.get_session_info(from_client).set_status(tls_handshake_type_t::client_hello);
    reader.get_session_info(from_client).begin_protection();

    auto& early_state = reader.get_session_info(from_server).get_keyvalue();
    early_state.set(session_early_data_offered, 1);
    early_state.set(session_early_data_accepted, 1);
    early_state.set(session_early_data_limit, 4);
    reader.get_keyvalue().set(session_server_psk_selected_identity, 0);

    test_tls13_inner_plaintext_writer record(&writer);
    const binary_t padded_plaintext{'p', 'i', 'n', 'g', (byte_t)tls_content_type_t::application_data, 0x00, 0x00, 0x00};
    binary_t wire;
    return_t ret = record.write_inner_plaintext(from_client, padded_plaintext, wire);
    _test_case.test(ret, __FUNCTION__, "construct an authenticated 0-RTT record with three padding octets");

    tls_records records;
    if (errorcode_t::success == ret) {
        ret = records.read(&reader, from_client, wire);
    }
    _test_case.test(ret, __FUNCTION__, "accept four bytes of early data with TLSInnerPlaintext padding");
    _test_case.assert(4 == early_state.get(session_early_data_received), __FUNCTION__, "count only Application Data plaintext, excluding content type and padding");
    if (errorcode_t::success == ret && records.size()) {
        auto decoded = static_cast<tls_record_application_data*>(records.getat(0));
        const binary_t expected{'p', 'i', 'n', 'g'};
        _test_case.assert(expected == decoded->get_binary(), __FUNCTION__, "deliver only the four application bytes");
    } else {
        _test_case.assert(false, __FUNCTION__, "deliver the authenticated padded early-data record");
    }

    const binary_t over_limit_plaintext{'x', (byte_t)tls_content_type_t::application_data, 0x00, 0x00};
    wire.clear();
    ret = record.write_inner_plaintext(from_client, over_limit_plaintext, wire);
    _test_case.test(ret, __FUNCTION__, "construct a subsequent early-data record beyond the ticket allowance");
    if (errorcode_t::success == ret) {
        ret = records.read(&reader, from_client, wire);
    }
    _test_case.assert(errorcode_t::overflow == ret, __FUNCTION__, "reject the first application byte beyond the cumulative ticket limit");
    _test_case.assert(4 == early_state.get(session_early_data_received), __FUNCTION__, "do not count application bytes from a rejected over-limit record");
    size_t fatal_alert_count = test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message);
    _test_case.assert(1 == fatal_alert_count, __FUNCTION__, "queue one fatal unexpected_message for the ticket-limit violation");
}

typedef std::chrono::nanoseconds::rep tls_mte_timing_value_t;

static bool test_tls12_cbc_mte_timing_sample_count(size_t& sample_count) {
    const char* timing_option = std::getenv("HOTPLACE_TLS_MTE_TIMING");
    if ((nullptr == timing_option) || (0 == timing_option[0])) {
        return false;
    }

    unsigned long requested_samples = std::strtoul(timing_option, nullptr, 10);
    if (0 == requested_samples) {
        requested_samples = 5000;
    }
    sample_count = static_cast<size_t>(std::min<unsigned long>(20000, std::max<unsigned long>(1000, requested_samples)));
    return true;
}

static void test_tls12_cbc_mte_timing_distribution() {
    // Optional diagnostic only. Set HOTPLACE_TLS_MTE_TIMING to a sample count
    // (for example 5000) to compare equal-length valid/invalid padding pairs.
    size_t sample_count = 0;
    if (false == test_tls12_cbc_mte_timing_sample_count(sample_count)) {
        return;
    }

    struct timing_case {
        size_t content_size;
        size_t padding_size;
        const char* label;
    };
    const timing_case cases[] = {
        {14, 2, "padding-2"},
        {16, 16, "padding-16"},
        {1, 31, "padding-31"},
        {16, 256, "padding-256"},
    };

    // Scenario under test: direct TLS CBC MtE padding validation timing distributions.
    // Action: measure equal-length valid-padding and malformed-padding inputs across representative padding sizes.
    // Expected: preserve the distinct accept/reject results and report timing distributions without making timing a pass criterion.
    _test_case.begin("TLS 1.2 CBC MtE optional timing distribution diagnostic");

    const binary_t aad{0, 0, 0, 0, 0, 0, 0, 0, 0x17, 0x03, 0x03};
    const binary_t iv(16, 0x42);
    for (const auto& item : cases) {
        tls_session fixture;
        test_configure_tls12_cbc_mte_session(fixture);
        const binary_t content(item.content_size, 0x41);
        const binary_t valid_padding(item.padding_size, static_cast<byte_t>(item.padding_size - 1));
        binary_t invalid_padding = valid_padding;
        invalid_padding[0] ^= 0x01;  // Keep the final padding_length byte unchanged.

        binary_t valid_wire;
        binary_t invalid_wire;
        return_t ret = test_build_tls12_cbc_mte_record(fixture, content, valid_padding, iv, valid_wire);
        if (errorcode_t::success == ret) {
            ret = test_build_tls12_cbc_mte_record(fixture, content, invalid_padding, iv, invalid_wire);
        }
        _test_case.test(ret, __FUNCTION__, "construct equal-length valid and malformed-padding records");
        if (errorcode_t::success != ret) {
            continue;
        }

        if ((valid_wire.size() != invalid_wire.size()) || (valid_wire.size() <= 21)) {
            _test_case.assert(false, __FUNCTION__, "keep both timing inputs at the same fixed ciphertext length");
            continue;
        }

        const binary_t enckey = fixture.get_tls_protection().get_secrets().get(tls_secret_t::client_key);
        const binary_t mackey = fixture.get_tls_protection().get_secrets().get(tls_secret_t::client_mac_key);
        const binary_t record_iv(valid_wire.begin() + 5, valid_wire.begin() + 21);
        const binary_t valid_ciphertext(valid_wire.begin() + 21, valid_wire.end());
        const binary_t invalid_ciphertext(invalid_wire.begin() + 21, invalid_wire.end());

        crypto_cbc_hmac cbc;
        cbc.set_enc(crypt_algorithm_t::aes128).set_mac(hash_algorithm_t::sha2_256).set_flag(tls_mac_then_encrypt);

        bool valid_results = true;
        bool invalid_results = true;
        auto run_once = [&](const binary_t& ciphertext, binary_t& plaintext) -> return_t { return cbc.decrypt(enckey, mackey, record_iv, aad, ciphertext, plaintext); };

        // Warm both paths before collecting samples.
        for (size_t i = 0; i < 128; ++i) {
            binary_t plaintext;
            if ((errorcode_t::success != run_once(valid_ciphertext, plaintext)) || (content != plaintext)) {
                valid_results = false;
            }
            plaintext.clear();
            if ((errorcode_t::verification_failure != run_once(invalid_ciphertext, plaintext)) || (false == plaintext.empty())) {
                invalid_results = false;
            }
        }

        std::vector<tls_mte_timing_value_t> valid_samples;
        std::vector<tls_mte_timing_value_t> invalid_samples;
        valid_samples.reserve(sample_count);
        invalid_samples.reserve(sample_count);

        auto measure = [&](const binary_t& ciphertext, return_t expected, std::vector<tls_mte_timing_value_t>& samples, bool& result_ok) -> void {
            binary_t plaintext;
            const auto start = std::chrono::steady_clock::now();
            return_t sample_ret = run_once(ciphertext, plaintext);
            const auto finish = std::chrono::steady_clock::now();
            samples.emplace_back(std::chrono::duration_cast<std::chrono::nanoseconds>(finish - start).count());
            if (expected != sample_ret) {
                result_ok = false;
            }
            if ((errorcode_t::success == expected) && (content != plaintext)) {
                result_ok = false;
            }
            if ((errorcode_t::success != expected) && (false == plaintext.empty())) {
                result_ok = false;
            }
        };

        // Alternate order to reduce systematic drift between the two populations.
        for (size_t i = 0; i < sample_count; ++i) {
            if (0 == (i & 1)) {
                measure(valid_ciphertext, errorcode_t::success, valid_samples, valid_results);
                measure(invalid_ciphertext, errorcode_t::verification_failure, invalid_samples, invalid_results);
            } else {
                measure(invalid_ciphertext, errorcode_t::verification_failure, invalid_samples, invalid_results);
                measure(valid_ciphertext, errorcode_t::success, valid_samples, valid_results);
            }
        }

        std::sort(valid_samples.begin(), valid_samples.end());
        std::sort(invalid_samples.begin(), invalid_samples.end());
        const size_t median_index = sample_count / 2;
        const size_t p95_index = std::min(sample_count - 1, (sample_count * 95) / 100);
        long double valid_total = 0;
        long double invalid_total = 0;
        for (size_t i = 0; i < sample_count; ++i) {
            valid_total += valid_samples[i];
            invalid_total += invalid_samples[i];
        }
        const double valid_median = static_cast<double>(valid_samples[median_index]);
        const double invalid_median = static_cast<double>(invalid_samples[median_index]);
        const double median_ratio = (0.0 == valid_median) ? 0.0 : (invalid_median / valid_median);

        const double valid_mean = static_cast<double>(valid_total / sample_count);
        const double invalid_mean = static_cast<double>(invalid_total / sample_count);
        std::printf("TLS-MTE-TIMING case=%s samples=%lu valid_ns median=%lld p95=%lld mean=%.1f invalid_ns median=%lld p95=%lld mean=%.1f median_ratio=%.3f\n",
                    item.label, static_cast<unsigned long>(sample_count), static_cast<long long>(valid_samples[median_index]),
                    static_cast<long long>(valid_samples[p95_index]), valid_mean, static_cast<long long>(invalid_samples[median_index]),
                    static_cast<long long>(invalid_samples[p95_index]), invalid_mean, median_ratio);
        _test_case.assert(valid_results, __FUNCTION__, "valid-padding samples remain accepted with exact plaintext");
        _test_case.assert(invalid_results, __FUNCTION__, "invalid-padding samples remain rejected without plaintext");
    }
}

static void test_tls12_cbc_mte_wrapper_timing_distribution() {
    size_t sample_count = 0;
    if (false == test_tls12_cbc_mte_timing_sample_count(sample_count)) {
        return;
    }

    // Scenario under test: TLS protection wrapper timing for two failures mapped to the same record-layer error.
    // Action: compare malformed padding with a valid MAC against valid padding with an invalid MAC.
    // Expected: both paths reject without plaintext and queue one fatal bad_record_mac; timing values are diagnostic only.
    _test_case.begin("TLS 1.2 CBC MtE wrapper timing distribution diagnostic");

    tls_session reader;
    test_configure_tls12_cbc_mte_session(reader);

    const binary_t content(16, 0x41);
    const binary_t iv(16, 0x42);
    const binary_t valid_padding(16, 0x0f);
    binary_t invalid_padding = valid_padding;
    invalid_padding[0] ^= 0x01;

    bool wrapper_results = true;
    auto prepare_wire = [&](uint64 record_no, bool malformed_padding, bool corrupt_mac, binary_t& wire) -> return_t {
        const binary_t& padding = malformed_padding ? invalid_padding : valid_padding;
        return test_build_tls12_cbc_mte_record(reader, content, padding, iv, wire, corrupt_mac, record_no);
    };

    auto run_once = [&](const binary_t& wire, std::vector<tls_mte_timing_value_t>* samples) -> void {
        binary_t plaintext;
        const auto start = std::chrono::steady_clock::now();
        return_t sample_ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        const auto finish = std::chrono::steady_clock::now();
        if (nullptr != samples) {
            samples->emplace_back(std::chrono::duration_cast<std::chrono::nanoseconds>(finish - start).count());
        }
        if ((errorcode_t::verification_failure != sample_ret) || (false == plaintext.empty())) {
            wrapper_results = false;
        }

        size_t fatal_count = 0;
        reader.get_alert(from_client, [&](tls_alertlevel_t level, tls_alertdesc_t desc) {
            if ((tls_alertlevel_t::fatal == level) && (tls_alertdesc_t::bad_record_mac == desc)) {
                ++fatal_count;
            }
        });
        if (1 != fatal_count) {
            wrapper_results = false;
        }
    };

    // Warm both wrapper failure paths. Each call consumes one record number;
    // drain the alert outside the timed interval to avoid queue-growth bias.
    for (size_t i = 0; i < 128; ++i) {
        binary_t invalid_wire;
        binary_t bad_mac_wire;
        uint64 sequence = static_cast<uint64>(i) * 2;
        if ((errorcode_t::success != prepare_wire(sequence, true, false, invalid_wire)) ||
            (errorcode_t::success != prepare_wire(sequence + 1, false, true, bad_mac_wire))) {
            wrapper_results = false;
            break;
        }
        run_once(invalid_wire, nullptr);
        run_once(bad_mac_wire, nullptr);
    }

    std::vector<tls_mte_timing_value_t> invalid_padding_samples;
    std::vector<tls_mte_timing_value_t> invalid_mac_samples;
    invalid_padding_samples.reserve(sample_count);
    invalid_mac_samples.reserve(sample_count);

    if (wrapper_results) {
        for (size_t i = 0; i < sample_count; ++i) {
            binary_t first_wire;
            binary_t second_wire;
            const uint64 sequence = 256 + static_cast<uint64>(i) * 2;
            const bool invalid_first = (0 == (i & 1));
            return_t build_ret = errorcode_t::success;
            if (invalid_first) {
                build_ret = prepare_wire(sequence, true, false, first_wire);
                if (errorcode_t::success == build_ret) {
                    build_ret = prepare_wire(sequence + 1, false, true, second_wire);
                }
            } else {
                build_ret = prepare_wire(sequence, false, true, first_wire);
                if (errorcode_t::success == build_ret) {
                    build_ret = prepare_wire(sequence + 1, true, false, second_wire);
                }
            }
            if (errorcode_t::success != build_ret) {
                wrapper_results = false;
                break;
            }

            if (invalid_first) {
                run_once(first_wire, &invalid_padding_samples);
                run_once(second_wire, &invalid_mac_samples);
            } else {
                run_once(first_wire, &invalid_mac_samples);
                run_once(second_wire, &invalid_padding_samples);
            }
        }
    }

    _test_case.assert(wrapper_results, __FUNCTION__, "both wrapper paths return verification_failure, expose no plaintext, and queue one fatal bad_record_mac");
    if (wrapper_results && (sample_count == invalid_padding_samples.size()) && (sample_count == invalid_mac_samples.size())) {
        std::sort(invalid_padding_samples.begin(), invalid_padding_samples.end());
        std::sort(invalid_mac_samples.begin(), invalid_mac_samples.end());
        const size_t median_index = sample_count / 2;
        const size_t p95_index = std::min(sample_count - 1, (sample_count * 95) / 100);
        long double invalid_padding_total = 0;
        long double invalid_mac_total = 0;
        for (size_t i = 0; i < sample_count; ++i) {
            invalid_padding_total += invalid_padding_samples[i];
            invalid_mac_total += invalid_mac_samples[i];
        }
        const double invalid_padding_median = static_cast<double>(invalid_padding_samples[median_index]);
        const double invalid_mac_median = static_cast<double>(invalid_mac_samples[median_index]);
        const double median_ratio = (0.0 == invalid_mac_median) ? 0.0 : (invalid_padding_median / invalid_mac_median);
        std::printf(
            "TLS-MTE-WRAPPER-TIMING samples=%lu invalid_padding_valid_mac_ns median=%lld p95=%lld mean=%.1f valid_padding_invalid_mac_ns median=%lld p95=%lld "
            "mean=%.1f median_ratio=%.3f\n",
            static_cast<unsigned long>(sample_count), static_cast<long long>(invalid_padding_samples[median_index]),
            static_cast<long long>(invalid_padding_samples[p95_index]), static_cast<double>(invalid_padding_total / sample_count),
            static_cast<long long>(invalid_mac_samples[median_index]), static_cast<long long>(invalid_mac_samples[p95_index]),
            static_cast<double>(invalid_mac_total / sample_count), median_ratio);
    }
}

static void test_trial_tls_socket_send_propagates_record_failure() {
    // Scenario: TLS record protection refuses an application-data record at the TLS 1.3 key-usage boundary.
    // Action: send through the trial TLS client and server socket wrappers.
    // Expected: return the record-layer failure, report zero application bytes, and do not call the transport with an empty record.
    _test_case.begin("TLS trial socket send propagates record-layer failures");
    constexpr uint64 aes_max_records = 23726566ULL;
    const binary_t plaintext{'x'};

    {
        trial_tls_client_socket client;
        tls_session* session = client.get_session();
        test_configure_tls13_inner_plaintext_session(*session);
        session->set_recordno(from_client, aes_max_records - 2);

        size_t sent = 99;
        return_t ret = client.send((const char*)plaintext.data(), plaintext.size(), &sent);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "propagate the client record-layer key-usage refusal");
        _test_case.assert(0 == sent, __FUNCTION__, "report no application bytes when record construction fails");
        _test_case.assert(1 == test_count_fatal_alert(*session, from_client, tls_alertdesc_t::internal_error), __FUNCTION__,
                          "preserve the record-layer fatal internal_error");
    }

    {
        // socket_context_t owns the session reference and releases it on destruction.
        tls_session* session = new tls_session;
        test_configure_tls13_inner_plaintext_session(*session);
        session->set_recordno(from_server, aes_max_records - 2);

        trial_tls_server_socket server;
        socket_context_t context(INVALID_SOCKET, 0);
        context.handle.session = session;

        size_t sent = 99;
        return_t ret = server.send(&context, (const char*)plaintext.data(), plaintext.size(), &sent);
        _test_case.assert(errorcode_t::exceed == ret, __FUNCTION__, "propagate the server record-layer key-usage refusal");
        _test_case.assert(0 == sent, __FUNCTION__, "report no application bytes when server record construction fails");
        _test_case.assert(1 == test_count_fatal_alert(*session, from_server, tls_alertdesc_t::internal_error), __FUNCTION__,
                          "preserve the server record-layer fatal internal_error");
    }
}

class dtls_fragment_test_handshake : public hotplace::net::tls_handshake {
   public:
    dtls_fragment_test_handshake(hotplace::net::tls_handshake_type_t type, hotplace::net::tls_session* session, size_t size)
        : tls_handshake(type, session), _body(size, 0x5a) {}

   protected:
    hotplace::return_t do_write_body(hotplace::net::tls_direction_t, hotplace::binary_t& bin) override {
        bin.insert(bin.end(), _body.begin(), _body.end());
        return hotplace::errorcode_t::success;
    }

   private:
    hotplace::binary_t _body;
};

static void test_tls_record_writer_propagates_send_callback_failure() {
    // Scenario under test: TLS record writer propagates a transport send-callback failure.
    // Action: fail the callback after record serialization reaches the transport boundary.
    // Expected: return the callback's original error and invoke the callback exactly once.
    _test_case.begin("TLS record writer propagates send callback failure");
    tls_session session(session_type_t::tls);
    tls_records records;
    bool send_callback_called = false;
    return_t ret = records.write(&session, from_client, [&](tls_session*, binary_t&) -> return_t {
        send_callback_called = true;
        return errorcode_t::internal_error;
    });
    _test_case.assert((errorcode_t::internal_error == ret) && send_callback_called, __FUNCTION__, "TLS record writer returns the send callback failure");
}

static void test_dtls_record_publisher_propagates_fragment_send_failure() {
    // Scenario under test: DTLS record publisher propagates a mid-stream fragment send failure.
    // Action: publish a multi-fragment Handshake record, then fail the second callback on a fresh publish.
    // Expected: preserve the callback error and skip all remaining fragments.
    _test_case.begin("DTLS record publisher propagates fragment send failure");
    tls_session session(session_type_t::dtls);
    auto& publisher = session.get_dtls_record_publisher();
    publisher.set_fragment_size(128);
    auto dtls_record = new tls_record_handshake(&session);
    dtls_record->get_handshakes().add(new dtls_fragment_test_handshake(tls_handshake_type_t::client_hello, &session, 100));
    dtls_record->get_handshakes().add(new dtls_fragment_test_handshake(tls_handshake_type_t::server_hello, &session, 100));
    dtls_record->get_handshakes().add(new dtls_fragment_test_handshake(tls_handshake_type_t::encrypted_extensions, &session, 100));

    size_t successful_fragments = 0;
    return_t ret = publisher.publish(dtls_record, from_client, [&](tls_session*, binary_t&) -> return_t {
        ++successful_fragments;
        return errorcode_t::success;
    });
    _test_case.assert((errorcode_t::success == ret) && (successful_fragments > 2), __FUNCTION__, "DTLS handshake publisher emits multiple fragments");

    size_t failed_send_calls = 0;
    ret = publisher.publish(dtls_record, from_client, [&](tls_session*, binary_t&) -> return_t {
        ++failed_send_calls;
        return (2 == failed_send_calls) ? errorcode_t::internal_error : errorcode_t::success;
    });
    _test_case.assert((errorcode_t::internal_error == ret) && (2 == failed_send_calls), __FUNCTION__,
                      "DTLS publisher propagates a mid-stream send failure and skips remaining fragments");
    dtls_record->release();
}

static void test_tls12_directional_active_cipher_suite_state() {
    // Scenario: a TLS 1.2 connection maintains separate active cipher-suite
    // state for client-to-server and server-to-client traffic.
    // Action: assign a suite to one direction, then assign a different suite
    // to the other direction.
    // Expected: updating either direction leaves the other direction unchanged.
    _test_case.begin("TLS 1.2 directional active cipher suite state");
    tls_session session;

    auto& client = session.get_session_info(from_client);
    auto& server = session.get_session_info(from_server);

    _test_case.assert(0 == client.get_active_cipher_suite(), __FUNCTION__, "client suite starts unset");
    _test_case.assert(0 == server.get_active_cipher_suite(), __FUNCTION__, "server suite starts unset");

    client.set_active_cipher_suite(0xc027);
    _test_case.assert(0xc027 == client.get_active_cipher_suite(), __FUNCTION__, "client suite is stored");
    _test_case.assert(0 == server.get_active_cipher_suite(), __FUNCTION__, "client suite does not change server direction");

    server.set_active_cipher_suite(0xc02f);
    _test_case.assert(0xc027 == client.get_active_cipher_suite(), __FUNCTION__, "server suite does not change client direction");
    _test_case.assert(0xc02f == server.get_active_cipher_suite(), __FUNCTION__, "server suite is stored independently");
}

static void test_tls13_protected_handshake_writer_fragments_to_peer_limit() {
    // Objective: fragment outbound protected TLS 1.3 Handshake messages without
    // repeating Handshake serialization, transcript updates, or PHA state changes.
    // Inputs/preconditions: independent one-RTT peers with active record protection;
    // PHA Certificate responses use a registered request_context, while the large
    // CertificateRequest case uses a large signature_algorithms vector.
    // Execution: serialize through tls_record_application_data and read the concatenated
    // protected record stream at the peer.
    // Expected: every TLSInnerPlaintext respects the peer/protocol limit, record numbers
    // advance once per fragment, and the complete Handshake is dispatched exactly once.
    // Exclusions: CertificateVerify/Finished response completion, KeyUpdate, transport
    // partial-write behavior, and DTLS fragmentation.
    _test_case.begin("TLS 1.3 protected Handshake writer fragments to peer record_size_limit");

    const auto run_certificate_case = [&](const char* label, size_t context_size, uint16 peer_limit, size_t expected_records) -> void {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        test_configure_tls13_inner_plaintext_session(reader, true, true);
        writer.update_session_status(session_status_client_hello);
        writer.update_session_status(session_status_encrypted_extensions);
        reader.update_session_status(session_status_client_hello);
        reader.update_session_status(session_status_encrypted_extensions);
        writer.get_keyvalue().set(session_client_post_handshake_auth, 1);
        reader.get_keyvalue().set(session_client_post_handshake_auth, 1);
        if (peer_limit) {
            // A client-to-server record is bounded by the server's advertised limit.
            writer.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, peer_limit);
            reader.get_session_info(from_server).get_keyvalue().set(session_record_size_limit, peer_limit);
        }

        const binary_t request_context(context_size, 0x61);
        _test_case.assert(writer.register_certificate_request_context(request_context, true), __FUNCTION__, "register the client's pending PHA request context");
        _test_case.assert(reader.register_certificate_request_context(request_context, true), __FUNCTION__, "register the server's expected PHA request context");

        tls_record_application_data outgoing(&writer);
        outgoing.add(tls_handshake_type_t::certificate, &writer, [&](tls_handshake* handshake) -> return_t {
            auto certificate = static_cast<tls_handshake_certificate*>(handshake);
            certificate->set_request_context(request_context);
            return errorcode_t::success;
        });

        binary_t wire;
        return_t ret = outgoing.write(from_client, wire);
        _test_case.test(ret, __FUNCTION__, label);
        if (errorcode_t::success != ret) {
            return;
        }

        _test_case.assert(expected_records == writer.get_recordno(from_client), __FUNCTION__, "advance the client record number once per emitted fragment");
        _test_case.assert(writer.is_pha_certificate_response_active(), __FUNCTION__, "activate the PHA response once after serializing Certificate");
        _test_case.assert(false == writer.pha_certificate_response_has_certificate(), __FUNCTION__, "preserve the empty Certificate decline semantics");

        tls_records incoming;
        ret = incoming.read(&reader, from_client, wire);
        _test_case.test(ret, __FUNCTION__, "decrypt and reassemble the complete PHA Certificate response");
        if (errorcode_t::success != ret) {
            return;
        }

        _test_case.assert(expected_records == incoming.size(), __FUNCTION__, "emit the expected number of consecutive protected records");
        _test_case.assert(expected_records == reader.get_recordno(from_client), __FUNCTION__, "advance the server read record number once per received fragment");
        _test_case.assert(reader.get_session_info(from_client).get_handshake_fragment().empty(), __FUNCTION__,
                          "dispatch only the complete Certificate and leave no partial fragment");
        _test_case.assert(reader.is_pha_certificate_response_active(), __FUNCTION__, "activate the server-side PHA response after complete Certificate reassembly");
        _test_case.assert(false == reader.pha_certificate_response_has_certificate(), __FUNCTION__, "recognize the empty Certificate as an authentication decline");
        _test_case.assert(1 == reader.get_pending_certificate_request_contexts().size(), __FUNCTION__, "retain the request context until the mandatory PHA Finished");
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_client), __FUNCTION__, "do not queue a fatal alert for valid fragmented PHA Certificate records");
    };

    const auto run_request_case = [&](const char* label, size_t algorithm_count, size_t expected_records) -> void {
        tls_session writer;
        tls_session reader;
        test_configure_tls13_inner_plaintext_session(writer, true, true);
        test_configure_tls13_inner_plaintext_session(reader, true, true);
        writer.get_keyvalue().set(session_client_post_handshake_auth, 1);
        reader.get_keyvalue().set(session_client_post_handshake_auth, 1);

        const binary_t request_context{0x70, 0x68, 0x61};
        tls_record_application_data outgoing(&writer);
        outgoing.add(tls_handshake_type_t::certificate_request, &writer, [&](tls_handshake* handshake) -> return_t {
            auto request = static_cast<tls_handshake_certificate_request*>(handshake);
            request->set_request_context(request_context);
            auto algorithms = new tls_extension_signature_algorithms(request);
            for (size_t i = 0; i < algorithm_count; ++i) {
                algorithms->add(tls_sigscheme_t::rsa_pss_rsae_sha256);
            }
            request->get_extensions().add(algorithms);
            return errorcode_t::success;
        });

        binary_t wire;
        return_t ret = outgoing.write(from_server, wire);
        _test_case.test(ret, __FUNCTION__, label);
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(expected_records == writer.get_recordno(from_server), __FUNCTION__, "advance the server record number once per emitted fragment");
        _test_case.assert(1 == writer.get_pending_certificate_request_contexts().size(), __FUNCTION__,
                          "serialize and register the PHA request once before record fragmentation");

        tls_records incoming;
        ret = incoming.read(&reader, from_server, wire);
        _test_case.test(ret, __FUNCTION__, "decrypt and reassemble the complete PHA CertificateRequest");
        if (errorcode_t::success != ret) {
            return;
        }
        _test_case.assert(expected_records == incoming.size(), __FUNCTION__, "emit the expected number of consecutive protected records");
        _test_case.assert(expected_records == reader.get_recordno(from_server), __FUNCTION__, "advance the client read record number once per received fragment");
        _test_case.assert(reader.get_session_info(from_server).get_handshake_fragment().empty(), __FUNCTION__,
                          "dispatch only the complete CertificateRequest and leave no partial fragment");
        _test_case.assert(1 == reader.get_pending_certificate_request_contexts().size(), __FUNCTION__,
                          "parse and register the PHA request exactly once after reassembly");
        _test_case.assert(0 == test_count_fatal_alerts(reader, from_server), __FUNCTION__, "do not queue a fatal alert for valid fragmented Handshake records");
    };

    run_certificate_case("keep a small PHA Certificate response within one record at a 64-octet peer limit", 2, 64, 1);
    run_certificate_case("fragment a maximum-context PHA Certificate response into five records at a 64-octet peer limit", 255, 64, 5);
    run_request_case("fragment an oversized PHA CertificateRequest at the TLS 1.3 protocol maximum without an extension limit", 8200, 2);
}

static void test_tls13_pha_response_rejects_interleaved_alert_during_fragmentation() {
    // Objective: enforce TLS 1.3 Handshake-fragment contiguity for protected Alert records.
    // Inputs/preconditions: independent one-RTT writer/reader; reader has a pending PHA request.
    // Execution: receive a partial client PHA Certificate, then an authenticated close_notify Alert.
    // Expected: reject the interleaving before processing close_notify and clear the partial Handshake.
    // Exclusions: compatibility CCS handling, outbound fragmentation, and socket orchestration.
    _test_case.begin("TLS 1.3 rejects Alert interleaving during fragmented PHA Handshake");

    tls_session writer;
    tls_session reader;
    test_configure_tls13_inner_plaintext_session(writer, true, true);
    test_configure_tls13_inner_plaintext_session(reader, true, true);
    reader.update_session_status(session_status_client_hello);
    reader.update_session_status(session_status_encrypted_extensions);

    const binary_t request_context{0x61, 0x62};
    bool request_registered = reader.register_certificate_request_context(request_context, true);
    _test_case.assert(request_registered, __FUNCTION__, "register an independent pending PHA request context");

    const binary_t first_fragment{(byte_t)tls_handshake_type_t::certificate, 0x00, (byte_t)tls_content_type_t::handshake};
    test_tls13_inner_plaintext_writer handshake_record(&writer);
    binary_t handshake_wire;
    return_t ret = handshake_record.write_inner_plaintext(from_client, first_fragment, handshake_wire);
    _test_case.test(ret, __FUNCTION__, "construct the first authenticated PHA Certificate fragment");

    tls_records handshake_records;
    if (errorcode_t::success == ret) {
        ret = handshake_records.read(&reader, from_client, handshake_wire);
    }
    _test_case.assert(errorcode_t::success == ret, __FUNCTION__, "retain the incomplete PHA Certificate header");
    _test_case.assert(2 == reader.get_session_info(from_client).get_handshake_fragment().size(), __FUNCTION__, "retain the partial Handshake before the Alert arrives");

    const binary_t alert_plaintext{(byte_t)tls_alertlevel_t::warning, (byte_t)tls_alertdesc_t::close_notify, (byte_t)tls_content_type_t::alert};
    test_tls13_inner_plaintext_writer alert_record(&writer);
    binary_t alert_wire;
    ret = alert_record.write_inner_plaintext(from_client, alert_plaintext, alert_wire);
    _test_case.test(ret, __FUNCTION__, "construct an authenticated close_notify Alert between Handshake fragments");

    tls_records alert_records;
    if (errorcode_t::success == ret) {
        ret = alert_records.read(&reader, from_client, alert_wire);
    }
    _test_case.assert(errorcode_t::unexpected == ret, __FUNCTION__, "reject Alert interleaving before processing its payload");
    _test_case.assert(0 == alert_records.size(), __FUNCTION__, "do not publish the interleaved Alert record");
    _test_case.assert(reader.get_session_info(from_client).get_handshake_fragment().empty(), __FUNCTION__, "clear the incomplete Handshake after fatal interleaving");
    _test_case.assert(0 == (reader.get_session_status() & session_status_client_close_notified), __FUNCTION__,
                      "do not apply close_notify state from an interleaved Alert");
    _test_case.assert(1 == test_count_fatal_alert(reader, from_client, tls_alertdesc_t::unexpected_message), __FUNCTION__,
                      "queue exactly one fatal unexpected_message for Alert interleaving");
}

void testcase_gpt_record() {
    // Basic directional state and record framing.
    test_tls12_ccs_sequence_reset();
    test_tls12_directional_active_cipher_suite_state();
    test_tls13_rejects_truncated_aead_record_before_tag_extraction();
    test_tls12_rejects_truncated_aead_explicit_nonce();

    // TLS 1.2 CBC protection and TLS 1.3 inner-plaintext/key-usage limits.
    test_tls12_cbc_mte_padding_validation();
    test_tls12_cbc_mte_one_byte_padding_boundary();
    test_tls12_cbc_mte_timing_distribution();
    test_tls12_cbc_mte_wrapper_timing_distribution();
    test_tls13_inner_plaintext_padding_and_content_type();
    test_tls13_key_usage_limits();
    test_tls13_early_data_limit_excludes_padding();

    // Negotiated record limits and DTLS record publication.
    test_tls_record_size_limits();
    test_tls_record_size_limit_extension();
    test_dtls13_plaintext_content_type_demux();
    test_dtls13_minimum_ciphertext_sample();
    test_dtls_record_publisher_segment_boundary();
    test_dtls_record_publisher_pmtu_api();

    // Multi-record handshake integration and interleaving rejection.
    test_tls13_pha_response_reassembles_fragmented_handshake_messages();
    test_tls13_protected_handshake_writer_fragments_to_peer_limit();
    test_tls13_pha_response_rejects_interleaved_alert_during_fragmentation();
    test_tls13_pha_response_rejects_interleaved_client_application_data();

    // Socket/publisher callback failure propagation.
    test_tls_record_writer_propagates_send_callback_failure();
    test_dtls_record_publisher_propagates_fragment_send_failure();
    test_trial_tls_socket_send_propagates_record_failure();
}
