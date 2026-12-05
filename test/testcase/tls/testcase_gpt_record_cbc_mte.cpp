/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_record_cbc_mte.cpp
 * @author GPT
 * @desc   TLS 1.2 CBC MtE padding validation and timing diagnostics.
 */

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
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

    binary_stream aad_builder;
    aad_builder.set_endian(true).append(record_no).append(uint8(0x17)).append(uint16(0x0303));  // application_data || TLS 1.2
    const binary_t& aad = aad_builder.get();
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

    binary_stream raw_builder;
    raw_builder.append(content).append(mac).append(padding);
    const binary_t& raw = raw_builder.get();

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

    binary_stream fragment_builder;
    fragment_builder.append(iv).append(ciphertext);
    const binary_t& fragment = fragment_builder.get();
    const uint16 fragment_size = static_cast<uint16>(fragment.size());

    binary_stream wire_builder;
    wire_builder.set_endian(true).append(uint8(0x17)).append(uint8(0x03)).append(uint8(0x03)).append(fragment_size).append(fragment);
    wire = wire_builder.get();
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

    binary_stream fragment_builder;
    fragment_builder.append(iv).append(ciphertext);
    const binary_t& fragment = fragment_builder.get();
    const uint16 fragment_size = static_cast<uint16>(fragment.size());

    binary_stream wire_builder;
    wire_builder.set_endian(true).append(uint8(0x17)).append(uint8(0x03)).append(uint8(0x03)).append(fragment_size).append(fragment);
    wire = wire_builder.get();
    return errorcode_t::success;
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
        binary_stream wire_builder;
        wire_builder
            .append(binary_t{0x17, 0x03, 0x03, 0x00, 0x1f})  // 16-byte IV plus a non-block-aligned 15-byte ciphertext.
            .append(iv)
            .append(partial_ciphertext);
        binary_t wire = wire_builder.get();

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
        binary_stream wire_builder;
        wire_builder.set_endian(true).append(uint8(0x17)).append(uint8(0x03)).append(uint8(0x03)).append(fragment_size).append(fragment);
        binary_t wire = wire_builder.get();

        binary_t plaintext;
        ret = reader.get_tls_protection().decrypt(&reader, from_client, wire.data(), wire.size(), 0, plaintext);
        _test_case.test(ret, __FUNCTION__, "decrypt the one-byte-padding boundary record");
        _test_case.assert(content == plaintext, __FUNCTION__, "preserve exact plaintext across the block boundary");
    }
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
    // Scenario under test: TLS 1.2 CBC MtE valid and invalid padding pairs are measured across representative padding lengths.
    // Action: measure equal-length valid-padding and malformed-padding inputs across representative padding sizes.
    // Expected: preserve the accept/reject distinction; timing distributions remain diagnostic and are not a pass criterion.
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

void testcase_gpt_record_cbc_mte() {
    test_tls12_cbc_mte_padding_validation();
    test_tls12_cbc_mte_one_byte_padding_boundary();
    test_tls12_cbc_mte_timing_distribution();
    test_tls12_cbc_mte_wrapper_timing_distribution();
}
