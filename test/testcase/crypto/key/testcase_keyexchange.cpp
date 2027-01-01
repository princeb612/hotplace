/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_keyexchange.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/crypto/sample.hpp>

static bool test_encode_ffdhe_value(const BIGNUM* value, binary_t& encoded, size_t size) {
    if (nullptr == value) {
        return false;
    }
    encoded.resize(size, 0);
    return static_cast<int>(size) == BN_bn2binpad(value, encoded.data(), static_cast<int>(size));
}

static void test_ffdhe_fixed_width_public_share(tls_group_t group) {
    auto advisor = crypto_advisor::get_instance();
    auto hint = advisor->hintof_tls_group(group);
    if (nullptr == hint) {
        _test_case.test(errorcode_t::not_supported, __FUNCTION__, "load FFDHE group parameters");
        return;
    }

    binary_t public_value(1, 2);
    binary_t private_value;
    crypto_key key;
    crypto_keychain keychain;
    auto ret = keychain.add_dh(&key, hint->first.nid, public_value, private_value, keydesc("peer"));
    if (errorcode_t::success != ret) {
        _test_case.test(ret, __FUNCTION__, "import minimal public value for %s", hint->name);
        return;
    }

    crypto_keyexchange keyexchange(group);
    binary_t share;
    ret = keyexchange.keyshare(group, &key, "peer", share);
    _test_case.test(ret, __FUNCTION__, "encode fixed-width public share for %s", hint->name);
    if (errorcode_t::success == ret) {
        _test_case.assert((hint->first.keysize == share.size()) && (false == share.empty()) && (0 == share.front()) && (2 == share.back()), __FUNCTION__,
                          "preserve leading zero octets in %s public share (%zi)", hint->name, share.size());
    }
}

static void test_ffdhe_peer_public_value_range(tls_group_t group) {
    auto advisor = crypto_advisor::get_instance();
    auto hint = advisor->hintof_tls_group(group);
    if (nullptr == hint) {
        _test_case.test(errorcode_t::not_supported, __FUNCTION__, "resolve FFDHE group parameters");
        return;
    }

    DH_ptr dh(DH_new_by_nid(hint->first.nid));
    if (nullptr == dh.get()) {
        _test_case.test(errorcode_t::not_supported, __FUNCTION__, "load %s parameters", hint->name);
        return;
    }

    const BIGNUM* bn_p = nullptr;
    DH_get0_pqg(dh.get(), &bn_p, nullptr, nullptr);
    BN_ptr bn_p_minus_one((nullptr != bn_p) ? BN_dup(bn_p) : nullptr);
    BN_ptr bn_p_minus_two((nullptr != bn_p) ? BN_dup(bn_p) : nullptr);
    if ((nullptr == bn_p) || (nullptr == bn_p_minus_one.get()) || (nullptr == bn_p_minus_two.get()) || (1 != BN_sub_word(bn_p_minus_one.get(), 1)) ||
        (1 != BN_sub_word(bn_p_minus_two.get(), 2))) {
        _test_case.test(errorcode_t::internal_error, __FUNCTION__, "prepare %s public-value boundaries", hint->name);
        return;
    }

    const size_t share_size = t_narrow_cast(BN_num_bytes(bn_p));
    binary_t zero(share_size, 0);
    binary_t one(share_size, 0);
    binary_t two(share_size, 0);
    one.back() = 1;
    two.back() = 2;

    binary_t p_minus_two;
    binary_t p_minus_one;
    binary_t p_value;
    if (false == test_encode_ffdhe_value(bn_p_minus_two.get(), p_minus_two, share_size) ||
        false == test_encode_ffdhe_value(bn_p_minus_one.get(), p_minus_one, share_size) || false == test_encode_ffdhe_value(bn_p, p_value, share_size)) {
        _test_case.test(errorcode_t::internal_error, __FUNCTION__, "encode %s public-value boundaries", hint->name);
        return;
    }

    auto check_peer_value = [&](const binary_t& share, bool expected_success, const char* message) -> void {
        crypto_key peer;
        crypto_keyexchange keyexchange(group);
        auto ret = keyexchange.keystore(group, &peer, "peer", share);
        if (expected_success) {
            _test_case.test(ret, __FUNCTION__, "%s for %s", message, hint->name);
        } else {
            _test_case.assert(errorcode_t::bad_data == ret, __FUNCTION__, "%s for %s", message, hint->name);
            _test_case.assert(error_category_t::error_category_severe == ret.category(), __FUNCTION__, "classify an out-of-range %s peer value as a severe input failure",
                              hint->name);
        }
    };

    check_peer_value(zero, false, "reject peer public value Y = 0");
    check_peer_value(one, false, "reject peer public value Y = 1");
    check_peer_value(p_minus_one, false, "reject peer public value Y = p - 1");
    check_peer_value(p_value, false, "reject peer public value Y = p");
    check_peer_value(two, true, "accept in-range peer public value Y = 2");
    check_peer_value(p_minus_two, true, "accept in-range peer public value Y = p - 2");
}

void test_keyexchange_ecdhe(tls_group_t group) {
    auto advisor = crypto_advisor::get_instance();
    auto hint = advisor->hintof_tls_group(group);
    auto name = hint->name;
    return_t ret = errorcode_t::success;
    binary_t share_alice;
    binary_t share_bob;
    binary_t sharedsecret_alice;
    binary_t sharedsecret_bob;
    // alice
    crypto_key keystore_alice;
    crypto_keyexchange keyexch_alice(group);

    size_t sharesize = hint->first.keysize;

    ret = keyexch_alice.keygen(&keystore_alice, "alice", share_alice);
    if (errorcode_t::success != ret) {
        _test_case.test(ret, __FUNCTION__, R"(not test "%s")", name);
    } else {
        _test_case.assert(sharesize == share_alice.size(), __FUNCTION__, "keygen alice %s (%zi)", name, share_alice.size());
        if (sharesize != share_alice.size()) {
            return;
        }
        // alice -> bob
        crypto_key keystore_bob;
        crypto_keyexchange keyexch_bob(group);
        ret = keyexch_bob.keygen(&keystore_bob, "bob", share_bob);
        if (errorcode_t::success != ret) {
            _test_case.test(ret, __FUNCTION__, "keygen bob %s", name);
            return;
        }
        _test_case.assert(sharesize == share_bob.size(), __FUNCTION__, "keygen bob %s (%zi)", name, share_bob.size());
        if (sharesize != share_bob.size()) {
            return;
        }

        if ((tls_group_t::ffdhe2048 == group) || (tls_group_t::ffdhe3072 == group) || (tls_group_t::ffdhe4096 == group) || (tls_group_t::ffdhe6144 == group) ||
            (tls_group_t::ffdhe8192 == group)) {
            _test_case.assert(share_alice != share_bob, __FUNCTION__, "generate distinct ephemeral FFDHE key shares for %s", name);
        }

        {
            _logger->write([&](basic_stream& dbs) -> void {
                dbs.println("alice %s", name);
                keystore_alice.for_each([&](const crypto_key_object* obj, void*) -> void { dump_key(obj->get_pkey(), &dbs, 15, 4, dump_notrunc); });
                dbs.println("bob %s", name);
                keystore_bob.for_each([&](const crypto_key_object* obj, void*) -> void { dump_key(obj->get_pkey(), &dbs, 15, 4, dump_notrunc); });
            });
        }

        auto ret_bob = keyexch_bob.exchange(&keystore_bob, "bob", share_alice, sharedsecret_bob);
        // bob -> alice
        auto ret_alice = keyexch_alice.exchange(&keystore_alice, "alice", share_bob, sharedsecret_alice);
        _test_case.test(ret_bob, __FUNCTION__, "keyexchange %s derive Bob shared secret", name);
        _test_case.test(ret_alice, __FUNCTION__, "keyexchange %s derive Alice shared secret", name);

        if ((errorcode_t::success == ret_bob) && (errorcode_t::success == ret_alice)) {
            {
                _logger->write([&](basic_stream& dbs) -> void {
                    dbs << "alice " << base16_encode(sharedsecret_alice) << "\n";
                    dbs << "bob   " << base16_encode(sharedsecret_bob) << "\n";
                });
            }
            _test_case.assert(sharedsecret_alice == sharedsecret_bob, __FUNCTION__, "keyexchange %s compare shared secret", name);
        }
    }
}

// https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/
// https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
void test_keyexchange_mlkem(tls_group_t group) {
    auto advisor = crypto_advisor::get_instance();
    auto hint = advisor->hintof_tls_group(group);
    auto name = hint->name;
    return_t ret = errorcode_t::success;
    binary_t share_alice;
    binary_t share_bob;
    binary_t sharedsecret_alice;
    binary_t sharedsecret_bob;
    // alice
    crypto_key keystore_alice;
    crypto_keyexchange keyexch_alice(group);

    size_t sharesize = hint->first.keysize + hint->second.keysize;
    size_t capsulesize = 0;
    if (kty_mlkem == hint->first.kty) {
        capsulesize = hint->first.capsulesize + hint->second.keysize;
    } else {
        capsulesize = hint->first.keysize + hint->second.capsulesize;
    }

    // For the client's share, the key_exchange value contains the pk output
    // of the corresponding KEM NamedGroup's KeyGen algorithm.
    ret = keyexch_alice.keygen(&keystore_alice, "alice", share_alice);
    _test_case.assert((errorcode_t::success == ret) && (sharesize == share_alice.size()), __FUNCTION__, "keygen %s (%zi)", name, share_alice.size());

    {
        _logger->write([&](basic_stream& dbs) -> void {
            dbs.println("alice %s", name);
            keystore_alice.for_each([&](const crypto_key_object* obj, void*) -> void { dump_key(obj->get_pkey(), &dbs, 15, 4, dump_notrunc); });
        });
    }

    // alice -> bob
    crypto_keyexchange keyexch_bob(group);
    // For the server's share, the key_exchange value contains the ct output
    // of the corresponding KEM NamedGroup's Encaps algorithm.
    ret = keyexch_bob.encaps(share_alice, share_bob, sharedsecret_bob);
    _test_case.assert((errorcode_t::success == ret) && (capsulesize == share_bob.size()), __FUNCTION__, "encaps %s (%zi)", name, share_bob.size());
    // bob -> alice
    ret = keyexch_alice.decaps(&keystore_alice, "alice", share_bob, sharedsecret_alice);
    _test_case.test(ret, __FUNCTION__, "decaps %s", name);

    {
        _logger->write([&](basic_stream& dbs) -> void {
            dbs << "alice " << base16_encode(sharedsecret_alice) << "\n";
            dbs << "bob   " << base16_encode(sharedsecret_bob) << "\n";
        });
    }
    _test_case.assert((errorcode_t::success == ret) && (sharedsecret_alice == sharedsecret_bob), __FUNCTION__, "keyexchange %s compare shared secret", name);
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
static void test_hybrid_keyshare_state_is_consistent() {
    _test_case.begin("hybrid key-share replacement and failure leave consistent key state");

    const auto group = tls_group_t::x25519mlkem768;
    auto advisor = crypto_advisor::get_instance();
    const auto hint = advisor->hintof_tls_group(group);
    _test_case.assert(nullptr != hint, __FUNCTION__, "resolve the hybrid group");
    if (nullptr == hint) {
        return;
    }

    crypto_key key;
    crypto_keyexchange keyexchange(group);
    binary_t share;
    return_t ret = keyexchange.keygen(&key, "hybrid", share);
    _test_case.test(ret, __FUNCTION__, "generate the initial hybrid key share");
    if (errorcode_t::success != ret) {
        return;
    }

    _test_case.assert(2 == key.size(), __FUNCTION__, "store exactly one key for each hybrid component");
    ret = keyexchange.keygen(&key, "hybrid", share);
    _test_case.test(ret, __FUNCTION__, "replace both components when regenerating the same hybrid group");
    if (errorcode_t::success != ret) {
        return;
    }
    _test_case.assert(2 == key.size(), __FUNCTION__, "do not accumulate duplicate secondary hybrid keys");

    key.remove_nid("hybrid", hint->second.nid);
    binary_t failed_share{0xAA};
    ret = keyexchange.keyshare(group, &key, "hybrid", failed_share);
    _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "reject a hybrid share when its secondary private key is missing");
    _test_case.assert(failed_share.empty(), __FUNCTION__, "discard the first component when the second component cannot be exported");
}
#endif

void test_keyexchange() {
    _test_case.begin("keyexchange");

    crypto_key replacement_key;
    crypto_keyexchange replacement_exchange(tls_group_t::secp256r1);
    binary_t replacement_share;
    return_t replacement_ret = replacement_exchange.keygen(&replacement_key, "same-group", replacement_share);
    _test_case.test(replacement_ret, __FUNCTION__, "generate an initial same-name key-exchange key");
    const size_t initial_key_count = replacement_key.size();
    replacement_ret = replacement_exchange.keygen(&replacement_key, "same-group", replacement_share);
    _test_case.test(replacement_ret, __FUNCTION__, "regenerate the same key-exchange group and KID");
    _test_case.assert((1 == initial_key_count) && (initial_key_count == replacement_key.size()), __FUNCTION__,
                      "crypto_keyexchange::keygen replaces the same KID and NID");

    test_keyexchange_ecdhe(tls_group_t::sect163k1);
    test_keyexchange_ecdhe(tls_group_t::sect163r1);
    test_keyexchange_ecdhe(tls_group_t::sect163r2);
    test_keyexchange_ecdhe(tls_group_t::sect193r1);
    test_keyexchange_ecdhe(tls_group_t::sect193r2);
    test_keyexchange_ecdhe(tls_group_t::sect233k1);
    test_keyexchange_ecdhe(tls_group_t::sect233r1);
    test_keyexchange_ecdhe(tls_group_t::sect239k1);
    test_keyexchange_ecdhe(tls_group_t::sect283k1);
    test_keyexchange_ecdhe(tls_group_t::sect283r1);
    test_keyexchange_ecdhe(tls_group_t::sect409k1);
    test_keyexchange_ecdhe(tls_group_t::sect409r1);
    test_keyexchange_ecdhe(tls_group_t::sect571k1);
    test_keyexchange_ecdhe(tls_group_t::sect571r1);
    test_keyexchange_ecdhe(tls_group_t::secp160k1);
    test_keyexchange_ecdhe(tls_group_t::secp160r1);
    test_keyexchange_ecdhe(tls_group_t::secp160r2);
    test_keyexchange_ecdhe(tls_group_t::secp192k1);
    test_keyexchange_ecdhe(tls_group_t::secp192r1);
    test_keyexchange_ecdhe(tls_group_t::secp224k1);
    test_keyexchange_ecdhe(tls_group_t::secp224r1);
    test_keyexchange_ecdhe(tls_group_t::secp256k1);
    test_keyexchange_ecdhe(tls_group_t::secp256r1);
    test_keyexchange_ecdhe(tls_group_t::secp384r1);
    test_keyexchange_ecdhe(tls_group_t::secp521r1);

    test_keyexchange_ecdhe(tls_group_t::x25519);
    test_keyexchange_ecdhe(tls_group_t::x448);

    test_keyexchange_ecdhe(tls_group_t::brainpoolP256r1);
    test_keyexchange_ecdhe(tls_group_t::brainpoolP384r1);
    test_keyexchange_ecdhe(tls_group_t::brainpoolP512r1);

    test_keyexchange_ecdhe(tls_group_t::brainpoolP256r1tls13);
    test_keyexchange_ecdhe(tls_group_t::brainpoolP384r1tls13);
    test_keyexchange_ecdhe(tls_group_t::brainpoolP512r1tls13);

    test_ffdhe_peer_public_value_range(tls_group_t::ffdhe2048);
    test_ffdhe_peer_public_value_range(tls_group_t::ffdhe3072);
    test_ffdhe_peer_public_value_range(tls_group_t::ffdhe4096);
    test_ffdhe_peer_public_value_range(tls_group_t::ffdhe6144);
    test_ffdhe_peer_public_value_range(tls_group_t::ffdhe8192);
    test_ffdhe_fixed_width_public_share(tls_group_t::ffdhe2048);
    test_ffdhe_fixed_width_public_share(tls_group_t::ffdhe3072);
    test_ffdhe_fixed_width_public_share(tls_group_t::ffdhe4096);
    test_ffdhe_fixed_width_public_share(tls_group_t::ffdhe6144);
    test_ffdhe_fixed_width_public_share(tls_group_t::ffdhe8192);
    test_keyexchange_ecdhe(tls_group_t::ffdhe2048);
    test_keyexchange_ecdhe(tls_group_t::ffdhe3072);
    test_keyexchange_ecdhe(tls_group_t::ffdhe4096);
    test_keyexchange_ecdhe(tls_group_t::ffdhe6144);
    test_keyexchange_ecdhe(tls_group_t::ffdhe8192);

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    test_hybrid_keyshare_state_is_consistent();
    test_keyexchange_mlkem(tls_group_t::mlkem512);
    test_keyexchange_mlkem(tls_group_t::mlkem768);
    test_keyexchange_mlkem(tls_group_t::mlkem1024);

    test_keyexchange_mlkem(tls_group_t::secp256r1mlkem768);
    test_keyexchange_mlkem(tls_group_t::secp384r1mlkem1024);
    test_keyexchange_mlkem(tls_group_t::x25519mlkem768);
#endif
}

void testcase_keyexchange() { test_keyexchange(); }
