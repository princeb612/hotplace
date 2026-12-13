/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_protection_calc_finished.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/basic/dump_memory.hpp>
#include <hotplace/sdk/base/nostd/binary.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/crypto/advisor/crypto_advisor.hpp>
#include <hotplace/sdk/crypto/basic/crypto_aead.hpp>
#include <hotplace/sdk/crypto/basic/crypto_hash.hpp>
#include <hotplace/sdk/crypto/basic/crypto_hmac.hpp>
#include <hotplace/sdk/crypto/basic/evp_pkey.hpp>
#include <hotplace/sdk/crypto/basic/openssl_ecdh.hpp>
#include <hotplace/sdk/crypto/basic/openssl_hash.hpp>
#include <hotplace/sdk/crypto/basic/openssl_kdf.hpp>
#include <hotplace/sdk/crypto/basic/transcript_hash.hpp>
#include <hotplace/sdk/net/tls/tls_advisor.hpp>
#include <hotplace/sdk/net/tls/tls_protection.hpp>
#include <hotplace/sdk/net/tls/tls_secret_buffer_guard.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

return_t tls_protection::calc_finished(tls_direction_t dir, hash_algorithm_t alg, uint16 dlen, tls_secret_t& typeof_secret, binary_t& maced,
                                       tls_secret_t secret_override) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (hash_algorithm_t{} == alg) {
            ret = errorcode_t::unknown;
            __leave2;
        }
        tls_advisor* tlsadvisor = tls_advisor::get_instance();

        // auto cs = get_cipher_suite();
        // const tls_cipher_suite_t *hint = tlsadvisor->hintof_cipher_suite(cs);

        // https://tls13.xargs.org/#server-handshake-finished/annotated
        binary_t fin_hash;
        auto hash = get_transcript_hash();
        if (hash) {
            hash->digest(fin_hash);
            hash->release();
        }

        // calculate finished "tls13 finished"
        // fin_key : expanded
        // finished == maced

        binary_t fin_key;
        const bool lightweight = (nullptr != _session) && (0 != _session->get_keyvalue().get(session_conf_lightweight_session));
        hotplace::detail::tls_secret_buffer_guard finished_buffers(lightweight);
        finished_buffers.watch(fin_key);
        if (is_kindof_tls1_3()) {
            if (tls_secret_t::unknown != secret_override) {
                typeof_secret = secret_override;
            } else if (is_serverinitiated(dir)) {
                typeof_secret = tls_secret_t::s_hs_traffic;
            } else if (is_clientinitiated(dir)) {
                typeof_secret = tls_secret_t::c_hs_traffic;
            }
            const binary_t& ht_secret = get_secrets().get(typeof_secret);
            hash_algorithm_t hashalg = tlsadvisor->algof_hash(get_cipher_suite());
            openssl_kdf kdf;
            binary_t context;
            if (is_kindof_dtls()) {
                ret = kdf.hkdf_expand_dtls13_label(fin_key, hashalg, dlen, ht_secret, "finished", context);
            } else {
                ret = kdf.hkdf_expand_tls13_label(fin_key, hashalg, dlen, ht_secret, "finished", context);
            }
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }
            crypto_hmac_builder builder;
            crypto_hmac* hmac = builder.set(hashalg).set(fin_key).build();
            if (nullptr == hmac) {
                ret = errorcode_t::not_supported;
                __leave2_trace(ret);
            }
            ret = hmac->mac(fin_hash, maced);
            hmac->release();
            if (errorcode_t::success != ret) {
                __leave2_trace(ret);
            }
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                    dbs.println("> finished");
                    dbs.println("  key   %s", base16_encode(fin_key).c_str());
                    dbs.println("  hash  %s", base16_encode(fin_hash).c_str());
                    dbs.println("  maced %s", base16_encode(maced).c_str());
                });
            }
#endif
        } else {
            binary_t seed;
            if (is_clientinitiated(dir)) {
                binary_append(seed, "client finished");
            } else if (is_serverinitiated(dir)) {
                binary_append(seed, "server finished");
            }
            binary_append(seed, fin_hash);

            typeof_secret = tls_secret_t::master;
            const binary_t& fin_key = get_secrets().get(typeof_secret);

            crypto_hmac_builder builder;
            auto hmac = builder.set(alg).set(fin_key).build();
            if (nullptr == hmac) {
                ret = errorcode_t::not_supported;
                __leave2_trace(ret);
            }
            size_t size_maced = 12;
            binary_t temp = seed;
            binary_t atemp;
            binary_t ptemp;
            hotplace::detail::tls_secret_buffer_guard prf_buffers(lightweight);
            prf_buffers.watch(temp);
            prf_buffers.watch(atemp);
            prf_buffers.watch(ptemp);
            while (maced.size() < size_maced) {
                ret = hmac->mac(temp, atemp);
                if (errorcode_t::success != ret) {
                    hmac->release();
                    __leave2_trace(ret);
                }
                hmac->update(atemp).update(seed).finalize(ptemp);
                binary_append(maced, ptemp);
                temp = atemp;
            }
            hmac->release();
            if (lightweight && (maced.size() > size_maced)) {
                volatile byte_t* data = maced.data();
                for (size_t i = size_maced; i < maced.size(); ++i) data[i] = 0;
            }
            maced.resize(size_maced);
#if defined DEBUG
            if (istraceable(trace_category_t::trace_category_net)) {
                trace_debug_event(trace_category_t::trace_category_net, trace_event_t::trace_event_tls_protection, [&](basic_stream& dbs) -> void {
                    dbs.println("> finished");
                    dbs.println("  key   %s", base16_encode(fin_key).c_str());
                    dbs.println("  hash  %s", base16_encode(fin_hash).c_str());
                    dbs.println("  maced %s", base16_encode(maced).c_str());
                });
            }
#endif
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace net
}  // namespace hotplace
