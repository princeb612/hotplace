/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_protection_calc_psk.cpp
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
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

return_t tls_protection::calc_psk_binder(tls_session* session, hash_algorithm_t psk_hash, const binary_t& binder_hash, binary_t& psk_binder, bool external_psk) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // RFC 8448 4.  Resumed 0-RTT Handshake

        auto advisor = crypto_advisor::get_instance();
        const hint_digest_t* hint_mac = advisor->hintof_digest(psk_hash);
        if ((nullptr == hint_mac) || (nullptr == hint_mac->fetchname) || (0 == hint_mac->digest_size)) {
            ret = errorcode_t::not_supported;
            __leave2;
        }

        openssl_kdf kdf;
        // RFC 8446 4.2.11.2: the binder hash is the hash associated with
        // the PSK. External PSKs use "ext binder"; resumption PSKs use "res binder".
        binary_t context_resumption_binder_key;
        const binary_t& secret_resumption_early = get_secrets().get(tls_secret_t::resumption_early);
        if ((binder_hash.size() != hint_mac->digest_size) || (secret_resumption_early.size() != hint_mac->digest_size)) {
            ret = errorcode_t::bad_format;
            __leave2;
        }
        // The empty transcript hash is specific to the PSK's hash. Do not
        // reuse a cached value that may belong to another ticket's suite.
        binary_t context_empty_hash;
        openssl_digest digest;
        ret = digest.digest(hint_mac->fetchname, binary_t(), context_empty_hash);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        const char* binder_label = external_psk ? "ext binder" : "res binder";
        ret = kdf.hkdf_expand_tls13_label(context_resumption_binder_key, hint_mac->fetchname, hint_mac->digest_size, secret_resumption_early, binder_label,
                                          context_empty_hash);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        // expanded
        binary_t context_resumption_finished_key;
        binary_t empty_ikm;
        ret = kdf.hkdf_expand_tls13_label(context_resumption_finished_key, hint_mac->fetchname, hint_mac->digest_size, context_resumption_binder_key, "finished",
                                          empty_ikm);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        // finished
        binary_t context_resumption_finished;
        openssl_mac mac;
        ret = mac.hmac(psk_hash, context_resumption_finished_key, binder_hash, context_resumption_finished);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        psk_binder = context_resumption_finished;

        // move
        get_secrets().assign(tls_secret_t::resumption_binder_hash, binder_hash);  // debug
        get_secrets().assign(tls_secret_t::resumption_binder_key, std::move(context_resumption_binder_key));
        get_secrets().assign(tls_secret_t::resumption_finished_key, std::move(context_resumption_finished_key));
        get_secrets().assign(tls_secret_t::resumption_finished, std::move(context_resumption_finished));
    }
    __finally2 {}

    return ret;
}

return_t tls_protection::calc_psk_binder(tls_session* session, const binary_t& binder_hash, binary_t& psk_binder, bool external_psk) {
    const tls_cipher_suite_t* hint_tls_alg = tls_advisor::get_instance()->hintof_cipher_suite(get_cipher_suite());
    if (nullptr == hint_tls_alg) {
        return errorcode_t::not_supported;
    }
    return calc_psk_binder(session, hint_tls_alg->mac, binder_hash, psk_binder, external_psk);
}

return_t tls_protection::calc_psk(tls_session* session, hash_algorithm_t psk_hash, const binary_t& binder_hash, const binary_t& psk_binder, bool external_psk) {
    binary_t expected_binder;
    return_t ret = calc_psk_binder(session, psk_hash, binder_hash, expected_binder, external_psk);
    if (errorcode_t::success == ret) {
        // The binder authenticates the ClientHello transcript. Compare equal-length
        // values in constant time so the first differing byte is not observable.
        if ((expected_binder.size() != psk_binder.size()) || (0 != CRYPTO_memcmp(expected_binder.data(), psk_binder.data(), expected_binder.size()))) {
            ret = errorcode_t::mismatch;
        }
    }
    return ret;
}

return_t tls_protection::calc_psk(tls_session* session, const binary_t& binder_hash, const binary_t& psk_binder, bool external_psk) {
    const tls_cipher_suite_t* hint_tls_alg = tls_advisor::get_instance()->hintof_cipher_suite(get_cipher_suite());
    if (nullptr == hint_tls_alg) {
        return errorcode_t::not_supported;
    }
    return calc_psk(session, hint_tls_alg->mac, binder_hash, psk_binder, external_psk);
}

return_t tls_protection::calc_resumption_master_secret_after_server_finished(tls_session* session) {
    return_t ret = errorcode_t::success;
    __try2 {
        if ((nullptr == session) || (session_type_t::tls != session->get_type()) || (false == is_kindof_tls1_3())) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        const uint32 status = session->get_session_status();
        if ((0 == (status & session_status_server_finished)) || (0 != (status & session_status_client_finished)) ||
            (0 != session->get_keyvalue().get(session_tls13_main_handshake_certificate_request))) {
            ret = errorcode_t::bad_request;
            __leave2;
        }

        const binary_t& secret_application = get_secrets().get(tls_secret_t::application);
        const binary_t& secret_client_handshake = get_secrets().get(tls_secret_t::c_hs_traffic);
        if (secret_application.empty() || secret_client_handshake.empty()) {
            ret = errorcode_t::not_ready;
            __leave2;
        }

        tls_advisor* tlsadvisor = tls_advisor::get_instance();
        crypto_advisor* advisor = crypto_advisor::get_instance();
        const tls_cipher_suite_t* hint_tls_alg = tlsadvisor->hintof_cipher_suite(get_cipher_suite());
        if (nullptr == hint_tls_alg) {
            ret = errorcode_t::not_supported;
            __leave2;
        }
        const hint_digest_t* hint_mac = advisor->hintof_digest(hint_tls_alg->mac);
        if ((nullptr == hint_mac) || (nullptr == hint_mac->fetchname) || (0 == hint_mac->digest_size)) {
            ret = errorcode_t::not_supported;
            __leave2;
        }
        const uint16 digest_size = static_cast<uint16>(hint_mac->digest_size);
        if ((secret_application.size() != digest_size) || (secret_client_handshake.size() != digest_size)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // The client Finished is predictable when the server did not request
        // certificate-based client authentication. Build a copy of the
        // transcript, including a required EndOfEarlyData when applicable,
        // then calculate and append the synthetic Finished. Never mutate the
        // live transcript; the real client messages will still arrive later.
        auto transcript = get_transcript_hash();
        if (nullptr == transcript) {
            ret = errorcode_t::not_ready;
            __leave2;
        }

        transcript_hash* simulated_transcript = transcript->dup();
        transcript->release();
        if (nullptr == simulated_transcript) {
            ret = errorcode_t::not_supported;
            __leave2;
        }

        // If 0-RTT was accepted, the client MUST send EndOfEarlyData before
        // Finished. Include it in the predicted transcript unless it has
        // already been received and committed to the live transcript.
        const auto& early_state = session->get_session_info(from_server).get_keyvalue();
        bool end_of_early_data_pending = (0 != early_state.get(session_early_data_accepted)) && (0 == early_state.get(session_early_data_finished));
        if (end_of_early_data_pending) {
            binary_t end_of_early_data = {static_cast<byte_t>(tls_handshake_type_t::end_of_early_data), 0x00, 0x00, 0x00};
            ret = simulated_transcript->update(end_of_early_data);
            if (errorcode_t::success != ret) {
                simulated_transcript->release();
                __leave2_trace(ret);
            }
        }

        // Finished verify_data is computed over the transcript as it will
        // stand immediately before the client's Finished message.
        binary_t client_finished_verify_data;
        binary_t transcript_before_finished;
        ret = simulated_transcript->digest(transcript_before_finished);
        if (errorcode_t::success != ret) {
            simulated_transcript->release();
            __leave2_trace(ret);
        }

        binary_t finished_key;
        binary_t empty_context;
        openssl_kdf kdf;
        ret = kdf.hkdf_expand_tls13_label(finished_key, hint_mac->fetchname, digest_size, secret_client_handshake, "finished", empty_context);
        if (errorcode_t::success != ret) {
            simulated_transcript->release();
            __leave2_trace(ret);
        }

        crypto_hmac_builder builder;
        crypto_hmac* hmac = builder.set(hint_tls_alg->mac).set(finished_key).build();
        if (nullptr == hmac) {
            simulated_transcript->release();
            ret = errorcode_t::not_supported;
            __leave2;
        }
        ret = hmac->mac(transcript_before_finished, client_finished_verify_data);
        hmac->release();
        if (errorcode_t::success != ret) {
            simulated_transcript->release();
            __leave2_trace(ret);
        }
        if (client_finished_verify_data.size() != digest_size) {
            simulated_transcript->release();
            ret = errorcode_t::internal_error;
            __leave2;
        }

        binary_t client_finished_message;
        client_finished_message.push_back(static_cast<byte_t>(tls_handshake_type_t::finished));
        binary_append24(client_finished_message, digest_size, hton32);
        binary_append(client_finished_message, client_finished_verify_data);

        binary_t context_hash;
        ret = simulated_transcript->update(client_finished_message);
        if (errorcode_t::success == ret) {
            ret = simulated_transcript->digest(context_hash);
        }
        simulated_transcript->release();
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }

        binary_t secret_resumption_master;
        ret = kdf.hkdf_expand_tls13_label(secret_resumption_master, hint_mac->fetchname, digest_size, secret_application, "res master", context_hash);
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);
        }
        get_secrets().assign(tls_secret_t::res_master, std::move(secret_resumption_master));
    }
    __finally2 {}
    return ret;
}

return_t tls_protection::calc_resumption_ticket_psk(const binary_t& ticket_nonce, binary_t& ticket_psk) {
    return_t ret = errorcode_t::success;
    __try2 {
        const binary_t& secret_resumption_master = get_secrets().get(tls_secret_t::res_master);
        if (secret_resumption_master.empty()) {
            ret = errorcode_t::not_found;
            __leave2;
        }
        auto tlsadvisor = tls_advisor::get_instance();
        auto advisor = crypto_advisor::get_instance();
        const tls_cipher_suite_t* hint_tls_alg = tlsadvisor->hintof_cipher_suite(get_cipher_suite());
        if (nullptr == hint_tls_alg) {
            ret = errorcode_t::not_supported;
            __leave2;
        }
        const hint_digest_t* hint_mac = advisor->hintof_digest(hint_tls_alg->mac);
        if (nullptr == hint_mac) {
            ret = errorcode_t::not_supported;
            __leave2;
        }

        // RFC 8446 4.6.1: the ticket PSK is the HKDF-Expand-Label output.
        openssl_kdf kdf;
        ret = kdf.hkdf_expand_tls13_label(ticket_psk, hint_mac->fetchname, hint_mac->digest_size, secret_resumption_master, "resumption", ticket_nonce);
    }
    __finally2 {}
    return ret;
}

return_t tls_protection::calc_resumption_early_secret(const binary_t& psk, hash_algorithm_t psk_hash, binary_t& early_secret) {
    auto advisor = crypto_advisor::get_instance();
    const hint_digest_t* hint_mac = advisor->hintof_digest(psk_hash);
    if ((nullptr == hint_mac) || (nullptr == hint_mac->fetchname) || (0 == hint_mac->digest_size)) {
        return errorcode_t::not_supported;
    }
    binary_t zero_salt(hint_mac->digest_size, 0);
    openssl_kdf kdf;
    return kdf.hmac_kdf_extract(early_secret, hint_mac->fetchname, zero_salt, psk);
}

return_t tls_protection::calc_resumption_early_secret(const binary_t& psk, binary_t& early_secret) {
    const tls_cipher_suite_t* hint_tls_alg = tls_advisor::get_instance()->hintof_cipher_suite(get_cipher_suite());
    if (nullptr == hint_tls_alg) {
        return errorcode_t::not_supported;
    }
    return calc_resumption_early_secret(psk, hint_tls_alg->mac, early_secret);
}

return_t tls_protection::calc_resumption_psk(const binary_t& ticket_nonce) {
    binary_t early_secret;
    return_t ret = calc_resumption_psk(ticket_nonce, early_secret);
    if (errorcode_t::success == ret) {
        get_secrets().assign(tls_secret_t::resumption_early, std::move(early_secret));
    }
    return ret;
}

return_t tls_protection::calc_resumption_psk(const binary_t& ticket_nonce, binary_t& resumption_psk) {
    binary_t ticket_psk;
    return_t ret = calc_resumption_ticket_psk(ticket_nonce, ticket_psk);
    if (errorcode_t::success == ret) {
        ret = calc_resumption_early_secret(ticket_psk, resumption_psk);
    }
    return ret;
}

}  // namespace net
}  // namespace hotplace
