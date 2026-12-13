/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   tls_session.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <atomic>
#include <cctype>
#include <hotplace/sdk/net/tls/tls_secret_buffer_guard.hpp>
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

tls_external_psk_store::~tls_external_psk_store() {
    critical_section_guard guard(_lock);
    for (auto& entry : _psks) {
        hotplace::detail::secure_clear_tls_buffer(entry.psk);
    }
    _psks.clear();
}

return_t tls_external_psk_store::store(const tls_external_psk& psk) {
    if (psk.identity.empty() || (psk.identity.size() > 0xffff) || (psk.psk.size() < 16)) {
        return errorcode_t::invalid_parameter;
    }

    bool hash_supported = (crypto::hash_algorithm_t::sha2_256 == psk.hash) || (crypto::hash_algorithm_t::sha2_384 == psk.hash);
    if (false == hash_supported) {
        return errorcode_t::invalid_parameter;
    }

    bool alpn_valid = psk.alpn.empty() || ((psk.alpn.size() >= 2) && (psk.alpn.size() <= 256) && (psk.alpn[0] == psk.alpn.size() - 1));
    if (false == alpn_valid) {
        return errorcode_t::invalid_parameter;
    }

    critical_section_guard guard(_lock);
    for (auto& active : _psks) {
        if (active.identity == psk.identity) {
            hotplace::detail::secure_clear_tls_buffer(active.psk);
            active = psk;
            return errorcode_t::success;
        }
    }
    _psks.emplace_back(psk);
    return errorcode_t::success;
}

std::vector<tls_external_psk> tls_external_psk_store::get() {
    critical_section_guard guard(_lock);
    return _psks;
}

bool tls_external_psk_store::find(const binary_t& identity, tls_external_psk& psk) {
    critical_section_guard guard(_lock);
    // A failed lookup must not leave a previously returned PSK in the caller's
    // reusable output object.
    hotplace::detail::secure_clear_tls_buffer(psk.psk);
    for (const auto& entry : _psks) {
        if (entry.identity == identity) {
            psk = entry;
            return true;
        }
    }
    return false;
}

void tls_external_psk_store::remove(const binary_t& identity) {
    critical_section_guard guard(_lock);
    for (auto it = _psks.begin(); it != _psks.end();) {
        if (it->identity == identity) {
            hotplace::detail::secure_clear_tls_buffer(it->psk);
            it = _psks.erase(it);
        } else {
            ++it;
        }
    }
}

tls_imported_psk_store::~tls_imported_psk_store() {
    critical_section_guard guard(_lock);
    for (auto& entry : _psks) {
        hotplace::detail::secure_clear_tls_buffer(entry.psk);
    }
    _psks.clear();
}

return_t tls_imported_psk_store::store(const tls_imported_psk& psk) {
    if (psk.identity.size() < 9 || (psk.identity.size() > 0xffff) || psk.psk.empty()) {
        return errorcode_t::invalid_parameter;
    }

    // The identity is the serialized ImportedIdentity, not an opaque local key.
    // Validate its complete length-delimited structure and keep its wire metadata
    // consistent with the fields used later for protocol and cipher-suite checks.
    size_t identity_offset = 0;
    auto read_u16 = [&psk, &identity_offset](uint16& value) -> bool {
        if (identity_offset + 2 > psk.identity.size()) {
            return false;
        }
        value = static_cast<uint16>((static_cast<uint16>(psk.identity[identity_offset]) << 8) | static_cast<uint16>(psk.identity[identity_offset + 1]));
        identity_offset += 2;
        return true;
    };
    uint16 external_identity_size = 0;
    if ((false == read_u16(external_identity_size)) || (0 == external_identity_size) || (identity_offset + external_identity_size > psk.identity.size())) {
        return errorcode_t::invalid_parameter;
    }
    identity_offset += external_identity_size;
    uint16 context_size = 0;
    if ((false == read_u16(context_size)) || (identity_offset + context_size + 4 != psk.identity.size())) {
        return errorcode_t::invalid_parameter;
    }
    identity_offset += context_size;
    uint16 encoded_protocol = 0;
    uint16 encoded_kdf = 0;
    if ((false == read_u16(encoded_protocol)) || (false == read_u16(encoded_kdf)) || (encoded_protocol != static_cast<uint16>(psk.target_protocol)) ||
        (encoded_kdf != static_cast<uint16>(psk.target_kdf))) {
        return errorcode_t::invalid_parameter;
    }

    size_t expected_psk_size = 0;
    bool target_metadata_valid = true;
    switch (psk.target_kdf) {
        case tls_psk_importer_kdf_t::hkdf_sha256:
            expected_psk_size = 32;
            target_metadata_valid = (crypto::hash_algorithm_t::sha2_256 == psk.target_hash);
            break;
        case tls_psk_importer_kdf_t::hkdf_sha384:
            expected_psk_size = 48;
            target_metadata_valid = (crypto::hash_algorithm_t::sha2_384 == psk.target_hash);
            break;
        default:
            target_metadata_valid = false;
            break;
    }
    if ((false == target_metadata_valid) || (expected_psk_size != psk.psk.size()) ||
        ((tls_version_t::tls1_3 != psk.target_protocol) && (tls_version_t::dtls1_3 != psk.target_protocol))) {
        return errorcode_t::invalid_parameter;
    }

    bool alpn_valid = psk.alpn.empty() || ((psk.alpn.size() >= 2) && (psk.alpn.size() <= 256) && (psk.alpn[0] == psk.alpn.size() - 1));
    if (false == alpn_valid) {
        return errorcode_t::invalid_parameter;
    }

    critical_section_guard guard(_lock);
    for (auto& active : _psks) {
        if (active.identity == psk.identity) {
            hotplace::detail::secure_clear_tls_buffer(active.psk);
            active = psk;
            return errorcode_t::success;
        }
    }
    _psks.emplace_back(psk);
    return errorcode_t::success;
}

std::vector<tls_imported_psk> tls_imported_psk_store::get() {
    critical_section_guard guard(_lock);
    return _psks;
}

bool tls_imported_psk_store::find(const binary_t& identity, tls_imported_psk& psk) {
    critical_section_guard guard(_lock);
    // A failed lookup must not leave a previously returned PSK in the caller's
    // reusable output object.
    hotplace::detail::secure_clear_tls_buffer(psk.psk);
    for (const auto& entry : _psks) {
        if (entry.identity == identity) {
            psk = entry;
            return true;
        }
    }
    return false;
}

void tls_imported_psk_store::remove(const binary_t& identity) {
    critical_section_guard guard(_lock);
    for (auto it = _psks.begin(); it != _psks.end();) {
        if (it->identity == identity) {
            hotplace::detail::secure_clear_tls_buffer(it->psk);
            it = _psks.erase(it);
        } else {
            ++it;
        }
    }
}

}  // namespace net
}  // namespace hotplace
