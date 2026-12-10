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
#include <hotplace/sdk/net/tls/tls_session.hpp>

namespace hotplace {
namespace net {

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
            it = _psks.erase(it);
        } else {
            ++it;
        }
    }
}

}  // namespace net
}  // namespace hotplace
