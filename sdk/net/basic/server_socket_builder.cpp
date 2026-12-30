/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   server_socket_builder.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/net/basic/openssl/openssl_dtls_server_socket.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_server_socket_adapter.hpp>
#include <hotplace/sdk/net/basic/openssl/openssl_tls_server_socket.hpp>
#include <hotplace/sdk/net/basic/server_socket_builder.hpp>
#include <hotplace/sdk/net/basic/trial/trial_dtls_server_socket.hpp>
#include <hotplace/sdk/net/basic/trial/trial_quic_server_socket.hpp>
#include <hotplace/sdk/net/basic/trial/trial_server_socket_adapter.hpp>
#include <hotplace/sdk/net/basic/trial/trial_tls_server_socket.hpp>
#include <hotplace/sdk/net/tls/sdk.hpp>

namespace hotplace {
namespace net {

server_socket_builder::server_socket_builder() : _verify(0), _group_policy(tls_group_policy_t::unrestricted) {}

server_socket_builder& server_socket_builder::set(uint32 scheme) {
    _scheme = scheme;
    return *this;
}

server_socket_builder& server_socket_builder::set_certificate(const std::string& server_cert, const std::string& server_key) {
    _server_cert = server_cert;
    _server_key = server_key;
    return *this;
}
server_socket_builder& server_socket_builder::set_ciphersuites(const std::string& cipher_suites) {
    _cipher_suites = cipher_suites;
    return *this;
}
server_socket_builder& server_socket_builder::set_groups(const std::string& groups) {
    _groups = groups;
    return *this;
}

server_socket_builder& server_socket_builder::set_group_policy(tls_group_policy_t policy) {
    _group_policy = policy;
    return *this;
}
server_socket_builder& server_socket_builder::set_verify(int verify_peer) {
    _verify = verify_peer;
    return *this;
}

server_socket* server_socket_builder::build() {
    server_socket* svrsocket = nullptr;
    bool release_socket = false;
    __try2 {
        auto scheme = get_scheme();
        auto socket_scheme = socket_scheme_mask & scheme;
        auto powered_by = socket_scheme_mask_powered_by & scheme;
        auto secure = socket_scheme_mask_secure & scheme;
        uint32 ossl_flags = 0;
        tls_version_t trial_minspec = tls1_2;
        tls_version_t trial_maxspec = tls1_2;

        if (secure && (socket_scheme_trial == powered_by)) {
            if ((tls_group_policy_t::unrestricted != _group_policy) && (tls_group_policy_t::restricted != _group_policy) &&
                (tls_group_policy_t::deny_all != _group_policy)) {
                __leave2;
            }
            if ((tls_group_policy_t::restricted == _group_policy) && _groups.empty()) {
                __leave2;
            }
        }

        switch (powered_by) {
            case socket_scheme_openssl: {
                if (socket_scheme_tls1_2 & scheme) {
                    ossl_flags |= tlscontext_flag_allow_tls1_2;
                }
                if (socket_scheme_tls1_3 & scheme) {
                    ossl_flags |= tlscontext_flag_allow_tls1_3;
                }
            } break;
            case socket_scheme_trial: {
                if (socket_scheme_tls1_2 & scheme) {
                    trial_minspec = tls1_2;
                    if (socket_scheme_tls1_3 & scheme) {
                        trial_maxspec = tls1_3;
                    } else {
                        trial_maxspec = tls1_2;
                    }
                } else if (socket_scheme_tls1_3 & scheme) {
                    trial_minspec = tls1_3;
                    trial_maxspec = tls1_3;
                } else {
                    trial_minspec = tls1_2;
                    trial_maxspec = tls1_3;
                }
            } break;
        }

        switch (socket_scheme) {
            case socket_scheme_tcp: {
                svrsocket = new naive_tcp_server_socket;
            } break;
            case socket_scheme_udp: {
                svrsocket = new naive_udp_server_socket;
            } break;
            case socket_scheme_tls: {
                switch (powered_by) {
                    case socket_scheme_openssl: {
                        openssl_tls_context ctx(tlscontext_flag_tls | ossl_flags, _server_cert.c_str(), _server_key.c_str());
                        auto tls = new openssl_tls(&ctx);
                        svrsocket = new openssl_tls_server_socket(tls);
                        tls->release();  // Transfer the builder's initial reference to the server socket.
                        ctx.set_cipher_list(_cipher_suites.c_str());
                        if (false == _groups.empty()) {
                            return_t ret = ctx.set_group_list_checked(_groups.c_str());
                            if (errorcode_t::success != ret) {
                                release_socket = true;
                                __leave2;
                            }
                        }
                        ctx.set_verify(_verify);
                    } break;
                    case socket_scheme_trial: {
                        auto trial_socket = new trial_tls_server_socket(trial_minspec, trial_maxspec);
                        trial_socket->set_lightweight_session(true);
                        svrsocket = trial_socket;
                    } break;
                }
            } break;
            case socket_scheme_dtls: {
                switch (powered_by) {
                    case socket_scheme_openssl: {
                        openssl_tls_context ctx(tlscontext_flag_dtls | ossl_flags, _server_cert.c_str(), _server_key.c_str());
                        auto tls = new openssl_tls(&ctx);
                        svrsocket = new openssl_dtls_server_socket(tls);
                        tls->release();  // Transfer the builder's initial reference to the server socket.
                        ctx.set_cipher_list(_cipher_suites.c_str());
                        if (false == _groups.empty()) {
                            return_t ret = ctx.set_group_list_checked(_groups.c_str());
                            if (errorcode_t::success != ret) {
                                release_socket = true;
                                __leave2;
                            }
                        }
                        ctx.set_verify(_verify);
                    } break;
                    case socket_scheme_trial: {
                        auto trial_socket = new trial_dtls_server_socket(trial_minspec, trial_maxspec);
                        trial_socket->set_lightweight_session(true);
                        svrsocket = trial_socket;
                    } break;
                }
            } break;
            case socket_scheme_quic:
            case socket_scheme_quic2: {
                switch (powered_by) {
                    case socket_scheme_openssl: {
                        // not supported
                    } break;
                    case socket_scheme_trial: {
                        auto trial_socket = new trial_quic_server_socket;
                        trial_socket->set_lightweight_session(true);
                        svrsocket = trial_socket;
                    } break;
                }
            } break;
        }

        if ((nullptr != svrsocket) && secure && (socket_scheme_trial == powered_by)) {
            auto tlsadvisor = tls_advisor::get_instance();
            return_t ret = errorcode_t::success;
            if (tls_group_policy_t::restricted == _group_policy) {
                ret = tlsadvisor->set_tls_groups(_groups.c_str());
            }
            if (errorcode_t::success == ret) {
                ret = tlsadvisor->set_tls_group_policy(_group_policy);
            }
            if (errorcode_t::success == ret) {
                ret = tlsadvisor->set_ciphersuites(_cipher_suites.c_str());
            }
            if (errorcode_t::success != ret) {
                release_socket = true;
                __leave2;
            }
            load_certificate(_server_cert.c_str(), _server_key.c_str(), nullptr);
        }
    }
    __finally2 {
        if (release_socket && (nullptr != svrsocket)) {
            svrsocket->release();
            svrsocket = nullptr;
        }
    }
    return svrsocket;
}

server_socket_adapter* server_socket_builder::build_adapter() {
    server_socket_adapter* adapter = nullptr;
    __try2 {
        auto scheme = get_scheme();
        auto powered_by = socket_scheme_mask_powered_by & scheme;
        switch (powered_by) {
            case socket_scheme_openssl: {
                adapter = new openssl_server_socket_adapter;
            } break;
            case socket_scheme_trial: {
                adapter = new trial_server_socket_adapter;
            } break;
        }
    }
    __finally2 {}
    return adapter;
}

uint32 server_socket_builder::get_scheme() const { return _scheme; }

}  // namespace net
}  // namespace hotplace
