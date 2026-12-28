/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   digest_access_authentication_provider.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 2617 HTTP Authentication: Basic and Digest Access Authentication
 *  RFC 7616 HTTP Digest Access Authentication
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/string/string.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/net/http/auth/digest_access_authentication_provider.hpp>
#include <hotplace/sdk/net/http/auth/rfc2617_digest.hpp>
#include <hotplace/sdk/net/http/http_authentication_provider.hpp>
#include <hotplace/sdk/net/http/http_authentication_resolver.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>
#include <hotplace/sdk/net/http/http_response.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>

namespace hotplace {
namespace net {

static inline bool digest_algorithm_supported(const std::string& algorithm) {
    return ("MD5" == algorithm) || ("MD5-sess" == algorithm) || ("SHA-256" == algorithm) || ("SHA-256-sess" == algorithm) || ("SHA-512-256" == algorithm) ||
           ("SHA-512-256-sess" == algorithm);
}

static inline bool digest_qop_supported(const std::string& options, const std::string& qop) {
    if (("auth" != qop) && ("auth-int" != qop)) {
        return false;
    }

    size_t begin = 0;
    while (begin <= options.size()) {
        const size_t end = options.find(',', begin);
        std::string option = options.substr(begin, (std::string::npos == end) ? std::string::npos : end - begin);
        ltrim(rtrim(option));
        if (option == qop) {
            return true;
        }
        if (std::string::npos == end) {
            break;
        }
        begin = end + 1;
    }
    return false;
}

static inline bool digest_qop_options_valid(const std::string& options) {
    if (options.empty()) {
        return true;
    }

    size_t begin = 0;
    while (begin <= options.size()) {
        const size_t end = options.find(',', begin);
        std::string option = options.substr(begin, (std::string::npos == end) ? std::string::npos : end - begin);
        ltrim(rtrim(option));
        if (("auth" != option) && ("auth-int" != option)) {
            return false;
        }
        if (std::string::npos == end) {
            break;
        }
        begin = end + 1;
    }
    return true;
}

digest_access_authentication_provider::digest_access_authentication_provider(const std::string& realm)
    : http_authentication_provider(realm), _qop("auth, auth-int"), _userhash(false) {}

digest_access_authentication_provider::digest_access_authentication_provider(const std::string& realm, const char* algorithm, const char* qop, bool userhash)
    : http_authentication_provider(realm) {
    set_algorithm(algorithm);
    set_qop(qop);
    set_userhash(userhash);
}

digest_access_authentication_provider::digest_access_authentication_provider(const std::string& realm, const std::string& algorithm, const std::string& qop,
                                                                             bool userhash)
    : http_authentication_provider(realm), _algorithm(algorithm), _qop(qop), _userhash(userhash) {}

digest_access_authentication_provider::~digest_access_authentication_provider() {}

bool digest_access_authentication_provider::try_auth(http_authentication_resolver* resolver, network_session* session, http_request* request, http_response* response) {
    bool ret_value = false;
    __try2 {
        if (nullptr == resolver || nullptr == session || nullptr == request) {
            __leave2;
        }

        // Authorization: Digest username="test", realm="Protected", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", uri="/login",
        // response="dc17f5db4addad1490b3f565064c3621", opaque="5ccc069c403ebaf9f0171e9517f40e41", qop=auth, nc=00000001, cnonce="3ceef920aacfb49e"
        // Authorization is a singleton field; reject repeated field lines before selecting a scheme.
        const auto authorization_fields = request->get_http_header().get_all("Authorization");
        if (1 != authorization_fields.size()) {
            __leave2;
        }

        std::string token_scheme;
        request->get_http_header().get_token("Authorization", 0, token_scheme);

        if (http_authentication_scheme_equal(token_scheme, "Digest")) {
            ret_value = resolver->digest_authenticate(this, session, request, response);
        }
    }
    __finally2 {}
    return ret_value;
}

return_t digest_access_authentication_provider::request_auth(network_session* session, http_request* request, http_response* response) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == request || nullptr == response) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        const std::string configured_algorithm = get_algorithm();
        const std::string challenge_algorithm = configured_algorithm.empty() ? "MD5" : configured_algorithm;
        const std::string qop_options = get_qop();
        if ((false == digest_algorithm_supported(challenge_algorithm)) || (false == digest_qop_options_valid(qop_options)) ||
            (qop_options.empty() && ends_with(challenge_algorithm, "-sess"))) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        response->close();
        response->get_http_header().clear();

        openssl_prng prng;
        std::string nonce;
        std::string opaque;

        nonce = prng.nonce(16, encoding_t::encoding_base16);
        opaque = prng.nonce(16, encoding_t::encoding_base16);
        session->get_session_data()->set("nonce", nonce);    // should be uniquely generated each time a 401 response is made
        session->get_session_data()->set("opaque", opaque);  // should be returned by the client unchanged in the Authorization header of subsequent requests

        basic_stream cred;
        cred << "Digest realm=\"" << get_realm() << "\", nonce=\"" << nonce << "\", opaque=\"" << opaque << "\"";
        if (false == get_qop().empty()) {
            cred << ", qop=\"" << get_qop() << "\"";
        }
        if (false == get_algorithm().empty()) {
            cred << ", algorithm=" << get_algorithm();
        }
        if (get_userhash()) {
            cred << ", userhash=true";
        }
        response->get_http_header().add("WWW-Authenticate", cred.c_str());

        int status_code = 401;
        std::string body = format("<html><body>%i %s</body></html>", status_code, http_resource::get_instance()->load(status_code).c_str());
        response->compose(status_code, "text/html", body.c_str());
    }
    __finally2 {}
    return ret;
}

return_t digest_access_authentication_provider::prepare_digest_access(network_session* session, http_request* request, http_response* response, skey_value& kv) {
    return_t ret = errorcode_t::mismatch;
    __try2 {
        if (nullptr == session || nullptr == request || nullptr == response) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        std::string opaque_session;
        session->get_session_data()->query("opaque", opaque_session);

        if (false == opaque_session.empty()) {
            std::string challenge = get_challenge(request);
            // Digest auth-param names are case-insensitive; normalize the empty output map.
            kv.clear();
            kv.set(0);
            http_header::to_keyvalue(challenge, kv);

            // RFC 7616 3.4.6: validate the Digest uri only after the
            // Authorization directives have been parsed into kv.
            const std::string request_target = request->get_http_uri().get_uri();
            if (kv.get("uri") != request_target) {
                ret = errorcode_t::mismatch;
                __leave2;
            }

            if (kv.get("nonce") != session->get_session_data()->get("nonce")) {
                __leave2;
            }
            if (kv.get("opaque") != opaque_session) {
                __leave2;
            }
            if (kv.get("realm") != get_realm()) {
                __leave2;
            }
            if (get_userhash() && ("true" != kv.get("userhash"))) {
                __leave2;
            }

            // RFC 7616: when the challenge advertises qop-options, the response
            // must select one of them and include cnonce plus an eight-digit nc.
            // The no-qop form is retained only for an explicitly configured
            // RFC 2617 compatibility challenge.
            const std::string qop = kv.get("qop");
            const std::string cnonce = kv.get("cnonce");
            const std::string nc = kv.get("nc");
            const bool has_cnonce = kv.exist("cnonce");
            const bool has_nc = kv.exist("nc");
            const bool has_algorithm = kv.exist("algorithm");

            const std::string configured_algorithm = get_algorithm();
            const std::string challenge_algorithm = configured_algorithm.empty() ? "MD5" : configured_algorithm;
            const std::string request_algorithm = has_algorithm ? kv.get("algorithm") : "MD5";
            if (false == digest_algorithm_supported(challenge_algorithm) || (request_algorithm != challenge_algorithm)) {
                __leave2;
            }
            const bool session_algorithm = ends_with(challenge_algorithm, "-sess");

            const std::string qop_options = get_qop();
            if (qop_options.empty()) {
                // The explicit no-qop profile is retained for RFC 2617 compatibility.
                // A qop value cannot be accepted unless the challenge advertised it.
                if ((false == qop.empty()) || has_nc || has_cnonce || session_algorithm) {
                    __leave2;
                }
            } else if (qop.empty() || (false == digest_qop_supported(qop_options, qop))) {
                // RFC 7616 requires the selected qop to be one of the challenge options.
                __leave2;
            }

            if (has_cnonce) {
                if (cnonce.empty()) {
                    __leave2;
                }
                bool valid_cnonce = true;
                for (unsigned char ch : cnonce) {
                    if ((0x20 > ch) || (0x7e < ch)) {
                        valid_cnonce = false;
                        break;
                    }
                }
                if (false == valid_cnonce) {
                    __leave2;
                }
            }

            if (false == qop.empty()) {
                if ((false == has_cnonce) || (false == has_nc) || (8 != nc.size())) {
                    __leave2;
                }
                bool valid_nc = true;
                for (unsigned char ch : nc) {
                    if (false == ascii::isxdigit(ch)) {
                        valid_nc = false;
                        break;
                    }
                }
                if (false == valid_nc) {
                    __leave2;
                }
            }

            ret = errorcode_t::success;
        }
    }
    __finally2 {}
    return ret;
}

return_t digest_access_authentication_provider::auth_digest_access(network_session* session, http_request* request, http_response* response, skey_value& kv) {
    return_t ret = errorcode_t::mismatch;
    __try2 {
        if (nullptr == session || nullptr == request || nullptr == response) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // RFC 7616 3.4.6: the Digest uri directive must identify the
        // same resource as the request-target carried by the HTTP request.
        const std::string request_target = request->get_http_uri().get_uri();
        if (kv.get("uri") != request_target) {
            ret = errorcode_t::mismatch;
            __leave2;
        }

        std::string hashalg = get_algorithm();
        if (hashalg.empty()) {
            hashalg = "MD5";
        }
        const std::string alg = kv.get("algorithm").empty() ? hashalg : kv.get("algorithm");
        const std::string qop = kv.get("qop");

        rfc2617_digest dgst_a1;
        rfc2617_digest dgst_a2;
        rfc2617_digest dgst_sequence;
        std::string digest_ha1;
        std::string digest_ha2;

        // RFC 2617 3.2.2.2 A1
        dgst_a1.clear().add(kv.get("username")).add(":").add(get_realm()).add(":").add(kv.get("password")).digest(hashalg);
        if (ends_with(alg, "-sess")) {
            digest_ha1 = dgst_a1.add(":").add(kv.get("nonce")).add(":").add(kv.get("cnonce")).digest(hashalg).get();
        } else {
            digest_ha1 = dgst_a1.get();
        }

        // RFC 2617 3.2.2.3 A2
        // If the qop parameter's value is "auth" or is unspecified
        //      A2       = Method ":" digest-uri-value
        // If the qop value is "auth-int"
        //      A2       = Method ":" digest-uri-value ":" H(entity-body)
        dgst_a2.clear().add(request->get_method()).add(":").add(kv.get("uri"));
        if ("auth-int" == qop) {
            // RFC 2616 Hypertext Transfer Protocol -- HTTP/1.1
            // 7.2 Entity Body
            rfc2617_digest entity_dgst;
            entity_dgst.add(request->get_content()).digest(hashalg);
            dgst_a2.add(":").add(entity_dgst.get());
        }
        digest_ha2 = dgst_a2.digest(hashalg).get();

        // RFC 2617 3.2.2.1 Request-Digest
        // RFC 7616 3.4.1.  Response
        //      If the qop value is "auth" or "auth-int":
        //          request-digest  = <"> < KD ( H(A1),     unq(nonce-value)
        //                                              ":" nc-value
        //                                              ":" unq(cnonce-value)
        //                                              ":" unq(qop-value)
        //                                              ":" H(A2)
        //                                      ) <">
        //
        //      If the "qop" directive is not present
        //          request-digest  =
        //             <"> < KD ( H(A1), unq(nonce-value) ":" H(A2) ) >
        //             <">

        std::string digest_response;
        dgst_sequence.clear().add(digest_ha1).add(":").add(kv.get("nonce"));
        if (("auth" == qop) || ("auth-int" == qop)) {
            dgst_sequence.add(":").add(kv.get("nc")).add(":").add(kv.get("cnonce")).add(":").add(kv.get("qop"));
        }
        dgst_sequence.add(":").add(digest_ha2);
        digest_response = dgst_sequence.digest(hashalg).get();

        // if (1) {
        //     printf("* a1 %s -> %s\n", dgst_a1.get_sequence().c_str(), digest_ha1.c_str());
        //     printf("* a2 %s -> %s\n", dgst_a2.get_sequence().c_str(), digest_ha2.c_str());
        //     printf("* resp %s -> %s\n", dgst_sequence.get_sequence().c_str(), digest_response.c_str());
        // }

        if (digest_response == kv.get("response")) {
            if (false == qop.empty()) {
                // RFC 7616 3.4.1: the nonce-count is unique for a username and
                // server nonce. Insert only after the response digest is valid,
                // so an unauthenticated request cannot consume a legitimate count.
                std::string normalized_nc = kv.get("nc");
                for (char& ch : normalized_nc) {
                    if (('A' <= ch) && ('F' >= ch)) {
                        ch = static_cast<char>(ch - 'A' + 'a');
                    }
                }

                const std::string username = kv.get("username");
                const std::string realm = get_realm();
                rfc2617_digest nonce_count_digest;
                nonce_count_digest.add(std::to_string(realm.size()))
                    .add(":")
                    .add(realm)
                    .add(":")
                    .add(kv.get("nonce"))
                    .add(":")
                    .add(std::to_string(username.size()))
                    .add(":")
                    .add(username)
                    .add(":")
                    .add(normalized_nc)
                    .digest("SHA-256");
                const std::string nonce_count_key = "digest-nc-" + nonce_count_digest.get();
                return_t nonce_count_result = session->get_session_data()->set(nonce_count_key, "1", key_value_mode_t::kv_keep);
                if (errorcode_t::success != nonce_count_result) {
                    if (errorcode_t::already_exist != nonce_count_result) {
                        ret = nonce_count_result;
                    }
                    __leave2;
                }
            }

            ret = errorcode_t::success;

            // RFC2617 3.2.3 The Authentication-Info Header
            // If the nextnonce field is present the client SHOULD use it when constructing the Authorization header for its next request.
            // but ... chrome, edge don't use nextnonce
#if 0
            std::string nextnonce;
            basic_stream auth_info;
            openssl_prng prng;
            nextnonce = prng.nonce(16);
            auth_info << "nextnonce=\"" << nextnonce << "\"";
            if(qop.size()) {
                auth_info << ", qop=" << qop;
            }
            response->get_http_header().add("Authentication-Info", auth_info.c_str());
            // session->get_session_data()->set("nonce", nextnonce);
#endif
        }
    }
    __finally2 {}

    return ret;
}

digest_access_authentication_provider& digest_access_authentication_provider::set_algorithm(const char* algorithm) {
    if (algorithm) {
        _algorithm = algorithm;
    }
    return *this;
}

digest_access_authentication_provider& digest_access_authentication_provider::set_qop(const char* qop) {
    if (qop) {
        _qop = qop;
    }
    return *this;
}

digest_access_authentication_provider& digest_access_authentication_provider::set_userhash(bool enable) {
    _userhash = enable;
    return *this;
}

std::string digest_access_authentication_provider::get_algorithm() { return _algorithm; }

std::string digest_access_authentication_provider::get_qop() { return _qop; }

bool digest_access_authentication_provider::get_userhash() { return _userhash; }

}  // namespace net
}  // namespace hotplace
