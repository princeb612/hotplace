/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   bearer_authentication_provider.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/keyvalue.hpp>
#include <hotplace/sdk/base/string/string.hpp>
#include <hotplace/sdk/net/http/auth/bearer_authentication_provider.hpp>
#include <hotplace/sdk/net/http/http_authentication_resolver.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_resource.hpp>
#include <hotplace/sdk/net/http/http_response.hpp>

namespace hotplace {
namespace net {

namespace {

bool bearer_b64token_character(unsigned char ch) {
    return ((ch >= 'A') && (ch <= 'Z')) || ((ch >= 'a') && (ch <= 'z')) || ((ch >= '0') && (ch <= '9')) || ('-' == ch) || ('.' == ch) || ('_' == ch) || ('~' == ch) ||
           ('+' == ch) || ('/' == ch);
}

bool bearer_scheme_present(const std::string& authorization) {
    size_t separator = authorization.find_first_of(" \t");
    return http_authentication_scheme_equal(authorization.substr(0, separator), "Bearer");
}

bool bearer_authorization_syntax_valid(const std::string& authorization) {
    size_t separator = authorization.find(' ');
    if (std::string::npos == separator) {
        return false;
    }
    if (false == http_authentication_scheme_equal(authorization.substr(0, separator), "Bearer")) {
        return false;
    }

    size_t pos = separator;
    while ((pos < authorization.size()) && (' ' == authorization[pos])) {
        ++pos;
    }

    const size_t token_begin = pos;
    while ((pos < authorization.size()) && bearer_b64token_character(static_cast<unsigned char>(authorization[pos]))) {
        ++pos;
    }
    if (token_begin == pos) {
        return false;
    }

    while ((pos < authorization.size()) && ('=' == authorization[pos])) {
        ++pos;
    }
    return pos == authorization.size();
}

}  // namespace

bearer_authentication_provider::bearer_authentication_provider(const std::string& realm) : http_authentication_provider(realm) {}

bearer_authentication_provider::~bearer_authentication_provider() {}

bool bearer_authentication_provider::try_auth(http_authentication_resolver* resolver, network_session* session, http_request* request, http_response* response) {
    bool ret_value = false;
    __try2 {
        if (nullptr == resolver || nullptr == session || nullptr == request) {
            __leave2;
        }

        const auto authorization = request->get_http_header().get_all("Authorization");
        if ((1 != authorization.size()) || (false == bearer_authorization_syntax_valid(authorization.front()))) {
            __leave2;
        }

        ret_value = resolver->bearer_authenticate(this, session, request, response);
    }
    __finally2 {}
    return ret_value;
}

return_t bearer_authentication_provider::request_auth(network_session* session, http_request* request, http_response* response) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == request || nullptr == response) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // Preserve an application policy response when it already carries a Bearer challenge.
        const auto existing_challenges = response->get_http_header().get_all("WWW-Authenticate");
        bool bearer_challenge_present = false;
        for (const auto& existing_challenge : existing_challenges) {
            size_t separator = existing_challenge.find_first_of(" \t");
            if (http_authentication_scheme_equal(existing_challenge.substr(0, separator), "Bearer")) {
                bearer_challenge_present = true;
                break;
            }
        }
        const auto authorization = request->get_http_header().get_all("Authorization");
        bool bearer_present = false;
        for (const auto& value : authorization) {
            if (bearer_scheme_present(value)) {
                bearer_present = true;
                break;
            }
        }
        const bool bearer_syntax_valid = (1 == authorization.size()) && bearer_authorization_syntax_valid(authorization.front());
        if ((response->status_code() >= 400) && bearer_present && bearer_syntax_valid && (false == existing_challenges.empty())) {
            if (false == bearer_challenge_present) {
                response->get_http_header().append("WWW-Authenticate", format("Bearer realm=\"%s\"", get_realm().c_str()));
            }
            __leave2;
        }

        int status_code = 401;
        std::string challenge = format("Bearer realm=\"%s\"", get_realm().c_str());
        if (bearer_present) {
            if (false == bearer_syntax_valid) {
                status_code = 400;
                challenge += ", error=\"invalid_request\"";
            } else {
                // A syntactically valid token rejected by the resolver defaults to invalid_token.
                // Application callbacks can provide a more specific Bearer challenge (for example,
                // insufficient_scope); unrelated schemes are retained alongside the Bearer challenge.
                challenge += ", error=\"invalid_token\"";
            }
        }
        if (existing_challenges.empty()) {
            response->get_http_header().add("WWW-Authenticate", challenge);
        } else if (false == bearer_challenge_present) {
            response->get_http_header().append("WWW-Authenticate", challenge);
        }

        std::string body = format("<html><body>%i %s</body></html>", status_code, http_resource::get_instance()->load(status_code).c_str());
        response->compose(status_code, "text/html", body.c_str());
    }
    __finally2 {}
    return ret;
}

std::string bearer_authentication_provider::get_challenge(http_request* request) const { return http_authentication_provider::get_challenge(request); }

}  // namespace net
}  // namespace hotplace
