/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   oauth2_credentials.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 6749 The OAuth 2.0 Authorization Framework
 *
 * Revision History
 * Date         Name                Description
 */

#include <openssl/crypto.h>

#include <hotplace/sdk/base/encoding/base64.hpp>
#include <hotplace/sdk/base/system/datetime.hpp>
#include <hotplace/sdk/crypto/basic/openssl_hash.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/net/http/auth/oauth2_credentials.hpp>

namespace hotplace {
namespace net {

namespace {

bool oauth2_scope_token_valid(const std::string& token) {
    if (token.empty()) return false;
    for (unsigned char ch : token) {
        if (!(0x21 == ch || (ch >= 0x23 && ch <= 0x5b) || (ch >= 0x5d && ch <= 0x7e))) return false;
    }
    return true;
}

bool oauth2_parse_scope(const std::string& value, std::set<std::string>& scopes) {
    scopes.clear();
    if (value.empty()) return false;
    size_t begin = 0;
    while (begin < value.size()) {
        size_t end = value.find(' ', begin);
        std::string token = value.substr(begin, (std::string::npos == end) ? std::string::npos : end - begin);
        if (false == oauth2_scope_token_valid(token) || false == scopes.insert(token).second) return false;
        if (std::string::npos == end) return true;
        begin = end + 1;
        if (begin == value.size() || ' ' == value[begin]) return false;
    }
    return false;
}

bool oauth2_scope_list_valid(const std::list<std::string>& values) {
    std::set<std::string> scopes;
    for (const auto& value : values) {
        if (false == oauth2_scope_token_valid(value) || false == scopes.insert(value).second) return false;
    }
    return true;
}

bool oauth2_scope_subset(const std::set<std::string>& requested, const std::set<std::string>& allowed) {
    for (const auto& scope : requested)
        if (allowed.end() == allowed.find(scope)) return false;
    return true;
}

bool oauth2_pkce_unreserved(const std::string& value) {
    if (value.size() < 43 || value.size() > 128) {
        return false;
    }
    for (unsigned char ch : value) {
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || '-' == ch || '.' == ch || '_' == ch || '~' == ch)) {
            return false;
        }
    }
    return true;
}

bool oauth2_pkce_equal(const std::string& left, const std::string& right) {
    if (left.size() != right.size()) {
        return false;
    }
    return 0 == CRYPTO_memcmp(left.data(), right.data(), left.size());
}

bool oauth2_verify_pkce(const std::string& challenge, const std::string& method, const std::string& verifier) {
    if (challenge.empty()) {
        // Reject a verifier on a code that was issued without PKCE (downgrade defense).
        return verifier.empty();
    }
    if (false == oauth2_pkce_unreserved(verifier)) {
        return false;
    }
    if ("plain" == method) {
        return oauth2_pkce_equal(challenge, verifier);
    }
    if ("S256" == method) {
        crypto::openssl_digest digest;
        binary_t hash;
        if (errorcode_t::success != digest.digest("sha256", verifier, hash)) {
            return false;
        }
        const std::string calculated = base64_encode(hash, encoding_t::encoding_base64url);
        return oauth2_pkce_equal(challenge, calculated);
    }
    return false;
}

}  // namespace

access_token_t::access_token_t(const std::string& client_id, const std::string& access_token, const std::string& refresh_token, const std::string& scope, uint16 expire)
    : _client_id(client_id), _access_token(access_token), _refresh_token(refresh_token), _scope(scope), _expire(expire) {
    _shared.make_share(this);
}

std::string access_token_t::access_token() const { return _access_token; }

std::string access_token_t::refresh_token() const { return _refresh_token; }

std::string access_token_t::client_id() const { return _client_id; }

std::string access_token_t::scope() const { return _scope; }

bool access_token_t::has_scope(const std::string& scope) const {
    std::set<std::string> scopes;
    return oauth2_scope_token_valid(scope) && oauth2_parse_scope(_scope, scopes) && scopes.end() != scopes.find(scope);
}

bool access_token_t::expired() {
    bool ret_value = false;
    timespan_t ts;
    ts.seconds = _expire;
    ret_value = _time.elapsed(ts);
    return ret_value;
}

time_t access_token_t::expire_time() {
    time_t ret_value = 0;
    struct timespec ts;
    _time.gettimespec(&ts);
    ret_value = ts.tv_sec + _expire;
    return ret_value;
}

void access_token_t::addref() { _shared.addref(); }

void access_token_t::release() { _shared.delref(); }

oauth2_credentials::oauth2_credentials() {}

oauth2_credentials::~oauth2_credentials() { clear(); }

return_t oauth2_credentials::add(std::string& client_id, std::string& client_secret, const std::string& userid, const std::string& appname,
                                 const std::string& redirect_uri, std::list<std::string> scope) {
    return_t ret = errorcode_t::success;
    __try2 {
        openssl_prng prng;
        do {
            client_id = prng.rand(16, encoding_t::encoding_base64url, false);
            if (client_id.empty()) {
                ret = errorcode_t::failed;
                __leave2;
            }
            auto iter = _webapps.find(client_id);
            if (_webapps.end() == iter) {
                break;
            }
        } while (1);

        client_secret = prng.rand(32, encoding_t::encoding_base64url, false);
        if (client_secret.empty()) {
            ret = errorcode_t::failed;
            __leave2;
        }

        ret = insert(client_id, client_secret, userid, appname, redirect_uri, scope);
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::insert(const std::string& client_id, const std::string& client_secret, const std::string& userid, const std::string& appname,
                                    const std::string& redirect_uri, std::list<std::string> scope) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (client_id.empty() || (std::string::npos != redirect_uri.find('#'))) {
            // RFC 6749 §§3.1.2 and 3.1.2.2: registered redirect endpoint URIs must not contain fragments.
            ret = errorcode_t::invalid_request;
            __leave2;
        }

        critical_section_guard guard(_lock);

        if (false == oauth2_scope_list_valid(scope)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        webapp_t webapp;
        webapp.userid = userid;
        webapp.appname = appname;
        webapp.redirect_uri = redirect_uri;
        webapp.scope = scope;
        webapp.client_id = client_id;
        webapp.client_secret = client_secret;

        auto inserted = _webapps.emplace(client_id, webapp);
        if (false == inserted.second) {
            ret = errorcode_t::already_exist;
            __leave2;
        }
        _user_clientid.emplace(userid, client_id);
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::remove(const std::string& client_id) {
    return_t ret = errorcode_t::success;
    __try2 {
        critical_section_guard guard(_lock);

        auto app = _webapps.find(client_id);
        if (_webapps.end() == app) {
            ret = errorcode_t::not_found;
            __leave2;
        }
        _expirable.remove_if([&](access_token_t* token) -> bool { return (nullptr != token) && (token->client_id() == client_id); },
                             [&](access_token_t* token) -> void {
                                 return_t revoke_result = revoke(token->access_token());
                                 if ((errorcode_t::success != revoke_result) && (errorcode_t::not_found != revoke_result) && (errorcode_t::success == ret)) {
                                     ret = revoke_result;
                                 }
                                 token->release();
                             });

        for (auto iter = _grant_codes.begin(); iter != _grant_codes.end();) {
            if (iter->second.client_id == client_id) {
                iter = _grant_codes.erase(iter);
            } else {
                ++iter;
            }
        }

        for (auto iter = _user_clientid.begin(); iter != _user_clientid.end();) {
            if (iter->second == client_id) {
                iter = _user_clientid.erase(iter);
            } else {
                ++iter;
            }
        }

        _webapps.erase(app);
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::is_confidential_client(const std::string& client_id, bool& confidential) {
    confidential = false;
    critical_section_guard guard(_lock);
    auto app = _webapps.find(client_id);
    if (_webapps.end() == app) return errorcode_t::invalid_client;
    confidential = false == app->second.client_secret.empty();
    return errorcode_t::success;
}

return_t oauth2_credentials::authenticate_client(const std::string& client_id, const std::string& client_secret) {
    if (client_id.empty() || client_secret.empty()) return errorcode_t::invalid_client;
    critical_section_guard guard(_lock);
    auto app = _webapps.find(client_id);
    if (_webapps.end() == app || app->second.client_secret.empty()) return errorcode_t::invalid_client;
    const std::string& registered = app->second.client_secret;
    if (registered.size() != client_secret.size() || 0 != CRYPTO_memcmp(registered.data(), client_secret.data(), registered.size())) {
        return errorcode_t::invalid_client;
    }
    return errorcode_t::success;
}

return_t oauth2_credentials::validate_scope(const std::string& client_id, const std::string& scope) {
    critical_section_guard guard(_lock);
    auto app = _webapps.find(client_id);
    if (_webapps.end() == app) return errorcode_t::invalid_client;
    std::set<std::string> requested;
    if (false == oauth2_parse_scope(scope, requested)) return errorcode_t::invalid_parameter;
    std::set<std::string> allowed(app->second.scope.begin(), app->second.scope.end());
    return oauth2_scope_subset(requested, allowed) ? errorcode_t::success : errorcode_t::invalid_parameter;
}

return_t oauth2_credentials::get_scope(const std::string& access_token, std::string& scope) {
    scope.clear();
    critical_section_guard guard(_lock);
    access_token_t* token = nullptr;
    return_t ret = _access_tokens.find(access_token, &token);
    if (errorcode_t::success != ret) return ret;
    if (token->expired()) return errorcode_t::expired;
    scope = token->scope();
    return errorcode_t::success;
}

bool oauth2_credentials::has_scope(const std::string& access_token, const std::string& scope) {
    if (false == oauth2_scope_token_valid(scope)) return false;
    critical_section_guard guard(_lock);
    access_token_t* token = nullptr;
    if (errorcode_t::success != _access_tokens.find(access_token, &token) || token->expired()) return false;
    return token->has_scope(scope);
}

return_t oauth2_credentials::check(const std::string& client_id, const std::string& redirect_uri) {
    return_t ret = errorcode_t::success;
    __try2 {
        critical_section_guard guard(_lock);

        if (client_id.empty() || redirect_uri.empty() || (std::string::npos != redirect_uri.find('#'))) {
            // RFC 6749 §§3.1.2 and 3.1.2.2: redirect endpoint URIs must not contain fragments.
            ret = errorcode_t::invalid_request;
            __leave2;
        }

        auto iter = _webapps.find(client_id);
        if (_webapps.end() == iter) {
            ret = errorcode_t::unauthorized_client;
            __leave2;
        } else {
            if (redirect_uri != iter->second.redirect_uri) {
                ret = errorcode_t::unauthorized_client;
                __leave2;
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::list(const std::string& userid, std::list<std::string>& clientids) {
    return_t ret = errorcode_t::success;
    __try2 {
        clientids.clear();

        critical_section_guard guard(_lock);

        {
            auto range = _user_clientid.equal_range(userid);
            for (auto iter = range.first; iter != range.second; iter++) {
                clientids.push_back(iter->second);
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::grant_code(std::string& code, uint16 expire) { return grant_code(code, std::string(), std::string(), expire); }

return_t oauth2_credentials::grant_code(std::string& code, const std::string& client_id, const std::string& redirect_uri, uint16 expire) {
    return grant_code(code, client_id, redirect_uri, std::string(), std::string(), expire);
}

return_t oauth2_credentials::grant_code(std::string& code, const std::string& client_id, const std::string& redirect_uri, const std::string& code_challenge,
                                        const std::string& code_challenge_method, uint16 expire) {
    return grant_code(code, client_id, redirect_uri, std::string(), code_challenge, code_challenge_method, expire);
}

return_t oauth2_credentials::grant_code(std::string& code, const std::string& client_id, const std::string& redirect_uri, const std::string& scope,
                                        const std::string& code_challenge, const std::string& code_challenge_method, uint16 expire) {
    return_t ret = errorcode_t::success;
    if (client_id.empty() != redirect_uri.empty()) {
        return errorcode_t::invalid_parameter;
    }
    std::set<std::string> parsed_scope;
    if (false == scope.empty() && false == oauth2_parse_scope(scope, parsed_scope)) return errorcode_t::invalid_parameter;
    if (code_challenge.empty()) {
        if (false == code_challenge_method.empty()) {
            return errorcode_t::invalid_parameter;
        }
    } else {
        if (false == oauth2_pkce_unreserved(code_challenge)) {
            return errorcode_t::invalid_parameter;
        }
        if (false == code_challenge_method.empty() && "plain" != code_challenge_method && "S256" != code_challenge_method) {
            return errorcode_t::invalid_parameter;
        }
    }

    __try2 {
        openssl_prng prng;
        critical_section_guard guard(_lock);

        time_t now = time(nullptr);
        for (auto iter = _grant_codes.begin(); iter != _grant_codes.end();) {
            if (now >= iter->second.expires_at) {
                iter = _grant_codes.erase(iter);
            } else {
                ++iter;
            }
        }

        while (1) {
            code = prng.rand(16, encoding_t::encoding_base64url);
            if (code.empty()) {
                ret = errorcode_t::failed;
                break;
            }
            if (_grant_codes.end() == _grant_codes.find(code)) {
                break;
            }
        }
        if (errorcode_t::success != ret) {
            __leave2;
        }

        grant_code_t grant;
        grant.client_id = client_id;
        grant.redirect_uri = redirect_uri;
        if (false == scope.empty()) {
            auto app = _webapps.find(client_id);
            if (app == _webapps.end()) {
                ret = errorcode_t::invalid_client;
                __leave2;
            }
            std::set<std::string> allowed_scope(app->second.scope.begin(), app->second.scope.end());
            if (false == oauth2_scope_subset(parsed_scope, allowed_scope)) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
        }
        grant.code_challenge = code_challenge;
        grant.code_challenge_method = code_challenge.empty() ? std::string() : (code_challenge_method.empty() ? "plain" : code_challenge_method);
        grant.scope = scope;
        grant.expires_at = now + expire;
        _grant_codes.emplace(code, grant);
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::verify_grant_code(const std::string& code) {
    return_t ret = errorcode_t::success;

    critical_section_guard guard(_lock);
    auto iter = _grant_codes.find(code);
    if (_grant_codes.end() == iter) {
        ret = errorcode_t::not_found;
    } else if (time(nullptr) >= iter->second.expires_at) {
        _grant_codes.erase(iter);
        ret = errorcode_t::not_found;
    }

    return ret;
}

return_t oauth2_credentials::consume_grant_code(const std::string& code, const std::string& client_id, const std::string& redirect_uri) {
    return consume_grant_code(code, client_id, redirect_uri, std::string());
}

return_t oauth2_credentials::consume_grant_code(const std::string& code, const std::string& client_id, const std::string& redirect_uri,
                                                const std::string& code_verifier) {
    std::string ignored_scope;
    return consume_grant_code(code, client_id, redirect_uri, code_verifier, ignored_scope);
}

return_t oauth2_credentials::consume_grant_code(const std::string& code, const std::string& client_id, const std::string& redirect_uri, const std::string& code_verifier,
                                                std::string& scope) {
    scope.clear();
    if (code.empty() || client_id.empty() || redirect_uri.empty()) {
        return errorcode_t::invalid_parameter;
    }

    critical_section_guard guard(_lock);
    auto iter = _grant_codes.find(code);
    if (_grant_codes.end() == iter) {
        return errorcode_t::not_found;
    }

    if (time(nullptr) >= iter->second.expires_at) {
        _grant_codes.erase(iter);
        return errorcode_t::not_found;
    }

    if (iter->second.client_id != client_id || iter->second.redirect_uri != redirect_uri) {
        return errorcode_t::not_found;
    }

    auto appiter = _webapps.find(client_id);
    if (_webapps.end() == appiter || appiter->second.redirect_uri != redirect_uri) {
        _grant_codes.erase(iter);
        return errorcode_t::not_found;
    }
    if (false == iter->second.scope.empty()) {
        std::set<std::string> granted_scope, allowed_scope(appiter->second.scope.begin(), appiter->second.scope.end());
        if (false == oauth2_parse_scope(iter->second.scope, granted_scope) || false == oauth2_scope_subset(granted_scope, allowed_scope)) {
            return errorcode_t::invalid_parameter;
        }
    }

    if (false == oauth2_verify_pkce(iter->second.code_challenge, iter->second.code_challenge_method, code_verifier)) {
        return errorcode_t::not_found;
    }

    scope = iter->second.scope;
    _grant_codes.erase(iter);
    return errorcode_t::success;
}

return_t oauth2_credentials::expire_grant_codes() {
    return_t ret = errorcode_t::success;

    critical_section_guard guard(_lock);
    time_t now = time(nullptr);
    for (auto iter = _grant_codes.begin(); iter != _grant_codes.end();) {
        if (now >= iter->second.expires_at) {
            iter = _grant_codes.erase(iter);
        } else {
            ++iter;
        }
    }

    return ret;
}

return_t oauth2_credentials::clear_grant_codes() {
    return_t ret = errorcode_t::success;

    critical_section_guard guard(_lock);
    _grant_codes.clear();

    return ret;
}

return_t oauth2_credentials::grant(std::string& access_token, std::string& refresh_token, const std::string& client_id, uint16 expire) {
    return grant(access_token, refresh_token, client_id, expire, true);
}

return_t oauth2_credentials::grant(std::string& access_token, std::string& refresh_token, const std::string& client_id, uint16 expire, bool issue_refresh_token) {
    return grant(access_token, refresh_token, client_id, std::string(), expire, issue_refresh_token);
}

return_t oauth2_credentials::grant(std::string& access_token, std::string& refresh_token, const std::string& client_id, const std::string& scope, uint16 expire,
                                   bool issue_refresh_token) {
    return_t ret = errorcode_t::success;
    access_token_t* token = nullptr;
    std::set<std::string> parsed_scope;
    if (false == scope.empty() && false == oauth2_parse_scope(scope, parsed_scope)) return errorcode_t::invalid_parameter;
    __try2 {
        critical_section_guard guard(_lock);

        access_token.clear();
        refresh_token.clear();
        if (client_id.empty()) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto iter = _webapps.find(client_id);
        if (_webapps.end() == iter) {
            ret = errorcode_t::invalid_client;
            __leave2;
        }
        std::set<std::string> allowed_scope(iter->second.scope.begin(), iter->second.scope.end());
        if (false == scope.empty() && false == oauth2_scope_subset(parsed_scope, allowed_scope)) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        std::string atoken, rtoken;
        openssl_prng prng;
        return_t test = errorcode_t::success;
        while (1) {
            atoken = prng.rand(16, encoding_t::encoding_base64url, false);
            if (atoken.empty()) {
                ret = errorcode_t::failed;
                break;
            }
            test = _access_tokens.find(atoken);
            if (errorcode_t::not_found == test) {
                break;
            }
        }
        if (errorcode_t::success != ret) {
            __leave2;
        }

        if (issue_refresh_token) {
            while (1) {
                rtoken = prng.rand(16, encoding_t::encoding_base64url, false);
                if (rtoken.empty()) {
                    ret = errorcode_t::failed;
                    break;
                }
                test = _refresh_tokens.find(rtoken);
                if (errorcode_t::not_found == test && _refresh_token_families.end() == _refresh_token_families.find(rtoken)) {
                    break;
                }
            }
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        token = new access_token_t(client_id, atoken, rtoken, scope, expire);  // refcounter = 1

        auto lambda_access = [](access_token_t* object) -> void {};
        auto lambda_addref = [](access_token_t* object) -> void { object->addref(); };
        _access_tokens.insert(atoken, token, lambda_access);
        if (false == rtoken.empty()) {
            _refresh_tokens.insert(rtoken, token, lambda_addref);  // refcounter++
            if (iter->second.client_secret.empty()) {
                _refresh_token_families.emplace(rtoken, rtoken);
                _refresh_family_access_tokens.emplace(rtoken, atoken);
            }
        }
        _expirable.insert(token->expire_time(), token, lambda_addref);  // refcounter++

        access_token = atoken;
        refresh_token = rtoken;
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::revoke(const std::string& access_token) {
    return_t ret = errorcode_t::success;
    __try2 {
        critical_section_guard guard(_lock);

        std::string refresh_token;
        {
            auto lambda = [&refresh_token](access_token_t* object) -> void {
                refresh_token = object->refresh_token();
                object->release();
            };
            ret = _access_tokens.remove(access_token, lambda);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        if (false == refresh_token.empty()) {
            auto family_iter = _refresh_token_families.find(refresh_token);
            if (_refresh_token_families.end() != family_iter) {
                const std::string family_id = family_iter->second;
                auto current_iter = _refresh_family_access_tokens.find(family_id);
                if (_refresh_family_access_tokens.end() != current_iter && current_iter->second == access_token) {
                    for (auto iter = _refresh_token_families.begin(); iter != _refresh_token_families.end();) {
                        if (iter->second == family_id) {
                            iter = _refresh_token_families.erase(iter);
                        } else {
                            ++iter;
                        }
                    }
                    _refresh_family_access_tokens.erase(current_iter);
                }
            }

            auto lambda = [](access_token_t* object) -> void { object->release(); };
            ret = _refresh_tokens.remove(refresh_token, lambda);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::revoke_token(const std::string& token, const std::string& client_id, const std::string& token_type_hint) {
    if (token.empty() || client_id.empty()) return errorcode_t::invalid_parameter;

    critical_section_guard guard(_lock);
    auto revoke_access_token = [&](const std::string& value) -> return_t {
        access_token_t* object = nullptr;
        auto addref = [](access_token_t* item) -> void { item->addref(); };
        return_t result = _access_tokens.find(value, &object, addref);
        if (errorcode_t::success != result) return result;

        const bool owner_matches = (object->client_id() == client_id);
        const std::string access_token = object->access_token();
        object->release();
        if (false == owner_matches) return errorcode_t::invalid_client;
        return revoke(access_token);
    };
    auto revoke_refresh_token = [&](const std::string& value) -> return_t {
        access_token_t* object = nullptr;
        auto addref = [](access_token_t* item) -> void { item->addref(); };
        return_t result = _refresh_tokens.find(value, &object, addref);
        if (errorcode_t::success != result) return result;

        const bool owner_matches = (object->client_id() == client_id);
        const std::string access_token = object->access_token();
        object->release();
        if (false == owner_matches) return errorcode_t::invalid_client;
        return revoke(access_token);
    };

    return_t ret = errorcode_t::not_found;
    if ("refresh_token" == token_type_hint) {
        ret = revoke_refresh_token(token);
        if (errorcode_t::not_found == ret) ret = revoke_access_token(token);
    } else {
        ret = revoke_access_token(token);
        if (errorcode_t::not_found == ret) ret = revoke_refresh_token(token);
    }
    return ret;
}

return_t oauth2_credentials::isvalid(const std::string& access_token) {
    return_t ret = errorcode_t::failed;
    __try2 {
        critical_section_guard guard(_lock);

        access_token_t* token = nullptr;
        ret = _access_tokens.find(access_token, &token);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        // client_id validation
        std::string client_id = token->client_id();
        auto appiter = _webapps.find(client_id);
        if (_webapps.end() == appiter) {
            ret = errorcode_t::expired;
            __leave2;
        }

        // token validation
        bool test = token->expired();
        if (test) {
            ret = errorcode_t::expired;
            __leave2;
        }

        ret = errorcode_t::success;
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::refresh(std::string& next_access_token, std::string& next_refresh_token, const std::string& refresh_token, uint16 expire) {
    return refresh(next_access_token, next_refresh_token, refresh_token, std::string(), expire);
}

return_t oauth2_credentials::refresh(std::string& next_access_token, std::string& next_refresh_token, const std::string& refresh_token, const std::string& client_id,
                                     uint16 expire) {
    return refresh(next_access_token, next_refresh_token, refresh_token, client_id, std::string(), expire);
}

return_t oauth2_credentials::refresh(std::string& next_access_token, std::string& next_refresh_token, const std::string& refresh_token, const std::string& client_id,
                                     const std::string& requested_scope, uint16 expire) {
    // RFC 6749 §6: validate the refresh-token/client binding and rotate atomically.
    return_t ret = errorcode_t::success;
    __try2 {
        critical_section_guard guard(_lock);

        next_access_token.clear();
        next_refresh_token.clear();
        access_token_t* token = nullptr;
        ret = _refresh_tokens.find(refresh_token, &token);
        if (errorcode_t::success != ret) {
            if (errorcode_t::not_found == ret) {
                auto family_iter = _refresh_token_families.find(refresh_token);
                if (_refresh_token_families.end() != family_iter) {
                    auto current_iter = _refresh_family_access_tokens.find(family_iter->second);
                    if (_refresh_family_access_tokens.end() != current_iter) {
                        const std::string current_access_token = current_iter->second;
                        access_token_t* current_token = nullptr;
                        return_t current_result = _access_tokens.find(current_access_token, &current_token);
                        if (errorcode_t::success == current_result) {
                            const std::string current_client_id = current_token->client_id();
                            if (false == client_id.empty() && client_id != current_client_id) {
                                ret = errorcode_t::invalid_client;
                                __leave2;
                            }
                            auto app = _webapps.find(current_client_id);
                            if (_webapps.end() != app && app->second.client_secret.empty()) {
                                return_t revoke_result = revoke(current_access_token);
                                if (errorcode_t::success != revoke_result && errorcode_t::not_found != revoke_result) {
                                    ret = revoke_result;
                                    __leave2;
                                }
                            }
                        }
                    }
                }
                ret = errorcode_t::not_found;
            }
            __leave2;
        }

        std::string access_token = token->access_token();
        std::string token_client_id = token->client_id();
        std::string granted_scope = token->scope();
        if (false == client_id.empty() && client_id != token_client_id) {
            ret = errorcode_t::invalid_client;
            __leave2;
        }
        std::string next_scope = granted_scope;
        if (false == requested_scope.empty()) {
            std::set<std::string> requested, previous;
            if (false == oauth2_parse_scope(requested_scope, requested) || false == oauth2_parse_scope(granted_scope, previous) ||
                false == oauth2_scope_subset(requested, previous)) {
                ret = errorcode_t::invalid_parameter;
                __leave2;
            }
            next_scope = requested_scope;
        }
        if (token->expired()) {
            revoke(access_token);
            ret = errorcode_t::expired;
            __leave2;
        }

        const auto client_iter = _webapps.find(token_client_id);
        const bool public_client = (_webapps.end() != client_iter && client_iter->second.client_secret.empty());
        std::string family_id;
        if (public_client) {
            // Keep the refresh-token family linked across rotation. A later replay
            // of any invalidated token must still identify the currently active pair.
            family_id = refresh_token;
            auto family_iter = _refresh_token_families.find(refresh_token);
            if (_refresh_token_families.end() != family_iter) {
                family_id = family_iter->second;
            } else {
                _refresh_token_families.emplace(refresh_token, family_id);
                _refresh_family_access_tokens.emplace(family_id, access_token);
            }
        }

        // Issue the replacement before retiring the old pair. If issuance fails,
        // the current refresh token remains usable.
        ret = grant(next_access_token, next_refresh_token, token_client_id, next_scope, expire, true);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        if (public_client) {
            auto next_family_iter = _refresh_token_families.find(next_refresh_token);
            if (_refresh_token_families.end() != next_family_iter) {
                const std::string generated_family_id = next_family_iter->second;
                if (generated_family_id != family_id) {
                    _refresh_family_access_tokens.erase(generated_family_id);
                }
            }
            _refresh_token_families[next_refresh_token] = family_id;
            _refresh_token_families[refresh_token] = family_id;
            _refresh_family_access_tokens[family_id] = next_access_token;
        }

        ret = revoke(access_token);
        if (errorcode_t::success != ret) {
            revoke(next_access_token);
            next_access_token.clear();
            next_refresh_token.clear();
        }
    }
    __finally2 {}
    return ret;
}

void oauth2_credentials::revoke_if_expired() {
    critical_section_guard guard(_lock);

    auto lambda = [this](access_token_t* object) -> void {
        revoke(object->access_token());
        object->release();
    };
    _expirable.expire(lambda);
}

void oauth2_credentials::clear() {
    critical_section_guard guard(_lock);

    auto lambda = [](access_token_t* object) -> void { object->release(); };
    _access_tokens.clear(lambda);
    _refresh_tokens.clear(lambda);
    _expirable.clear(lambda);
    _refresh_token_families.clear();
    _refresh_family_access_tokens.clear();

    _user_clientid.clear();
    _webapps.clear();
}

}  // namespace net
}  // namespace hotplace
