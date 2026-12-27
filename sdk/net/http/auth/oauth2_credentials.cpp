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

#include <hotplace/sdk/base/system/datetime.hpp>
#include <hotplace/sdk/crypto/basic/openssl_prng.hpp>
#include <hotplace/sdk/net/http/auth/oauth2_credentials.hpp>

namespace hotplace {
namespace net {

access_token_t::access_token_t(const std::string& client_id, const std::string& access_token, const std::string& refresh_token, uint16 expire)
    : _client_id(client_id), _access_token(access_token), _refresh_token(refresh_token), _expire(expire) {
    _shared.make_share(this);
}

std::string access_token_t::access_token() const { return _access_token; }

std::string access_token_t::refresh_token() const { return _refresh_token; }

std::string access_token_t::client_id() const { return _client_id; }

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
            auto iter = _webapps.find(client_id);
            if (_webapps.end() == iter) {
                break;
            }
        } while (1);

        client_secret = prng.rand(32, encoding_t::encoding_base64url, false);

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

        webapp_t webapp;
        webapp.userid = userid;
        webapp.appname = appname;
        webapp.redirect_uri = redirect_uri;
        webapp.scope = scope;
        webapp.client_id = client_id;
        webapp.client_secret = client_secret;

        _user_clientid.emplace(userid, client_id);
        _webapps.emplace(client_id, webapp);
    }
    __finally2 {}
    return ret;
}

return_t oauth2_credentials::remove(const std::string& client_id) {
    return_t ret = errorcode_t::success;
    __try2 {
        critical_section_guard guard(_lock);

        std::string userid;

        {
            auto iter = _webapps.find(client_id);
            if (_webapps.end() == iter) {
                ret = errorcode_t::not_found;
                __leave2;
            }
            userid = iter->second.userid;
        }

        {
            auto range = _user_clientid.equal_range(userid);
            for (auto iter = range.first; iter != range.second; iter++) {
                if (iter->second == client_id) {
                    _user_clientid.erase(iter);
                    break;
                }
            }
        }
    }
    __finally2 {}
    return ret;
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
    return_t ret = errorcode_t::success;
    if (client_id.empty() != redirect_uri.empty()) {
        return errorcode_t::invalid_parameter;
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
    return_t ret = errorcode_t::success;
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

    _grant_codes.erase(iter);
    return ret;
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
    return_t ret = errorcode_t::success;
    access_token_t* token = nullptr;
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
                if (errorcode_t::not_found == test) {
                    break;
                }
            }
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        token = new access_token_t(client_id, atoken, rtoken, expire);  // refcounter = 1

        auto lambda_access = [](access_token_t* object) -> void {};
        auto lambda_addref = [](access_token_t* object) -> void { object->addref(); };
        _access_tokens.insert(atoken, token, lambda_access);
        if (false == rtoken.empty()) {
            _refresh_tokens.insert(rtoken, token, lambda_addref);  // refcounter++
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
    // RFC 6749 §6: validate the refresh-token/client binding and rotate atomically.
    return_t ret = errorcode_t::success;
    __try2 {
        critical_section_guard guard(_lock);

        next_access_token.clear();
        next_refresh_token.clear();
        access_token_t* token = nullptr;
        ret = _refresh_tokens.find(refresh_token, &token);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        std::string access_token = token->access_token();
        std::string token_client_id = token->client_id();
        if (false == client_id.empty() && client_id != token_client_id) {
            ret = errorcode_t::invalid_client;
            __leave2;
        }
        if (token->expired()) {
            revoke(access_token);
            ret = errorcode_t::expired;
            __leave2;
        }

        // Issue the replacement before retiring the old pair. If issuance fails,
        // the current refresh token remains usable.
        ret = grant(next_access_token, next_refresh_token, token_client_id, expire, true);
        if (errorcode_t::success != ret) {
            __leave2;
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

    _user_clientid.clear();
    _webapps.clear();
}

}  // namespace net
}  // namespace hotplace
