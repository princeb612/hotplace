/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   oauth2.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 6749 The OAuth 2.0 Authorization Framework
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/string/string.hpp>
#include <hotplace/sdk/base/system/error.hpp>
#include <hotplace/sdk/io/basic/json.hpp>
#include <hotplace/sdk/net/http/auth/oauth2.hpp>
#include <hotplace/sdk/net/http/http_request.hpp>
#include <hotplace/sdk/net/http/http_response.hpp>
#include <hotplace/sdk/net/http/http_router.hpp>
#include <hotplace/sdk/net/server/network_session.hpp>

namespace hotplace {
namespace net {

namespace {

std::string oauth2_encode_query_value(const std::string& value) {
    static const char hex[] = "0123456789ABCDEF";
    std::string encoded;
    for (unsigned char ch : value) {
        if (((ch >= 'a') && (ch <= 'z')) || ((ch >= 'A') && (ch <= 'Z')) || ((ch >= '0') && (ch <= '9')) || ('-' == ch) || ('.' == ch) || ('_' == ch) || ('~' == ch)) {
            encoded.push_back(static_cast<char>(ch));
        } else {
            encoded.push_back('%');
            encoded.push_back(hex[ch >> 4]);
            encoded.push_back(hex[ch & 0x0f]);
        }
    }
    return encoded;
}

std::string oauth2_append_query(const std::string& redirect_uri, const std::string& query) {
    if (query.empty()) {
        return redirect_uri;
    }

    std::string response_uri = redirect_uri;
    if (std::string::npos == response_uri.find('?')) {
        response_uri.push_back('?');
    } else if (('?' != response_uri.back()) && ('&' != response_uri.back())) {
        response_uri.push_back('&');
    }
    response_uri.append(query);
    return response_uri;
}

bool oauth2_has_duplicate_parameters(http_request* request, const char* const* names, size_t count) {
    if (nullptr == request) {
        return false;
    }
    const http_uri& uri = request->get_http_uri();
    for (size_t i = 0; i < count; ++i) {
        if (uri.countof_query(names[i]) > 1) {
            return true;
        }
    }
    return false;
}

bool oauth2_has_duplicate_authorization_parameters(http_request* request) {
    static const char* names[] = {"response_type", "client_id", "redirect_uri", "scope", "state"};
    return oauth2_has_duplicate_parameters(request, names, sizeof(names) / sizeof(names[0]));
}

bool oauth2_has_duplicate_token_parameters(http_request* request) {
    static const char* names[] = {"grant_type", "code", "redirect_uri", "client_id", "client_secret", "username", "password", "scope", "refresh_token"};
    return oauth2_has_duplicate_parameters(request, names, sizeof(names) / sizeof(names[0]));
}

void set_oauth2_token_success_fields(json_t* root, const std::string& access_token, const std::string& refresh_token, uint16 expire, bool include_refresh_token) {
    json_object_set_new(root, "access_token", json_string(access_token.c_str()));
    json_object_set_new(root, "token_type", json_string("Bearer"));
    json_object_set_new(root, "expires_in", json_integer(expire));
    if (include_refresh_token && false == refresh_token.empty()) {
        json_object_set_new(root, "refresh_token", json_string(refresh_token.c_str()));
    }
}

}  // namespace

oauth2_grant_provider::oauth2_grant_provider() { _instance.make_share(this); }

oauth2_grant_provider::~oauth2_grant_provider() {}

void oauth2_grant_provider::authorization_handler(network_session* session, http_request* request, http_response* response, http_router* router) {}

void oauth2_grant_provider::token_handler(network_session* session, http_request* request, http_response* response, http_router* router) {}

std::string oauth2_grant_provider::response_type() { return ""; }

std::string oauth2_grant_provider::grant_type() { return ""; }

void oauth2_grant_provider::addref() { _instance.addref(); }

void oauth2_grant_provider::release() { _instance.delref(); }

oauth2_authorization_code_grant_provider::oauth2_authorization_code_grant_provider() : oauth2_grant_provider() {}

oauth2_authorization_code_grant_provider::~oauth2_authorization_code_grant_provider() {}

void oauth2_authorization_code_grant_provider::authorization_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    // 4.1. Authorization Code Grant
    // 4.1.1.  Authorization Request
    // 4.1.2.  Authorization Response

    skey_value& kv = request->get_http_uri().get_query_keyvalue();

    std::string client_id = kv.get("client_id");
    std::string redirect_uri = kv.get("redirect_uri");
    std::string state = kv.get("state");
    std::string signpage_uri = router->get_oauth2_provider().get(oauth2_provider_key_t::oauth2_signpage);

    return_t check = router->get_authenticate_resolver().get_oauth2_credentials().check(client_id, redirect_uri);
    if (errorcode_t::success == check) {
        response->get_http_header().add("Location", signpage_uri);
        response->compose(302);

        session->get_session_data()->set("client_id", client_id);
        session->get_session_data()->set("redirect_uri", redirect_uri);
        session->get_session_data()->set("state", state);
    } else {
        // RFC 6749 §4.1.2.1: do not redirect when the client or redirect URI
        // cannot be validated. The request-supplied redirect_uri is untrusted.
        response->compose(400);
    }
}

void oauth2_authorization_code_grant_provider::token_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    // 4.1. Authorization Code Grant
    // 4.1.3.  Access Token Request
    // 4.1.4.  Access Token Response

    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    basic_stream body;
    json_t* root = nullptr;
    std::string grant_type = kv.get("grant_type");

    __try2 {
        root = json_object();
        if (nullptr == root) {
            __leave2;
        }

        std::string access_token;
        std::string refresh_token;
        uint16 expire = 60 * 60;

        std::string code = kv.get("code");
        std::string client_id = kv.get("client_id");
        std::string redirect_uri = kv.get("redirect_uri");
        return_t test = router->get_authenticate_resolver().get_oauth2_credentials().consume_grant_code(code, client_id, redirect_uri);
        if (errorcode_t::success == test) {
            // 5.1.  Successful Response
            test = router->get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, client_id, expire);
        }
        if (errorcode_t::success == test) {
            response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");

            set_oauth2_token_success_fields(root, access_token, refresh_token, expire, true);
        } else {
            // 5.2.  Error Response
            json_object_set_new(root, "error", json_string("invalid_request"));
        }
    }
    __finally2 {
        if (root) {
            char* contents = json_dumps(root, JOSE_JSON_FORMAT);
            if (contents) {
                body = contents;
                free(contents);
            }
            json_decref(root);
        } else {
            body << R"({"error":"server_error"})";
        }
    }

    response->compose(200, "application/json", body.c_str());
}

std::string oauth2_authorization_code_grant_provider::response_type() { return "code"; }

std::string oauth2_authorization_code_grant_provider::grant_type() { return "authorization_code"; }

oauth2_grant_t oauth2_authorization_code_grant_provider::type() { return oauth2_grant_t::oauth2_authorization_code; }

oauth2_implicit_grant_provider::oauth2_implicit_grant_provider() : oauth2_grant_provider() {}

oauth2_implicit_grant_provider::~oauth2_implicit_grant_provider() {}

void oauth2_implicit_grant_provider::authorization_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    // 4.2. Implicit Grant
    // 4.2.1.  Authorization Request
    // 4.2.2.  Access Token Response

    skey_value& kv = request->get_http_uri().get_query_keyvalue();

    std::string client_id = kv.get("client_id");
    std::string redirect_uri = kv.get("redirect_uri");
    std::string state = kv.get("state");
    basic_stream response_location;

    return_t check = router->get_authenticate_resolver().get_oauth2_credentials().check(client_id, redirect_uri);
    if (errorcode_t::success == check) {
        std::string access_token;
        std::string refresh_token;
        uint16 expire = 60 * 60;

        router->get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, client_id, expire, false);

        response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");
        response_location << redirect_uri << "#access_token=" << access_token << "&state=" << oauth2_encode_query_value(state) << "&expire_in=" << expire;
        response->get_http_header().add("Location", response_location.c_str());
        response->compose(302);
    } else {
        // RFC 6749 §4.2.2.1: never send an authorization error to an unvalidated redirect URI.
        response->compose(400);
    }
}

std::string oauth2_implicit_grant_provider::response_type() { return "token"; }

oauth2_grant_t oauth2_implicit_grant_provider::type() { return oauth2_grant_t::oauth2_implicit; }

oauth2_resource_owner_password_credentials_grant_provider::oauth2_resource_owner_password_credentials_grant_provider() : oauth2_grant_provider() {}

oauth2_resource_owner_password_credentials_grant_provider::~oauth2_resource_owner_password_credentials_grant_provider() {}

void oauth2_resource_owner_password_credentials_grant_provider::token_handler(network_session* session, http_request* request, http_response* response,
                                                                              http_router* router) {
    // 4.3.  Resource Owner Password Credentials Grant
    // 4.3.1.  Authorization Request and Response
    // 4.3.2.  Access Token Request
    // 4.3.3.  Access Token Response

    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    basic_stream body;
    json_t* root = nullptr;
    std::string grant_type = kv.get("grant_type");

    __try2 {
        root = json_object();
        if (nullptr == root) {
            __leave2;
        }

        std::string access_token;
        std::string refresh_token;
        uint16 expire = 60 * 60;

        std::string username = kv.get("username");
        std::string password = kv.get("password");

        bool test = router->get_authenticate_resolver().get_custom_credentials().verify(nullptr, username, password);
        if (test) {
            // 5.1.  Successful Response
            router->get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, kv.get("client_id"), expire);
            response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");

            set_oauth2_token_success_fields(root, access_token, refresh_token, expire, true);
        } else {
            // 5.2.  Error Response
            json_object_set_new(root, "error", json_string("access_denied"));
        }
    }
    __finally2 {
        if (root) {
            char* contents = json_dumps(root, JOSE_JSON_FORMAT);
            if (contents) {
                body = contents;
                free(contents);
            }
            json_decref(root);
        } else {
            body << R"({"error":"server_error"})";
        }
    }

    response->compose(200, "application/json", body.c_str());
}

std::string oauth2_resource_owner_password_credentials_grant_provider::grant_type() { return "password"; }

oauth2_grant_t oauth2_resource_owner_password_credentials_grant_provider::type() { return oauth2_grant_t::oauth2_resource_owner_password; }

oauth2_client_credentials_grant_provider::oauth2_client_credentials_grant_provider() : oauth2_grant_provider() {}

oauth2_client_credentials_grant_provider::~oauth2_client_credentials_grant_provider() {}

void oauth2_client_credentials_grant_provider::token_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    // 4.4.  Client Credentials Grant
    // 4.4.1.  Authorization Request and Response
    // 4.4.2.  Access Token Request
    // 4.4.3.  Access Token Response

    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    basic_stream body;
    json_t* root = nullptr;
    std::string grant_type = kv.get("grant_type");

    __try2 {
        root = json_object();
        if (nullptr == root) {
            __leave2;
        }

        std::string access_token;
        std::string refresh_token;
        uint16 expire = 60 * 60;

        router->get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, kv.get("client_id"), expire, false);
        response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");

        set_oauth2_token_success_fields(root, access_token, refresh_token, expire, false);
    }
    __finally2 {
        if (root) {
            char* contents = json_dumps(root, JOSE_JSON_FORMAT);
            if (contents) {
                body = contents;
                free(contents);
            }
            json_decref(root);
        } else {
            body << R"({"error":"server_error"})";
        }
    }

    response->compose(200, "application/json", body.c_str());
}

std::string oauth2_client_credentials_grant_provider::grant_type() { return "client_credentials"; }

oauth2_grant_t oauth2_client_credentials_grant_provider::type() { return oauth2_grant_t::oauth2_client; }

oauth2_refresh_token_grant_provider::oauth2_refresh_token_grant_provider() : oauth2_grant_provider() {}

oauth2_refresh_token_grant_provider::~oauth2_refresh_token_grant_provider() {}

void oauth2_refresh_token_grant_provider::token_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    // RFC 6749 §6. Refreshing an Access Token.
    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    basic_stream body;
    json_t* root = nullptr;
    response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");

    __try2 {
        root = json_object();
        if (nullptr == root) {
            __leave2;
        }

        std::string access_token;
        std::string refresh_token;
        std::string presented_refresh_token = kv.get("refresh_token");
        std::string client_id = kv.get("client_id");
        uint16 expire = 60 * 60;

        return_t test = errorcode_t::invalid_parameter;
        if (false == presented_refresh_token.empty() && false == client_id.empty()) {
            test = router->get_authenticate_resolver().get_oauth2_credentials().refresh(access_token, refresh_token, presented_refresh_token, client_id, expire);
        }
        if (errorcode_t::success == test) {
            set_oauth2_token_success_fields(root, access_token, refresh_token, expire, true);
        } else {
            // Keep OAuth error/status mapping in the separate HTTP-IG-14 scope.
            json_object_set_new(root, "error", json_string("invalid_grant"));
        }
    }
    __finally2 {
        if (root) {
            char* contents = json_dumps(root, JOSE_JSON_FORMAT);
            if (contents) {
                body = contents;
                free(contents);
            }
            json_decref(root);
        } else {
            body << R"({"error":"server_error"})";
        }
    }

    response->compose(200, "application/json", body.c_str());
}

std::string oauth2_refresh_token_grant_provider::grant_type() { return "refresh_token"; }

oauth2_grant_t oauth2_refresh_token_grant_provider::type() { return oauth2_grant_t::oauth2_refresh_token; }

oauth2_unsupported_provider::oauth2_unsupported_provider() : oauth2_grant_provider() {}

oauth2_unsupported_provider::~oauth2_unsupported_provider() {}

oauth2_grant_t oauth2_unsupported_provider::type() { return oauth2_grant_t::oauth2_unsupported; }

void oauth2_unsupported_provider::authorization_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    skey_value& kv = request->get_http_uri().get_query_keyvalue();

    std::string client_id = kv.get("client_id");
    std::string redirect_uri = kv.get("redirect_uri");
    std::string state = kv.get("state");
    basic_stream response_location;

    return_t check = router->get_authenticate_resolver().get_oauth2_credentials().check(client_id, redirect_uri);
    if (errorcode_t::success != check) {
        // RFC 6749 §4.1.2.1: unsupported response types do not make an
        // unvalidated redirect URI safe to use.
        response->compose(400);
        return;
    }

    response_location << oauth2_append_query(redirect_uri, "error=unsupported_response_type&state=" + oauth2_encode_query_value(state));
    response->get_http_header().add("Location", response_location.c_str());
    response->compose(302);
}

void oauth2_unsupported_provider::token_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    basic_stream body;
    json_t* root = nullptr;

    __try2 {
        root = json_object();
        if (nullptr == root) {
            __leave2;
        }

        json_object_set_new(root, "error", json_string("unsupported_grant_type"));
    }
    __finally2 {
        if (root) {
            char* contents = json_dumps(root, JOSE_JSON_FORMAT);
            if (contents) {
                body = contents;
                free(contents);
            }
            json_decref(root);
        } else {
            body << R"({"error":"server_error"})";
        }
    }

    response->compose(200, "application/json", body.c_str());
}

oauth2_provider::oauth2_provider() : _token_endpoint_authentication(nullptr), _token_endpoint_authentication_registered(false) {
    set(oauth2_provider_key_t::oauth2_authorization_endpoint, "/auth/authorize");
    set(oauth2_provider_key_t::oauth2_token_endpoint, "/auth/token");
    set(oauth2_provider_key_t::oauth2_signpage, "/auth/signpage");
    set(oauth2_provider_key_t::oauth2_signin, "/auth/signin");
}

oauth2_provider::~oauth2_provider() { clear(); }

oauth2_provider& oauth2_provider::add(oauth2_grant_provider* provider) {
    __try2 {
        if (nullptr == provider) {
            __leave2;
        }

        critical_section_guard guard(_lock);

        auto pib = _providers.emplace(provider->type(), provider);
        if (pib.second) {
            std::string response_type = provider->response_type();
            if (response_type.size()) {
                _authorization_providers.emplace(response_type, provider);
            }

            std::string grant_type = provider->grant_type();
            if (grant_type.size()) {
                _token_providers.emplace(grant_type, provider);
            }
        }
    }
    __finally2 {}
    return *this;
}

oauth2_provider& oauth2_provider::set(oauth2_provider_key_t key, const std::string& value) {
    _values[key] = value;
    return *this;
}

std::string oauth2_provider::get(oauth2_provider_key_t key) {
    std::string ret_value;
    auto iter = _values.find(key);
    if (_values.end() != iter) {
        ret_value = iter->second;
    }
    return ret_value;
}

oauth2_provider& oauth2_provider::set_token_endpoint_authentication(http_authentication_provider* auth) {
    _token_endpoint_authentication = auth;
    return *this;
}

oauth2_provider& oauth2_provider::apply(http_router& router) {
    router
        .add(get(oauth2_provider_key_t::oauth2_authorization_endpoint),
             [&](network_session* session, http_request* request, http_response* response, http_router* router) -> void {
                 authorization_handler(session, request, response, router);
             })
        .add(
            get(oauth2_provider_key_t::oauth2_token_endpoint),
            [&](network_session* session, http_request* request, http_response* response, http_router* router) -> void {
                token_handler(session, request, response, router);
            },
            _token_endpoint_authentication)
        .add(get(oauth2_provider_key_t::oauth2_signpage),
             [&](network_session* session, http_request* request, http_response* response, http_router* router) -> void {
                 signpage_handler(session, request, response, router);
             })
        .add(get(oauth2_provider_key_t::oauth2_signin), [&](network_session* session, http_request* request, http_response* response, http_router* router) -> void {
            signin_handler(session, request, response, router);
        });
    if (_token_endpoint_authentication) {
        _token_endpoint_authentication_registered = true;
    }
    return *this;
}

void oauth2_provider::clear() {
    critical_section_guard guard(_lock);
    for (auto& item : _providers) {
        oauth2_grant_provider* provider = item.second;
        provider->release();
    }
    _providers.clear();
}

return_t oauth2_provider::choose(oauth2_grant_provider_ref_map_t& object, const std::string& key, oauth2_grant_provider** provider_upref) {
    return_t ret = errorcode_t::success;
    oauth2_grant_provider* provider = nullptr;
    __try2 {
        if (nullptr == provider_upref) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_lock);

        auto iter = object.find(key);
        if (object.end() == iter) {
            auto piter = _providers.find(oauth2_grant_t::oauth2_unsupported);
            if (_providers.end() == piter) {
                provider = new oauth2_unsupported_provider;
            } else {
                provider = piter->second;
                provider->addref();
            }
        } else {
            provider = iter->second;
            provider->addref();
        }

        *provider_upref = provider;
    }
    __finally2 {}
    return ret;
}

void oauth2_provider::authorization_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    if (oauth2_has_duplicate_authorization_parameters(request)) {
        http_uri& uri = request->get_http_uri();
        if ((uri.countof_query("client_id") > 1) || (uri.countof_query("redirect_uri") > 1)) {
            response->compose(400);
            return;
        }

        skey_value& parameters = uri.get_query_keyvalue();
        const std::string client_id = parameters.get("client_id");
        const std::string redirect_uri = parameters.get("redirect_uri");
        return_t check = router->get_authenticate_resolver().get_oauth2_credentials().check(client_id, redirect_uri);
        if (errorcode_t::success != check) {
            response->compose(400);
            return;
        }

        std::string error_query = "error=invalid_request";
        if (1 == uri.countof_query("state")) {
            error_query += "&state=" + oauth2_encode_query_value(parameters.get("state"));
        }
        response->get_http_header().add("Location", oauth2_append_query(redirect_uri, error_query));
        response->compose(302);
        return;
    }

    return_t ret = errorcode_t::success;
    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    std::string response_type = kv.get("response_type");

    oauth2_grant_provider* provider = nullptr;
    __try2 {
        ret = choose(_authorization_providers, response_type, &provider);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        provider->authorization_handler(session, request, response, router);
    }
    __finally2 {
        if (provider) {
            provider->release();
        }
    }
}

void oauth2_provider::token_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    if (oauth2_has_duplicate_token_parameters(request)) {
        response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");
        response->compose(400, "application/json", R"({"error":"invalid_request"})");
        return;
    }

    return_t ret = errorcode_t::success;
    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    std::string grant_type = kv.get("grant_type");

    oauth2_grant_provider* provider = nullptr;
    __try2 {
        ret = choose(_token_providers, grant_type, &provider);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        // RFC 6749 §§3.2.1 and 4.4.2 require client authentication for the
        // Client Credentials grant. Refresh-token exchange also requires the
        // registered-client authentication profile so the resolver can bind
        // the authenticated identity to the request client_id.
        if (((oauth2_grant_t::oauth2_client == provider->type()) || (oauth2_grant_t::oauth2_refresh_token == provider->type())) &&
            (false == _token_endpoint_authentication_registered)) {
            response->compose(401, "application/json", R"({"error":"invalid_client"})");
            __leave2;
        }

        provider->token_handler(session, request, response, router);
    }
    __finally2 {
        if (provider) {
            provider->release();
        }
    }
}

void oauth2_provider::signpage_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    constexpr char page[] =
        "<html><head><title>signin</title><meta charset=\"UTF-8\"></head><body><form method=\"post\" action=\"%s\"><table><tr><td "
        "colspan=2>Login</td></tr><tr><td>username</td><td><input type=\"text\" name=\"user\"/></td></tr><tr><td>password</td><td><input type=\"password\" "
        "name=\"pass\"/></td></tr><tr><td/><td><input type=\"submit\"/></td></tr></table></form></body></html>";
    basic_stream bs;
    bs.printf(page, get(oauth2_provider_key_t::oauth2_signin).c_str());
    response->compose(200, "text/html", bs.c_str());
}

void oauth2_provider::signin_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    basic_stream resp;
    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    std::string username = kv.get("user");
    std::string password = kv.get("pass");
    std::string client_id = session->get_session_data()->get("client_id");
    std::string redirect_uri = session->get_session_data()->get("redirect_uri");
    std::string state = session->get_session_data()->get("state");

    bool test = router->get_authenticate_resolver().get_custom_credentials().verify(nullptr, username, password);
    if (test) {
        // RFC 6749 4.1.2.  Authorization Response
        // HTTP/1.1 302 Found
        // Location: https://client.example.com/cb?code=SplxlOBeZQQYbYS6WxSbIA
        std::string code;
        return_t issue = router->get_authenticate_resolver().get_oauth2_credentials().grant_code(code, client_id, redirect_uri);
        if (errorcode_t::success == issue) {
            resp << oauth2_append_query(redirect_uri, "code=" + code + "&state=" + oauth2_encode_query_value(state));
            response->get_http_header().add("Location", resp.c_str());
            response->compose(302);

            session->get_session_data()->set("code", code);
        } else {
            response->compose(400);
        }
    } else {
        resp << oauth2_append_query(redirect_uri, "error=access_denied&state=" + oauth2_encode_query_value(state));
        response->get_http_header().add("Location", resp.c_str());
        response->compose(302);
    }
}

}  // namespace net
}  // namespace hotplace
