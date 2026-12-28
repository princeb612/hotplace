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

#include <hotplace/sdk/base/encoding/base64.hpp>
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
    static const char* names[] = {"response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method"};
    return oauth2_has_duplicate_parameters(request, names, sizeof(names) / sizeof(names[0]));
}

bool oauth2_valid_scope_parameter(const std::string& scope) {
    if (scope.empty()) return false;
    size_t begin = 0;
    while (begin < scope.size()) {
        size_t end = scope.find(' ', begin);
        std::string token = scope.substr(begin, (std::string::npos == end) ? std::string::npos : end - begin);
        if (token.empty()) return false;
        for (unsigned char ch : token) {
            if (!(0x21 == ch || (ch >= 0x23 && ch <= 0x5b) || (ch >= 0x5d && ch <= 0x7e))) return false;
        }
        if (std::string::npos == end) return true;
        begin = end + 1;
        if (begin == scope.size() || ' ' == scope[begin]) return false;
    }
    return false;
}

bool oauth2_valid_code_challenge(const std::string& challenge, const std::string& method, bool challenge_present, bool method_present) {
    if (false == challenge_present) {
        return false == method_present && challenge.empty() && method.empty();
    }
    if (challenge.empty() || (method_present && method.empty()) || challenge.size() < 43 || challenge.size() > 128) {
        return false;
    }
    for (unsigned char ch : challenge) {
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || '-' == ch || '.' == ch || '_' == ch || '~' == ch)) {
            return false;
        }
    }
    return method.empty() || "plain" == method || "S256" == method;
}

int oauth2_hex_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

bool oauth2_is_valid_utf8(const std::string& value) {
    size_t index = 0;
    while (index < value.size()) {
        const unsigned char lead = static_cast<unsigned char>(value[index]);
        if (lead <= 0x7f) {
            ++index;
            continue;
        }

        size_t continuation = 0;
        unsigned char second_min = 0x80;
        unsigned char second_max = 0xbf;
        if (lead >= 0xc2 && lead <= 0xdf) {
            continuation = 1;
        } else if (0xe0 == lead) {
            continuation = 2;
            second_min = 0xa0;
        } else if (lead >= 0xe1 && lead <= 0xec) {
            continuation = 2;
        } else if (0xed == lead) {
            continuation = 2;
            second_max = 0x9f;
        } else if (lead >= 0xee && lead <= 0xef) {
            continuation = 2;
        } else if (0xf0 == lead) {
            continuation = 3;
            second_min = 0x90;
        } else if (lead >= 0xf1 && lead <= 0xf3) {
            continuation = 3;
        } else if (0xf4 == lead) {
            continuation = 3;
            second_max = 0x8f;
        } else {
            return false;
        }

        if (index + continuation >= value.size()) return false;
        const unsigned char second = static_cast<unsigned char>(value[index + 1]);
        if (second < second_min || second > second_max) return false;
        for (size_t offset = 2; offset <= continuation; ++offset) {
            const unsigned char next = static_cast<unsigned char>(value[index + offset]);
            if (next < 0x80 || next > 0xbf) return false;
        }
        index += continuation + 1;
    }
    return true;
}

bool oauth2_decode_form_component(const std::string& encoded, std::string& decoded) {
    decoded.clear();
    for (size_t i = 0; i < encoded.size(); ++i) {
        unsigned char ch = static_cast<unsigned char>(encoded[i]);
        if ('+' == ch) {
            decoded.push_back(' ');
        } else if ('%' == ch) {
            if (i + 2 >= encoded.size()) return false;
            int high = oauth2_hex_value(encoded[i + 1]);
            int low = oauth2_hex_value(encoded[i + 2]);
            if (high < 0 || low < 0) return false;
            ch = static_cast<unsigned char>((high << 4) | low);
            if (0 == ch) return false;
            decoded.push_back(static_cast<char>(ch));
            i += 2;
        } else {
            decoded.push_back(static_cast<char>(ch));
        }
    }
    return oauth2_is_valid_utf8(decoded);
}

bool oauth2_form_parameter_present(http_request* request, const std::string& name) {
    if (nullptr == request || name.empty()) return false;
    const std::string body = request->get_content();
    size_t begin = 0;
    while (begin <= body.size()) {
        size_t end = body.find('&', begin);
        const std::string pair = body.substr(begin, (std::string::npos == end) ? std::string::npos : end - begin);
        if (false == pair.empty()) {
            const size_t equal_pos = pair.find('=');
            const std::string encoded_name = pair.substr(0, equal_pos);
            std::string decoded_name;
            if (oauth2_decode_form_component(encoded_name, decoded_name) && decoded_name == name) return true;
        }
        if (std::string::npos == end) break;
        begin = end + 1;
    }
    return false;
}

bool oauth2_is_form_content_type(const std::string& value) {
    size_t parameter_pos = value.find(';');
    std::string media_type = value.substr(0, parameter_pos);
    ltrim(media_type);
    rtrim(media_type);
    if (0 != stricmp(media_type.c_str(), "application/x-www-form-urlencoded")) return false;

    while (std::string::npos != parameter_pos) {
        size_t next_pos = value.find(';', parameter_pos + 1);
        std::string parameter = value.substr(parameter_pos + 1, next_pos - parameter_pos - 1);
        ltrim(parameter);
        rtrim(parameter);
        size_t equal_pos = parameter.find('=');
        if (std::string::npos != equal_pos) {
            std::string name = parameter.substr(0, equal_pos);
            std::string parameter_value = parameter.substr(equal_pos + 1);
            ltrim(name);
            rtrim(name);
            ltrim(parameter_value);
            rtrim(parameter_value);
            if (parameter_value.size() >= 2 && '"' == parameter_value.front() && '"' == parameter_value.back()) {
                parameter_value = parameter_value.substr(1, parameter_value.size() - 2);
            }
            if (0 == stricmp(name.c_str(), "charset") && 0 != stricmp(parameter_value.c_str(), "UTF-8")) return false;
        }
        parameter_pos = next_pos;
    }
    return true;
}

return_t oauth2_prepare_token_request(http_request* request, bool revocation_request = false) {
    if (nullptr == request || "POST" != request->get_method()) return errorcode_t::invalid_parameter;

    const auto content_types = request->get_http_header().get_all("Content-Type");
    if (1 != content_types.size() || false == oauth2_is_form_content_type(content_types.front())) return errorcode_t::invalid_parameter;

    http_uri& uri = request->get_http_uri();
    if (false == std::string(uri.get_query()).empty()) return errorcode_t::invalid_parameter;
    const std::string body = request->get_content();
    if (body.empty()) return errorcode_t::invalid_parameter;

    // Rebuild from the complete entity body. This also avoids counting a cumulative
    // HTTP/2 body once for every DATA frame.
    const std::string path = uri.get_uripath();
    return_t ret = uri.open(path);
    if (errorcode_t::success != ret) return ret;

    skey_value& parameters = uri.get_query_keyvalue();
    std::map<std::string, size_t> multiplicity;
    size_t begin = 0;
    while (begin <= body.size()) {
        size_t end = body.find('&', begin);
        std::string pair = body.substr(begin, (std::string::npos == end) ? std::string::npos : end - begin);
        if (false == pair.empty()) {
            size_t equal_pos = pair.find('=');
            std::string name;
            std::string value;
            const std::string encoded_name = pair.substr(0, equal_pos);
            const std::string encoded_value = (std::string::npos == equal_pos) ? std::string() : pair.substr(equal_pos + 1);
            if (false == oauth2_decode_form_component(encoded_name, name) || false == oauth2_decode_form_component(encoded_value, value) || name.empty()) {
                return errorcode_t::invalid_parameter;
            }
            if ("code_verifier" == name && value.empty()) {
                return errorcode_t::invalid_parameter;
            }
            ++multiplicity[name];
            parameters.set(name, value);
        }
        if (std::string::npos == end) break;
        begin = end + 1;
    }

    static const char* names[] = {"grant_type", "code", "redirect_uri", "client_id", "client_secret", "username", "password", "scope", "refresh_token", "code_verifier"};
    for (const char* name : names) {
        auto iter = multiplicity.find(name);
        if (multiplicity.end() != iter && iter->second > 1) return errorcode_t::invalid_parameter;
    }
    if (revocation_request) {
        static const char* revocation_names[] = {"token", "token_type_hint"};
        for (const char* name : revocation_names) {
            auto iter = multiplicity.find(name);
            if (multiplicity.end() != iter && iter->second > 1) return errorcode_t::invalid_parameter;
        }
    }
    return errorcode_t::success;
}

return_t oauth2_authenticate_token_client(http_request* request, const std::string& grant_type, oauth2_credentials& credentials) {
    if (nullptr == request) return errorcode_t::invalid_parameter;

    skey_value& parameters = request->get_http_uri().get_query_keyvalue();
    std::string client_id = parameters.get("client_id");
    const std::string form_secret = parameters.get("client_secret");
    const bool form_secret_present = oauth2_form_parameter_present(request, "client_secret");
    const auto authorization_fields = request->get_http_header().get_all("Authorization");
    if (authorization_fields.size() > 1) return errorcode_t::invalid_client;

    std::string client_secret;
    if (false == authorization_fields.empty()) {
        if (form_secret_present) return errorcode_t::invalid_parameter;
        const std::string& authorization = authorization_fields.front();
        if (authorization.size() <= 6 || 0 != strnicmp(authorization.c_str(), "Basic ", 6)) return errorcode_t::invalid_client;
        const std::string encoded = authorization.substr(6);
        if (encoded.empty() || encoded.find_first_of(" \t\r\n") != std::string::npos) return errorcode_t::invalid_client;

        binary_t decoded = base64_decode(encoded, encoding_t::encoding_base64);
        if (decoded.empty()) return errorcode_t::invalid_client;
        const std::string user_pass(decoded.begin(), decoded.end());
        const size_t separator = user_pass.find(':');
        if (std::string::npos == separator) return errorcode_t::invalid_client;

        std::string basic_client_id;
        std::string basic_client_secret;
        if (false == oauth2_decode_form_component(user_pass.substr(0, separator), basic_client_id) ||
            false == oauth2_decode_form_component(user_pass.substr(separator + 1), basic_client_secret) || basic_client_id.empty() || basic_client_secret.empty()) {
            return errorcode_t::invalid_client;
        }
        if (false == client_id.empty() && client_id != basic_client_id) return errorcode_t::invalid_client;
        client_id = basic_client_id;
        client_secret = basic_client_secret;
        parameters.set("client_id", client_id);
    } else if (form_secret_present) {
        client_secret = form_secret;
    }

    if (client_id.empty()) return errorcode_t::invalid_client;

    bool confidential = false;
    return_t result = credentials.is_confidential_client(client_id, confidential);
    if (errorcode_t::success != result) return errorcode_t::invalid_client;

    if (false == client_secret.empty()) {
        if (false == confidential) return errorcode_t::invalid_client;
        return credentials.authenticate_client(client_id, client_secret);
    }
    if (form_secret_present) return errorcode_t::invalid_client;

    // Client Credentials is restricted to confidential clients. Public clients may
    // redeem an Authorization Code without a secret (normally with PKCE) or refresh
    // with a bound rotating refresh token and public-client replay detection.
    if ("client_credentials" == grant_type || confidential) return errorcode_t::invalid_client;
    return errorcode_t::success;
}

const char* oauth2_token_error_name(return_t result) {
    if (errorcode_t::invalid_parameter == result) return "invalid_request";
    if (errorcode_t::invalid_client == result) return "invalid_client";
    if (errorcode_t::not_found == result || errorcode_t::expired == result) return "invalid_grant";
    return "server_error";
}

int oauth2_token_error_status(return_t result) {
    if (errorcode_t::invalid_client == result) return 401;
    if (errorcode_t::invalid_parameter == result || errorcode_t::not_found == result || errorcode_t::expired == result) return 400;
    return 500;
}

void oauth2_compose_token_error(http_response* response, const char* error, int status) {
    response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");
    basic_stream body;
    body << "{\"error\":\"" << error << "\"}";
    response->compose(status, "application/json", body.c_str());
}

void set_oauth2_token_success_fields(json_t* root, const std::string& access_token, const std::string& refresh_token, const std::string& scope, uint16 expire,
                                     bool include_refresh_token) {
    json_object_set_new(root, "access_token", json_string(access_token.c_str()));
    json_object_set_new(root, "token_type", json_string("Bearer"));
    json_object_set_new(root, "expires_in", json_integer(expire));
    if (false == scope.empty()) json_object_set_new(root, "scope", json_string(scope.c_str()));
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
    std::string scope = kv.get("scope");
    std::string code_challenge = kv.get("code_challenge");
    std::string code_challenge_method = kv.get("code_challenge_method");
    const bool code_challenge_present = (false == code_challenge.empty()) || (1 == request->get_http_uri().countof_query("code_challenge"));
    const bool code_challenge_method_present = (false == code_challenge_method.empty()) || (1 == request->get_http_uri().countof_query("code_challenge_method"));
    std::string signpage_uri = router->get_oauth2_provider().get(oauth2_provider_key_t::oauth2_signpage);

    return_t check = router->get_authenticate_resolver().get_oauth2_credentials().check(client_id, redirect_uri);
    if (errorcode_t::success == check && false == oauth2_valid_scope_parameter(scope)) {
        response->get_http_header().add("Location", oauth2_append_query(redirect_uri, "error=invalid_scope&state=" + oauth2_encode_query_value(state)));
        response->compose(302);
        return;
    }
    if (errorcode_t::success == check) check = router->get_authenticate_resolver().get_oauth2_credentials().validate_scope(client_id, scope);
    if (errorcode_t::success == check && oauth2_valid_code_challenge(code_challenge, code_challenge_method, code_challenge_present, code_challenge_method_present)) {
        response->get_http_header().add("Location", signpage_uri);
        response->compose(302);

        session->get_session_data()->set("client_id", client_id);
        session->get_session_data()->set("redirect_uri", redirect_uri);
        session->get_session_data()->set("state", state);
        session->get_session_data()->set("scope", scope);
        session->get_session_data()->set("code_challenge", code_challenge);
        session->get_session_data()->set("code_challenge_method",
                                         code_challenge.empty() ? std::string() : (code_challenge_method.empty() ? "plain" : code_challenge_method));
    } else if (errorcode_t::invalid_parameter == check) {
        response->get_http_header().add("Location", oauth2_append_query(redirect_uri, "error=invalid_scope&state=" + oauth2_encode_query_value(state)));
        response->compose(302);
    } else if (errorcode_t::success == check) {
        response->get_http_header().add("Location", oauth2_append_query(redirect_uri, "error=invalid_request&state=" + oauth2_encode_query_value(state)));
        response->compose(302);
    } else {
        // RFC 6749 §4.1.2.1: do not redirect when the client or redirect URI
        // cannot be validated. The request-supplied redirect_uri is untrusted.
        response->compose(400);
    }
}

void oauth2_authorization_code_grant_provider::token_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    const std::string code = kv.get("code");
    const std::string client_id = kv.get("client_id");
    const std::string redirect_uri = kv.get("redirect_uri");
    const std::string code_verifier = kv.get("code_verifier");
    if (code.empty() || client_id.empty() || redirect_uri.empty()) {
        oauth2_compose_token_error(response, "invalid_request", 400);
        return;
    }

    std::string access_token;
    std::string refresh_token;
    std::string scope;
    const uint16 expire = 60 * 60;
    return_t result = router->get_authenticate_resolver().get_oauth2_credentials().consume_grant_code(code, client_id, redirect_uri, code_verifier, scope);
    if (errorcode_t::success == result && scope.empty()) {
        oauth2_compose_token_error(response, "invalid_scope", 400);
        return;
    }
    if (errorcode_t::success == result) {
        result = router->get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, client_id, scope, expire, true);
    }
    if (errorcode_t::invalid_parameter == result) {
        oauth2_compose_token_error(response, "invalid_scope", 400);
        return;
    }
    if (errorcode_t::success != result) {
        oauth2_compose_token_error(response, oauth2_token_error_name(result), oauth2_token_error_status(result));
        return;
    }

    json_t* root = json_object();
    if (nullptr == root) {
        oauth2_compose_token_error(response, "server_error", 500);
        return;
    }
    set_oauth2_token_success_fields(root, access_token, refresh_token, scope, expire, true);
    char* contents = json_dumps(root, JOSE_JSON_FORMAT);
    json_decref(root);
    if (nullptr == contents) {
        oauth2_compose_token_error(response, "server_error", 500);
        return;
    }
    basic_stream body;
    body = contents;
    free(contents);
    response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");
    response->compose(200, "application/json", body.c_str());
}

std::string oauth2_authorization_code_grant_provider::response_type() { return "code"; }

std::string oauth2_authorization_code_grant_provider::grant_type() { return "authorization_code"; }

oauth2_grant_t oauth2_authorization_code_grant_provider::type() { return oauth2_grant_t::oauth2_authorization_code; }

oauth2_implicit_grant_provider::oauth2_implicit_grant_provider() : oauth2_grant_provider() {}

oauth2_implicit_grant_provider::~oauth2_implicit_grant_provider() {}

void oauth2_implicit_grant_provider::authorization_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    // RFC 6749 §4.2.1 / §4.2.2: validate the client redirect and requested scope before issuing a token.
    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    const std::string client_id = kv.get("client_id");
    const std::string redirect_uri = kv.get("redirect_uri");
    const std::string state = kv.get("state");
    const std::string scope = kv.get("scope");
    return_t check = router->get_authenticate_resolver().get_oauth2_credentials().check(client_id, redirect_uri);
    if (errorcode_t::success != check) {
        response->compose(400);
        return;
    }
    if (false == oauth2_valid_scope_parameter(scope) ||
        errorcode_t::success != router->get_authenticate_resolver().get_oauth2_credentials().validate_scope(client_id, scope)) {
        response->get_http_header().add("Location", oauth2_append_query(redirect_uri, "error=invalid_scope&state=" + oauth2_encode_query_value(state)));
        response->compose(302);
        return;
    }
    std::string access_token, refresh_token;
    const uint16 expire = 60 * 60;
    check = router->get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, client_id, scope, expire, false);
    if (errorcode_t::success != check) {
        response->compose(500);
        return;
    }
    response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");
    basic_stream response_location;
    response_location << redirect_uri << "#access_token=" << access_token << "&token_type=Bearer&expires_in=" << expire << "&scope=" << oauth2_encode_query_value(scope)
                      << "&state=" << oauth2_encode_query_value(state);
    response->get_http_header().add("Location", response_location.c_str());
    response->compose(302);
}

std::string oauth2_implicit_grant_provider::response_type() { return "token"; }

oauth2_grant_t oauth2_implicit_grant_provider::type() { return oauth2_grant_t::oauth2_implicit; }

oauth2_resource_owner_password_credentials_grant_provider::oauth2_resource_owner_password_credentials_grant_provider() : oauth2_grant_provider() {}

oauth2_resource_owner_password_credentials_grant_provider::~oauth2_resource_owner_password_credentials_grant_provider() {}

void oauth2_resource_owner_password_credentials_grant_provider::token_handler(network_session* session, http_request* request, http_response* response,
                                                                              http_router* router) {
    // RFC 9700 §2.4: the Resource Owner Password Credentials grant MUST NOT be used.
    oauth2_compose_token_error(response, "unsupported_grant_type", 400);
}

std::string oauth2_resource_owner_password_credentials_grant_provider::grant_type() { return "password"; }

oauth2_grant_t oauth2_resource_owner_password_credentials_grant_provider::type() { return oauth2_grant_t::oauth2_resource_owner_password; }

oauth2_client_credentials_grant_provider::oauth2_client_credentials_grant_provider() : oauth2_grant_provider() {}

oauth2_client_credentials_grant_provider::~oauth2_client_credentials_grant_provider() {}

void oauth2_client_credentials_grant_provider::token_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    const std::string client_id = kv.get("client_id");
    const std::string scope = kv.get("scope");
    if (client_id.empty()) {
        oauth2_compose_token_error(response, "invalid_request", 400);
        return;
    }
    return_t scope_result = router->get_authenticate_resolver().get_oauth2_credentials().validate_scope(client_id, scope);
    if (errorcode_t::invalid_client == scope_result) {
        oauth2_compose_token_error(response, "invalid_client", 401);
        return;
    }
    if (false == oauth2_valid_scope_parameter(scope) || errorcode_t::success != scope_result) {
        oauth2_compose_token_error(response, "invalid_scope", 400);
        return;
    }

    std::string access_token;
    std::string refresh_token;
    const uint16 expire = 60 * 60;
    return_t result = router->get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, client_id, scope, expire, false);
    if (errorcode_t::success != result) {
        oauth2_compose_token_error(response, oauth2_token_error_name(result), oauth2_token_error_status(result));
        return;
    }

    json_t* root = json_object();
    if (nullptr == root) {
        oauth2_compose_token_error(response, "server_error", 500);
        return;
    }
    set_oauth2_token_success_fields(root, access_token, refresh_token, scope, expire, false);
    char* contents = json_dumps(root, JOSE_JSON_FORMAT);
    json_decref(root);
    if (nullptr == contents) {
        oauth2_compose_token_error(response, "server_error", 500);
        return;
    }
    basic_stream body;
    body = contents;
    free(contents);
    response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");
    response->compose(200, "application/json", body.c_str());
}

std::string oauth2_client_credentials_grant_provider::grant_type() { return "client_credentials"; }

oauth2_grant_t oauth2_client_credentials_grant_provider::type() { return oauth2_grant_t::oauth2_client; }

oauth2_refresh_token_grant_provider::oauth2_refresh_token_grant_provider() : oauth2_grant_provider() {}

oauth2_refresh_token_grant_provider::~oauth2_refresh_token_grant_provider() {}

void oauth2_refresh_token_grant_provider::token_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    const std::string presented_refresh_token = kv.get("refresh_token");
    const std::string client_id = kv.get("client_id");
    const std::string requested_scope = kv.get("scope");
    const bool scope_parameter_present = (request->get_http_uri().countof_query("scope") > 0) || oauth2_form_parameter_present(request, "scope");
    if (presented_refresh_token.empty() || client_id.empty()) {
        oauth2_compose_token_error(response, "invalid_request", 400);
        return;
    }

    if (scope_parameter_present && requested_scope.empty()) {
        oauth2_compose_token_error(response, "invalid_scope", 400);
        return;
    }
    std::string access_token;
    std::string refresh_token;
    const uint16 expire = 60 * 60;
    return_t result =
        router->get_authenticate_resolver().get_oauth2_credentials().refresh(access_token, refresh_token, presented_refresh_token, client_id, requested_scope, expire);
    if (errorcode_t::invalid_parameter == result && false == requested_scope.empty()) {
        oauth2_compose_token_error(response, "invalid_scope", 400);
        return;
    }
    if (errorcode_t::success != result) {
        oauth2_compose_token_error(response, oauth2_token_error_name(result), oauth2_token_error_status(result));
        return;
    }

    json_t* root = json_object();
    if (nullptr == root) {
        oauth2_compose_token_error(response, "server_error", 500);
        return;
    }
    std::string granted_scope;
    router->get_authenticate_resolver().get_oauth2_credentials().get_scope(access_token, granted_scope);
    set_oauth2_token_success_fields(root, access_token, refresh_token, granted_scope, expire, true);
    char* contents = json_dumps(root, JOSE_JSON_FORMAT);
    json_decref(root);
    if (nullptr == contents) {
        oauth2_compose_token_error(response, "server_error", 500);
        return;
    }
    basic_stream body;
    body = contents;
    free(contents);
    response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");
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
    oauth2_compose_token_error(response, "unsupported_grant_type", 400);
}

oauth2_provider::oauth2_provider() : _token_endpoint_authentication(nullptr), _token_endpoint_authentication_registered(false) {
    set(oauth2_provider_key_t::oauth2_authorization_endpoint, "/auth/authorize");
    set(oauth2_provider_key_t::oauth2_token_endpoint, "/auth/token");
    set(oauth2_provider_key_t::oauth2_signpage, "/auth/signpage");
    set(oauth2_provider_key_t::oauth2_signin, "/auth/signin");
    set(oauth2_provider_key_t::oauth2_revocation_endpoint, "/auth/revoke");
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
        .add(get(oauth2_provider_key_t::oauth2_signin),
             [&](network_session* session, http_request* request, http_response* response, http_router* router) -> void {
                 signin_handler(session, request, response, router);
             })
        .add(get(oauth2_provider_key_t::oauth2_revocation_endpoint),
             [&](network_session* session, http_request* request, http_response* response, http_router* router) -> void {
                 revocation_handler(session, request, response, router);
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
    return_t ret = oauth2_prepare_token_request(request);
    if (errorcode_t::success != ret) {
        oauth2_compose_token_error(response, "invalid_request", 400);
        return;
    }

    skey_value& kv = request->get_http_uri().get_query_keyvalue();
    const std::string grant_type = kv.get("grant_type");
    if (grant_type.empty()) {
        oauth2_compose_token_error(response, "invalid_request", 400);
        return;
    }

    oauth2_grant_provider* provider = nullptr;
    __try2 {
        ret = choose(_token_providers, grant_type, &provider);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        if (oauth2_grant_t::oauth2_authorization_code == provider->type() || oauth2_grant_t::oauth2_client == provider->type() ||
            oauth2_grant_t::oauth2_refresh_token == provider->type()) {
            ret = oauth2_authenticate_token_client(request, grant_type, router->get_authenticate_resolver().get_oauth2_credentials());
            if (errorcode_t::success != ret) {
                oauth2_compose_token_error(response, errorcode_t::invalid_client == ret ? "invalid_client" : "invalid_request",
                                           errorcode_t::invalid_client == ret ? 401 : 400);
                __leave2;
            }
        }

        provider->token_handler(session, request, response, router);
    }
    __finally2 {
        if (provider) {
            provider->release();
        }
    }
}

void oauth2_provider::revocation_handler(network_session* session, http_request* request, http_response* response, http_router* router) {
    return_t ret = oauth2_prepare_token_request(request, true);
    if (errorcode_t::success != ret) {
        oauth2_compose_token_error(response, "invalid_request", 400);
        return;
    }

    skey_value& parameters = request->get_http_uri().get_query_keyvalue();
    const std::string token = parameters.get("token");
    if (token.empty()) {
        oauth2_compose_token_error(response, "invalid_request", 400);
        return;
    }

    oauth2_credentials& credentials = router->get_authenticate_resolver().get_oauth2_credentials();
    ret = oauth2_authenticate_token_client(request, "revocation", credentials);
    if (errorcode_t::success != ret) {
        const bool authorization_header_present = false == request->get_http_header().get_all("Authorization").empty();
        const int status = (errorcode_t::invalid_client == ret && authorization_header_present) ? 401 : 400;
        oauth2_compose_token_error(response, errorcode_t::invalid_client == ret ? "invalid_client" : "invalid_request", status);
        if (401 == status) {
            response->get_http_header().add("WWW-Authenticate", "Basic realm=\"oauth2\"");
        }
        return;
    }

    const std::string client_id = parameters.get("client_id");
    const std::string token_type_hint = parameters.get("token_type_hint");
    ret = credentials.revoke_token(token, client_id, token_type_hint);
    if (errorcode_t::success != ret && errorcode_t::not_found != ret && errorcode_t::invalid_client != ret) {
        oauth2_compose_token_error(response, "server_error", 500);
        return;
    }

    response->get_http_header().clear().add("Cache-Control", "no-store").add("Pragma", "no-cache");
    response->compose(200);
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
    std::string scope = session->get_session_data()->get("scope");
    std::string code_challenge = session->get_session_data()->get("code_challenge");
    std::string code_challenge_method = session->get_session_data()->get("code_challenge_method");

    bool test = router->get_authenticate_resolver().get_custom_credentials().verify(nullptr, username, password);
    if (test) {
        // RFC 6749 4.1.2.  Authorization Response
        // HTTP/1.1 302 Found
        // Location: https://client.example.com/cb?code=SplxlOBeZQQYbYS6WxSbIA
        std::string code;
        return_t issue =
            router->get_authenticate_resolver().get_oauth2_credentials().grant_code(code, client_id, redirect_uri, scope, code_challenge, code_challenge_method);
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
