/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_parameter_multiplicity.cpp
 * @author GPT
 * @desc   OAuth token form parsing, response errors, and RFC 6749 parameter multiplicity scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

class gpt_oauth_parameter_fixture {
   public:
    gpt_oauth_parameter_fixture() : session(&socket) {}

    naive_tcp_server_socket socket;
    network_session session;
    http_router router;
    http_request request;
    http_response response;
};

void configure_oauth_authorization(gpt_oauth_parameter_fixture& fixture) {
    oauth2_provider& oauth2 = fixture.router.get_oauth2_provider();
    oauth2.add(new oauth2_authorization_code_grant_provider);
    oauth2.apply(fixture.router);
}

void configure_oauth_password_token(gpt_oauth_parameter_fixture& fixture) {
    oauth2_provider& oauth2 = fixture.router.get_oauth2_provider();
    oauth2.add(new oauth2_resource_owner_password_credentials_grant_provider);
    oauth2.apply(fixture.router);
    fixture.router.get_authenticate_resolver().get_custom_credentials().add("gpt-oauth-user", "gpt-oauth-password");
}

return_t register_oauth_client(gpt_oauth_parameter_fixture& fixture, const std::string& client_id, const std::string& redirect_uri = "https://client.example/callback") {
    std::list<std::string> scope = {"read", "write"};
    return fixture.router.get_authenticate_resolver().get_oauth2_credentials().insert(client_id, "gpt-client-secret", "gpt-oauth-user", "gpt-study-app", redirect_uri,
                                                                                      scope);
}

return_t issue_oauth_authorization_code(gpt_oauth_parameter_fixture& fixture, const std::string& client_id, const std::string& redirect_uri, std::string& code,
                                        const std::string& scope = "read") {
    return fixture.router.get_authenticate_resolver().get_oauth2_credentials().grant_code(code, client_id, redirect_uri, scope, "", "", 60);
}

void configure_oauth_authorization_token(gpt_oauth_parameter_fixture& fixture) {
    oauth2_provider& oauth2 = fixture.router.get_oauth2_provider();
    oauth2.add(new oauth2_authorization_code_grant_provider);
    oauth2.apply(fixture.router);
}

std::string oauth_form_encode(const std::string& value) {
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

std::string oauth_client_basic_authorization(const std::string& client_id) { return "Basic " + base64_encode(client_id + ":gpt-client-secret"); }

bool response_has_invalid_request(const http_response& response) {
    const char* content = response.content();
    return (nullptr != content) && (std::string::npos != std::string(content).find(R"("error":"invalid_request")"));
}

return_t open_oauth_token_form_request(http_request& request, const std::string& body, const std::string& path = "/auth/token", const std::string& method = "POST",
                                       const std::string& content_type = "application/x-www-form-urlencoded") {
    std::string message = method + " " + path + " HTTP/1.1\r\nHost: localhost\r\n";
    if (false == content_type.empty()) {
        message += "Content-Type: " + content_type + "\r\n";
    }
    message += "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    return request.open(message);
}

bool response_has_oauth_error(const http_response& response, const char* error) {
    const char* content = response.content();
    return (nullptr != content) && (std::string::npos != std::string(content).find(std::string("\"error\":\"") + error + "\""));
}

bool json_string_field_equals(const char* body, const char* field, const char* expected) {
    if (nullptr == body || nullptr == field || nullptr == expected) return false;
    json_error_t error;
    json_t* root = json_loads(body, 0, &error);
    bool result = false;
    if (nullptr != root && json_is_object(root)) {
        json_t* value = json_object_get(root, field);
        if (json_is_string(value)) {
            const char* text = json_string_value(value);
            result = (nullptr != text) && (std::string(text) == expected);
        }
    }
    if (nullptr != root) json_decref(root);
    return result;
}

bool json_integer_field_equals(const char* body, const char* field, json_int_t expected) {
    if (nullptr == body || nullptr == field) return false;
    json_error_t error;
    json_t* root = json_loads(body, 0, &error);
    bool result = false;
    if (nullptr != root && json_is_object(root)) {
        json_t* value = json_object_get(root, field);
        result = json_is_integer(value) && (json_integer_value(value) == expected);
    }
    if (nullptr != root) json_decref(root);
    return result;
}

}  // namespace

void testcase_gpt_http_oauth_parameter_multiplicity() {
    {
        const char* name = "OAuth authorization request redirects invalid_request when a repeated parameter has a validated target";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        const std::string client_id = "gpt-oauth-duplicate-response-type";
        return_t ret = register_oauth_client(fixture, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the authorization client");
        configure_oauth_authorization(fixture);

        std::string request = "GET /auth/authorize?response_type=code&response_type=token&client_id=" + client_id +
                              "&redirect_uri=https://client.example/callback&state=opaque-state HTTP/1.1\r\nHost: localhost\r\n\r\n";
        ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse an authorization request with a repeated standard parameter");
        _test_case.assert(2 == fixture.request.get_http_uri().countof_query("response_type"), name,
                          "the URI parser retains the occurrence count while preserving the existing key/value view");

        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the authorization request");
        _test_case.assert(302 == fixture.response.status_code(), name, "the valid registered redirect receives an OAuth error response");
        _test_case.assert("https://client.example/callback?error=invalid_request&state=opaque-state" == fixture.response.get_http_header().get("Location"), name,
                          "the validated redirect preserves the unique state value");
    }

    {
        const char* name = "OAuth authorization request does not redirect when redirect_uri is repeated";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        const std::string client_id = "gpt-oauth-duplicate-redirect";
        return_t ret = register_oauth_client(fixture, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the authorization client");
        configure_oauth_authorization(fixture);

        const std::string request = "GET /auth/authorize?response_type=code&client_id=" + client_id +
                                    "&redirect_uri=https://client.example/callback&redirect_uri=https://attacker.example/callback HTTP/1.1\r\nHost: localhost\r\n\r\n";
        ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse an authorization request with ambiguous redirect targets");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the ambiguous authorization request");
        _test_case.assert(400 == fixture.response.status_code(), name, "an ambiguous redirect target fails locally");
        _test_case.assert(fixture.response.get_http_header().get("Location").empty(), name, "no untrusted redirect target is emitted");
    }

    {
        const char* name = "OAuth authorization request does not redirect when client_id is repeated";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        const std::string client_id = "gpt-oauth-duplicate-client";
        return_t ret = register_oauth_client(fixture, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the authorization client");
        configure_oauth_authorization(fixture);

        const std::string request = "GET /auth/authorize?response_type=code&client_id=" + client_id +
                                    "&client_id=other-client&redirect_uri=https://client.example/callback HTTP/1.1\r\nHost: localhost\r\n\r\n";
        ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse an authorization request with ambiguous client identifiers");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the ambiguous authorization request");
        _test_case.assert(400 == fixture.response.status_code(), name, "an ambiguous client identifier fails locally");
        _test_case.assert(fixture.response.get_http_header().get("Location").empty(), name, "no redirect is emitted for an ambiguous client identifier");
    }

    {
        const char* name = "OAuth authorization error redirect omits a repeated state parameter";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        const std::string client_id = "gpt-oauth-duplicate-state";
        return_t ret = register_oauth_client(fixture, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the authorization client");
        configure_oauth_authorization(fixture);

        const std::string request = "GET /auth/authorize?response_type=code&response_type=token&client_id=" + client_id +
                                    "&redirect_uri=https://client.example/callback&state=first&state=second HTTP/1.1\r\nHost: localhost\r\n\r\n";
        ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse an authorization request with ambiguous state values");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the repeated-state authorization request");
        _test_case.assert(302 == fixture.response.status_code(), name, "the validated redirect receives invalid_request");
        _test_case.assert("https://client.example/callback?error=invalid_request" == fixture.response.get_http_header().get("Location"), name,
                          "the ambiguous state value is not echoed");
    }

    {
        const char* name = "OAuth token request rejects a repeated standard grant_type in the form body";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);

        const std::string body = "grant_type=password&grant_type=client_credentials&username=gpt-oauth-user&password=gpt-oauth-password";
        return_t ret = open_oauth_token_form_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "parse a form body with a repeated grant_type");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "the duplicated grant selector is rejected before provider selection");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the token endpoint returns invalid_request");
    }

    {
        const char* name = "OAuth token request rejects a repeated standard form parameter";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);

        const std::string body = "grant_type=password&username=gpt-oauth-user&username=other&password=gpt-oauth-password";
        return_t ret = open_oauth_token_form_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "parse a form body with a repeated username");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "the repeated form parameter is rejected");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the token endpoint returns invalid_request");
    }

    {
        const char* name = "OAuth token endpoint rejects query parameters when a form body is present";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);

        const std::string body = "grant_type=password&username=gpt-oauth-user&password=gpt-oauth-password&client_id=body-client";
        return_t ret = open_oauth_token_form_request(fixture.request, body, "/auth/token?client_id=query-client");
        _test_case.assert(errorcode_t::success == ret, name, "parse a token request containing both query and form-body parameters");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "the token endpoint rejects request-target query parameters");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the token endpoint returns invalid_request");
    }

    {
        const char* name = "OAuth authorization request permits repeated extension parameters";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        const std::string client_id = "gpt-oauth-duplicate-extension";
        return_t ret = register_oauth_client(fixture, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the authorization client");
        configure_oauth_authorization(fixture);

        const std::string request = "GET /auth/authorize?response_type=code&client_id=" + client_id +
                                    "&redirect_uri=https://client.example/callback&scope=read&x_extension=one&x_extension=two HTTP/1.1\r\nHost: localhost\r\n\r\n";
        ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse an authorization request with a repeated extension parameter");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the extension-bearing request");
        _test_case.assert(302 == fixture.response.status_code(), name, "an unknown extension parameter is not rejected by the generic multiplicity rule");
        _test_case.assert("/auth/signpage" == fixture.response.get_http_header().get("Location"), name, "the valid authorization flow continues");
    }

    {
        const char* name = "OAuth token request permits repeated extension parameters";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_authorization_token(fixture);
        const std::string client_id = "gpt-oauth-extension-token";
        const std::string redirect_uri = "https://client.example/callback";
        return_t ret = register_oauth_client(fixture, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the OAuth client");
        std::string code;
        ret = issue_oauth_authorization_code(fixture, client_id, redirect_uri, code);
        _test_case.assert(errorcode_t::success == ret, name, "issue a valid authorization code");

        const std::string body = "grant_type=authorization_code&code=" + code + "&client_id=" + client_id + "&redirect_uri=" + oauth_form_encode(redirect_uri) +
                                 "&x_extension=one&x_extension=two";
        ret = open_oauth_token_form_request(fixture.request, body);
        fixture.request.get_http_header().add("Authorization", oauth_client_basic_authorization(client_id));
        _test_case.assert(errorcode_t::success == ret, name, "parse a form body with repeated extension parameters");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the extension-bearing token request");
        _test_case.assert(200 == fixture.response.status_code(), name, "unknown extension parameters do not invalidate a valid grant");
        const char* content = fixture.response.content();
        _test_case.assert((nullptr != content) && (std::string::npos != std::string(content).find("access_token")), name,
                          "the valid token request receives its access token");
    }

    {
        const char* name = "OAuth token endpoint decodes a successful form body before grant dispatch";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_authorization_token(fixture);
        const std::string client_id = "gpt-oauth-form-decoding";
        const std::string redirect_uri = "https://client.example/callback?tenant=gpt+oauth+가";
        return_t ret = register_oauth_client(fixture, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the OAuth client");
        std::string code;
        ret = issue_oauth_authorization_code(fixture, client_id, redirect_uri, code);
        _test_case.assert(errorcode_t::success == ret, name, "issue a valid authorization code");

        const std::string body = "grant_type=authorization_code&code=" + code + "&client_id=" + client_id + "&redirect_uri=" + oauth_form_encode(redirect_uri);
        ret = open_oauth_token_form_request(fixture.request, body, "/auth/token", "POST", "application/x-www-form-urlencoded; charset=UTF-8");
        fixture.request.get_http_header().add("Authorization", oauth_client_basic_authorization(client_id));
        _test_case.assert(errorcode_t::success == ret, name, "parse a UTF-8 URL-encoded token request");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the decoded token request");
        _test_case.assert(200 == fixture.response.status_code(), name, "a valid decoded form request succeeds");
        const char* content = fixture.response.content();
        _test_case.assert(json_string_field_equals(content, "token_type", "Bearer"), name, "the successful response identifies the Bearer token type");
        _test_case.assert(json_integer_field_equals(content, "expires_in", 3600), name, "the successful response uses the expires_in field");
    }

    {
        const char* name = "OAuth token endpoint rejects a non-POST request";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        const std::string body = "grant_type=password&username=gpt-oauth-user&password=gpt-oauth-password";
        return_t ret = open_oauth_token_form_request(fixture.request, body, "/auth/token", "GET");
        _test_case.assert(errorcode_t::success == ret, name, "parse a GET request carrying form data");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the non-POST token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "the token endpoint requires POST");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the endpoint reports invalid_request");
    }

    {
        const char* name = "OAuth token endpoint rejects a missing form content type";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        const std::string body = "grant_type=password&username=gpt-oauth-user&password=gpt-oauth-password";
        return_t ret = open_oauth_token_form_request(fixture.request, body, "/auth/token", "POST", "");
        _test_case.assert(errorcode_t::success == ret, name, "parse a token request without Content-Type");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "a missing form content type is rejected");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the endpoint reports invalid_request");
    }

    {
        const char* name = "OAuth token endpoint rejects a non-form media type";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        const std::string body = "grant_type=password&username=gpt-oauth-user&password=gpt-oauth-password";
        return_t ret = open_oauth_token_form_request(fixture.request, body, "/auth/token", "POST", "application/json");
        _test_case.assert(errorcode_t::success == ret, name, "parse a token request with a non-form media type");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the non-form token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "a non-form media type is rejected");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the endpoint reports invalid_request");
    }

    {
        const char* name = "OAuth token endpoint rejects duplicate Content-Type fields";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        const std::string body = "grant_type=password&username=gpt-oauth-user&password=gpt-oauth-password";
        const std::string request =
            "POST /auth/token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n" + body;
        return_t ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse a token request with repeated Content-Type fields");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the duplicate-header request");
        _test_case.assert(400 == fixture.response.status_code(), name, "duplicate Content-Type fields are rejected");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the endpoint reports invalid_request");
    }

    {
        const char* name = "OAuth token endpoint rejects an empty form body";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        return_t ret = open_oauth_token_form_request(fixture.request, "");
        _test_case.assert(errorcode_t::success == ret, name, "parse an empty token request body");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the empty token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "an empty form body is rejected");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the endpoint reports invalid_request");
    }

    {
        const char* name = "OAuth token endpoint rejects malformed form percent escapes";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        const std::string body = "grant_type=password&username=gpt%2Xoauth&password=gpt-oauth-password";
        return_t ret = open_oauth_token_form_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "parse a form body containing an invalid percent escape");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the malformed form request");
        _test_case.assert(400 == fixture.response.status_code(), name, "malformed form encoding is rejected");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the endpoint reports invalid_request");
    }

    {
        const char* name = "OAuth token endpoint rejects a missing grant_type";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        const std::string body = "username=gpt-oauth-user&password=gpt-oauth-password&client_id=gpt-oauth-client";
        return_t ret = open_oauth_token_form_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "parse a form body without grant_type");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the request without grant_type");
        _test_case.assert(400 == fixture.response.status_code(), name, "a missing grant_type is an invalid request");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the endpoint reports invalid_request rather than unsupported_grant_type");
    }

    {
        const char* name = "OAuth Password grant is unsupported when required credentials are missing";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        const std::string body = "grant_type=password&username=gpt-oauth-user&client_id=gpt-oauth-client";
        return_t ret = open_oauth_token_form_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "parse a password grant without its password");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the incomplete password grant");
        _test_case.assert(400 == fixture.response.status_code(), name, "the disabled Password grant returns HTTP 400");
        _test_case.assert(response_has_oauth_error(fixture.response, "unsupported_grant_type"), name,
                          "the disabled Password grant is rejected regardless of missing fields");
    }

    {
        const char* name = "OAuth token endpoint rejects non-UTF-8 form components";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        const std::string body = "grant_type=password&username=%FF&password=gpt-oauth-password";
        return_t ret = open_oauth_token_form_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "parse a form body with a non-UTF-8 octet");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the invalid UTF-8 form request");
        _test_case.assert(400 == fixture.response.status_code(), name, "non-UTF-8 form components are rejected");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the endpoint reports invalid_request");
    }

    {
        const char* name = "OAuth token endpoint serializes unsupported grant types as OAuth errors";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);
        const std::string body = "grant_type=urn%3Aexample%3Aunsupported&username=gpt-oauth-user&password=gpt-oauth-password";
        return_t ret = open_oauth_token_form_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "parse a request selecting an unsupported grant");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the unsupported grant request");
        _test_case.assert(400 == fixture.response.status_code(), name, "an unsupported grant returns HTTP 400");
        _test_case.assert(response_has_oauth_error(fixture.response, "unsupported_grant_type"), name, "the response identifies unsupported_grant_type");
    }

    {
        const char* name = "OAuth token endpoint reports invalid_grant for an unknown authorization code";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_authorization_token(fixture);
        const std::string client_id = "gpt-oauth-invalid-grant";
        const std::string redirect_uri = "https://client.example/callback";
        return_t ret = register_oauth_client(fixture, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the OAuth client");
        const std::string body = "grant_type=authorization_code&code=unknown-code&client_id=" + client_id + "&redirect_uri=" + oauth_form_encode(redirect_uri);
        ret = open_oauth_token_form_request(fixture.request, body);
        fixture.request.get_http_header().add("Authorization", oauth_client_basic_authorization(client_id));
        _test_case.assert(errorcode_t::success == ret, name, "parse an Authorization Code request with an unknown code");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the invalid code exchange");
        _test_case.assert(400 == fixture.response.status_code(), name, "an unknown authorization code returns HTTP 400");
        _test_case.assert(response_has_oauth_error(fixture.response, "invalid_grant"), name, "the response identifies invalid_grant");
    }
}
