/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_token_response.cpp
 * @author GPT
 * @desc   Isolated OAuth 2.0 successful token-response schema scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

return_t register_oauth2_token_client(http_router& router, const std::string& client_id, const std::string& redirect_uri) {
    std::list<std::string> scope = {"read", "write"};
    return router.get_authenticate_resolver().get_oauth2_credentials().insert(client_id, "", "gpt-user", "gpt-study-app", redirect_uri, scope);
}

return_t open_oauth_token_request(http_request& request, const std::string& grant_type) {
    return_t ret = request.open("POST /auth/token HTTP/1.1\r\nHost: localhost\r\n\r\n");
    if (errorcode_t::success == ret) {
        request.get_http_uri().get_query_keyvalue().set("grant_type", grant_type);
    }
    return ret;
}

void assert_oauth2_success_response(http_response& response, const char* name, bool expect_refresh_token, const std::string& expected_scope = "") {
    _test_case.assert(200 == response.status_code(), name, "successful grant returns HTTP 200");
    _test_case.assert(std::string("application/json") == response.content_type(), name, "successful grant returns a JSON response");
    _test_case.assert(std::string("no-store") == response.get_http_header().get("Cache-Control"), name, "Cache-Control no-store is preserved");
    _test_case.assert(std::string("no-cache") == response.get_http_header().get("Pragma"), name, "Pragma no-cache is preserved");

    const char* response_content = response.content();
    std::string body = (nullptr != response_content) ? response_content : "";
    json_error_t json_error;
    json_t* root = json_loads(body.c_str(), 0, &json_error);
    _test_case.assert(nullptr != root && json_is_object(root), name, "response body is a JSON object");
    if (nullptr != root) {
        json_t* access_token = json_object_get(root, "access_token");
        bool valid_access_token = json_is_string(access_token);
        if (valid_access_token) {
            const char* value = json_string_value(access_token);
            valid_access_token = (nullptr != value && '\0' != value[0]);
        }
        _test_case.assert(valid_access_token, name, "access_token is present and non-empty");

        json_t* token_type = json_object_get(root, "token_type");
        bool valid_token_type = json_is_string(token_type);
        if (valid_token_type) {
            valid_token_type = (std::string("Bearer") == json_string_value(token_type));
        }
        _test_case.assert(valid_token_type, name, "token_type is Bearer");

        json_t* expires_in = json_object_get(root, "expires_in");
        _test_case.assert(json_is_integer(expires_in) && 3600 == json_integer_value(expires_in), name, "expires_in reports the issued token lifetime");

        json_t* refresh_token = json_object_get(root, "refresh_token");
        bool valid_refresh_token = (nullptr != refresh_token && json_is_string(refresh_token));
        if (valid_refresh_token) {
            const char* value = json_string_value(refresh_token);
            valid_refresh_token = (nullptr != value && '\0' != value[0]);
        }
        if (expect_refresh_token) {
            _test_case.assert(valid_refresh_token, name, "the grant response includes its issued non-empty refresh token");
        } else {
            _test_case.assert(nullptr == refresh_token, name, "Client Credentials response omits refresh_token");
        }

        json_t* scope = json_object_get(root, "scope");
        if (expected_scope.empty()) {
            _test_case.assert(nullptr == scope, name, "an empty scope is not fabricated in the token response");
        } else {
            _test_case.assert(json_is_string(scope) && expected_scope == json_string_value(scope), name, "the token response reports the granted scope");
        }
        _test_case.assert(nullptr == json_object_get(root, "expire_in"), name, "the misspelled expire_in field is absent");
        _test_case.assert(nullptr == json_object_get(root, "example_parameter"), name, "the placeholder example_parameter is absent");
        _test_case.assert(nullptr == json_object_get(root, "error"), name, "a successful response has no OAuth error field");
        json_decref(root);
    }
}

}  // namespace

void testcase_gpt_http_oauth_token_response() {
    {
        const char* name = "Authorization Code grant emits the successful token response schema";
        _test_case.begin(name);

        http_router router;
        const std::string client_id = "gpt-token-client-code";
        const std::string redirect_uri = "https://client.example/callback";
        return_t ret = register_oauth2_token_client(router, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the authorization-code client");

        std::string code;
        ret = router.get_authenticate_resolver().get_oauth2_credentials().grant_code(code, client_id, redirect_uri, "read", "", "", 60);
        _test_case.assert(errorcode_t::success == ret, name, "issue a code bound to the registered client and redirect URI");

        http_request request;
        ret = open_oauth_token_request(request, "authorization_code");
        _test_case.assert(errorcode_t::success == ret, name, "open an HTTP/1.1 token request");
        skey_value& kv = request.get_http_uri().get_query_keyvalue();
        kv.set("code", code);
        kv.set("client_id", client_id);
        kv.set("redirect_uri", redirect_uri);

        http_response response;
        oauth2_authorization_code_grant_provider provider;
        provider.token_handler(nullptr, &request, &response, &router);
        assert_oauth2_success_response(response, name, true, "read");
    }

    {
        const char* name = "Password grant is rejected as unsupported";
        _test_case.begin(name);

        http_router router;
        const std::string client_id = "gpt-token-client-password";
        const std::string redirect_uri = "https://password.example/callback";
        return_t ret = register_oauth2_token_client(router, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the password-grant client");
        router.get_authenticate_resolver().get_custom_credentials().add("gpt-user", "gpt-password");

        http_request request;
        ret = open_oauth_token_request(request, "password");
        _test_case.assert(errorcode_t::success == ret, name, "open an HTTP/1.1 token request");
        skey_value& kv = request.get_http_uri().get_query_keyvalue();
        kv.set("username", "gpt-user");
        kv.set("password", "gpt-password");
        kv.set("client_id", client_id);

        http_response response;
        oauth2_resource_owner_password_credentials_grant_provider provider;
        provider.token_handler(nullptr, &request, &response, &router);
        _test_case.assert(400 == response.status_code(), name, "the deprecated password grant is rejected");
        _test_case.assert((nullptr != response.content()) && (std::string::npos != std::string(response.content()).find("unsupported_grant_type")), name,
                          "the endpoint returns unsupported_grant_type");
    }

    {
        const char* name = "Client Credentials grant omits the refresh-token response field";
        _test_case.begin(name);

        http_router router;
        const std::string client_id = "gpt-token-client-credentials";
        const std::string redirect_uri = "https://credentials.example/callback";
        return_t ret = register_oauth2_token_client(router, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the Client Credentials client");

        http_request request;
        ret = open_oauth_token_request(request, "client_credentials");
        _test_case.assert(errorcode_t::success == ret, name, "open an HTTP/1.1 token request");
        request.get_http_uri().get_query_keyvalue().set("client_id", client_id);
        request.get_http_uri().get_query_keyvalue().set("scope", "read");

        http_response response;
        oauth2_client_credentials_grant_provider provider;
        provider.token_handler(nullptr, &request, &response, &router);
        assert_oauth2_success_response(response, name, false, "read");
    }
    {
        const char* name = "Client Credentials grant rejects an omitted scope";
        _test_case.begin(name);

        http_router router;
        const std::string client_id = "gpt-token-client-missing-scope";
        const std::string redirect_uri = "https://credentials.example/callback";
        return_t ret = register_oauth2_token_client(router, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the client allow-list");
        http_request request;
        ret = open_oauth_token_request(request, "client_credentials");
        _test_case.assert(errorcode_t::success == ret, name, "open the Client Credentials request");
        request.get_http_uri().get_query_keyvalue().set("client_id", client_id);

        http_response response;
        oauth2_client_credentials_grant_provider provider;
        provider.token_handler(nullptr, &request, &response, &router);
        _test_case.assert(400 == response.status_code(), name, "missing scope is rejected");
        _test_case.assert((nullptr != response.content()) && (std::string::npos != std::string(response.content()).find("invalid_scope")), name,
                          "the response identifies invalid_scope");
    }

    {
        const char* name = "Client Credentials grant rejects a scope outside the registration allow-list";
        _test_case.begin(name);

        http_router router;
        const std::string client_id = "gpt-token-client-unregistered-scope";
        const std::string redirect_uri = "https://credentials.example/callback";
        return_t ret = register_oauth2_token_client(router, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the client allow-list");
        http_request request;
        ret = open_oauth_token_request(request, "client_credentials");
        _test_case.assert(errorcode_t::success == ret, name, "open the Client Credentials request");
        skey_value& kv = request.get_http_uri().get_query_keyvalue();
        kv.set("client_id", client_id);
        kv.set("scope", "admin");

        http_response response;
        oauth2_client_credentials_grant_provider provider;
        provider.token_handler(nullptr, &request, &response, &router);
        _test_case.assert(400 == response.status_code(), name, "an unregistered scope is rejected");
        _test_case.assert((nullptr != response.content()) && (std::string::npos != std::string(response.content()).find("invalid_scope")), name,
                          "the response identifies invalid_scope");
    }
}
