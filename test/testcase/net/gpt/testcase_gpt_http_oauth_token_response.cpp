/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_token_response.cpp
 * @author GPT
 * @desc   Isolated OAuth 2.0 successful token-response schema scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

return_t register_oauth2_client(http_router& router, const std::string& client_id, const std::string& redirect_uri) {
    std::list<std::string> scope;
    return router.get_authenticate_resolver().get_oauth2_credentials().insert(client_id, "gpt-client-secret", "gpt-user", "gpt-study-app", redirect_uri, scope);
}

void set_oauth2_request_parameters(http_request& request, const std::string& grant_type, const std::map<std::string, std::string>& values) {
    skey_value& parameters = request.get_http_uri().get_query_keyvalue();
    parameters.set("grant_type", grant_type);
    for (const auto& value : values) {
        parameters.set(value.first, value.second);
    }
}

void assert_oauth2_token_response(const char* name, http_response& response, bool expect_refresh_token) {
    const std::string body = response.content() ? response.content() : "";
    _test_case.assert(200 == response.status_code(), name, "successful token exchange returns HTTP 200");
    _test_case.assert(std::string("application/json") == response.content_type(), name, "token response uses application/json");
    const size_t access_token = body.find("\"access_token\"");
    const size_t access_separator = (std::string::npos == access_token) ? std::string::npos : body.find(':', access_token);
    const size_t access_value = (std::string::npos == access_separator) ? std::string::npos : body.find('"', access_separator + 1);
    _test_case.assert(std::string::npos != access_token, name, "response contains the required access_token field");
    _test_case.assert(std::string::npos != access_value && access_value + 1 < body.size() && '"' != body[access_value + 1], name,
                      "the required access_token value is non-empty");
    _test_case.assert(std::string::npos != body.find("\"token_type\""), name, "response contains the required token_type field");
    _test_case.assert(std::string::npos != body.find("\"Bearer\""), name, "opaque access token is identified as a Bearer token");

    const size_t expires_in = body.find("\"expires_in\"");
    _test_case.assert(std::string::npos != expires_in, name, "response uses the standard expires_in field");
    _test_case.assert(std::string::npos != body.find("3600", expires_in), name, "expires_in carries the configured lifetime");
    _test_case.assert(std::string::npos == body.find("\"expire_in\""), name, "the misspelled expire_in field is absent");
    _test_case.assert(std::string::npos == body.find("\"example_parameter\""), name, "the placeholder extension field is absent");
    _test_case.assert((std::string::npos != body.find("\"refresh_token\"")) == expect_refresh_token, name,
                      "refresh_token is emitted only for the grant response that includes it");

    _test_case.assert(std::string("no-store") == response.get_http_header().get("Cache-Control"), name, "response prevents caching of token credentials");
    _test_case.assert(std::string("no-cache") == response.get_http_header().get("Pragma"), name, "response includes the legacy no-cache directive");
}

}  // namespace

void testcase_gpt_http_oauth_token_response() {
    {
        const char* name = "Authorization-code token response uses the RFC 6749 success schema";
        _test_case.begin(name);

        http_router router;
        const std::string client_id = "gpt-token-client-a";
        const std::string redirect_uri = "https://client.example/callback";
        return_t ret = register_oauth2_client(router, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register a fresh authorization-code client");

        std::string code;
        ret = router.get_authenticate_resolver().get_oauth2_credentials().grant_code(code, client_id, redirect_uri, 60);
        _test_case.assert(errorcode_t::success == ret, name, "issue a client- and redirect-bound authorization code");

        http_request request;
        ret = request.open("POST /auth/token HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "prepare an independent token request");
        std::map<std::string, std::string> parameters;
        parameters.emplace("code", code);
        parameters.emplace("client_id", client_id);
        parameters.emplace("redirect_uri", redirect_uri);
        set_oauth2_request_parameters(request, "authorization_code", parameters);

        http_response response;
        oauth2_authorization_code_grant_provider provider;
        provider.token_handler(nullptr, &request, &response, &router);
        assert_oauth2_token_response(name, response, true);
    }

    {
        const char* name = "Password-grant token response uses the same success schema";
        _test_case.begin(name);

        http_router router;
        const std::string client_id = "gpt-token-client-b";
        return_t ret = register_oauth2_client(router, client_id, "https://client-b.example/callback");
        _test_case.assert(errorcode_t::success == ret, name, "register a fresh password-grant client");
        router.get_authenticate_resolver().get_custom_credentials().add("gpt-study-user", "gpt-study-password");

        http_request request;
        ret = request.open("POST /auth/token HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "prepare an independent password-grant request");
        std::map<std::string, std::string> parameters;
        parameters.emplace("username", "gpt-study-user");
        parameters.emplace("password", "gpt-study-password");
        parameters.emplace("client_id", client_id);
        set_oauth2_request_parameters(request, "password", parameters);

        http_response response;
        oauth2_resource_owner_password_credentials_grant_provider provider;
        provider.token_handler(nullptr, &request, &response, &router);
        assert_oauth2_token_response(name, response, true);
    }

    {
        const char* name = "Client-credentials token response omits refresh_token";
        _test_case.begin(name);

        http_router router;
        const std::string client_id = "gpt-token-client-c";
        return_t ret = register_oauth2_client(router, client_id, "https://client-c.example/callback");
        _test_case.assert(errorcode_t::success == ret, name, "register a fresh client-credentials client");

        http_request request;
        ret = request.open("POST /auth/token HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "prepare an independent client-credentials request");
        std::map<std::string, std::string> parameters;
        parameters.emplace("client_id", client_id);
        set_oauth2_request_parameters(request, "client_credentials", parameters);

        http_response response;
        oauth2_client_credentials_grant_provider provider;
        provider.token_handler(nullptr, &request, &response, &router);
        assert_oauth2_token_response(name, response, false);
    }
}
