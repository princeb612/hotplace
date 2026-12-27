/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_parameter_multiplicity.cpp
 * @author GPT
 * @desc   RFC 6749 duplicate standard request-parameter rejection scenarios.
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

return_t register_oauth_client(gpt_oauth_parameter_fixture& fixture, const std::string& client_id) {
    std::list<std::string> scope;
    return fixture.router.get_authenticate_resolver().get_oauth2_credentials().insert(client_id, "gpt-client-secret", "gpt-oauth-user", "gpt-study-app",
                                                                                      "https://client.example/callback", scope);
}

bool response_has_invalid_request(const http_response& response) {
    const char* content = response.content();
    return (nullptr != content) && (std::string::npos != std::string(content).find(R"("error":"invalid_request")"));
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
        const char* name = "OAuth token request rejects a repeated standard grant_type";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);

        const std::string request = "POST /auth/token?grant_type=password&grant_type=client_credentials HTTP/1.1\r\nHost: localhost\r\n\r\n";
        return_t ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse a token request with a repeated grant_type");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "the duplicated grant selector is rejected before provider selection");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the token endpoint returns invalid_request");
    }

    {
        const char* name = "OAuth token request rejects a repeated form parameter";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);

        const std::string body = "username=gpt-oauth-user&username=other&password=gpt-oauth-password";
        const std::string request =
            "POST /auth/token?grant_type=password HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n" + body;
        return_t ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse a form body with a repeated username");
        _test_case.assert(2 == fixture.request.get_http_uri().countof_query("username"), name, "form-body occurrences are retained");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "the repeated form parameter is rejected");
        _test_case.assert(response_has_invalid_request(fixture.response), name, "the token endpoint returns invalid_request");
    }

    {
        const char* name = "OAuth token request rejects a standard parameter repeated across query and form body";
        _test_case.begin(name);

        gpt_oauth_parameter_fixture fixture;
        configure_oauth_password_token(fixture);

        const std::string body = "username=gpt-oauth-user&password=gpt-oauth-password&client_id=body-client";
        const std::string request =
            "POST /auth/token?grant_type=password&client_id=query-client HTTP/1.1\r\nHost: localhost\r\nContent-Type: "
            "application/x-www-form-urlencoded\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n" + body;
        return_t ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse a standard parameter supplied in both request components");
        _test_case.assert(2 == fixture.request.get_http_uri().countof_query("client_id"), name, "query and form-body occurrences share one request count");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the token request");
        _test_case.assert(400 == fixture.response.status_code(), name, "cross-component duplication is rejected");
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
                                    "&redirect_uri=https://client.example/callback&x_extension=one&x_extension=two HTTP/1.1\r\nHost: localhost\r\n\r\n";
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
        configure_oauth_password_token(fixture);
        const std::string client_id = "gpt-oauth-extension-token";
        return_t ret = register_oauth_client(fixture, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the OAuth client");

        const std::string body = "username=gpt-oauth-user&password=gpt-oauth-password&client_id=" + client_id;
        const std::string request =
            "POST /auth/token?grant_type=password&x_extension=one&x_extension=two HTTP/1.1\r\nHost: localhost\r\nContent-Type: "
            "application/x-www-form-urlencoded\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n" + body;
        ret = fixture.request.open(request);
        _test_case.assert(errorcode_t::success == ret, name, "parse a token request with repeated extension parameters");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the extension-bearing token request");
        _test_case.assert(200 == fixture.response.status_code(), name, "unknown extension parameters do not invalidate a valid grant");
        const char* content = fixture.response.content();
        _test_case.assert((nullptr != content) && (std::string::npos != std::string(content).find("access_token")), name,
                          "the valid token request receives its access token");
    }
}
