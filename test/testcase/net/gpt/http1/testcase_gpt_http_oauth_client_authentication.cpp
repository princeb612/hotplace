/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_client_authentication.cpp
 * @author GPT
 * @desc   RFC 6749 Client Credentials token-endpoint authentication scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

class gpt_oauth_client_auth_fixture {
   public:
    gpt_oauth_client_auth_fixture() : session(&socket) {}

    naive_tcp_server_socket socket;
    network_session session;
    http_router router;
    http_request request;
    http_response response;
};

return_t register_oauth_client(http_router& router, const std::string& client_id) {
    std::list<std::string> scope;
    return router.get_authenticate_resolver().get_oauth2_credentials().insert(client_id, "gpt-client-secret", "gpt-user", "gpt-client-auth", "", scope);
}

return_t open_client_credentials_request(http_request& request, const std::string& client_id) {
    return_t ret = request.open("POST /auth/token HTTP/1.1\r\nHost: localhost\r\n\r\n");
    if (errorcode_t::success == ret) {
        skey_value& kv = request.get_http_uri().get_query_keyvalue();
        kv.set("grant_type", "client_credentials");
        kv.set("client_id", client_id);
    }
    return ret;
}

void configure_client_credentials_endpoint(http_router& router, bool configure_authentication) {
    oauth2_provider& oauth2 = router.get_oauth2_provider();
    oauth2.add(new oauth2_client_credentials_grant_provider);
    if (configure_authentication) {
        oauth2.set_token_endpoint_authentication(new basic_authentication_provider("gpt-oauth-client"));
    }
    oauth2.apply(router);
}

}  // namespace

void testcase_gpt_http_oauth_client_authentication() {
    {
        const char* name = "Client Credentials grant is rejected when token-endpoint authentication is not configured";
        _test_case.begin(name);

        gpt_oauth_client_auth_fixture fixture;
        const std::string client_id = "gpt-oauth-client-no-auth";
        return_t ret = register_oauth_client(fixture.router, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the OAuth client");
        configure_client_credentials_endpoint(fixture.router, false);

        ret = open_client_credentials_request(fixture.request, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the Client Credentials request");

        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the token request");
        _test_case.assert(401 == fixture.response.status_code(), name, "an unauthenticated Client Credentials endpoint rejects the request");
        _test_case.assert(std::string("application/json") == fixture.response.content_type(), name, "the rejection uses an OAuth JSON response");
        const char* body = fixture.response.content();
        _test_case.assert((nullptr != body) && (std::string::npos != std::string(body).find(R"("error":"invalid_client")")), name,
                          "the response identifies invalid_client");
        _test_case.assert((nullptr == body) || (std::string::npos == std::string(body).find("access_token")), name,
                          "no access token is issued without client authentication");
    }

    {
        const char* name = "Configuring authentication after apply does not leave Client Credentials unprotected";
        _test_case.begin(name);

        gpt_oauth_client_auth_fixture fixture;
        const std::string client_id = "gpt-oauth-client-late-auth";
        return_t ret = register_oauth_client(fixture.router, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the OAuth client");
        configure_client_credentials_endpoint(fixture.router, false);

        basic_authentication_provider late_provider("gpt-oauth-client-late");
        fixture.router.get_oauth2_provider().set_token_endpoint_authentication(&late_provider);

        ret = open_client_credentials_request(fixture.request, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the Client Credentials request");
        fixture.request.get_http_header().add("Authorization", "Basic Z3B0LW9hdXRoLWNsaWVudC1sYXRlLWF1dGg6Z3B0LWNsaWVudC1zZWNyZXQ=");

        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the token request");
        _test_case.assert(401 == fixture.response.status_code(), name, "late configuration cannot bypass the missing route authentication provider");
        const char* body = fixture.response.content();
        _test_case.assert((nullptr != body) && (std::string::npos != std::string(body).find(R"("error":"invalid_client")")), name,
                          "the dispatcher retains the fail-closed invalid_client response");
    }

    {
        const char* name = "Client Credentials grant challenges a request without client credentials";
        _test_case.begin(name);

        gpt_oauth_client_auth_fixture fixture;
        const std::string client_id = "gpt-oauth-client-missing";
        return_t ret = register_oauth_client(fixture.router, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the OAuth client");
        configure_client_credentials_endpoint(fixture.router, true);

        ret = open_client_credentials_request(fixture.request, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the Client Credentials request");

        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the token request");
        _test_case.assert(401 == fixture.response.status_code(), name, "missing credentials produce HTTP 401");
        const std::string challenge = fixture.response.get_http_header().get("WWW-Authenticate");
        _test_case.assert(std::string::npos != challenge.find("Basic"), name, "the configured Basic provider issues its challenge");
        const char* body = fixture.response.content();
        _test_case.assert((nullptr == body) || (std::string::npos == std::string(body).find("access_token")), name,
                          "no access token is issued without client authentication");
    }

    {
        const char* name = "Client Credentials grant issues a token only after the resolver authenticates the matching client";
        _test_case.begin(name);

        gpt_oauth_client_auth_fixture fixture;
        const std::string client_id = "gpt-oauth-client-authenticated";
        const std::string authorization = "Basic Z3B0LW9hdXRoLWNsaWVudC1hdXRoZW50aWNhdGVkOmdwdC1jbGllbnQtc2VjcmV0";
        return_t ret = register_oauth_client(fixture.router, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the OAuth client");
        configure_client_credentials_endpoint(fixture.router, true);
        fixture.router.get_authenticate_resolver().basic_resolver([&](http_authentication_provider*, network_session*, http_request* request, http_response*) -> bool {
            const std::string presented = request->get_http_header().get("Authorization");
            const std::string requested_client = request->get_http_uri().get_query_keyvalue().get("client_id");
            return (authorization == presented) && (client_id == requested_client);
        });

        ret = open_client_credentials_request(fixture.request, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the Client Credentials request");
        fixture.request.get_http_header().add("Authorization", authorization);

        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the authenticated token request");
        _test_case.assert(200 == fixture.response.status_code(), name, "the authenticated client receives a token response");
        const char* body = fixture.response.content();
        _test_case.assert((nullptr != body) && (std::string::npos != std::string(body).find("access_token")), name, "the authenticated client receives an access token");
    }

    {
        const char* name = "Client Credentials grant rejects a client_id that does not match the authenticated identity";
        _test_case.begin(name);

        gpt_oauth_client_auth_fixture fixture;
        const std::string authenticated_client = "gpt-oauth-client-authenticated-identity";
        const std::string requested_client = "gpt-oauth-client-other-identity";
        const std::string authorization = "Basic Z3B0LW9hdXRoLWNsaWVudC1hdXRoZW50aWNhdGVkLWlkZW50aXR5OmdwdC1jbGllbnQtc2VjcmV0";
        return_t ret = register_oauth_client(fixture.router, authenticated_client);
        _test_case.assert(errorcode_t::success == ret, name, "register the authenticated client");
        ret = register_oauth_client(fixture.router, requested_client);
        _test_case.assert(errorcode_t::success == ret, name, "register the different requested client");
        configure_client_credentials_endpoint(fixture.router, true);
        fixture.router.get_authenticate_resolver().basic_resolver([&](http_authentication_provider*, network_session*, http_request* request, http_response*) -> bool {
            const std::string presented = request->get_http_header().get("Authorization");
            const std::string requested = request->get_http_uri().get_query_keyvalue().get("client_id");
            return (authorization == presented) && (authenticated_client == requested);
        });

        ret = open_client_credentials_request(fixture.request, requested_client);
        _test_case.assert(errorcode_t::success == ret, name, "prepare a request naming the other registered client");
        fixture.request.get_http_header().add("Authorization", authorization);

        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the mismatched token request");
        _test_case.assert(401 == fixture.response.status_code(), name, "a client identity mismatch is rejected");
        const std::string challenge = fixture.response.get_http_header().get("WWW-Authenticate");
        _test_case.assert(std::string::npos != challenge.find("Basic"), name, "the configured provider retains its authentication challenge");
        const char* body = fixture.response.content();
        _test_case.assert((nullptr == body) || (std::string::npos == std::string(body).find("access_token")), name,
                          "no access token is issued for the mismatched client identity");
    }
}
