/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_bearer_syntax.cpp
 * @author GPT
 * @desc   RFC 6750 Bearer syntax, OAuth token-store integration, and challenge scenarios.
 *
 * Scenario progression:
 *   1. Validate the Bearer b64token alphabet, optional padding, and whitespace.
 *   2. Resolve OAuth-issued tokens and reject expired or revoked credentials.
 *   3. Preserve the application's resolver policy when it handles Bearer tokens.
 *   4. Distinguish missing credentials, unknown tokens, and application failures.
 *   5. Reject repeated Authorization fields before resolver dispatch.
 *   6. Preserve insufficient_scope and other application challenge responses.
 *
 * Each scenario prepares its own request, Session, resolver, and provider so
 * authentication results do not depend on earlier token or challenge cases.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

class gpt_http_bearer_fixture {
   public:
    gpt_http_bearer_fixture() : session(&socket) {}

    naive_tcp_server_socket socket;
    network_session session;
    http_request request;
    http_response response;
};

return_t gpt_http_bearer_issue_oauth_token(http_authentication_resolver& resolver, const std::string& client_id, uint16 expire, std::string& access_token) {
    std::list<std::string> scope;
    std::string client_secret = "gpt-bearer-oauth-secret";
    return_t ret = resolver.get_oauth2_credentials().insert(client_id, client_secret, "gpt-bearer-oauth-user", "gpt-bearer-oauth-app", "", scope);
    if (errorcode_t::success == ret) {
        std::string refresh_token;
        ret = resolver.get_oauth2_credentials().grant(access_token, refresh_token, client_id, expire, false);
    }
    return ret;
}

void gpt_http_bearer_invalid_syntax(const char* name, const std::string& authorization) {
    _test_case.begin(name);

    gpt_http_bearer_fixture fixture;
    http_authentication_resolver resolver;
    bool resolver_invoked = false;
    resolver.bearer_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
        resolver_invoked = true;
        return true;
    });
    bearer_authentication_provider provider("gpt-bearer-syntax");
    return_t ret = fixture.request.open("GET / HTTP/1.1");
    _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
    fixture.request.get_http_header().add("Authorization", authorization);

    const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
    _test_case.assert(false == authenticated, name, "malformed Bearer credentials are rejected");
    _test_case.assert(false == resolver_invoked, name, "the resolver is not invoked for malformed credentials");

    ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
    _test_case.assert(errorcode_t::success == ret, name, "the provider prepares the malformed-request challenge");
    _test_case.assert(400 == fixture.response.status_code(), name, "malformed Bearer syntax maps to HTTP 400");
    const std::string challenge = fixture.response.get_http_header().get("WWW-Authenticate");
    _test_case.assert(std::string::npos != challenge.find("error=\"invalid_request\""), name, "the challenge identifies invalid_request");
}

}  // namespace

void testcase_gpt_http_bearer_syntax() {
    {
        const char* name = "Bearer b64token accepts the complete alphabet, optional padding, and multiple SP";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        const std::string token = "Az09-._~+//==";
        resolver.get_bearer_credentials("gpt-bearer-valid").add("study-client", token);
        bearer_authentication_provider provider("gpt-bearer-valid");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "bEaReR   " + token);

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(authenticated, name, "the exact configured token is accepted after one-or-more SP");
    }

    {
        const char* name = "Default Bearer resolver accepts a valid OAuth-issued access token";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        std::string access_token;
        return_t ret = gpt_http_bearer_issue_oauth_token(resolver, "gpt-bearer-oauth-valid", 60 * 60, access_token);
        _test_case.assert(errorcode_t::success == ret && false == access_token.empty(), name, "issue an OAuth access token in the resolver-owned OAuth store");
        _test_case.assert(errorcode_t::success == resolver.get_oauth2_credentials().isvalid(access_token), name,
                          "the OAuth credential store recognizes the issued token");

        bearer_authentication_provider provider("gpt-bearer-oauth-valid");
        ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer " + access_token);

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(authenticated, name, "the default Bearer resolver validates the token through oauth2_credentials");
    }

    {
        const char* name = "Default Bearer resolver rejects an expired OAuth-issued access token";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        std::string access_token;
        return_t ret = gpt_http_bearer_issue_oauth_token(resolver, "gpt-bearer-oauth-expired", 0, access_token);
        _test_case.assert(errorcode_t::success == ret && false == access_token.empty(), name, "issue a zero-lifetime OAuth access token");
        _test_case.assert(errorcode_t::expired == resolver.get_oauth2_credentials().isvalid(access_token), name,
                          "the OAuth credential store reports the token as expired");

        bearer_authentication_provider provider("gpt-bearer-oauth-expired");
        ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer " + access_token);

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "an expired OAuth token is not accepted by default Bearer authentication");
        ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret && 401 == fixture.response.status_code(), name, "expiry rejection produces HTTP 401");
        _test_case.assert(std::string::npos != fixture.response.get_http_header().get("WWW-Authenticate").find("error=\"invalid_token\""), name,
                          "expiry rejection identifies invalid_token");
    }

    {
        const char* name = "Default Bearer resolver rejects a revoked OAuth-issued access token";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        std::string access_token;
        return_t ret = gpt_http_bearer_issue_oauth_token(resolver, "gpt-bearer-oauth-revoked", 60 * 60, access_token);
        _test_case.assert(errorcode_t::success == ret && false == access_token.empty(), name, "issue an OAuth access token");
        ret = resolver.get_oauth2_credentials().revoke(access_token);
        _test_case.assert(errorcode_t::success == ret, name, "revoke the access token in the OAuth credential store");
        _test_case.assert(errorcode_t::not_found == resolver.get_oauth2_credentials().isvalid(access_token), name,
                          "the revoked token is absent from the OAuth access-token index");

        bearer_authentication_provider provider("gpt-bearer-oauth-revoked");
        ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer " + access_token);

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "a revoked OAuth token is not accepted by default Bearer authentication");
        ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret && 401 == fixture.response.status_code(), name, "revocation rejection produces HTTP 401");
        _test_case.assert(std::string::npos != fixture.response.get_http_header().get("WWW-Authenticate").find("error=\"invalid_token\""), name,
                          "revocation rejection identifies invalid_token");
    }

    {
        const char* name = "Application Bearer resolver remains authoritative for OAuth-issued tokens";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        std::string access_token;
        return_t ret = gpt_http_bearer_issue_oauth_token(resolver, "gpt-bearer-oauth-callback", 60 * 60, access_token);
        _test_case.assert(errorcode_t::success == ret && false == access_token.empty(), name, "issue an OAuth access token");
        bool callback_invoked = false;
        resolver.bearer_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            callback_invoked = true;
            return false;
        });

        bearer_authentication_provider provider("gpt-bearer-oauth-callback");
        ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer " + access_token);

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(callback_invoked, name, "the configured application callback is invoked");
        _test_case.assert(false == authenticated, name, "the built-in OAuth store does not bypass an application callback decision");
    }

    {
        const char* name = "Bearer credentials absent produces a challenge without an error code";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        bearer_authentication_provider provider("gpt-bearer-missing");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "a request without Authorization is not authenticated");
        ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "the provider prepares a Bearer challenge");
        _test_case.assert(401 == fixture.response.status_code(), name, "missing credentials produce HTTP 401");
        const std::string challenge = fixture.response.get_http_header().get("WWW-Authenticate");
        _test_case.assert(std::string::npos == challenge.find("error="), name, "no error code is attached when credentials are absent");
    }

    {
        const char* name = "Bearer unknown token produces invalid_token";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        bearer_authentication_provider provider("gpt-bearer-unknown");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer unknown-token");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "an unknown token is rejected by the default credential store");
        ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "the provider prepares the invalid-token challenge");
        _test_case.assert(401 == fixture.response.status_code(), name, "an invalid token produces HTTP 401");
        const std::string challenge = fixture.response.get_http_header().get("WWW-Authenticate");
        _test_case.assert(std::string::npos != challenge.find("error=\"invalid_token\""), name, "the challenge identifies invalid_token");
    }

    {
        const char* name = "Application resolver can supply invalid_token challenge";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        resolver.bearer_resolver([](http_authentication_provider*, network_session*, http_request*, http_response* response) -> bool {
            response->get_http_header().add("WWW-Authenticate", "Bearer realm=\"gpt-bearer-callback-invalid\", error=\"invalid_token\"");
            return false;
        });
        bearer_authentication_provider provider("gpt-bearer-callback-invalid");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer rejected-token");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "the application resolver rejects the token");
        ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "the provider completes the callback challenge");
        _test_case.assert(401 == fixture.response.status_code(), name, "an invalid token remains HTTP 401");
        const std::string challenge = fixture.response.get_http_header().get("WWW-Authenticate");
        _test_case.assert(std::string::npos != challenge.find("error=\"invalid_token\""), name, "the application error challenge is preserved");
    }

    {
        const char* name = "Application resolver rejection without a challenge defaults to invalid_token";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        resolver.bearer_resolver([](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool { return false; });
        bearer_authentication_provider provider("gpt-bearer-callback-default");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer rejected-token");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "the application resolver rejects the token");
        ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "the provider prepares the fallback invalid-token challenge");
        _test_case.assert(401 == fixture.response.status_code(), name, "a rejected Bearer token produces HTTP 401");
        const std::string challenge = fixture.response.get_http_header().get("WWW-Authenticate");
        _test_case.assert(std::string::npos != challenge.find("error=\"invalid_token\""), name, "the fallback challenge identifies invalid_token");
    }

    gpt_http_bearer_invalid_syntax("Bearer with no credential separator is rejected", "Bearer");
    gpt_http_bearer_invalid_syntax("Bearer with an empty credential is rejected", "Bearer   ");
    gpt_http_bearer_invalid_syntax("Bearer token with an illegal alphabet character is rejected", "Bearer abc$def");
    gpt_http_bearer_invalid_syntax("Bearer token with padding only is rejected", "Bearer ===");
    gpt_http_bearer_invalid_syntax("Bearer token with interior padding is rejected", "Bearer abc=def");
    gpt_http_bearer_invalid_syntax("Bearer token with a second credential is rejected", "Bearer abc def");
    gpt_http_bearer_invalid_syntax("Bearer token using HTAB instead of SP is rejected", "Bearer\tabc");
    gpt_http_bearer_invalid_syntax("Bearer token with trailing whitespace is rejected", "Bearer abc ");

    {
        const char* name = "Repeated Authorization field lines are rejected before resolver dispatch";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        bool resolver_invoked = false;
        resolver.bearer_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            resolver_invoked = true;
            return true;
        });
        bearer_authentication_provider provider("gpt-bearer-repeated");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer first-token");
        fixture.request.get_http_header().append("Authorization", "Bearer second-token");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "repeated Authorization fields are not accepted as one credential");
        _test_case.assert(false == resolver_invoked, name, "the resolver is not invoked for repeated Authorization fields");
        ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "the provider prepares the ambiguous-request challenge");
        _test_case.assert(400 == fixture.response.status_code(), name, "repeated Bearer Authorization fields produce HTTP 400");
        const std::string challenge = fixture.response.get_http_header().get("WWW-Authenticate");
        _test_case.assert(std::string::npos != challenge.find("error=\"invalid_request\""), name, "the challenge identifies invalid_request");
    }

    {
        const char* name = "Application insufficient_scope response is preserved by the Bearer provider";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        resolver.bearer_resolver([](http_authentication_provider*, network_session*, http_request*, http_response* response) -> bool {
            response->get_http_header().add("WWW-Authenticate", "Bearer realm=\"gpt-bearer-scope\", error=\"insufficient_scope\", scope=\"write\"");
            response->compose(403, "text/plain", "forbidden");
            return false;
        });
        bearer_authentication_provider provider("gpt-bearer-scope");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer valid-token");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "the application resolver denies the requested scope");
        ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "the provider preserves the application policy response");
        _test_case.assert(403 == fixture.response.status_code(), name, "insufficient_scope remains HTTP 403");
        const std::string challenge = fixture.response.get_http_header().get("WWW-Authenticate");
        _test_case.assert(std::string::npos != challenge.find("error=\"insufficient_scope\""), name, "the application challenge retains insufficient_scope");
        _test_case.assert(std::string::npos != challenge.find("scope=\"write\""), name, "the application challenge retains the required scope");
    }
    {
        const char* name = "Application 403 response with another auth scheme also receives a Bearer challenge";
        _test_case.begin(name);

        gpt_http_bearer_fixture fixture;
        http_authentication_resolver resolver;
        resolver.bearer_resolver([](http_authentication_provider*, network_session*, http_request*, http_response* response) -> bool {
            response->get_http_header().add("WWW-Authenticate", "Basic realm=\"gpt-basic\"");
            response->compose(403, "text/plain", "forbidden");
            return false;
        });
        bearer_authentication_provider provider("gpt-bearer-other-scheme");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "Bearer rejected-token");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "the application resolver denies the request");
        ret = provider.request_auth(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "the provider completes the Bearer challenge");
        _test_case.assert(403 == fixture.response.status_code(), name, "the application policy status is preserved");

        const auto challenges = fixture.response.get_http_header().get_all("WWW-Authenticate");
        _test_case.assert(2 == challenges.size(), name, "the application and Bearer challenges are both retained");
        _test_case.assert(std::string::npos != challenges[0].find("Basic realm="), name, "the application challenge is retained");
        _test_case.assert(std::string::npos != challenges[1].find("Bearer realm=\"gpt-bearer-other-scheme\""), name, "the provider adds its own Bearer realm challenge");
        _test_case.assert(std::string::npos == challenges[1].find("error="), name,
                          "the provider does not invent an authentication or scope error for the application response");
    }
}
