/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_authorization_code.cpp
 * @author GPT
 * @desc   Isolated OAuth 2.0 authorization-code binding and single-use scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

class gpt_oauth_redirect_fixture {
   public:
    gpt_oauth_redirect_fixture() : session(&socket) {}

    naive_tcp_server_socket socket;
    network_session session;
    http_router router;
    http_request request;
    http_response response;
};

return_t open_oauth_authorization_request(http_request& request, const std::string& response_type, const std::string& client_id, const std::string& redirect_uri,
                                          const std::string& state = "gpt-state") {
    return_t ret = request.open("GET /auth/authorize HTTP/1.1\r\nHost: localhost\r\n\r\n");
    if (errorcode_t::success == ret) {
        skey_value& kv = request.get_http_uri().get_query_keyvalue();
        kv.set("response_type", response_type);
        kv.set("client_id", client_id);
        kv.set("redirect_uri", redirect_uri);
        kv.set("state", state);
    }
    return ret;
}

void configure_oauth_authorization(gpt_oauth_redirect_fixture& fixture, bool implicit, bool unsupported = false) {
    oauth2_provider& oauth2 = fixture.router.get_oauth2_provider();
    oauth2.add(new oauth2_authorization_code_grant_provider);
    if (implicit) {
        oauth2.add(new oauth2_implicit_grant_provider);
    }
    if (unsupported) {
        oauth2.add(new oauth2_unsupported_provider);
    }
    oauth2.apply(fixture.router);
}

return_t open_oauth_signin_request(http_request& request, const std::string& username, const std::string& password) {
    return_t ret = request.open("GET /auth/signin HTTP/1.1\r\nHost: localhost\r\n\r\n");
    if (errorcode_t::success == ret) {
        skey_value& kv = request.get_http_uri().get_query_keyvalue();
        kv.set("user", username);
        kv.set("pass", password);
    }
    return ret;
}

return_t register_oauth2_client(oauth2_credentials& credentials, const std::string& client_id, const std::string& redirect_uri) {
    std::list<std::string> scope;
    return credentials.insert(client_id, "gpt-client-secret", "gpt-user", "gpt-study-app", redirect_uri, scope);
}

}  // namespace

void testcase_gpt_http_oauth_authorization_code() {
    {
        const char* name = "Authorization code is bound and redeemed only once";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-client-a";
        const std::string redirect_uri = "https://client.example/callback";
        return_t ret = register_oauth2_client(credentials, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register a fresh client");
        std::string code;
        ret = credentials.grant_code(code, client_id, redirect_uri, 60);
        _test_case.assert(errorcode_t::success == ret, name, "issue a client- and redirect-bound code");
        _test_case.assert(false == code.empty(), name, "the issued authorization code is non-empty");

        ret = credentials.consume_grant_code(code, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "the matching client and redirect redeem the code");
        ret = credentials.consume_grant_code(code, client_id, redirect_uri);
        _test_case.assert(errorcode_t::not_found == ret, name, "a second redemption is rejected");
    }

    {
        const char* name = "Authorization code cannot be redeemed by another client";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-client-b";
        const std::string redirect_uri = "https://client-b.example/callback";
        return_t ret = register_oauth2_client(credentials, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the authorizing client");
        std::string code;
        ret = credentials.grant_code(code, client_id, redirect_uri, 60);
        _test_case.assert(errorcode_t::success == ret, name, "issue a code for the authorizing client");

        ret = credentials.consume_grant_code(code, "gpt-other-client", redirect_uri);
        _test_case.assert(errorcode_t::not_found == ret, name, "a different client identifier is rejected");
        ret = credentials.consume_grant_code(code, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "the failed cross-client attempt does not consume the rightful code");
    }

    {
        const char* name = "Authorization code requires the original redirect URI";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-client-c";
        const std::string redirect_uri = "https://client-c.example/callback";
        return_t ret = register_oauth2_client(credentials, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the client and exact redirect URI");
        std::string code;
        ret = credentials.grant_code(code, client_id, redirect_uri, 60);
        _test_case.assert(errorcode_t::success == ret, name, "issue a code bound to the registered redirect URI");

        ret = credentials.consume_grant_code(code, client_id, "https://attacker.example/callback");
        _test_case.assert(errorcode_t::not_found == ret, name, "a different redirect URI is rejected");
        ret = credentials.consume_grant_code(code, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "the failed redirect mismatch does not consume the rightful code");
    }

    {
        const char* name = "Expired authorization code cannot be redeemed";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-client-d";
        const std::string redirect_uri = "https://client-d.example/callback";
        return_t ret = register_oauth2_client(credentials, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register a fresh client");
        std::string code;
        ret = credentials.grant_code(code, client_id, redirect_uri, 0);
        _test_case.assert(errorcode_t::success == ret, name, "issue a zero-lifetime code for the expiry boundary");
        ret = credentials.consume_grant_code(code, client_id, redirect_uri);
        _test_case.assert(errorcode_t::not_found == ret, name, "a code at its expiry instant is rejected");
        ret = credentials.verify_grant_code(code);
        _test_case.assert(errorcode_t::not_found == ret, name, "the expired code is removed from the store");
    }

    {
        const char* name = "Unknown authorization code cannot be redeemed";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-client-e";
        const std::string redirect_uri = "https://client-e.example/callback";
        return_t ret = register_oauth2_client(credentials, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register a fresh client");
        ret = credentials.consume_grant_code("unknown-authorization-code", client_id, redirect_uri);
        _test_case.assert(errorcode_t::not_found == ret, name, "an unknown code is rejected");
    }

    {
        const char* name = "Unbound legacy code is not accepted by the built-in redemption path";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-client-f";
        const std::string redirect_uri = "https://client-f.example/callback";
        return_t ret = register_oauth2_client(credentials, client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register a fresh client");
        std::string code;
        ret = credentials.grant_code(code, 60);
        _test_case.assert(errorcode_t::success == ret, name, "issue an unbound code for a custom flow");
        ret = credentials.consume_grant_code(code, client_id, redirect_uri);
        _test_case.assert(errorcode_t::not_found == ret, name, "the built-in provider cannot redeem a code without stored binding");
    }

    {
        const char* name = "Authorization code rejects an unregistered redirect without redirecting the user agent";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        configure_oauth_authorization(fixture, false);
        return_t ret = open_oauth_authorization_request(fixture.request, "code", "unknown-client", "https://attacker.example/callback");
        _test_case.assert(errorcode_t::success == ret, name, "prepare an authorization request with an unknown client");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the authorization request");
        _test_case.assert(400 == fixture.response.status_code(), name, "an unvalidated client/redirect pair receives a local error");
        _test_case.assert(fixture.response.get_http_header().get("Location").empty(), name, "the untrusted redirect URI is never emitted in Location");
    }

    {
        const char* name = "Authorization code rejects a redirect URI that differs from the registered value";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        const std::string client_id = "gpt-redirect-mismatch";
        const std::string registered_uri = "https://client.example/callback";
        return_t ret = register_oauth2_client(fixture.router.get_authenticate_resolver().get_oauth2_credentials(), client_id, registered_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the trusted redirect URI");
        configure_oauth_authorization(fixture, false);
        ret = open_oauth_authorization_request(fixture.request, "code", client_id, "https://attacker.example/callback");
        _test_case.assert(errorcode_t::success == ret, name, "prepare a request with a different redirect URI");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the authorization request");
        _test_case.assert(400 == fixture.response.status_code(), name, "a redirect mismatch is rejected locally");
        _test_case.assert(fixture.response.get_http_header().get("Location").empty(), name, "the mismatched URI is not used as a redirect target");
    }

    {
        const char* name = "Authorization code rejects a missing redirect URI without redirecting the user agent";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        const std::string client_id = "gpt-redirect-missing";
        return_t ret = register_oauth2_client(fixture.router.get_authenticate_resolver().get_oauth2_credentials(), client_id, "https://client.example/callback");
        _test_case.assert(errorcode_t::success == ret, name, "register the client redirect URI");
        configure_oauth_authorization(fixture, false);
        ret = open_oauth_authorization_request(fixture.request, "code", client_id, "");
        _test_case.assert(errorcode_t::success == ret, name, "prepare an authorization request without redirect_uri");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the authorization request");
        _test_case.assert(400 == fixture.response.status_code(), name, "a missing redirect URI receives a local error");
        _test_case.assert(fixture.response.get_http_header().get("Location").empty(), name, "no redirect target is emitted");
    }

    {
        const char* name = "Authorization code continues to the sign-in page after exact redirect validation";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        const std::string client_id = "gpt-redirect-valid";
        const std::string registered_uri = "https://client.example/callback";
        return_t ret = register_oauth2_client(fixture.router.get_authenticate_resolver().get_oauth2_credentials(), client_id, registered_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the trusted redirect URI");
        configure_oauth_authorization(fixture, false);
        ret = open_oauth_authorization_request(fixture.request, "code", client_id, registered_uri);
        _test_case.assert(errorcode_t::success == ret, name, "prepare an authorization request with the exact registered URI");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the authorization request");
        _test_case.assert(302 == fixture.response.status_code(), name, "a valid authorization request proceeds to sign-in");
        _test_case.assert("/auth/signpage" == fixture.response.get_http_header().get("Location"), name, "the validated request reaches the configured sign-in page");
    }

    {
        const char* name = "Implicit grant rejects an unregistered redirect without redirecting the user agent";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        configure_oauth_authorization(fixture, true);
        return_t ret = open_oauth_authorization_request(fixture.request, "token", "unknown-implicit-client", "https://attacker.example/callback");
        _test_case.assert(errorcode_t::success == ret, name, "prepare an implicit authorization request with an unknown client");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the implicit authorization request");
        _test_case.assert(400 == fixture.response.status_code(), name, "an invalid implicit redirect is rejected locally");
        _test_case.assert(fixture.response.get_http_header().get("Location").empty(), name, "the untrusted implicit redirect URI is not emitted");
    }

    {
        const char* name = "Unsupported response type rejects an unregistered redirect without redirecting the user agent";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        configure_oauth_authorization(fixture, false);
        return_t ret = open_oauth_authorization_request(fixture.request, "unknown-response", "unknown-response-client", "https://attacker.example/callback");
        _test_case.assert(errorcode_t::success == ret, name, "prepare an unsupported response request with an unknown client");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the unsupported response request");
        _test_case.assert(400 == fixture.response.status_code(), name, "an invalid redirect is rejected before unsupported-type reporting");
        _test_case.assert(fixture.response.get_http_header().get("Location").empty(), name, "the unsupported-type handler does not emit the untrusted URI");
    }

    {
        const char* name = "Unsupported response type redirects only to the registered client URI";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        const std::string client_id = "gpt-unsupported-response-client";
        const std::string registered_uri = "https://trusted.example/callback";
        return_t ret = register_oauth2_client(fixture.router.get_authenticate_resolver().get_oauth2_credentials(), client_id, registered_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the trusted redirect URI");
        configure_oauth_authorization(fixture, false);
        ret = open_oauth_authorization_request(fixture.request, "unknown-response", client_id, registered_uri);
        _test_case.assert(errorcode_t::success == ret, name, "prepare an unsupported response request using the registered URI");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the unsupported response request");
        _test_case.assert(302 == fixture.response.status_code(), name, "the validated redirect receives the OAuth error response");
        _test_case.assert(0 == fixture.response.get_http_header().get("Location").find(registered_uri), name, "the Location target is the exact registered redirect URI");
    }
    {
        const char* name = "Redirect URI registration rejects a fragment";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-redirect-fragment";
        return_t ret = register_oauth2_client(credentials, client_id, "https://client.example/callback#fragment");
        _test_case.assert(errorcode_t::invalid_request == ret, name, "a redirect URI with a fragment cannot be registered");
    }

    {
        const char* name = "Unsupported response error preserves an existing query and encodes state";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        const std::string client_id = "gpt-query-redirect";
        const std::string redirect_uri = "https://trusted.example/callback?tenant=one";
        return_t ret = register_oauth2_client(fixture.router.get_authenticate_resolver().get_oauth2_credentials(), client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register a redirect URI with an existing query");
        configure_oauth_authorization(fixture, false, true);
        ret = open_oauth_authorization_request(fixture.request, "unknown-response", client_id, redirect_uri, "a b&c%26");
        _test_case.assert(errorcode_t::success == ret, name, "prepare an unsupported response request with a reserved-character state");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the unsupported response request");
        const std::string location = fixture.response.get_http_header().get("Location");
        _test_case.assert(302 == fixture.response.status_code(), name, "a validated redirect receives the OAuth error");
        _test_case.assert(std::string::npos != location.find("callback?tenant=one&error=unsupported_response_type&state=a%20b%26c%2526"), name,
                          "the existing query is preserved and the literal percent in state is encoded without decoding the opaque value");
    }

    {
        const char* name = "Implicit response preserves an existing query and encodes state in the fragment";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        const std::string client_id = "gpt-implicit-query-redirect";
        const std::string redirect_uri = "https://trusted.example/callback?tenant=one";
        return_t ret = register_oauth2_client(fixture.router.get_authenticate_resolver().get_oauth2_credentials(), client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register an implicit redirect URI with an existing query");
        configure_oauth_authorization(fixture, true);
        ret = open_oauth_authorization_request(fixture.request, "token", client_id, redirect_uri, "a b&c");
        _test_case.assert(errorcode_t::success == ret, name, "prepare an implicit request with a reserved-character state");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "dispatch the implicit response");
        const std::string location = fixture.response.get_http_header().get("Location");
        _test_case.assert(302 == fixture.response.status_code(), name, "the implicit response redirects to the validated URI");
        _test_case.assert(std::string::npos != location.find("callback?tenant=one#access_token="), name, "the existing query is retained before the fragment");
        _test_case.assert(std::string::npos != location.find("&state=a%20b%26c&expire_in="), name, "the state value is encoded within the fragment");
    }

    {
        const char* name = "Authorization code success preserves redirect query and encodes state";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        const std::string client_id = "gpt-code-query-success";
        const std::string redirect_uri = "https://trusted.example/callback?tenant=one";
        return_t ret = register_oauth2_client(fixture.router.get_authenticate_resolver().get_oauth2_credentials(), client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the redirect URI");
        fixture.router.get_authenticate_resolver().get_custom_credentials().add("gpt-user", "gpt-password");
        configure_oauth_authorization(fixture, false);
        ret = open_oauth_authorization_request(fixture.request, "code", client_id, redirect_uri, "a b&c");
        _test_case.assert(errorcode_t::success == ret, name, "prepare the authorization request");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "enter the sign-in flow after redirect validation");

        http_request signin_request;
        http_response signin_response;
        ret = open_oauth_signin_request(signin_request, "gpt-user", "gpt-password");
        _test_case.assert(errorcode_t::success == ret, name, "prepare valid sign-in credentials");
        ret = fixture.router.route(&fixture.session, &signin_request, &signin_response);
        _test_case.assert(errorcode_t::success == ret, name, "complete the sign-in route");
        const std::string location = signin_response.get_http_header().get("Location");
        _test_case.assert(302 == signin_response.status_code(), name, "successful authorization redirects to the registered URI");
        _test_case.assert(std::string::npos != location.find("callback?tenant=one&code="), name, "the existing query is preserved before the authorization code");
        _test_case.assert(std::string::npos != location.find("&state=a%20b%26c"), name, "the state value is percent-encoded in the query");
    }

    {
        const char* name = "Authorization error preserves redirect query and encodes state after sign-in denial";
        _test_case.begin(name);

        gpt_oauth_redirect_fixture fixture;
        const std::string client_id = "gpt-code-query-denied";
        const std::string redirect_uri = "https://trusted.example/callback?tenant=one";
        return_t ret = register_oauth2_client(fixture.router.get_authenticate_resolver().get_oauth2_credentials(), client_id, redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "register the redirect URI");
        configure_oauth_authorization(fixture, false);
        ret = open_oauth_authorization_request(fixture.request, "code", client_id, redirect_uri, "a b&c");
        _test_case.assert(errorcode_t::success == ret, name, "prepare the authorization request");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "enter the sign-in flow after redirect validation");

        http_request signin_request;
        http_response signin_response;
        ret = open_oauth_signin_request(signin_request, "wrong-user", "wrong-password");
        _test_case.assert(errorcode_t::success == ret, name, "prepare invalid sign-in credentials");
        ret = fixture.router.route(&fixture.session, &signin_request, &signin_response);
        _test_case.assert(errorcode_t::success == ret, name, "complete the denied sign-in route");
        const std::string location = signin_response.get_http_header().get("Location");
        _test_case.assert(302 == signin_response.status_code(), name, "access denial returns to the validated redirect URI");
        _test_case.assert(std::string::npos != location.find("callback?tenant=one&error=access_denied&state=a%20b%26c"), name,
                          "the existing query is preserved and the state value is percent-encoded");
    }
}
