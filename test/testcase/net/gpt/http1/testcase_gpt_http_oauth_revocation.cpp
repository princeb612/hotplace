/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_revocation.cpp
 * @author GPT
 * @desc   RFC 7009 OAuth token revocation endpoint scenarios.
 *
 * Scenario progression:
 *   1. Revoke a refresh token and invalidate its associated access token.
 *   2. Revoke an access token and invalidate the corresponding token pair.
 *   3. Return the RFC-required success response for unknown or wrong-client
 *      tokens without revoking another client's credentials.
 *   4. Ignore an unsupported token_type_hint while still locating the token.
 *   5. Reject malformed or duplicate request parameters.
 *   6. Require confidential-client authentication where applicable.
 *
 * Each scenario creates an independent router, credentials store, and request
 * fixture so token revocation and client-authentication state remain isolated.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

class gpt_oauth_revocation_fixture {
   public:
    gpt_oauth_revocation_fixture() : session(&socket) {}

    naive_tcp_server_socket socket;
    network_session session;
    http_router router;
    http_request request;
    http_response response;
};

std::string oauth_revocation_form_encode(const std::string& value) {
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

return_t register_revocation_client(gpt_oauth_revocation_fixture& fixture, const std::string& client_id, const std::string& secret) {
    std::list<std::string> scope = {"read", "write"};
    return fixture.router.get_authenticate_resolver().get_oauth2_credentials().insert(client_id, secret, "gpt-revocation-user", "gpt-oauth-revocation-app", "", scope);
}

void configure_revocation_endpoint(gpt_oauth_revocation_fixture& fixture) { fixture.router.get_oauth2_provider().apply(fixture.router); }

return_t open_revocation_request(http_request& request, const std::string& body, const std::string& method = "POST") {
    std::string message =
        method + " /auth/revoke HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + std::to_string(body.size()) +
        "\r\n\r\n" + body;
    return request.open(message);
}

void authenticate_revocation_request(http_request& request, const std::string& client_id, const std::string& secret) {
    if (false == secret.empty()) {
        request.get_http_header().add("Authorization", "Basic " + base64_encode(client_id + ":" + secret));
    }
}

bool response_has_error(http_response& response, const char* error) {
    const char* body = response.content();
    return (nullptr != body) && (std::string::npos != std::string(body).find(std::string("\"error\":\"") + error + "\""));
}

}  // namespace

void testcase_gpt_http_oauth_revocation() {
    {
        const char* name = "RFC 7009 revoking a refresh token also invalidates its associated access token";
        _test_case.begin(name);
        gpt_oauth_revocation_fixture fixture;
        const std::string client_id = "gpt-oauth-revoke-refresh";
        const std::string secret = "gpt-revocation-secret";
        return_t ret = register_revocation_client(fixture, client_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a confidential OAuth client");
        std::string access_token, refresh_token;
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, client_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "issue an access/refresh token pair");
        configure_revocation_endpoint(fixture);

        const std::string body =
            "token=" + oauth_revocation_form_encode(refresh_token) + "&token_type_hint=refresh_token&client_id=" + oauth_revocation_form_encode(client_id);
        ret = open_revocation_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the form-urlencoded revocation request");
        authenticate_revocation_request(fixture.request, client_id, secret);
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the revocation request");
        _test_case.assert(200 == fixture.response.status_code(), name, "a recognized refresh token receives HTTP 200");
        _test_case.assert("no-store" == fixture.response.get_http_header().get("Cache-Control"), name, "the response is not cacheable");
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().isvalid(access_token);
        _test_case.assert(errorcode_t::not_found == ret, name, "revoking the refresh token invalidates the paired access token");
        std::string next_access, next_refresh;
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().refresh(next_access, next_refresh, refresh_token, client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "the revoked refresh token cannot be used again");
    }

    {
        const char* name = "RFC 7009 access-token revocation invalidates the token pair";
        _test_case.begin(name);
        gpt_oauth_revocation_fixture fixture;
        const std::string client_id = "gpt-oauth-revoke-access";
        const std::string secret = "gpt-revocation-secret";
        return_t ret = register_revocation_client(fixture, client_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a confidential OAuth client");
        std::string access_token, refresh_token;
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, client_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "issue an access/refresh token pair");
        configure_revocation_endpoint(fixture);

        const std::string body =
            "token=" + oauth_revocation_form_encode(access_token) + "&token_type_hint=access_token&client_id=" + oauth_revocation_form_encode(client_id);
        ret = open_revocation_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the access-token revocation request");
        authenticate_revocation_request(fixture.request, client_id, secret);
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the access-token revocation request");
        _test_case.assert(200 == fixture.response.status_code(), name, "a recognized access token receives HTTP 200");
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().isvalid(access_token);
        _test_case.assert(errorcode_t::not_found == ret, name, "the access token is no longer active");
        std::string next_access, next_refresh;
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().refresh(next_access, next_refresh, refresh_token, client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "the associated refresh token is also invalidated");
    }

    {
        const char* name = "RFC 7009 unknown and wrong-client tokens receive HTTP 200 without cross-client revocation";
        _test_case.begin(name);
        gpt_oauth_revocation_fixture fixture;
        const std::string owner_id = "gpt-oauth-revoke-owner";
        const std::string other_id = "gpt-oauth-revoke-other";
        const std::string secret = "gpt-revocation-secret";
        return_t ret = register_revocation_client(fixture, owner_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register the token-owning client");
        ret = register_revocation_client(fixture, other_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a second client");
        std::string access_token, refresh_token;
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, owner_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "issue a token pair to the owning client");
        configure_revocation_endpoint(fixture);

        std::string body = "token=" + oauth_revocation_form_encode(access_token) + "&client_id=" + oauth_revocation_form_encode(other_id);
        ret = open_revocation_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "prepare a token request from the wrong client");
        authenticate_revocation_request(fixture.request, other_id, secret);
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the wrong-client revocation request");
        _test_case.assert(200 == fixture.response.status_code(), name, "a token not issued to this client is concealed with HTTP 200");
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().isvalid(access_token);
        _test_case.assert(errorcode_t::success == ret, name, "the rightful client's access token remains active");

        gpt_oauth_revocation_fixture unknown_fixture;
        ret = register_revocation_client(unknown_fixture, owner_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a client for an unknown-token request");
        configure_revocation_endpoint(unknown_fixture);
        body = "token=not-a-issued-token&client_id=" + oauth_revocation_form_encode(owner_id);
        ret = open_revocation_request(unknown_fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the unknown-token request");
        authenticate_revocation_request(unknown_fixture.request, owner_id, secret);
        ret = unknown_fixture.router.route(&unknown_fixture.session, &unknown_fixture.request, &unknown_fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the unknown-token request");
        _test_case.assert(200 == unknown_fixture.response.status_code(), name, "an unknown token receives HTTP 200");
    }

    {
        const char* name = "RFC 7009 ignores an unsupported token_type_hint and still locates the token";
        _test_case.begin(name);
        gpt_oauth_revocation_fixture fixture;
        const std::string client_id = "gpt-oauth-revoke-hint";
        return_t ret = register_revocation_client(fixture, client_id, "");
        _test_case.assert(errorcode_t::success == ret, name, "register a public OAuth client");
        std::string access_token, refresh_token;
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, client_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "issue a public-client token pair");
        configure_revocation_endpoint(fixture);

        const std::string body =
            "token=" + oauth_revocation_form_encode(refresh_token) + "&token_type_hint=unsupported_type&client_id=" + oauth_revocation_form_encode(client_id);
        ret = open_revocation_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the request with an unrecognized hint");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the public-client revocation request");
        _test_case.assert(200 == fixture.response.status_code(), name, "the public client can identify itself without a secret");
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().isvalid(access_token);
        _test_case.assert(errorcode_t::not_found == ret, name, "the unknown hint does not prevent refresh-token revocation");

        gpt_oauth_revocation_fixture fallback_fixture;
        const std::string fallback_client_id = "gpt-oauth-revoke-hint-fallback";
        ret = register_revocation_client(fallback_fixture, fallback_client_id, "");
        _test_case.assert(errorcode_t::success == ret, name, "register a public client for recognized-hint fallback");
        std::string fallback_access_token, fallback_refresh_token;
        ret = fallback_fixture.router.get_authenticate_resolver().get_oauth2_credentials().grant(fallback_access_token, fallback_refresh_token, fallback_client_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "issue a second public-client token pair");
        configure_revocation_endpoint(fallback_fixture);
        const std::string fallback_body = "token=" + oauth_revocation_form_encode(fallback_refresh_token) +
                                          "&token_type_hint=access_token&client_id=" + oauth_revocation_form_encode(fallback_client_id);
        ret = open_revocation_request(fallback_fixture.request, fallback_body);
        _test_case.assert(errorcode_t::success == ret, name, "prepare a refresh-token request with an access-token hint");
        ret = fallback_fixture.router.route(&fallback_fixture.session, &fallback_fixture.request, &fallback_fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the mismatched-hint request");
        _test_case.assert(200 == fallback_fixture.response.status_code(), name, "the server searches other supported token types when the hint misses");
        ret = fallback_fixture.router.get_authenticate_resolver().get_oauth2_credentials().isvalid(fallback_access_token);
        _test_case.assert(errorcode_t::not_found == ret, name, "the fallback lookup revokes the associated access token");
    }

    {
        const char* name = "RFC 7009 rejects malformed and duplicate revocation parameters";
        _test_case.begin(name);
        gpt_oauth_revocation_fixture missing_fixture;
        const std::string client_id = "gpt-oauth-revoke-malformed";
        const std::string secret = "gpt-revocation-secret";
        return_t ret = register_revocation_client(missing_fixture, client_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a confidential OAuth client");
        configure_revocation_endpoint(missing_fixture);
        ret = open_revocation_request(missing_fixture.request, "client_id=" + oauth_revocation_form_encode(client_id));
        _test_case.assert(errorcode_t::success == ret, name, "prepare a request without the required token parameter");
        authenticate_revocation_request(missing_fixture.request, client_id, secret);
        ret = missing_fixture.router.route(&missing_fixture.session, &missing_fixture.request, &missing_fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the malformed request");
        _test_case.assert(400 == missing_fixture.response.status_code(), name, "a missing token parameter is invalid_request");

        gpt_oauth_revocation_fixture duplicate_fixture;
        ret = register_revocation_client(duplicate_fixture, client_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a client for duplicate-parameter validation");
        configure_revocation_endpoint(duplicate_fixture);
        ret = open_revocation_request(duplicate_fixture.request, "token=one&token=two&client_id=" + oauth_revocation_form_encode(client_id));
        _test_case.assert(errorcode_t::success == ret, name, "prepare a request with duplicate token parameters");
        authenticate_revocation_request(duplicate_fixture.request, client_id, secret);
        ret = duplicate_fixture.router.route(&duplicate_fixture.session, &duplicate_fixture.request, &duplicate_fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the duplicate-parameter request");
        _test_case.assert(400 == duplicate_fixture.response.status_code(), name, "duplicate token parameters are rejected");

        gpt_oauth_revocation_fixture duplicate_hint_fixture;
        ret = register_revocation_client(duplicate_hint_fixture, client_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a client for duplicate-hint validation");
        configure_revocation_endpoint(duplicate_hint_fixture);
        ret = open_revocation_request(duplicate_hint_fixture.request,
                                      "token=opaque&token_type_hint=access_token&token_type_hint=refresh_token&client_id=" + oauth_revocation_form_encode(client_id));
        _test_case.assert(errorcode_t::success == ret, name, "prepare a request with duplicate token_type_hint parameters");
        authenticate_revocation_request(duplicate_hint_fixture.request, client_id, secret);
        ret = duplicate_hint_fixture.router.route(&duplicate_hint_fixture.session, &duplicate_hint_fixture.request, &duplicate_hint_fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the duplicate-hint request");
        _test_case.assert(400 == duplicate_hint_fixture.response.status_code(), name, "duplicate token_type_hint parameters are rejected");

        gpt_oauth_revocation_fixture method_fixture;
        ret = register_revocation_client(method_fixture, client_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a client for method validation");
        configure_revocation_endpoint(method_fixture);
        ret = open_revocation_request(method_fixture.request, "token=opaque&client_id=" + oauth_revocation_form_encode(client_id), "GET");
        _test_case.assert(errorcode_t::success == ret, name, "prepare a non-POST request");
        ret = method_fixture.router.route(&method_fixture.session, &method_fixture.request, &method_fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the non-POST request");
        _test_case.assert(400 == method_fixture.response.status_code(), name, "the revocation endpoint requires POST");
    }

    {
        const char* name = "RFC 7009 requires confidential-client authentication";
        _test_case.begin(name);
        gpt_oauth_revocation_fixture fixture;
        const std::string client_id = "gpt-oauth-revoke-auth";
        const std::string secret = "gpt-revocation-secret";
        return_t ret = register_revocation_client(fixture, client_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a confidential OAuth client");
        std::string access_token, refresh_token;
        ret = fixture.router.get_authenticate_resolver().get_oauth2_credentials().grant(access_token, refresh_token, client_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "issue an access/refresh token pair");
        configure_revocation_endpoint(fixture);

        const std::string body = "token=" + oauth_revocation_form_encode(access_token) + "&client_id=" + oauth_revocation_form_encode(client_id);
        ret = open_revocation_request(fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "prepare a request without client authentication");
        ret = fixture.router.route(&fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the unauthenticated request");
        _test_case.assert(400 == fixture.response.status_code(), name, "missing confidential-client credentials return HTTP 400");
        _test_case.assert(response_has_error(fixture.response, "invalid_client"), name, "the response identifies invalid_client");

        gpt_oauth_revocation_fixture invalid_fixture;
        ret = register_revocation_client(invalid_fixture, client_id, secret);
        _test_case.assert(errorcode_t::success == ret, name, "register a client for invalid-secret validation");
        configure_revocation_endpoint(invalid_fixture);
        ret = open_revocation_request(invalid_fixture.request, body);
        _test_case.assert(errorcode_t::success == ret, name, "prepare a request with an invalid client secret");
        authenticate_revocation_request(invalid_fixture.request, client_id, "wrong-secret");
        ret = invalid_fixture.router.route(&invalid_fixture.session, &invalid_fixture.request, &invalid_fixture.response);
        _test_case.assert(errorcode_t::success == ret, name, "route the invalid-credential request");
        _test_case.assert(401 == invalid_fixture.response.status_code(), name, "an invalid client secret receives HTTP 401");
        _test_case.assert("Basic realm=\"oauth2\"" == invalid_fixture.response.get_http_header().get("WWW-Authenticate"), name,
                          "the Basic authentication failure includes a challenge");
    }
}
