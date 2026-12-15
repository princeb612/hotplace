/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_authorization_code.cpp
 * @author GPT
 * @desc   Isolated OAuth 2.0 authorization-code binding and single-use scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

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
}
