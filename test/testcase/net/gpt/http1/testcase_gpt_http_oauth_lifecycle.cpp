/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_lifecycle.cpp
 * @author GPT
 * @desc   OAuth 2.0 client-registration, token-expiry, and cleanup lifecycle scenarios.
 *
 * Scenario progression:
 *   1. Remove a client and verify its registration, authorization codes, and
 *      complete refresh-token family are cleared without affecting another client.
 *   2. Reject duplicate client registration without corrupting the owner index.
 *   3. Sweep expired access/refresh tokens while preserving live client state.
 *   4. Sweep expired authorization codes while retaining unexpired codes.
 *
 * Each block owns a fresh credentials store and uses separate client identities
 * to make cleanup boundaries and surviving state explicit.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

const std::string lifecycle_redirect_uri = "https://client.example/callback";

return_t register_lifecycle_client(oauth2_credentials& credentials, const std::string& client_id, const std::string& userid, const std::string& client_secret = "",
                                   const std::string& redirect_uri = lifecycle_redirect_uri) {
    std::list<std::string> scope = {"read", "write"};
    return credentials.insert(client_id, client_secret, userid, "gpt-oauth-lifecycle-app", redirect_uri, scope);
}

}  // namespace

void testcase_gpt_http_oauth_lifecycle() {
    {
        const char* name = "Removing an OAuth client clears its registration, authorization codes, and token family";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-oauth-lifecycle-remove";
        const std::string survivor_id = "gpt-oauth-lifecycle-survivor";
        const std::string userid = "gpt-oauth-lifecycle-user";
        return_t ret = register_lifecycle_client(credentials, client_id, userid);
        _test_case.assert(errorcode_t::success == ret, name, "register the client to remove");
        ret = register_lifecycle_client(credentials, survivor_id, userid);
        _test_case.assert(errorcode_t::success == ret, name, "register a second client owned by the same user");

        std::string code;
        ret = credentials.grant_code(code, client_id, lifecycle_redirect_uri, 600);
        _test_case.assert(errorcode_t::success == ret, name, "issue a client-bound authorization code");

        std::string access_token, refresh_token;
        ret = credentials.grant(access_token, refresh_token, client_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "issue the initial public-client token pair");

        std::string second_access_token, second_refresh_token;
        ret = credentials.refresh(second_access_token, second_refresh_token, refresh_token, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "rotate the initial public-client token pair");

        std::string latest_access_token, latest_refresh_token;
        ret = credentials.refresh(latest_access_token, latest_refresh_token, second_refresh_token, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "rotate the token family a second time");

        std::string survivor_access_token, survivor_refresh_token;
        ret = credentials.grant(survivor_access_token, survivor_refresh_token, survivor_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "issue an independent token pair for the surviving client");

        std::list<std::string> client_ids;
        ret = credentials.list(userid, client_ids);
        _test_case.assert(errorcode_t::success == ret && 2 == client_ids.size(), name, "both registrations appear in the owner's client list");

        ret = credentials.remove(client_id);
        _test_case.assert(errorcode_t::success == ret, name, "remove the selected client registration");
        ret = credentials.list(userid, client_ids);
        _test_case.assert(errorcode_t::success == ret && 1 == client_ids.size() && survivor_id == client_ids.front(), name,
                          "removal erases only the selected client from the owner index");
        _test_case.assert(errorcode_t::unauthorized_client == credentials.check(client_id, lifecycle_redirect_uri), name,
                          "the removed client can no longer validate its redirect URI");

        bool confidential = true;
        _test_case.assert(errorcode_t::invalid_client == credentials.is_confidential_client(client_id, confidential), name,
                          "the removed client is absent from client-type lookup");
        _test_case.assert(errorcode_t::invalid_client == credentials.authenticate_client(client_id, "unused-secret"), name, "the removed client cannot authenticate");
        _test_case.assert(errorcode_t::invalid_client == credentials.validate_scope(client_id, "read"), name, "the removed client cannot validate a scope");
        std::string rejected_access_token, rejected_refresh_token;
        ret = credentials.grant(rejected_access_token, rejected_refresh_token, client_id, 3600);
        _test_case.assert(errorcode_t::invalid_client == ret, name, "the removed client cannot receive new tokens");
        _test_case.assert(errorcode_t::not_found == credentials.isvalid(latest_access_token), name, "removal revokes the currently active access token");
        ret = credentials.refresh(rejected_access_token, rejected_refresh_token, latest_refresh_token, client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "removal invalidates the current refresh token");

        ret = register_lifecycle_client(credentials, client_id, userid);
        _test_case.assert(errorcode_t::success == ret, name, "the same client identifier can be registered again after removal");
        ret = credentials.consume_grant_code(code, client_id, lifecycle_redirect_uri);
        _test_case.assert(errorcode_t::not_found == ret, name, "a code issued before removal cannot be redeemed after re-registration");

        std::string replacement_access_token, replacement_refresh_token;
        ret = credentials.grant(replacement_access_token, replacement_refresh_token, client_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "the re-registered client can receive a new token pair");
        ret = credentials.refresh(rejected_access_token, rejected_refresh_token, refresh_token, client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "a refresh token from the removed registration remains invalid");
        _test_case.assert(errorcode_t::success == credentials.isvalid(replacement_access_token), name,
                          "an old refresh-token replay cannot revoke the new registration's token");

        _test_case.assert(errorcode_t::success == credentials.isvalid(survivor_access_token), name, "removing one client does not revoke another client's access token");
        std::string survivor_next_access, survivor_next_refresh;
        ret = credentials.refresh(survivor_next_access, survivor_next_refresh, survivor_refresh_token, survivor_id);
        _test_case.assert(errorcode_t::success == ret, name, "the surviving client's refresh token remains usable");
        _test_case.assert(errorcode_t::not_found == credentials.remove("gpt-oauth-lifecycle-unknown"), name, "removing an unknown client reports not_found");
    }

    {
        const char* name = "Duplicate OAuth client registration does not corrupt the owner index";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-oauth-lifecycle-duplicate";
        return_t ret = register_lifecycle_client(credentials, client_id, "gpt-oauth-owner-a", "secret-a");
        _test_case.assert(errorcode_t::success == ret, name, "register the original client");
        ret = register_lifecycle_client(credentials, client_id, "gpt-oauth-owner-b", "secret-b");
        _test_case.assert(errorcode_t::already_exist == ret, name, "a duplicate client identifier is rejected");

        std::list<std::string> client_ids;
        ret = credentials.list("gpt-oauth-owner-a", client_ids);
        _test_case.assert(errorcode_t::success == ret && 1 == client_ids.size() && client_id == client_ids.front(), name,
                          "the original owner retains exactly one index entry");
        ret = credentials.list("gpt-oauth-owner-b", client_ids);
        _test_case.assert(errorcode_t::success == ret && client_ids.empty(), name, "the rejected registration adds no second owner index");
        _test_case.assert(errorcode_t::success == credentials.authenticate_client(client_id, "secret-a"), name, "the original client secret remains authoritative");
        _test_case.assert(errorcode_t::invalid_client == credentials.authenticate_client(client_id, "secret-b"), name,
                          "the rejected duplicate cannot replace the original secret");

        ret = credentials.remove(client_id);
        _test_case.assert(errorcode_t::success == ret, name, "remove the original client");
        ret = credentials.list("gpt-oauth-owner-a", client_ids);
        _test_case.assert(errorcode_t::success == ret && client_ids.empty(), name, "removal clears the original owner index");
        ret = credentials.list("gpt-oauth-owner-b", client_ids);
        _test_case.assert(errorcode_t::success == ret && client_ids.empty(), name, "the rejected owner remains unchanged");
    }

    {
        const char* name = "Expired OAuth token cleanup removes both token indexes and preserves live clients";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string expired_client_id = "gpt-oauth-lifecycle-expired";
        const std::string live_client_id = "gpt-oauth-lifecycle-live";
        return_t ret = register_lifecycle_client(credentials, expired_client_id, "gpt-oauth-expired-user");
        _test_case.assert(errorcode_t::success == ret, name, "register the expiring client");
        ret = register_lifecycle_client(credentials, live_client_id, "gpt-oauth-live-user");
        _test_case.assert(errorcode_t::success == ret, name, "register the live client");

        std::string expired_access_token, expired_refresh_token;
        ret = credentials.grant(expired_access_token, expired_refresh_token, expired_client_id, 0);
        _test_case.assert(errorcode_t::success == ret, name, "issue a zero-lifetime token pair");
        std::string live_access_token, live_refresh_token;
        ret = credentials.grant(live_access_token, live_refresh_token, live_client_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "issue a live token pair");

        credentials.revoke_if_expired();
        _test_case.assert(errorcode_t::not_found == credentials.isvalid(expired_access_token), name, "the expiry sweep removes the expired access-token entry");
        std::string next_access_token, next_refresh_token;
        ret = credentials.refresh(next_access_token, next_refresh_token, expired_refresh_token, expired_client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "the expiry sweep removes the paired refresh-token entry");
        _test_case.assert(errorcode_t::success == credentials.isvalid(live_access_token), name, "the expiry sweep preserves an unexpired access token");
        ret = credentials.refresh(next_access_token, next_refresh_token, live_refresh_token, live_client_id);
        _test_case.assert(errorcode_t::success == ret, name, "the unexpired client's refresh token remains usable");
    }

    {
        const char* name = "Authorization-code expiry sweep removes expired codes and retains live codes";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-oauth-lifecycle-code-expiry";
        return_t ret = register_lifecycle_client(credentials, client_id, "gpt-oauth-code-user");
        _test_case.assert(errorcode_t::success == ret, name, "register the authorization-code client");

        std::string expired_code, live_code;
        ret = credentials.grant_code(live_code, client_id, lifecycle_redirect_uri, 600);
        _test_case.assert(errorcode_t::success == ret, name, "issue a live authorization code");
        ret = credentials.grant_code(expired_code, client_id, lifecycle_redirect_uri, 0);
        _test_case.assert(errorcode_t::success == ret, name, "issue a zero-lifetime authorization code");

        ret = credentials.expire_grant_codes();
        _test_case.assert(errorcode_t::success == ret, name, "run the authorization-code expiry sweep");
        _test_case.assert(errorcode_t::not_found == credentials.verify_grant_code(expired_code), name, "the expired authorization code is removed");
        _test_case.assert(errorcode_t::success == credentials.verify_grant_code(live_code), name, "the unexpired authorization code remains available");
        ret = credentials.consume_grant_code(live_code, client_id, lifecycle_redirect_uri);
        _test_case.assert(errorcode_t::success == ret, name, "the surviving authorization code can still be redeemed");
    }
}
