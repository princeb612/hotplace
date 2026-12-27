/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_oauth_refresh_token.cpp
 * @author GPT
 * @desc   RFC 6749 refresh-token lookup, client binding, expiry and rotation scenarios.
 */

#include <atomic>
#include <hotplace/test/testcase/net/sample.hpp>
#include <thread>

namespace {

const std::string refresh_authorization = "Basic Z3B0LW9hdXRoLXJlZnJlc2g6c2VjcmV0";

return_t register_refresh_client(oauth2_credentials& credentials, const std::string& client_id) {
    std::list<std::string> scope;
    return credentials.insert(client_id, "gpt-client-secret", "gpt-user", "gpt-refresh-study-app", "", scope);
}

return_t issue_refresh_pair(oauth2_credentials& credentials, const std::string& client_id, std::string& access_token, std::string& refresh_token,
                            uint16 expire = 60 * 60) {
    return credentials.grant(access_token, refresh_token, client_id, expire);
}

return_t open_refresh_request(http_request& request, const std::string& client_id, const std::string& refresh_token) {
    return_t ret = request.open("POST /auth/token HTTP/1.1\r\nHost: localhost\r\n\r\n");
    if (errorcode_t::success == ret) {
        skey_value& kv = request.get_http_uri().get_query_keyvalue();
        kv.set("grant_type", "refresh_token");
        kv.set("client_id", client_id);
        kv.set("refresh_token", refresh_token);
    }
    return ret;
}

void configure_refresh_endpoint(http_router& router, bool configure_authentication) {
    oauth2_provider& oauth2 = router.get_oauth2_provider();
    oauth2.add(new oauth2_refresh_token_grant_provider);
    if (configure_authentication) {
        oauth2.set_token_endpoint_authentication(new basic_authentication_provider("gpt-oauth-refresh"));
    }
    oauth2.apply(router);
}

void set_refresh_resolver(http_router& router, const std::string& client_id) {
    router.get_authenticate_resolver().basic_resolver([client_id](http_authentication_provider*, network_session*, http_request* request, http_response*) -> bool {
        const std::string presented = request->get_http_header().get("Authorization");
        const std::string requested_client = request->get_http_uri().get_query_keyvalue().get("client_id");
        return (refresh_authorization == presented) && (client_id == requested_client);
    });
}

bool json_string_equals(const char* body, const char* field, const char* expected) {
    if (nullptr == body || nullptr == expected) {
        return false;
    }
    json_error_t error;
    json_t* root = json_loads(body, 0, &error);
    bool result = false;
    if (nullptr != root && json_is_object(root)) {
        json_t* value = json_object_get(root, field);
        if (json_is_string(value)) {
            const char* text = json_string_value(value);
            result = (nullptr != text && std::string(text) == expected);
        }
    }
    if (nullptr != root) {
        json_decref(root);
    }
    return result;
}

bool json_has_nonempty_string(const char* body, const char* field) {
    if (nullptr == body) {
        return false;
    }
    json_error_t error;
    json_t* root = json_loads(body, 0, &error);
    bool result = false;
    if (nullptr != root && json_is_object(root)) {
        json_t* value = json_object_get(root, field);
        if (json_is_string(value)) {
            const char* text = json_string_value(value);
            result = (nullptr != text && '\0' != text[0]);
        }
    }
    if (nullptr != root) {
        json_decref(root);
    }
    return result;
}

}  // namespace

void testcase_gpt_http_oauth_refresh_token() {
    {
        const char* name = "Refresh token rotates its access-token pair and rejects replay";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-refresh-client-rotation";
        return_t ret = register_refresh_client(credentials, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the refresh-token client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(credentials, client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue the original access and refresh tokens");
        _test_case.assert(false == access_token.empty() && false == refresh_token.empty(), name, "both original token values are non-empty");

        std::string next_access_token;
        std::string next_refresh_token;
        ret = credentials.refresh(next_access_token, next_refresh_token, refresh_token, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "the matching client rotates its refresh token");
        _test_case.assert(false == next_access_token.empty() && false == next_refresh_token.empty(), name, "rotation returns a new token pair");
        _test_case.assert(errorcode_t::not_found == credentials.isvalid(access_token), name, "the previous access token is revoked");
        _test_case.assert(errorcode_t::success == credentials.isvalid(next_access_token), name, "the replacement access token is valid");

        std::string replay_access_token;
        std::string replay_refresh_token;
        ret = credentials.refresh(replay_access_token, replay_refresh_token, refresh_token, client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "the previous refresh token cannot be replayed");
        _test_case.assert(errorcode_t::success == credentials.isvalid(next_access_token), name, "a rejected replay does not revoke the replacement token");
    }

    {
        const char* name = "Refresh token cannot be exchanged by a different client";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-refresh-client-owner";
        return_t ret = register_refresh_client(credentials, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the owning client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(credentials, client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue a token pair for the owning client");

        std::string next_access_token;
        std::string next_refresh_token;
        ret = credentials.refresh(next_access_token, next_refresh_token, refresh_token, "gpt-refresh-client-other");
        _test_case.assert(errorcode_t::invalid_client == ret, name, "a different client identifier is rejected");
        _test_case.assert(true == next_access_token.empty() && true == next_refresh_token.empty(), name, "the output pair remains empty after a client mismatch");
        ret = credentials.refresh(next_access_token, next_refresh_token, refresh_token, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "the rightful client can still use the unconsumed refresh token");
    }

    {
        const char* name = "Expired refresh token cannot be exchanged";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-refresh-client-expired";
        return_t ret = register_refresh_client(credentials, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the expiring client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(credentials, client_id, access_token, refresh_token, 0);
        _test_case.assert(errorcode_t::success == ret, name, "issue a zero-lifetime token pair");

        std::string next_access_token;
        std::string next_refresh_token;
        ret = credentials.refresh(next_access_token, next_refresh_token, refresh_token, client_id);
        _test_case.assert(errorcode_t::expired == ret, name, "the expired token pair is rejected");
        _test_case.assert(true == next_access_token.empty() && true == next_refresh_token.empty(), name, "expiry rejection does not return replacement credentials");
    }

    {
        const char* name = "Revoked refresh token cannot be exchanged";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-refresh-client-revoked";
        return_t ret = register_refresh_client(credentials, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the revocation client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(credentials, client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue the token pair");
        ret = credentials.revoke(access_token);
        _test_case.assert(errorcode_t::success == ret, name, "revoke the access token and its refresh token");

        std::string next_access_token;
        std::string next_refresh_token;
        ret = credentials.refresh(next_access_token, next_refresh_token, refresh_token, client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "the revoked refresh token is no longer accepted");
    }

    {
        const char* name = "Access-token-only grants do not retain an undisclosed refresh token";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-refresh-client-access-only";
        return_t ret = register_refresh_client(credentials, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the access-token-only client");

        std::string access_token;
        std::string refresh_token;
        ret = credentials.grant(access_token, refresh_token, client_id, 3600, false);
        _test_case.assert(errorcode_t::success == ret, name, "issue an access-token-only grant");
        _test_case.assert(false == access_token.empty(), name, "the access token is present");
        _test_case.assert(true == refresh_token.empty(), name, "no refresh token is generated or stored");
        ret = credentials.revoke(access_token);
        _test_case.assert(errorcode_t::success == ret, name, "revocation succeeds without a refresh-token index entry");
    }

    {
        const char* name = "Refresh-token grant fails closed without token-endpoint authentication";
        _test_case.begin(name);

        naive_tcp_server_socket socket;
        network_session session(&socket);
        http_router router;
        const std::string client_id = "gpt-refresh-client-no-auth";
        return_t ret = register_refresh_client(router.get_authenticate_resolver().get_oauth2_credentials(), client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the refresh-token client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(router.get_authenticate_resolver().get_oauth2_credentials(), client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue the original token pair");
        configure_refresh_endpoint(router, false);

        http_request request;
        ret = open_refresh_request(request, client_id, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the refresh-token request");
        http_response response;
        ret = router.route(&session, &request, &response);
        _test_case.assert(errorcode_t::success == ret, name, "route the refresh-token request");
        _test_case.assert(401 == response.status_code(), name, "the endpoint rejects refresh without client authentication");
        _test_case.assert((nullptr != response.content()) && (std::string::npos != std::string(response.content()).find(R"("error":"invalid_client")")), name,
                          "the response identifies invalid_client");
    }

    {
        const char* name = "Refresh-token grant challenges missing client credentials";
        _test_case.begin(name);

        naive_tcp_server_socket socket;
        network_session session(&socket);
        http_router router;
        const std::string client_id = "gpt-refresh-client-missing-auth";
        return_t ret = register_refresh_client(router.get_authenticate_resolver().get_oauth2_credentials(), client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the refresh-token client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(router.get_authenticate_resolver().get_oauth2_credentials(), client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue the original token pair");
        configure_refresh_endpoint(router, true);

        http_request request;
        ret = open_refresh_request(request, client_id, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the refresh-token request without Authorization");
        http_response response;
        ret = router.route(&session, &request, &response);
        _test_case.assert(errorcode_t::success == ret, name, "route the refresh-token request");
        _test_case.assert(401 == response.status_code(), name, "missing client credentials are rejected");
        _test_case.assert(std::string::npos != response.get_http_header().get("WWW-Authenticate").find("Basic"), name,
                          "the configured provider issues its Basic challenge");
    }

    {
        const char* name = "Refresh-token grant returns a rotated token pair after client authentication";
        _test_case.begin(name);

        naive_tcp_server_socket socket;
        network_session session(&socket);
        http_router router;
        const std::string client_id = "gpt-refresh-client-route";
        return_t ret = register_refresh_client(router.get_authenticate_resolver().get_oauth2_credentials(), client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the refresh-token client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(router.get_authenticate_resolver().get_oauth2_credentials(), client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue the original token pair");
        configure_refresh_endpoint(router, true);
        set_refresh_resolver(router, client_id);

        http_request request;
        ret = open_refresh_request(request, client_id, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the refresh-token request");
        request.get_http_header().add("Authorization", refresh_authorization);
        http_response response;
        ret = router.route(&session, &request, &response);
        _test_case.assert(errorcode_t::success == ret, name, "route the authenticated refresh request");
        _test_case.assert(200 == response.status_code(), name, "the authenticated refresh grant succeeds");
        _test_case.assert(std::string("no-store") == response.get_http_header().get("Cache-Control"), name, "the response disables caching");
        _test_case.assert(std::string("no-cache") == response.get_http_header().get("Pragma"), name, "the response preserves Pragma no-cache");
        _test_case.assert(json_has_nonempty_string(response.content(), "access_token"), name, "the response contains a replacement access token");
        _test_case.assert(json_has_nonempty_string(response.content(), "refresh_token"), name, "the response contains a replacement refresh token");
        _test_case.assert(errorcode_t::not_found == router.get_authenticate_resolver().get_oauth2_credentials().isvalid(access_token), name,
                          "the original access token is revoked");
    }

    {
        const char* name = "Refresh-token grant rejects a request whose client identity differs from authentication";
        _test_case.begin(name);

        naive_tcp_server_socket socket;
        network_session session(&socket);
        http_router router;
        const std::string authenticated_client = "gpt-refresh-client-authenticated";
        const std::string requested_client = "gpt-refresh-client-requested";
        return_t ret = register_refresh_client(router.get_authenticate_resolver().get_oauth2_credentials(), authenticated_client);
        _test_case.assert(errorcode_t::success == ret, name, "register the authenticated client");
        ret = register_refresh_client(router.get_authenticate_resolver().get_oauth2_credentials(), requested_client);
        _test_case.assert(errorcode_t::success == ret, name, "register the separately requested client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(router.get_authenticate_resolver().get_oauth2_credentials(), authenticated_client, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue a token pair for the authenticated client");
        configure_refresh_endpoint(router, true);
        set_refresh_resolver(router, authenticated_client);

        http_request request;
        ret = open_refresh_request(request, requested_client, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "prepare a request naming the other client");
        request.get_http_header().add("Authorization", refresh_authorization);
        http_response response;
        ret = router.route(&session, &request, &response);
        _test_case.assert(errorcode_t::success == ret, name, "route the mismatched refresh request");
        _test_case.assert(401 == response.status_code(), name, "the resolver rejects the mismatched authenticated identity");
        _test_case.assert(errorcode_t::success == router.get_authenticate_resolver().get_oauth2_credentials().isvalid(access_token), name,
                          "the rejected request leaves the rightful client's access token valid");
    }
    {
        const char* name = "Concurrent refresh requests can rotate a refresh token only once";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-refresh-client-concurrent";
        return_t ret = register_refresh_client(credentials, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the concurrent refresh client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(credentials, client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue the shared refresh token");

        std::atomic<int> ready(0);
        std::atomic<bool> start(false);
        return_t results[2] = {errorcode_t::failed, errorcode_t::failed};
        std::string next_access_tokens[2];
        std::string next_refresh_tokens[2];
        auto refresh_worker = [&](int index) -> void {
            ready.fetch_add(1);
            while (false == start.load()) {
                std::this_thread::yield();
            }
            results[index] = credentials.refresh(next_access_tokens[index], next_refresh_tokens[index], refresh_token, client_id);
        };

        std::thread first(refresh_worker, 0);
        std::thread second(refresh_worker, 1);
        while (2 != ready.load()) {
            std::this_thread::yield();
        }
        start.store(true);
        first.join();
        second.join();

        bool one_rotation = ((errorcode_t::success == results[0]) && (errorcode_t::not_found == results[1])) ||
                            ((errorcode_t::not_found == results[0]) && (errorcode_t::success == results[1]));
        _test_case.assert(one_rotation, name, "exactly one concurrent exchange succeeds");
        int winner = (errorcode_t::success == results[0]) ? 0 : 1;
        int loser = 1 - winner;
        bool winner_has_pair = (false == next_access_tokens[winner].empty()) && (false == next_refresh_tokens[winner].empty());
        _test_case.assert(winner_has_pair, name, "the successful exchange receives a replacement pair");
        bool loser_has_no_pair = next_access_tokens[loser].empty() && next_refresh_tokens[loser].empty();
        _test_case.assert(loser_has_no_pair, name, "the losing replay receives no credentials");
        _test_case.assert(errorcode_t::not_found == credentials.isvalid(access_token), name, "the original access token is revoked");
        _test_case.assert(errorcode_t::success == credentials.isvalid(next_access_tokens[winner]), name, "the winning replacement access token remains valid");
    }

    {
        const char* name = "Refresh-token replay returns invalid_grant with non-cacheable response headers";
        _test_case.begin(name);

        naive_tcp_server_socket socket;
        network_session session(&socket);
        http_router router;
        const std::string client_id = "gpt-refresh-client-error";
        return_t ret = register_refresh_client(router.get_authenticate_resolver().get_oauth2_credentials(), client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register the refresh-token client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(router.get_authenticate_resolver().get_oauth2_credentials(), client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue the original token pair");
        configure_refresh_endpoint(router, true);
        set_refresh_resolver(router, client_id);

        http_request first_request;
        ret = open_refresh_request(first_request, client_id, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the initial refresh request");
        first_request.get_http_header().add("Authorization", refresh_authorization);
        http_response first_response;
        ret = router.route(&session, &first_request, &first_response);
        _test_case.assert(errorcode_t::success == ret, name, "rotate the original refresh token");

        http_request replay_request;
        ret = open_refresh_request(replay_request, client_id, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "prepare a replay of the original refresh token");
        replay_request.get_http_header().add("Authorization", refresh_authorization);
        http_response replay_response;
        ret = router.route(&session, &replay_request, &replay_response);
        _test_case.assert(errorcode_t::success == ret, name, "route the replay request");
        _test_case.assert(json_string_equals(replay_response.content(), "error", "invalid_grant"), name, "the replay response identifies invalid_grant");
        _test_case.assert(std::string("no-store") == replay_response.get_http_header().get("Cache-Control"), name, "the invalid-grant response disables caching");
        _test_case.assert(std::string("no-cache") == replay_response.get_http_header().get("Pragma"), name, "the invalid-grant response preserves Pragma no-cache");
    }
}
