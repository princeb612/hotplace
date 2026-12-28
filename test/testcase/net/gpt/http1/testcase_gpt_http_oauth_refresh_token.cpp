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

std::string refresh_authorization_for(const std::string& client_id) { return "Basic " + base64_encode(client_id + ":gpt-client-secret"); }

return_t register_refresh_client(oauth2_credentials& credentials, const std::string& client_id) {
    std::list<std::string> scope = {"read", "write"};
    return credentials.insert(client_id, "gpt-client-secret", "gpt-user", "gpt-refresh-study-app", "", scope);
}

return_t register_public_refresh_client(oauth2_credentials& credentials, const std::string& client_id) {
    std::list<std::string> scope = {"read", "write"};
    return credentials.insert(client_id, "", "gpt-user", "gpt-public-refresh-study-app", "", scope);
}

return_t issue_refresh_pair(oauth2_credentials& credentials, const std::string& client_id, std::string& access_token, std::string& refresh_token,
                            uint16 expire = 60 * 60) {
    return credentials.grant(access_token, refresh_token, client_id, expire);
}

std::string oauth_form_encode(const std::string& value) {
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

return_t open_refresh_request(http_request& request, const std::string& client_id, const std::string& refresh_token) {
    const std::string body = "grant_type=refresh_token&client_id=" + oauth_form_encode(client_id) + "&refresh_token=" + oauth_form_encode(refresh_token);
    std::string message =
        "POST /auth/token HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
        body;
    return request.open(message);
}

void configure_refresh_endpoint(http_router& router, bool configure_authentication) {
    oauth2_provider& oauth2 = router.get_oauth2_provider();
    oauth2.add(new oauth2_refresh_token_grant_provider);
    if (configure_authentication) {
        oauth2.set_token_endpoint_authentication(new basic_authentication_provider("gpt-oauth-refresh"));
    }
    oauth2.apply(router);
}

bool request_has_form_client_id(http_request* request, const std::string& client_id) {
    if (nullptr == request) return false;
    const std::string body = request->get_content();
    const std::string parameter = "client_id=" + oauth_form_encode(client_id);
    size_t position = body.find(parameter);
    if (std::string::npos == position) return false;
    const size_t end = position + parameter.size();
    return (end == body.size()) || ('&' == body[end]);
}

void set_refresh_resolver(http_router& router, const std::string& client_id) {
    router.get_authenticate_resolver().basic_resolver([client_id](http_authentication_provider*, network_session*, http_request* request, http_response*) -> bool {
        const std::string presented = request->get_http_header().get("Authorization");
        const bool requested_client_matches = request_has_form_client_id(request, client_id);
        return (refresh_authorization_for(client_id) == presented) && requested_client_matches;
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

std::string oauth_json_string_field(const char* body, const char* field) {
    std::string result;
    if (nullptr == body) {
        return result;
    }
    json_error_t error;
    json_t* root = json_loads(body, 0, &error);
    if (nullptr != root && json_is_object(root)) {
        json_t* value = json_object_get(root, field);
        if (json_is_string(value)) {
            const char* text = json_string_value(value);
            if (nullptr != text) {
                result = text;
            }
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
        request.get_http_header().add("Authorization", refresh_authorization_for(client_id));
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
        request.get_http_header().add("Authorization", refresh_authorization_for(authenticated_client));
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
        first_request.get_http_header().add("Authorization", refresh_authorization_for(client_id));
        http_response first_response;
        ret = router.route(&session, &first_request, &first_response);
        _test_case.assert(errorcode_t::success == ret, name, "rotate the original refresh token");

        http_request replay_request;
        ret = open_refresh_request(replay_request, client_id, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "prepare a replay of the original refresh token");
        replay_request.get_http_header().add("Authorization", refresh_authorization_for(client_id));
        http_response replay_response;
        ret = router.route(&session, &replay_request, &replay_response);
        _test_case.assert(errorcode_t::success == ret, name, "route the replay request");
        _test_case.assert(json_string_equals(replay_response.content(), "error", "invalid_grant"), name, "the replay response identifies invalid_grant");
        _test_case.assert(std::string("no-store") == replay_response.get_http_header().get("Cache-Control"), name, "the invalid-grant response disables caching");
        _test_case.assert(std::string("no-cache") == replay_response.get_http_header().get("Pragma"), name, "the invalid-grant response preserves Pragma no-cache");
    }
    {
        const char* name = "Public-client refresh-token replay revokes the latest active token family";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-public-refresh-replay";
        const std::string other_client_id = "gpt-public-refresh-other";
        return_t ret = register_public_refresh_client(credentials, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register a public client without a secret");
        ret = register_public_refresh_client(credentials, other_client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register a second public client");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(credentials, client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue the initial public-client token pair");

        std::string second_access_token;
        std::string second_refresh_token;
        ret = credentials.refresh(second_access_token, second_refresh_token, refresh_token, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "rotate the initial refresh token");

        std::string latest_access_token;
        std::string latest_refresh_token;
        ret = credentials.refresh(latest_access_token, latest_refresh_token, second_refresh_token, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "rotate the replacement refresh token");

        std::string replay_access_token;
        std::string replay_refresh_token;
        ret = credentials.refresh(replay_access_token, replay_refresh_token, refresh_token, other_client_id);
        _test_case.assert(errorcode_t::invalid_client == ret, name, "another client cannot trigger family revocation with a stale token");
        _test_case.assert(errorcode_t::success == credentials.isvalid(latest_access_token), name, "the wrong-client replay leaves the active pair valid");
        ret = credentials.refresh(replay_access_token, replay_refresh_token, refresh_token, client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "an older refresh token is recognized as a replay");
        _test_case.assert(errorcode_t::not_found == credentials.isvalid(latest_access_token), name, "replay revokes the latest active access token");
        ret = credentials.refresh(replay_access_token, replay_refresh_token, latest_refresh_token, client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "replay also invalidates the latest refresh token");
    }

    {
        const char* name = "Public-client refresh grant dispatches without client authentication and revokes on replay";
        _test_case.begin(name);

        naive_tcp_server_socket socket;
        network_session session(&socket);
        http_router router;
        oauth2_credentials& credentials = router.get_authenticate_resolver().get_oauth2_credentials();
        const std::string client_id = "gpt-public-refresh-route";
        return_t ret = register_public_refresh_client(credentials, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register a public client without a secret");

        std::string access_token;
        std::string refresh_token;
        ret = issue_refresh_pair(credentials, client_id, access_token, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "issue the public-client token pair");
        configure_refresh_endpoint(router, false);

        http_request request;
        ret = open_refresh_request(request, client_id, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "prepare the public refresh request");
        http_response response;
        ret = router.route(&session, &request, &response);
        _test_case.assert(errorcode_t::success == ret, name, "route the unauthenticated public-client request");
        _test_case.assert(200 == response.status_code(), name, "the public refresh grant succeeds without a client secret");
        std::string replacement_access_token = oauth_json_string_field(response.content(), "access_token");
        std::string replacement_refresh_token = oauth_json_string_field(response.content(), "refresh_token");
        _test_case.assert(false == replacement_access_token.empty() && false == replacement_refresh_token.empty(), name,
                          "the response contains the replacement token pair");

        http_request replay_request;
        ret = open_refresh_request(replay_request, client_id, refresh_token);
        _test_case.assert(errorcode_t::success == ret, name, "prepare a replay of the original public refresh token");
        http_response replay_response;
        ret = router.route(&session, &replay_request, &replay_response);
        _test_case.assert(errorcode_t::success == ret, name, "route the public refresh-token replay");
        _test_case.assert(400 == replay_response.status_code(), name, "the replay is rejected as invalid_grant");
        _test_case.assert(json_string_equals(replay_response.content(), "error", "invalid_grant"), name, "the replay response identifies invalid_grant");
        _test_case.assert(errorcode_t::not_found == credentials.isvalid(replacement_access_token), name, "replay revokes the active public-client access token");
        std::string replayed_access_token;
        std::string replayed_refresh_token;
        ret = credentials.refresh(replayed_access_token, replayed_refresh_token, replacement_refresh_token, client_id);
        _test_case.assert(errorcode_t::not_found == ret, name, "replay also invalidates the active public-client refresh token");
    }

    {
        const char* name = "Access-token scope is exposed and refresh can only narrow it";
        _test_case.begin(name);

        oauth2_credentials credentials;
        const std::string client_id = "gpt-refresh-scoped-client";
        return_t ret = register_refresh_client(credentials, client_id);
        _test_case.assert(errorcode_t::success == ret, name, "register a client with read and write allow-list entries");
        _test_case.assert(errorcode_t::success == credentials.validate_scope(client_id, "read write"), name, "the registered scope set is accepted");
        _test_case.assert(errorcode_t::invalid_parameter == credentials.validate_scope(client_id, "admin"), name, "a scope outside the allow-list is rejected");
        _test_case.assert(errorcode_t::invalid_parameter == credentials.validate_scope(client_id, "read  write"), name, "empty scope tokens are rejected");
        _test_case.assert(errorcode_t::invalid_parameter == credentials.validate_scope(client_id, "read read"), name, "duplicate scope tokens are rejected");
        _test_case.assert(errorcode_t::invalid_parameter == credentials.validate_scope(client_id, ""), name, "an omitted scope is not treated as a default");

        std::string access_token, refresh_token;
        ret = credentials.grant(access_token, refresh_token, client_id, "read write", 3600, true);
        _test_case.assert(errorcode_t::success == ret, name, "issue a token carrying the approved scopes");
        std::string granted_scope;
        ret = credentials.get_scope(access_token, granted_scope);
        _test_case.assert(errorcode_t::success == ret && "read write" == granted_scope, name, "the token exposes its granted scope set");
        _test_case.assert(credentials.has_scope(access_token, "read"), name, "the token includes read");
        _test_case.assert(credentials.has_scope(access_token, "write"), name, "the token includes write");
        _test_case.assert(false == credentials.has_scope(access_token, "admin"), name, "the token does not include admin");

        std::string next_access, next_refresh;
        ret = credentials.refresh(next_access, next_refresh, refresh_token, client_id, "admin", 3600);
        _test_case.assert(errorcode_t::invalid_parameter == ret, name, "refresh cannot expand scope beyond the original grant");
        _test_case.assert(errorcode_t::success == credentials.isvalid(access_token), name, "rejected scope expansion does not consume the refresh token");

        ret = credentials.refresh(next_access, next_refresh, refresh_token, client_id, "read", 3600);
        _test_case.assert(errorcode_t::success == ret, name, "refresh can narrow the original grant");
        granted_scope.clear();
        ret = credentials.get_scope(next_access, granted_scope);
        _test_case.assert(errorcode_t::success == ret && "read" == granted_scope, name, "the replacement token retains only the narrowed scope");
        _test_case.assert(credentials.has_scope(next_access, "read"), name, "the replacement token includes the retained scope");
        _test_case.assert(false == credentials.has_scope(next_access, "write"), name, "the replacement token drops the removed scope");

        std::string final_access, final_refresh;
        ret = credentials.refresh(final_access, final_refresh, next_refresh, client_id, 3600);
        _test_case.assert(errorcode_t::success == ret, name, "refresh without a scope parameter preserves the narrowed grant");
        granted_scope.clear();
        ret = credentials.get_scope(final_access, granted_scope);
        _test_case.assert(errorcode_t::success == ret && "read" == granted_scope, name, "the omitted refresh scope retains the previous granted set");
    }
}
