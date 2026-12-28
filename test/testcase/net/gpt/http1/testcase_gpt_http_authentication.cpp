/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_authentication.cpp
 * @author GPT
 * @desc   Isolated HTTP authentication scheme matching scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

class gpt_http_authentication_fixture {
   public:
    gpt_http_authentication_fixture() : session(&socket) {}

    naive_tcp_server_socket socket;
    network_session session;
    http_request request;
    http_response response;
};

}  // namespace

void testcase_gpt_http_authentication() {
    {
        const char* name = "Basic authentication scheme is ASCII case-insensitive";
        _test_case.begin(name);

        gpt_http_authentication_fixture fixture;
        http_authentication_resolver resolver;
        bool resolver_invoked = false;
        resolver.basic_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            resolver_invoked = true;
            return true;
        });
        basic_authentication_provider provider("gpt-basic");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "bAsIc dXNlcjpwYXNzd29yZA==");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(authenticated, name, "mixed-case Basic scheme reaches the configured resolver");
        _test_case.assert(resolver_invoked, name, "Basic resolver is invoked exactly for this request");
    }

    {
        const char* name = "Digest authentication scheme is ASCII case-insensitive";
        _test_case.begin(name);

        gpt_http_authentication_fixture fixture;
        http_authentication_resolver resolver;
        bool resolver_invoked = false;
        resolver.digest_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            resolver_invoked = true;
            return true;
        });
        digest_access_authentication_provider provider("gpt-digest");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "dIgEsT username=\"study-user\"");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(authenticated, name, "mixed-case Digest scheme reaches the configured resolver");
        _test_case.assert(resolver_invoked, name, "Digest resolver is invoked exactly for this request");
    }

    {
        const char* name = "Basic authentication rejects repeated Authorization fields";
        _test_case.begin(name);

        gpt_http_authentication_fixture fixture;
        http_authentication_resolver resolver;
        bool resolver_invoked = false;
        resolver.basic_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            resolver_invoked = true;
            return true;
        });
        basic_authentication_provider provider("gpt-basic");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().append("Authorization", "Basic dXNlcjpwYXNzd29yZA==");
        fixture.request.get_http_header().append("Authorization", "Bearer duplicate");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "multiple Authorization field lines are rejected");
        _test_case.assert(false == resolver_invoked, name, "Basic resolver is not invoked for repeated fields");
    }

    {
        const char* name = "Digest authentication rejects repeated Authorization fields";
        _test_case.begin(name);

        gpt_http_authentication_fixture fixture;
        http_authentication_resolver resolver;
        bool resolver_invoked = false;
        resolver.digest_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            resolver_invoked = true;
            return true;
        });
        digest_access_authentication_provider provider("gpt-digest");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().append("Authorization", "Digest username=\"study-user\"");
        fixture.request.get_http_header().append("Authorization", "Basic ZHVtbXk6ZHVtbXk=");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "multiple Authorization field lines are rejected");
        _test_case.assert(false == resolver_invoked, name, "Digest resolver is not invoked for repeated fields");
    }

    {
        const char* name = "Bearer authentication rejects repeated Authorization fields";
        _test_case.begin(name);

        gpt_http_authentication_fixture fixture;
        http_authentication_resolver resolver;
        bool resolver_invoked = false;
        resolver.bearer_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            resolver_invoked = true;
            return true;
        });
        bearer_authentication_provider provider("gpt-bearer");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().append("Authorization", "Bearer access-token");
        fixture.request.get_http_header().append("Authorization", "Basic duplicate");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "multiple Authorization field lines are rejected");
        _test_case.assert(false == resolver_invoked, name, "Bearer resolver is not invoked for repeated fields");
    }

    {
        const char* name = "Bearer authentication scheme is ASCII case-insensitive";
        _test_case.begin(name);

        gpt_http_authentication_fixture fixture;
        http_authentication_resolver resolver;
        bool resolver_invoked = false;
        resolver.bearer_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            resolver_invoked = true;
            return true;
        });
        bearer_authentication_provider provider("gpt-bearer");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "bEaReR access-token");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(authenticated, name, "mixed-case Bearer scheme reaches the configured resolver");
        _test_case.assert(resolver_invoked, name, "Bearer resolver is invoked exactly for this request");
    }

    {
        const char* name = "Bearer default credential lookup accepts a mixed-case scheme";
        _test_case.begin(name);

        gpt_http_authentication_fixture fixture;
        http_authentication_resolver resolver;
        resolver.get_bearer_credentials("gpt-bearer").add("study-client", "access-token");
        bearer_authentication_provider provider("gpt-bearer");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "bEaReR access-token");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(authenticated, name, "default resolver finds the exact configured token");
    }

    {
        const char* name = "Bearer credential value remains case-sensitive";
        _test_case.begin(name);

        gpt_http_authentication_fixture fixture;
        http_authentication_resolver resolver;
        resolver.get_bearer_credentials("gpt-bearer").add("study-client", "access-token");
        bearer_authentication_provider provider("gpt-bearer");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "bEaReR ACCESS-TOKEN");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "only the scheme is case-folded; the credential value is unchanged");
    }

    {
        const char* name = "Bearer scheme prefix is not accepted as the complete scheme";
        _test_case.begin(name);

        gpt_http_authentication_fixture fixture;
        http_authentication_resolver resolver;
        bool resolver_invoked = false;
        resolver.bearer_resolver([&](http_authentication_provider*, network_session*, http_request*, http_response*) -> bool {
            resolver_invoked = true;
            return true;
        });
        bearer_authentication_provider provider("gpt-bearer");
        return_t ret = fixture.request.open("GET / HTTP/1.1");
        _test_case.assert(errorcode_t::success == ret, name, "request fixture is prepared independently");
        fixture.request.get_http_header().add("Authorization", "BearerExtra access-token");

        const bool authenticated = resolver.resolve(&provider, &fixture.session, &fixture.request, &fixture.response);
        _test_case.assert(false == authenticated, name, "a longer token sharing the Bearer prefix is rejected");
        _test_case.assert(false == resolver_invoked, name, "the resolver is not invoked for a different scheme token");
    }
}
