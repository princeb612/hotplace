/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_digest_uri.cpp
 * @author GPT
 * @desc   Independent HTTP/1.1 Digest request-target URI binding scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

const char* gpt_http_digest_uri_realm = "gpt-http-digest";
const char* gpt_http_digest_uri_algorithm = "SHA-256";
const char* gpt_http_digest_uri_qop = "auth";
const char* gpt_http_digest_uri_username = "study-user";
const char* gpt_http_digest_uri_password = "study-password";
const char* gpt_http_digest_uri_cnonce = "0123456789abcdef";
const char* gpt_http_digest_uri_nc = "00000001";

std::string gpt_http_digest_uri_response(const std::string& realm, const std::string& method, const std::string& uri, const std::string& nonce,
                                         const std::string& algorithm) {
    rfc2617_digest digest_a1;
    rfc2617_digest digest_a2;
    rfc2617_digest digest_response;

    digest_a1.add(gpt_http_digest_uri_username).add(":").add(realm).add(":").add(gpt_http_digest_uri_password).digest(algorithm);
    const std::string ha1 = digest_a1.get();

    digest_a2.add(method).add(":").add(uri).digest(algorithm);
    const std::string ha2 = digest_a2.get();

    digest_response.add(ha1)
        .add(":")
        .add(nonce)
        .add(":")
        .add(gpt_http_digest_uri_nc)
        .add(":")
        .add(gpt_http_digest_uri_cnonce)
        .add(":")
        .add(gpt_http_digest_uri_qop)
        .add(":")
        .add(ha2)
        .digest(algorithm);

    return digest_response.get();
}

class gpt_http_digest_uri_fixture {
   public:
    explicit gpt_http_digest_uri_fixture(const std::string& request_target)
        : _session(&_socket),
          _provider(gpt_http_digest_uri_realm, gpt_http_digest_uri_algorithm, gpt_http_digest_uri_qop),
          _request_result(errorcode_t::not_specified),
          _challenge_result(errorcode_t::not_specified) {
        _resolver.get_digest_credentials(_provider.get_realm())
            .add(_provider.get_realm(), _provider.get_algorithm(), gpt_http_digest_uri_username, gpt_http_digest_uri_password);

        const std::string request_line = "GET " + request_target + " HTTP/1.1";
        _request_result = _request.open(request_line.c_str());
        if (errorcode_t::success == _request_result) {
            _challenge_result = _provider.request_auth(&_session, &_request, &_response);
        }
    }

    bool ready() const { return (errorcode_t::success == _request_result) && (errorcode_t::success == _challenge_result); }

    bool authenticate(const std::string& digest_uri) {
        if (false == ready()) {
            return false;
        }

        std::string challenge;
        _response.get_http_header().get("WWW-Authenticate", challenge);
        skey_value challenge_parameters;
        if (errorcode_t::success != http_header::to_keyvalue(challenge, challenge_parameters)) {
            return false;
        }

        const std::string nonce = challenge_parameters.get("nonce");
        const std::string opaque = challenge_parameters.get("opaque");
        const std::string algorithm = _provider.get_algorithm();
        const std::string response_value = gpt_http_digest_uri_response(_provider.get_realm(), _request.get_method(), digest_uri, nonce, algorithm);

        basic_stream authorization;
        authorization << "Digest username=\"" << gpt_http_digest_uri_username << "\", realm=\"" << _provider.get_realm() << "\", nonce=\"" << nonce << "\"";
        if (false == digest_uri.empty()) {
            authorization << ", uri=\"" << digest_uri << "\"";
        }
        authorization << ", response=\"" << response_value << "\", opaque=\"" << opaque << "\", algorithm=" << algorithm << ", qop=" << gpt_http_digest_uri_qop
                      << ", nc=" << gpt_http_digest_uri_nc << ", cnonce=\"" << gpt_http_digest_uri_cnonce << "\"";

        _request.get_http_header().clear().add("Authorization", authorization.c_str());
        _response.close();
        return _resolver.resolve(&_provider, &_session, &_request, &_response);
    }

   private:
    naive_tcp_server_socket _socket;
    network_session _session;
    digest_access_authentication_provider _provider;
    http_authentication_resolver _resolver;
    http_request _request;
    http_response _response;
    return_t _request_result;
    return_t _challenge_result;
};

}  // namespace

void testcase_gpt_http_digest_uri() {
    {
        const char* name = "Digest URI binding accepts a matching request-target";
        _test_case.begin(name);
        gpt_http_digest_uri_fixture fixture("/digest/item?mode=study");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.authenticate("/digest/item?mode=study"), name, "a valid Digest response for the actual path and query authenticates");
        }
    }

    {
        const char* name = "Digest URI binding rejects a missing uri directive";
        _test_case.begin(name);
        gpt_http_digest_uri_fixture fixture("/digest/item");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate(""), name, "an empty Digest uri cannot identify the requested resource");
        }
    }

    {
        const char* name = "Digest URI binding rejects a different request path";
        _test_case.begin(name);
        gpt_http_digest_uri_fixture fixture("/digest/actual");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("/digest/other"), name, "a valid digest for another path is rejected for this request");
        }
    }

    {
        const char* name = "Digest URI binding rejects a different request query";
        _test_case.begin(name);
        gpt_http_digest_uri_fixture fixture("/digest/item?mode=write");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("/digest/item?mode=read"), name, "a valid digest for a different query target is rejected");
        }
    }
}
