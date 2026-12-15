/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_digest_directives.cpp
 * @author GPT
 * @desc   Independent Digest cnonce / nonce-count directive validation scenarios.
 */

#include <hotplace/test/testcase/net/sample.hpp>

namespace {

const char* gpt_digest_directive_realm = "gpt-digest-directives";
const char* gpt_digest_directive_username = "study-user";
const char* gpt_digest_directive_password = "study-password";
const char* gpt_digest_directive_nonce_count = "00000001";
const char* gpt_digest_directive_cnonce = "0123456789abcdef";

std::string gpt_digest_directive_response(const std::string& realm, const std::string& method, const std::string& uri, const std::string& nonce,
                                          const std::string& algorithm, const std::string& qop, const std::string& nc, const std::string& cnonce) {
    rfc2617_digest digest_a1;
    rfc2617_digest digest_a2;
    rfc2617_digest digest_response;

    digest_a1.add(gpt_digest_directive_username).add(":").add(realm).add(":").add(gpt_digest_directive_password).digest(algorithm);
    std::string ha1 = digest_a1.get();
    if ((algorithm.size() >= 5) && (0 == algorithm.compare(algorithm.size() - 5, 5, "-sess"))) {
        digest_a1.clear().add(ha1).add(":").add(nonce).add(":").add(cnonce).digest(algorithm);
        ha1 = digest_a1.get();
    }

    digest_a2.add(method).add(":").add(uri).digest(algorithm);
    const std::string ha2 = digest_a2.get();

    digest_response.add(ha1).add(":").add(nonce);
    if (false == qop.empty()) {
        digest_response.add(":").add(nc).add(":").add(cnonce).add(":").add(qop);
    }
    digest_response.add(":").add(ha2).digest(algorithm);
    return digest_response.get();
}

class gpt_http_digest_directive_fixture {
   public:
    explicit gpt_http_digest_directive_fixture(const std::string& algorithm = "SHA-256", const std::string& qop = "auth, auth-int")
        : _session(&_socket),
          _algorithm(algorithm),
          _provider(gpt_digest_directive_realm, algorithm, qop),
          _request_result(errorcode_t::not_specified),
          _challenge_result(errorcode_t::not_specified) {
        _resolver.get_digest_credentials(_provider.get_realm())
            .add(_provider.get_realm(), _provider.get_algorithm(), gpt_digest_directive_username, gpt_digest_directive_password);

        _request_result = _request.open("GET /digest/directives HTTP/1.1");
        if (errorcode_t::success == _request_result) {
            _challenge_result = _provider.request_auth(&_session, &_request, &_response);
        }
    }

    bool ready() const { return (errorcode_t::success == _request_result) && (errorcode_t::success == _challenge_result); }

    bool challenge_advertises_qop() {
        std::string challenge;
        _response.get_http_header().get("WWW-Authenticate", challenge);
        skey_value parameters;
        return (errorcode_t::success == http_header::to_keyvalue(challenge, parameters)) && (false == parameters.get("qop").empty());
    }

    bool authenticate(const std::string& qop, const std::string& nc, const std::string& cnonce, bool include_nc = true, bool include_cnonce = true) {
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
        const std::string uri = "/digest/directives";
        const std::string response_value = gpt_digest_directive_response(_provider.get_realm(), _request.get_method(), uri, nonce, _algorithm, qop, nc, cnonce);

        basic_stream authorization;
        authorization << "Digest username=\"" << gpt_digest_directive_username << "\", realm=\"" << _provider.get_realm() << "\", nonce=\"" << nonce << "\", uri=\""
                      << uri << "\", response=\"" << response_value << "\", opaque=\"" << opaque << "\", algorithm=" << _algorithm;
        if (false == qop.empty()) {
            authorization << ", qop=" << qop;
        }
        if (include_nc) {
            authorization << ", nc=" << nc;
        }
        if (include_cnonce) {
            authorization << ", cnonce=\"" << cnonce << "\"";
        }

        _request.get_http_header().clear().add("Authorization", authorization.c_str());
        _response.close();
        return _resolver.resolve(&_provider, &_session, &_request, &_response);
    }

   private:
    naive_tcp_server_socket _socket;
    network_session _session;
    std::string _algorithm;
    digest_access_authentication_provider _provider;
    http_authentication_resolver _resolver;
    http_request _request;
    http_response _response;
    return_t _request_result;
    return_t _challenge_result;
};

}  // namespace

void testcase_gpt_http_digest_directives() {
    {
        const char* name = "Digest qop accepts valid cnonce and eight-digit nonce-count";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.authenticate("auth", gpt_digest_directive_nonce_count, gpt_digest_directive_cnonce), name,
                              "the complete qop=auth directive set authenticates");
        }
    }

    {
        const char* name = "Digest qop rejects a missing cnonce";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("auth", gpt_digest_directive_nonce_count, "", true, false), name,
                              "qop cannot use an empty cnonce in the response calculation");
        }
    }

    {
        const char* name = "Digest qop rejects an empty cnonce";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("auth", gpt_digest_directive_nonce_count, ""), name,
                              "an explicitly empty cnonce is not a valid client nonce");
        }
    }

    {
        const char* name = "Digest qop rejects a non-ASCII cnonce";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            const std::string non_ascii_cnonce(1, static_cast<char>(0x80));
            _test_case.assert(false == fixture.authenticate("auth", gpt_digest_directive_nonce_count, non_ascii_cnonce), name,
                              "cnonce must contain printable ASCII only");
        }
    }

    {
        const char* name = "Digest qop rejects a missing nonce-count";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("auth", "", gpt_digest_directive_cnonce, false, true), name, "qop requires the nonce-count directive");
        }
    }

    {
        const char* name = "Digest qop rejects an explicitly empty nonce-count";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("auth", "", gpt_digest_directive_cnonce, true, true), name,
                              "an explicitly empty nc directive is not equivalent to a valid eight-digit count");
        }
    }

    {
        const char* name = "Digest qop rejects a nonce-count with fewer than eight digits";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("auth", "0000001", gpt_digest_directive_cnonce), name,
                              "nonce-count must contain exactly eight hexadecimal digits");
        }
    }

    {
        const char* name = "Digest qop accepts uppercase hexadecimal nonce-count";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.authenticate("auth", "0000000A", gpt_digest_directive_cnonce), name,
                              "uppercase A-F characters are valid hexadecimal nonce-count digits");
        }
    }

    {
        const char* name = "Digest qop rejects a non-hexadecimal nonce-count";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("auth", "0000000g", gpt_digest_directive_cnonce), name, "every nonce-count character must be hexadecimal");
        }
    }

    {
        const char* name = "Digest no-qop rejects a non-hexadecimal nonce-count when supplied";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and qop-advertising challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("", "0000000g", gpt_digest_directive_cnonce, true, true), name,
                              "an optional nonce-count still uses the eight-digit hexadecimal syntax");
        }
    }

    {
        const char* name = "Digest -sess no-qop response requires cnonce when qop-options were advertised";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256-sess");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and qop-advertising challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.challenge_advertises_qop(), name, "the challenge advertises qop-options");
            _test_case.assert(true == fixture.authenticate("", "", gpt_digest_directive_cnonce, false, true), name,
                              "the -sess A1 calculation uses cnonce even when the response selects no qop");
        }
    }

    {
        const char* name = "Digest -sess no-qop response rejects a missing cnonce";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256-sess");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and qop-advertising challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.challenge_advertises_qop(), name, "the challenge advertises qop-options");
            _test_case.assert(false == fixture.authenticate("", "", "", false, false), name, "the -sess A1 calculation cannot use an empty cnonce");
        }
    }

    {
        const char* name = "Digest legacy no-qop accepts the RFC 2069 response form";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("MD5", "");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and no-qop legacy challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.challenge_advertises_qop(), name, "the legacy challenge omits qop-options");
            _test_case.assert(true == fixture.authenticate("", "", "", false, false), name,
                              "the RFC 2069 response digest is paired with a challenge that omits qop-options");
        }
    }

    {
        const char* name = "Digest legacy no-qop rejects an explicitly empty cnonce directive";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("MD5", "");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and no-qop legacy challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.challenge_advertises_qop(), name, "the legacy challenge omits qop-options");
            _test_case.assert(false == fixture.authenticate("", "", "", false, true), name, "an empty but present cnonce directive is still forbidden");
        }
    }

    {
        const char* name = "Digest legacy no-qop rejects an explicitly empty nonce-count directive";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("MD5", "");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and no-qop legacy challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.challenge_advertises_qop(), name, "the legacy challenge omits qop-options");
            _test_case.assert(false == fixture.authenticate("", "", "", true, false), name, "an empty but present nonce-count directive is still forbidden");
        }
    }

    {
        const char* name = "Digest legacy no-qop rejects cnonce and nonce-count directives";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256", "");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and no-qop legacy challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.challenge_advertises_qop(), name, "the legacy challenge omits qop-options");
            _test_case.assert(false == fixture.authenticate("", gpt_digest_directive_nonce_count, gpt_digest_directive_cnonce), name,
                              "a challenge without qop-options forbids cnonce and nonce-count");
        }
    }
}
