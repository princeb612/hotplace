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
                                          const std::string& algorithm, const std::string& qop, const std::string& nc, const std::string& cnonce,
                                          const std::string& entity_body = std::string()) {
    rfc2617_digest digest_a1;
    rfc2617_digest digest_a2;
    rfc2617_digest digest_response;

    digest_a1.add(gpt_digest_directive_username).add(":").add(realm).add(":").add(gpt_digest_directive_password).digest(algorithm);
    std::string ha1 = digest_a1.get();
    if ((algorithm.size() >= 5) && (0 == algorithm.compare(algorithm.size() - 5, 5, "-sess"))) {
        digest_a1.clear().add(ha1).add(":").add(nonce).add(":").add(cnonce).digest(algorithm);
        ha1 = digest_a1.get();
    }

    digest_a2.add(method).add(":").add(uri);
    if ("auth-int" == qop) {
        rfc2617_digest entity_digest;
        digest_a2.add(":").add(entity_digest.add(entity_body).digest(algorithm).get());
    }
    const std::string ha2 = digest_a2.digest(algorithm).get();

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

    bool authenticate(const std::string& qop, const std::string& nc, const std::string& cnonce, bool include_nc = true, bool include_cnonce = true,
                      bool use_legacy_response_formula = false, const std::string& request_algorithm = std::string(), bool include_algorithm = true,
                      bool mixed_case_directives = false, const std::string& entity_body = std::string()) {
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
        if (false == entity_body.empty()) {
            _request.add_content(entity_body.data(), entity_body.size());
        }
        const std::string response_qop = use_legacy_response_formula ? std::string() : qop;
        const std::string response_value =
            gpt_digest_directive_response(_provider.get_realm(), _request.get_method(), uri, nonce, _algorithm, response_qop, nc, cnonce, entity_body);
        const std::string algorithm = request_algorithm.empty() ? _algorithm : request_algorithm;

        const char* username_key = mixed_case_directives ? "UsErNaMe" : "username";
        const char* realm_key = mixed_case_directives ? "ReAlM" : "realm";
        const char* nonce_key = mixed_case_directives ? "NoNcE" : "nonce";
        const char* uri_key = mixed_case_directives ? "UrI" : "uri";
        const char* response_key = mixed_case_directives ? "ReSpOnSe" : "response";
        const char* opaque_key = mixed_case_directives ? "OpAqUe" : "opaque";
        const char* algorithm_key = mixed_case_directives ? "AlGoRiThM" : "algorithm";
        const char* qop_key = mixed_case_directives ? "QoP" : "qop";
        const char* nc_key = mixed_case_directives ? "Nc" : "nc";
        const char* cnonce_key = mixed_case_directives ? "CnOnCe" : "cnonce";

        basic_stream authorization;
        authorization << "Digest " << username_key << "=\"" << gpt_digest_directive_username << "\", " << realm_key << "=\"" << _provider.get_realm() << "\", "
                      << nonce_key << "=\"" << nonce << "\", " << uri_key << "=\"" << uri << "\", " << response_key << "=\"" << response_value << "\", " << opaque_key
                      << "=\"" << opaque << "\"";
        if (include_algorithm && (false == algorithm.empty())) {
            authorization << ", " << algorithm_key << "=" << algorithm;
        }
        if (false == qop.empty()) {
            authorization << ", " << qop_key << "=" << qop;
        }
        if (include_nc) {
            authorization << ", " << nc_key << "=" << nc;
        }
        if (include_cnonce) {
            authorization << ", " << cnonce_key << "=\"" << cnonce << "\"";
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
        const char* name = "Digest Authorization directive names are case-insensitive";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(
                true == fixture.authenticate("auth", gpt_digest_directive_nonce_count, gpt_digest_directive_cnonce, true, true, false, std::string(), true, true), name,
                "mixed-case auth-param names resolve to the same Digest directives");
        }
    }

    {
        const char* name = "Digest qop rejects a value not advertised by the challenge";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("auth-conf", gpt_digest_directive_nonce_count, gpt_digest_directive_cnonce, true, true, true), name,
                              "an unadvertised qop cannot fall through to the legacy no-qop digest formula");
        }
    }

    {
        const char* name = "Digest qop rejects auth-int when the challenge advertises only auth";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256", "auth");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and auth-only Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("auth-int", gpt_digest_directive_nonce_count, gpt_digest_directive_cnonce), name,
                              "the selected qop must be one of the challenge's advertised alternatives");
        }
    }

    {
        const char* name = "Digest auth-int hashes the complete binary entity body";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256", "auth-int");
        std::string entity_body("a");
        entity_body.push_back('\0');
        entity_body.push_back('b');
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and auth-int-only challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.authenticate("auth-int", gpt_digest_directive_nonce_count, gpt_digest_directive_cnonce, true, true, false, std::string(),
                                                           true, false, entity_body),
                              name, "the response digest includes every entity-body octet, including an embedded NUL");
        }
    }

    {
        const char* name = "Digest qop is required when the challenge advertises qop-options";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and qop-advertising challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("", "", "", false, false, true), name,
                              "a client cannot switch to the legacy no-qop formula after the server advertised qop-options");
        }
    }

    {
        const char* name = "Digest algorithm rejects a value that differs from the challenge";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and SHA-256 challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("auth", gpt_digest_directive_nonce_count, gpt_digest_directive_cnonce, true, true, false, "MD5"), name,
                              "the response digest cannot claim MD5 when the challenge selected SHA-256");
        }
    }

    {
        const char* name = "Digest algorithm omission uses the MD5 default and cannot satisfy a SHA-256 challenge";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and SHA-256 challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(
                false == fixture.authenticate("auth", gpt_digest_directive_nonce_count, gpt_digest_directive_cnonce, true, true, false, std::string(), false), name,
                "an omitted Authorization algorithm defaults to MD5 rather than inheriting SHA-256 silently");
        }
    }

    {
        const char* name = "Digest omitted algorithm retains the RFC default when the challenge also uses MD5";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("MD5");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and MD5 challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(
                true == fixture.authenticate("auth", gpt_digest_directive_nonce_count, gpt_digest_directive_cnonce, true, true, false, std::string(), false), name,
                "the omitted Authorization algorithm resolves to the MD5 algorithm selected by the challenge");
        }
    }

    {
        const char* name = "Digest rejects an unsupported configured algorithm instead of falling back to MD5";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-1");
        _test_case.assert(false == fixture.ready(), name, "an unsupported algorithm cannot produce an acceptable Digest challenge");
    }

    {
        const char* name = "Digest challenge rejects unsupported qop options";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256", "auth-conf");
        _test_case.assert(false == fixture.ready(), name, "the provider must not advertise a qop value it cannot verify");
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
        const char* name = "Digest -sess response cannot omit qop after the challenge advertised qop-options";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256-sess");
        _test_case.assert(true == fixture.ready(), name, "fresh request, session and qop-advertising challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.challenge_advertises_qop(), name, "the challenge advertises qop-options");
            _test_case.assert(false == fixture.authenticate("", "", gpt_digest_directive_cnonce, false, true, true), name,
                              "a -sess client must still select one of the advertised qop values");
        }
    }

    {
        const char* name = "Digest challenge rejects a -sess algorithm without qop-options";
        _test_case.begin(name);
        gpt_http_digest_directive_fixture fixture("SHA-256-sess", "");
        _test_case.assert(false == fixture.ready(), name, "a -sess algorithm cannot be configured with the no-qop compatibility profile");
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
