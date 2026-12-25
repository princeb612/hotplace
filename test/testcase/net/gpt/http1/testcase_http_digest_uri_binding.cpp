/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_http_digest_uri_binding.cpp
 * @desc   HTTP Digest Authorization uri binding to the actual request-target.
 *
 * Each scenario owns an independent Session, provider, resolver, request,
 * response, challenge nonce, and Digest Authorization value.
 */
#include <hotplace/test/testcase/net/sample.hpp>

namespace {

return_t testcase_http_digest_uri_authenticate(const std::string& request_target, const std::string& digest_uri, bool include_uri) {
    naive_tcp_server_socket socket;
    network_session session(&socket);
    const std::string realm = "digest-uri-binding";
    digest_access_authentication_provider provider(realm, "MD5", "auth");
    http_authentication_resolver resolver;
    http_request request;
    http_response response;

    resolver.get_digest_credentials(realm).add(realm, "MD5", "user", "password");

    const std::string request_line = "GET " + request_target + " HTTP/1.1\r\n\r\n";
    return_t ret = request.open(request_line);
    if (errorcode_t::success != ret) {
        return ret;
    }

    ret = provider.request_auth(&session, &request, &response);
    if (errorcode_t::success != ret) {
        return ret;
    }

    std::string challenge;
    response.get_http_header().get("WWW-Authenticate", challenge);
    skey_value challenge_fields;
    http_header::to_keyvalue(challenge, challenge_fields);

    const std::string nonce = challenge_fields.get("nonce");
    const std::string opaque = challenge_fields.get("opaque");
    if (nonce.empty() || opaque.empty()) {
        return errorcode_t::bad_data;
    }

    const std::string nc = "00000001";
    const std::string cnonce = "0123456789abcdef";
    rfc2617_digest digest_a1;
    const std::string ha1 = digest_a1.add("user").add(":").add(realm).add(":").add("password").digest("MD5").get();

    rfc2617_digest digest_a2;
    const std::string ha2 = digest_a2.add("GET").add(":").add(digest_uri).digest("MD5").get();

    rfc2617_digest digest_response;
    const std::string response_hash =
        digest_response.add(ha1).add(":").add(nonce).add(":").add(nc).add(":").add(cnonce).add(":").add("auth").add(":").add(ha2).digest("MD5").get();

    basic_stream authorization;
    authorization << "Digest username=\"user\", realm=\"" << realm << "\", nonce=\"" << nonce << "\", ";
    if (include_uri) {
        authorization << "uri=\"" << digest_uri << "\", ";
    }
    authorization << "response=\"" << response_hash << "\", opaque=\"" << opaque << "\", algorithm=MD5, qop=auth, nc=" << nc << ", cnonce=\"" << cnonce << "\"";

    request.get_http_header().add("Authorization", authorization.c_str());
    response.close();

    return resolver.resolve(&provider, &session, &request, &response) ? errorcode_t::success : errorcode_t::mismatch;
}

void testcase_http_digest_uri_case(const std::string& request_target, const std::string& digest_uri, bool include_uri, return_t expected, const char* description) {
    const return_t actual = testcase_http_digest_uri_authenticate(request_target, digest_uri, include_uri);
    _test_case.test((expected == actual) ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s (expected 0x%08x, actual 0x%08x)", description,
                    expected, actual);
}

}  // namespace

void testcase_http_digest_uri_binding() {
    _test_case.begin("HTTP Digest Authorization request-target binding");

    testcase_http_digest_uri_case("/resource?item=1", "/resource?item=1", true, errorcode_t::success, "matching Digest uri path and query authenticate");
    testcase_http_digest_uri_case("/resource?item=1", "", false, errorcode_t::mismatch, "missing Digest uri directive is rejected");
    testcase_http_digest_uri_case("/resource?item=1", "/other?item=1", true, errorcode_t::mismatch, "Digest uri with a different path is rejected");
    testcase_http_digest_uri_case("/resource?item=1", "/resource?item=2", true, errorcode_t::mismatch, "Digest uri with a different query is rejected");
}
