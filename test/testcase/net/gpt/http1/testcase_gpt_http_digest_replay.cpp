/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_http_digest_replay.cpp
 * @author GPT
 * @desc   Independent Digest nonce-count replay-detection scenarios.
 */

#include <atomic>
#include <condition_variable>
#include <functional>
#include <hotplace/test/testcase/net/sample.hpp>
#include <mutex>
#include <thread>

namespace {

const char* gpt_digest_replay_realm = "gpt-digest-replay";
const char* gpt_digest_replay_username = "study-user";
const char* gpt_digest_replay_password = "study-password";
const char* gpt_digest_replay_cnonce = "0123456789abcdef";

std::string gpt_digest_replay_response(const std::string& realm, const std::string& username, const std::string& password, const std::string& method,
                                       const std::string& uri, const std::string& nonce, const std::string& algorithm, const std::string& qop, const std::string& nc,
                                       const std::string& cnonce) {
    rfc2617_digest digest_a1;
    rfc2617_digest digest_a2;
    rfc2617_digest digest_response;

    digest_a1.add(username).add(":").add(realm).add(":").add(password).digest(algorithm);
    std::string ha1 = digest_a1.get();
    if ((algorithm.size() >= 5) && (0 == algorithm.compare(algorithm.size() - 5, 5, "-sess"))) {
        digest_a1.clear().add(ha1).add(":").add(nonce).add(":").add(cnonce).digest(algorithm);
        ha1 = digest_a1.get();
    }

    digest_a2.add(method).add(":").add(uri).digest(algorithm);
    const std::string ha2 = digest_a2.get();

    digest_response.add(ha1).add(":").add(nonce).add(":").add(nc).add(":").add(cnonce).add(":").add(qop).add(":").add(ha2).digest(algorithm);
    return digest_response.get();
}

class gpt_http_digest_replay_fixture {
   public:
    gpt_http_digest_replay_fixture()
        : _session(&_socket),
          _provider(gpt_digest_replay_realm, "SHA-256", "auth"),
          _request_result(errorcode_t::not_specified),
          _challenge_result(errorcode_t::not_specified) {
        _request_result = _challenge_request.open("GET /digest/replay HTTP/1.1");
        if (errorcode_t::success == _request_result) {
            _challenge_result = _provider.request_auth(&_session, &_challenge_request, &_challenge_response);
        }

        std::string challenge;
        if (errorcode_t::success == _challenge_result) {
            _challenge_response.get_http_header().get("WWW-Authenticate", challenge);
        }
        if (false == challenge.empty()) {
            skey_value parameters;
            if (errorcode_t::success == http_header::to_keyvalue(challenge, parameters)) {
                _nonce = parameters.get("nonce");
                _opaque = parameters.get("opaque");
            }
        }
    }

    bool ready() const {
        return (errorcode_t::success == _request_result) && (errorcode_t::success == _challenge_result) && (false == _nonce.empty()) && (false == _opaque.empty());
    }

    bool authenticate(const std::string& nc, bool valid_response = true, const std::string& username = gpt_digest_replay_username,
                      const std::string& password = gpt_digest_replay_password, const std::function<void()>& before_resolve = std::function<void()>()) {
        if (false == ready()) {
            return false;
        }

        http_request request;
        if (errorcode_t::success != request.open("GET /digest/replay HTTP/1.1")) {
            if (before_resolve) {
                before_resolve();
            }
            return false;
        }

        const std::string uri = "/digest/replay";
        std::string response_value = gpt_digest_replay_response(_provider.get_realm(), username, password, request.get_method(), uri, _nonce, _provider.get_algorithm(),
                                                                "auth", nc, gpt_digest_replay_cnonce);
        if (false == valid_response) {
            response_value = "invalid-" + response_value;
        }

        basic_stream authorization;
        authorization << "Digest username=\"" << username << "\", realm=\"" << _provider.get_realm() << "\", nonce=\"" << _nonce << "\", uri=\"" << uri
                      << "\", response=\"" << response_value << "\", opaque=\"" << _opaque << "\", algorithm=SHA-256, qop=auth, nc=" << nc << ", cnonce=\""
                      << gpt_digest_replay_cnonce << "\"";
        request.get_http_header().add("Authorization", authorization.c_str());

        http_response response;
        http_authentication_resolver resolver;
        resolver.get_digest_credentials(_provider.get_realm()).add(_provider.get_realm(), _provider.get_algorithm(), username, password);
        if (before_resolve) {
            before_resolve();
        }
        return resolver.resolve(&_provider, &_session, &request, &response);
    }

   private:
    naive_tcp_server_socket _socket;
    network_session _session;
    digest_access_authentication_provider _provider;
    http_request _challenge_request;
    http_response _challenge_response;
    std::string _nonce;
    std::string _opaque;
    return_t _request_result;
    return_t _challenge_result;
};

}  // namespace

void testcase_gpt_http_digest_replay() {
    {
        const char* name = "Digest accepts a nonce-count once and rejects its replay";
        _test_case.begin(name);
        gpt_http_digest_replay_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "a fresh Session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.authenticate("00000001"), name, "the first authenticated request with this nonce-count succeeds");
            _test_case.assert(false == fixture.authenticate("00000001"), name, "the same valid nonce-count is rejected on replay");
        }
    }

    {
        const char* name = "Digest nonce-count replay tracking accepts out-of-order distinct counts";
        _test_case.begin(name);
        gpt_http_digest_replay_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "a fresh Session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.authenticate("00000002"), name, "a later count can arrive first");
            _test_case.assert(true == fixture.authenticate("00000001"), name, "an unseen earlier count remains valid");
            _test_case.assert(false == fixture.authenticate("00000002"), name, "the previously accepted later count is still rejected");
        }
    }

    {
        const char* name = "Digest nonce-count replay comparison is hexadecimal case-insensitive";
        _test_case.begin(name);
        gpt_http_digest_replay_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "a fresh Session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(true == fixture.authenticate("0000000A"), name, "uppercase hexadecimal count is accepted initially");
            _test_case.assert(false == fixture.authenticate("0000000a"), name, "the same numeric count with lowercase digits is a replay");
        }
    }

    {
        const char* name = "Digest invalid response does not consume a nonce-count";
        _test_case.begin(name);
        gpt_http_digest_replay_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "a fresh Session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            _test_case.assert(false == fixture.authenticate("00000001", false), name, "an invalid response digest is rejected");
            _test_case.assert(true == fixture.authenticate("00000001"), name, "the valid request can still use the unconsumed count");
        }
    }

    {
        const char* name = "Digest concurrent requests cannot both consume the same nonce-count";
        _test_case.begin(name);
        gpt_http_digest_replay_fixture fixture;
        _test_case.assert(true == fixture.ready(), name, "a fresh Session and Digest challenge are prepared");
        if (true == fixture.ready()) {
            std::atomic<unsigned int> successes{0};
            std::mutex gate_mutex;
            std::condition_variable gate_cv;
            unsigned int ready = 0;
            bool start = false;
            std::function<void()> synchronize = [&]() {
                std::unique_lock<std::mutex> lock(gate_mutex);
                ++ready;
                gate_cv.notify_all();
                gate_cv.wait(lock, [&]() { return start; });
            };
            auto authenticate = [&fixture, &successes, &synchronize]() {
                if (fixture.authenticate("00000001", true, gpt_digest_replay_username, gpt_digest_replay_password, synchronize)) {
                    successes.fetch_add(1);
                }
            };
            std::thread first(authenticate);
            std::thread second(authenticate);
            {
                std::unique_lock<std::mutex> lock(gate_mutex);
                gate_cv.wait(lock, [&]() { return 2 == ready; });
                start = true;
            }
            gate_cv.notify_all();
            first.join();
            second.join();
            _test_case.assert(1 == successes.load(), name, "simultaneous duplicate submissions permit exactly one successful authentication");
        }
    }
}
