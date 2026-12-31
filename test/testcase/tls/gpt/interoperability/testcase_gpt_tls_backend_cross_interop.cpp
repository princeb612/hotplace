/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file testcase_gpt_tls_backend_cross_interop.cpp
 * @desc TLS 1.3 loopback interoperability between the OpenSSL and Trial backends.
 *
 * Each direction uses one backend for the server and the other for the client.
 * The test verifies handshake completion, application-data echo, and orderly
 * listener/adapter teardown.
 */

#include <memory>

#include "../../../net/gpt/network_server_loopback.hpp"
#include "testcase_gpt_common.hpp"

namespace hotplace {
namespace net {

static const char* tls_backend_cross_ciphersuites() {
    return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
           "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
           "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:"
           "TLS_AES_128_CCM_SHA256";
}

static void testcase_tls_backend_cross_case(bool openssl_server) {
    const char* server_backend = openssl_server ? "OpenSSL" : "Trial";
    const char* client_backend = openssl_server ? "Trial" : "OpenSSL";
    _test_case.begin("TLS 1.3 cross-backend loopback: %s server / %s client", server_backend, client_backend);

    if (false == openssl_server) {
        return_t ret = load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
        _test_case.test(ret, __FUNCTION__, "install the applet's server identity for the Trial backend");
        if (errorcode_t::success != ret) {
            return;
        }
    }

    server_socket_builder builder;
    server_socket_adapter* adapter = builder.set(openssl_server ? socket_scheme_openssl : socket_scheme_trial).build_adapter();
    bool valid = (nullptr != adapter);
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s server adapter construction", server_backend);
    if (false == valid) {
        return;
    }

    const char* cert_file = openssl_server ? "server-ecdsa.crt" : "";
    const char* key_file = openssl_server ? "server-ecdsa.key" : "";
    return_t ret = adapter->startup(socket_scheme_tls, cert_file, key_file, tls_backend_cross_ciphersuites(), 0);
    _test_case.test(ret, __FUNCTION__, "%s server TLS startup", server_backend);
    if (errorcode_t::success != ret) {
        adapter->release();
        return;
    }

    server_socket* socket = adapter->get_server_socket(socket_scheme_tls);
    valid = (nullptr != socket) && socket->support_tls();
    _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s adapter exposes its TLS server socket", server_backend);

    test_network_server_loopback_state state;
    uint16 listen_port = 0;
    if (valid) {
        ret = test_network_server_loopback_select_port(&listen_port);
        valid = (errorcode_t::success == ret) && (0 != listen_port);
        _test_case.test(valid ? errorcode_t::success : errorcode_t::invalid_parameter, __FUNCTION__, "%s server selects a loopback port for the backend exchange",
                        server_backend);
    }
    if (valid && openssl_server) {
        trial_tls_client_socket client(tls1_3);
        test_network_server_loopback_run_case("OpenSSL server / Trial client TLS 1.3 echo", socket, client, true, &state, listen_port);
    } else if (valid) {
        openssl_tls_context client_context(tlscontext_flag_tls | tlscontext_flag_allow_tls1_3);
        client_context.set_verify(0);
        openssl_tls* client_tls = new openssl_tls(&client_context);
        openssl_tls_client_socket client(client_tls);
        client_tls->release();
        test_network_server_loopback_run_case("Trial server / OpenSSL client TLS 1.3 echo", socket, client, true, &state, listen_port);
    }

    ret = adapter->shutdown(socket_scheme_tls);
    _test_case.test(ret, __FUNCTION__, "%s server adapter releases its TLS socket after the loopback exchange", server_backend);
    adapter->release();
}

class test_tls_alpn_openssl_policy_scope {
   public:
    explicit test_tls_alpn_openssl_policy_scope(const char* protocol) : _advisor(tls_advisor::get_instance()), _result(errorcode_t::success) {
        _result = _advisor->enable_alpn(nullptr);
        if ((errorcode_t::success == _result) && (nullptr != protocol)) {
            _result = _advisor->enable_alpn(protocol);
        }
    }

    ~test_tls_alpn_openssl_policy_scope() {
        const return_t ignored = _advisor->enable_alpn(nullptr);
        (void)ignored;
    }

    return_t get_returncode() const { return _result; }

   private:
    tls_advisor* _advisor;
    return_t _result;
};

struct test_tls_alpn_openssl_observation {
    bool alert_received;
    uint8 alert_level;
    uint8 alert_description;
    std::string selected_protocol;

    test_tls_alpn_openssl_observation() : alert_received(false), alert_level(0), alert_description(0) {}
};

static test_tls_alpn_openssl_observation* test_tls_alpn_openssl_get_observation(const SSL* ssl) {
    if (nullptr == ssl) {
        return nullptr;
    }
    SSL_CTX* context = SSL_get_SSL_CTX(ssl);
    if (nullptr == context) {
        return nullptr;
    }
    return static_cast<test_tls_alpn_openssl_observation*>(SSL_CTX_get_app_data(context));
}

static void test_tls_alpn_openssl_message_callback(int write_p, int version, int content_type, const void* buffer, size_t length, SSL* ssl, void* argument) {
    (void)version;
    (void)argument;
    if ((0 == write_p) && (SSL3_RT_ALERT == content_type) && (nullptr != buffer) && (2 <= length)) {
        auto observation = test_tls_alpn_openssl_get_observation(ssl);
        if (observation) {
            const byte_t* alert = static_cast<const byte_t*>(buffer);
            observation->alert_received = true;
            observation->alert_level = alert[0];
            observation->alert_description = alert[1];
        }
    }
}

static void test_tls_alpn_openssl_info_callback(const SSL* ssl, int where, int result) {
    (void)result;
    if (0 != (where & SSL_CB_HANDSHAKE_DONE)) {
        auto observation = test_tls_alpn_openssl_get_observation(ssl);
        if (observation) {
            const unsigned char* selected = nullptr;
            unsigned int selected_size = 0;
            SSL_get0_alpn_selected(ssl, &selected, &selected_size);
            observation->selected_protocol.clear();
            if ((nullptr != selected) && (0 < selected_size)) {
                observation->selected_protocol.assign(reinterpret_cast<const char*>(selected), selected_size);
            }
        }
    }
}

// Build a syntactically complete OCSPResponse for the OpenSSL transport
// test. The client callback deliberately accepts it without applying revocation
// policy; this fixture verifies DER transport, not application OCSP validation.
static bool test_build_ocsp_response(binary_t& encoded) {
    using ocsp_basic_response_ptr = std::unique_ptr<OCSP_BASICRESP, decltype(&OCSP_BASICRESP_free)>;
    using ocsp_certificate_id_ptr = std::unique_ptr<OCSP_CERTID, decltype(&OCSP_CERTID_free)>;
    using asn1_time_ptr = std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)>;
    using ocsp_response_ptr = std::unique_ptr<OCSP_RESPONSE, decltype(&OCSP_RESPONSE_free)>;
    using x509_name_ptr = std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)>;

    hotplace::crypto::EVP_PKEY_CTX_ptr key_context(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    hotplace::crypto::EVP_PKEY_ptr key(nullptr);
    hotplace::crypto::X509_ptr certificate(X509_new());
    ocsp_basic_response_ptr basic_response(nullptr, OCSP_BASICRESP_free);
    ocsp_certificate_id_ptr certificate_id(nullptr, OCSP_CERTID_free);
    asn1_time_ptr this_update(nullptr, ASN1_TIME_free);
    asn1_time_ptr next_update(nullptr, ASN1_TIME_free);
    ocsp_response_ptr response(nullptr, OCSP_RESPONSE_free);
    x509_name_ptr subject(nullptr, X509_NAME_free);

    if ((nullptr == key_context.get()) || (nullptr == certificate.get()) || (1 != EVP_PKEY_keygen_init(key_context.get())) ||
        (1 != EVP_PKEY_CTX_set_rsa_keygen_bits(key_context.get(), 2048))) {
        return false;
    }

    EVP_PKEY* generated_key = nullptr;
    if (1 != EVP_PKEY_keygen(key_context.get(), &generated_key)) {
        return false;
    }
    key.reset(generated_key);

    if ((1 != X509_set_version(certificate.get(), 2)) || (1 != ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 1)) ||
        (nullptr == X509_gmtime_adj(X509_get_notBefore(certificate.get()), -60)) || (nullptr == X509_gmtime_adj(X509_get_notAfter(certificate.get()), 3600)) ||
        (1 != X509_set_pubkey(certificate.get(), key.get()))) {
        return false;
    }

    subject.reset(X509_NAME_new());
    if ((nullptr == subject.get()) ||
        (1 != X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("OCSP Test Responder"), -1, -1, 0)) ||
        (1 != X509_set_subject_name(certificate.get(), subject.get())) || (1 != X509_set_issuer_name(certificate.get(), subject.get())) ||
        (1 >= X509_sign(certificate.get(), key.get(), EVP_sha256()))) {
        return false;
    }

    basic_response.reset(OCSP_BASICRESP_new());
    certificate_id.reset(OCSP_cert_to_id(EVP_sha1(), certificate.get(), certificate.get()));
    this_update.reset(X509_gmtime_adj(nullptr, -60));
    next_update.reset(X509_gmtime_adj(nullptr, 3600));
    if ((nullptr == basic_response.get()) || (nullptr == certificate_id.get()) || (nullptr == this_update.get()) || (nullptr == next_update.get()) ||
        (nullptr == OCSP_basic_add1_status(basic_response.get(), certificate_id.get(), V_OCSP_CERTSTATUS_GOOD, 0, nullptr, this_update.get(), next_update.get())) ||
        (1 != OCSP_basic_sign(basic_response.get(), certificate.get(), key.get(), EVP_sha256(), nullptr, 0))) {
        return false;
    }

    response.reset(OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic_response.get()));
    if (nullptr == response.get()) {
        return false;
    }

    const int response_size = i2d_OCSP_RESPONSE(response.get(), nullptr);
    if (response_size <= 0) {
        return false;
    }
    encoded.resize(static_cast<size_t>(response_size));
    unsigned char* cursor = encoded.data();
    if (response_size != i2d_OCSP_RESPONSE(response.get(), &cursor)) {
        encoded.clear();
        return false;
    }
    return true;
}

struct test_tls_alpn_openssl_server_options {
    bool no_strict_alpn;
    bool staple_ocsp;
    std::atomic<bool> no_strict_alpn_applied;
    std::atomic<bool> staple_ocsp_applied;
    binary_t stapled_response;

    explicit test_tls_alpn_openssl_server_options(bool no_strict, bool staple, bool fail_ocsp_extension_write = false)
        : no_strict_alpn(no_strict),
          staple_ocsp(staple),
          no_strict_alpn_applied(false),
          staple_ocsp_applied(false),
          stapled_response(fail_ocsp_extension_write ? binary_t(0xfffc, 0) : binary_t{}) {}
};

static return_t test_tls_alpn_openssl_network_callback(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* parameter) {
    (void)callback_control;
    auto options = static_cast<test_tls_alpn_openssl_server_options*>(parameter);
    if ((multiplexer_event_type_t::mux_connect == type) && options && (options->no_strict_alpn || options->staple_ocsp) && data_array && (0 < data_count)) {
        auto socket_info = static_cast<netsocket_t*>(data_array[0]);
        if ((nullptr != socket_info) && (nullptr != socket_info->event_handle) && (nullptr != socket_info->event_handle->handle.session)) {
            auto session = socket_info->event_handle->handle.session;
            if (options->no_strict_alpn) {
                session->get_keyvalue().set(session_conf_no_strict_alpn, 1);
                options->no_strict_alpn_applied.store(true, std::memory_order_release);
            }
            if (options->staple_ocsp) {
                return_t ret = session->set_local_ocsp_response(options->stapled_response);
                if (errorcode_t::success != ret) {
                    return ret;
                }
                options->staple_ocsp_applied.store(true, std::memory_order_release);
            }
        }
    }
    return errorcode_t::success;
}

struct test_tls_ocsp_openssl_observation {
    bool callback_invoked;
    bool response_received;
    long response_size;
    binary_t response;

    test_tls_ocsp_openssl_observation() : callback_invoked(false), response_received(false), response_size(-1) {}
};

static int test_tls_ocsp_openssl_status_callback(SSL* ssl, void* argument) {
    auto observation = static_cast<test_tls_ocsp_openssl_observation*>(argument);
    if ((nullptr == ssl) || (nullptr == observation)) {
        return 0;
    }
    observation->callback_invoked = true;
    const unsigned char* response = nullptr;
    observation->response_size = SSL_get_tlsext_status_ocsp_resp(ssl, &response);
    if ((observation->response_size > 0) && (nullptr != response)) {
        observation->response.assign(response, response + observation->response_size);
        observation->response_received = true;
    }
    // This callback is an interop observer, not an OCSP policy validator.
    // Accept the handshake so the test assertion can report a missing staple
    // separately from a TLS transport or handshake failure.
    return 1;
}

static void testcase_tls_server_alpn_openssl_peer(tls_version_t version, const char* server_protocol, const binary_t& client_offer, bool expect_handshake_success,
                                                  const char* expected_selected, bool expect_alert, bool no_strict_alpn, const char* label, bool staple_ocsp = false,
                                                  bool fail_ocsp_extension_write = false, tls_alertdesc_t expected_alert = tls_alertdesc_t::no_application_protocol) {
    const char* function_name = __FUNCTION__;
    _test_case.begin(label);

    test_tls_alpn_openssl_policy_scope policy(server_protocol);
    _test_case.test(policy.get_returncode(), function_name, "configure the Trial server ALPN policy");
    if (errorcode_t::success != policy.get_returncode()) {
        return;
    }

    return_t ret = load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
    _test_case.test(ret, function_name, "install the Trial server identity for the OpenSSL peer");
    if (errorcode_t::success != ret) {
        return;
    }

    uint16 listen_port = 0;
    ret = test_network_server_loopback_select_port(&listen_port);
    _test_case.test(ret, function_name, "select a loopback TCP port");
    if ((errorcode_t::success != ret) || (0 == listen_port)) {
        return;
    }

    trial_tls_server_socket server_socket(version, version);
    network_server server;
    network_multiplexer_context_t* handle = nullptr;
    test_tls_alpn_openssl_server_options server_options(no_strict_alpn, staple_ocsp, fail_ocsp_extension_write);
    if (staple_ocsp && (false == fail_ocsp_extension_write)) {
        const bool response_created = test_build_ocsp_response(server_options.stapled_response);
        _test_case.assert(response_created, function_name, "build a DER-valid OCSPResponse fixture");
        if (false == response_created) {
            return;
        }
    }
    ret = server.open(&handle, AF_INET, listen_port, &server_socket, nullptr, test_tls_alpn_openssl_network_callback, &server_options);
    _test_case.test(ret, function_name, "open the Trial TLS server through Network Server");
    if ((errorcode_t::success != ret) || (nullptr == handle)) {
        return;
    }

    bool server_running = false;
    ret = server.consumer_loop_run(handle, 1);
    _test_case.test(ret, function_name, "start the Network Server Consumer");
    if (errorcode_t::success == ret) {
        ret = server.event_loop_run(handle, 1);
        _test_case.test(ret, function_name, "start the Network Server event loop");
        server_running = (errorcode_t::success == ret);
    }

    if (server_running) {
        uint32 context_flags = tlscontext_flag_tls;
        if (tls1_2 == version) {
            context_flags |= tlscontext_flag_allow_tls1_2;
        } else if (tls1_3 == version) {
            context_flags |= tlscontext_flag_allow_tls1_3;
        }

        openssl_tls_context client_context(context_flags);
        client_context.set_verify(0);
        test_tls_alpn_openssl_observation observation;
        test_tls_ocsp_openssl_observation ocsp_observation;
        SSL_CTX* native_context = client_context.get_ctx();
        if (nullptr != native_context) {
            SSL_CTX_set_app_data(native_context, &observation);
            SSL_CTX_set_msg_callback(native_context, test_tls_alpn_openssl_message_callback);
            SSL_CTX_set_info_callback(native_context, test_tls_alpn_openssl_info_callback);
        }
        bool client_configuration_valid = (nullptr != native_context);
        if (client_configuration_valid && staple_ocsp) {
            const long status_type_ret = SSL_CTX_set_tlsext_status_type(native_context, TLSEXT_STATUSTYPE_ocsp);
            SSL_CTX_set_tlsext_status_cb(native_context, test_tls_ocsp_openssl_status_callback);
            SSL_CTX_set_tlsext_status_arg(native_context, &ocsp_observation);
            client_configuration_valid = (1 == status_type_ret);
        }
        if (client_configuration_valid && (false == client_offer.empty())) {
            const int alpn_ret = SSL_CTX_set_alpn_protos(native_context, client_offer.data(), static_cast<unsigned int>(client_offer.size()));
            client_configuration_valid = (0 == alpn_ret);
        }
        _test_case.assert(client_configuration_valid, function_name, "configure the OpenSSL client ALPN offer and observation callbacks");

        if (client_configuration_valid) {
            openssl_tls* client_tls = new openssl_tls(&client_context);
            openssl_tls_client_socket client(client_tls);
            client_tls->release();

            ret = client.connect("127.0.0.1", listen_port, 5);
            if (no_strict_alpn) {
                _test_case.assert(server_options.no_strict_alpn_applied.load(std::memory_order_acquire), function_name,
                                  "apply the no-strict-ALPN session option before parsing ClientHello");
            }
            if (staple_ocsp) {
                _test_case.assert(server_options.staple_ocsp_applied.load(std::memory_order_acquire), function_name,
                                  "configure the Trial session's OCSP response before parsing ClientHello");
            }
            if (expect_handshake_success) {
                const std::string connect_error = ret.error_code();
                _test_case.assert(errorcode_t::success == ret, function_name, "OpenSSL client completes the TLS handshake (connect=%s alert=%u/%u selected=%s)",
                                  connect_error.c_str(), observation.alert_received ? observation.alert_level : 0,
                                  observation.alert_received ? observation.alert_description : 0, observation.selected_protocol.c_str());
                if (errorcode_t::success == ret) {
                    _test_case.assert(expected_selected == observation.selected_protocol, function_name,
                                      "OpenSSL observes the selected ALPN protocol (selected=%s expected=%s)", observation.selected_protocol.c_str(), expected_selected);
                    if (staple_ocsp) {
                        _test_case.assert(ocsp_observation.response_received && (server_options.stapled_response == ocsp_observation.response), function_name,
                                          "OpenSSL receives the exact OCSP response stapled by the Trial server (callback=%u size=%ld bytes=%zu)",
                                          ocsp_observation.callback_invoked ? 1 : 0, ocsp_observation.response_size, ocsp_observation.response.size());
                    }
                    client.close();
                }
            } else {
                const bool expected_alert_received = observation.alert_received && (static_cast<uint8>(tls_alertlevel_t::fatal) == observation.alert_level) &&
                                                     (static_cast<uint8>(expected_alert) == observation.alert_description);
                _test_case.assert(errorcode_t::success != ret, function_name, "OpenSSL client rejects the Trial server handshake failure");
                _test_case.assert(expect_alert == expected_alert_received, function_name,
                                  "OpenSSL observes the expected fatal alert from the Trial server (expected=%u received=%u level=%u description=%u)",
                                  static_cast<uint8>(expected_alert), observation.alert_received ? 1 : 0, observation.alert_level, observation.alert_description);
                if (errorcode_t::success == ret) {
                    client.close();
                }
            }
        }
    }

    const return_t close_ret = server.close(handle);
    _test_case.test(close_ret, function_name, "stop the Trial TLS server after the OpenSSL exchange");
}

static void testcase_tls_server_alpn_configuration() {
    const char* function_name = __FUNCTION__;
    _test_case.begin("ALPN protocol identifier length boundaries");

    auto advisor = tls_advisor::get_instance();
    return_t ret = advisor->enable_alpn(nullptr);
    _test_case.test(ret, function_name, "clear the Trial ALPN policy before checking identifier bounds");

    ret = advisor->enable_alpn("");
    _test_case.assert(errorcode_t::invalid_parameter == ret, function_name, "reject an empty ALPN protocol identifier");

    const std::string maximum_protocol(255, 'x');
    ret = advisor->enable_alpn(maximum_protocol.c_str());
    _test_case.test(ret, function_name, "accept the maximum 255-byte ALPN protocol identifier");

    const std::string oversized_protocol(256, 'x');
    ret = advisor->enable_alpn(oversized_protocol.c_str());
    _test_case.assert(errorcode_t::invalid_parameter == ret, function_name, "reject an ALPN protocol identifier longer than 255 bytes");

    ret = advisor->enable_alpn(nullptr);
    _test_case.test(ret, function_name, "restore the empty Trial ALPN policy after the length-boundary checks");
}

static void testcase_tls_server_alpn_openssl_interop() {
    const binary_t offer_h2 = {2, 'h', '2'};
    const binary_t offer_h2_and_http11 = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    const binary_t offer_embedded_h2 = {5, 'x', 2, 'h', '2', 'y'};

    testcase_tls_server_alpn_openssl_peer(tls1_2, "h2", binary_t(), true, "", false, false, "TLS 1.2 Trial server permits an OpenSSL client without ALPN");
    testcase_tls_server_alpn_openssl_peer(tls1_2, "h2", offer_h2_and_http11, true, "h2", false, false,
                                          "TLS 1.2 Trial server selects a common ALPN protocol with OpenSSL");
    testcase_tls_server_alpn_openssl_peer(tls1_2, "http/1.1", offer_h2_and_http11, true, "http/1.1", false, false,
                                          "TLS 1.2 Trial server matches an exact ALPN identifier after the first list entry");
    testcase_tls_server_alpn_openssl_peer(tls1_2, "http/1.1", offer_h2, false, "", true, false,
                                          "TLS 1.2 Trial server sends no_application_protocol to an OpenSSL client");
    testcase_tls_server_alpn_openssl_peer(tls1_2, "h2", offer_embedded_h2, false, "", true, false,
                                          "TLS 1.2 Trial server does not match an ALPN identifier embedded inside another name");
    testcase_tls_server_alpn_openssl_peer(tls1_3, "h2", binary_t(), true, "", false, false, "TLS 1.3 Trial server permits an OpenSSL client without ALPN");
    testcase_tls_server_alpn_openssl_peer(tls1_2, nullptr, offer_h2, false, "", true, false, "TLS 1.2 Trial server rejects an ALPN offer when no protocol is configured");
    testcase_tls_server_alpn_openssl_peer(tls1_3, "h2", offer_h2_and_http11, true, "h2", false, false,
                                          "TLS 1.3 Trial server selects a common ALPN protocol with OpenSSL");
    testcase_tls_server_alpn_openssl_peer(tls1_3, "http/1.1", offer_h2_and_http11, true, "http/1.1", false, false,
                                          "TLS 1.3 Trial server matches an exact ALPN identifier after the first list entry");
    testcase_tls_server_alpn_openssl_peer(tls1_3, "http/1.1", offer_h2, false, "", true, false,
                                          "TLS 1.3 Trial server sends no_application_protocol to an OpenSSL client");
    testcase_tls_server_alpn_openssl_peer(tls1_3, "h2", offer_embedded_h2, false, "", true, false,
                                          "TLS 1.3 Trial server does not match an ALPN identifier embedded inside another name");
    testcase_tls_server_alpn_openssl_peer(tls1_3, nullptr, offer_h2, false, "", true, false, "TLS 1.3 Trial server rejects an ALPN offer when no protocol is configured");

    testcase_tls_server_alpn_openssl_peer(tls1_2, nullptr, binary_t(), true, "", false, false, "TLS 1.2 Trial server staples OCSP to an OpenSSL client", true);
    testcase_tls_server_alpn_openssl_peer(tls1_3, nullptr, binary_t(), true, "", false, false, "TLS 1.3 Trial server staples OCSP to an OpenSSL client", true);
    testcase_tls_server_alpn_openssl_peer(tls1_3, nullptr, binary_t(), false, "", true, false,
                                          "TLS 1.3 Trial server reports internal_error when a CertificateEntry extension writer fails", true, true,
                                          tls_alertdesc_t::internal_error);

    testcase_tls_server_alpn_openssl_peer(tls1_2, nullptr, offer_h2, true, "", false, true,
                                          "TLS 1.2 no-strict Trial server permits an OpenSSL ALPN offer without a configured protocol");
    testcase_tls_server_alpn_openssl_peer(tls1_2, "http/1.1", offer_h2, true, "", false, true, "TLS 1.2 no-strict Trial server continues when no ALPN protocol matches");
    testcase_tls_server_alpn_openssl_peer(tls1_2, "h2", offer_h2_and_http11, true, "h2", false, true,
                                          "TLS 1.2 no-strict Trial server still selects a common ALPN protocol");
    testcase_tls_server_alpn_openssl_peer(tls1_3, nullptr, offer_h2, true, "", false, true,
                                          "TLS 1.3 no-strict Trial server permits an OpenSSL ALPN offer without a configured protocol");
    testcase_tls_server_alpn_openssl_peer(tls1_3, "http/1.1", offer_h2, true, "", false, true, "TLS 1.3 no-strict Trial server continues when no ALPN protocol matches");
    testcase_tls_server_alpn_openssl_peer(tls1_3, "h2", offer_h2_and_http11, true, "h2", false, true,
                                          "TLS 1.3 no-strict Trial server still selects a common ALPN protocol");
}

}  // namespace net
}  // namespace hotplace

void testcase_gpt_tls_backend_cross_interop() {
    hotplace::net::testcase_tls_backend_cross_case(true);
    hotplace::net::testcase_tls_backend_cross_case(false);
    hotplace::net::testcase_tls_server_alpn_configuration();
    hotplace::net::testcase_tls_server_alpn_openssl_interop();
}
