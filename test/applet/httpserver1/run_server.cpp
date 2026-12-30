/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   run_server.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *      simple HTTP/1.1 server implementation
 * @sa  See in the following order : tcpserver1, tcpserver2, tlsserver, httpserver1, httpserver2
 *
 * Revision History
 * Date         Name                Description
 *
 */

#include "sample.hpp"

#define FILENAME_RUN _T (".run")

void api_response_html_handler(network_session*, http_request* request, http_response* response, http_router* router) {
    response->compose(200, "text/html", "<html><body>page - ok<body></html>");
}

void api_response_json_handler(network_session*, http_request* request, http_response* response, http_router* router) {
    response->compose(200, "application/json", R"({"result":"ok"})");
}

return_t consumer_routine(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context) {
    return_t ret = errorcode_t::success;
    netsocket_t* session_socket = (netsocket_t*)data_array[0];
    char* buf = (char*)data_array[1];
    size_t bufsize = (size_t)data_array[2];
    network_session* session = (network_session*)data_array[3];
    http_request* request = (http_request*)data_array[4];

    basic_stream bs;
    std::string message;

    const OPTION& option = _cmdline->value();

    switch (type) {
        case mux_connect:
            _logger->colorln("connect %i", session_socket->get_event_socket());
            break;
        case mux_read:
            _logger->colorln("read %i", session_socket->get_event_socket());
            if (option.verbose) {
                _logger->writeln("%.*s", (unsigned)bufsize, buf);
            }

            {
                bool use_tls = session->get_server_socket()->support_tls();

                http_response response(request);

                if (use_tls) {
                    // using http_router
                    _http_server->get_http_router().route(session, request, &response);
                    /*
                        if ("HTTP/1.1" == request->get_version_str()) {
                            std::string altsvc_fieldvalue = format(R"(h2=":%i"; h3=":%i"; ma=2592000; persist=1)", option.port_h2, option.port_h3);
                            response.get_http_header().add("Alt-Svc", altsvc_fieldvalue);
                        } else if ("HTTP/2" == request->get_version_str()) {
                            std::string altsvc_fieldvalue = format(R"(h3=":%i"; ma=2592000; persist=1)", option.port_h3);
                            response.get_http_header().add("Alt-Svc", altsvc_fieldvalue);
                        }
                     */
                } else {
                    /**
                     * Upgrade : commonly used in upgrading HTTP/1.1 connections to WebSocket or HTTP/2.
                     * Alt-Svc : HTTP/1.1 to HTTP/2 or QUIC
                     *           does not mandate client behavior; it's a suggestion.
                     * HSTS    : HTTP Strict Transport Security
                     *           security mechanism enforcing HTTPS-only connections; prevents downgrade attacks.
                     * ALPN    : negotiate the application protocol during the TLS handshake
                     */
                    if (0) {
                        /* chrome, edge - not support upgrade */
                        const std::string& connection = request->get_http_header().get("Connection");
                        const std::string& upgrade = request->get_http_header().get("Upgrade");
                        if (("Upgrade" == connection) && (upgrade.find("TLS/1.3"))) {
                            // RFC 2817 3.3 Server Acceptance of Upgrade Request
                            response.compose(101);  // Switching Protocols
                        } else {
                            // RFC 2817 4.2 Mandatory Advertisement
                            response.get_http_header().add("Upgrade", "TLS/1.3, HTTP/1.1").add("Connection", "Upgrade");
                            int status_code = 426;  // Upgrade Required
                            response.compose(status_code, "text/html", "<html><body><a href='https://localhost:%d%s'>%d %s</a><br></body></html>", option.port_tls,
                                             request->get_http_uri().get_uri(), status_code, http_resource::get_instance()->load(status_code).c_str());
                        }
                    } else {
                        /* 301 Move Permanently */
                        std::string host = request->get_http_header().get("Host");
                        replace(host, format(":%i", option.port), format(":%i", option.port_tls));
                        response.get_http_header().add("Location", format("https://%s", host.c_str()));
                        response.compose(301);
                    }
                }

                response.respond(session);
            }

            break;
        case mux_disconnect:
            _logger->colorln("disconnect %i", session_socket->get_event_socket());
            break;
    }
    return ret;
}

static return_t load_tls_root_certificate(const char* file, const char* kid) {
    crypto_keychain keychain;
    return keychain.load_file(&tls_advisor::get_instance()->get_certs(), key_certfile, file, keydesc(kid, crypto_use_t::use_sig));
}

static return_t load_tls_root_certificates() {
    struct root_certificate_t {
        const char* file;
        const char* kid;
    };
    const root_certificate_t root_certificates[] = {
        {"root-rsa.crt", "TLS-ROOT-RSA"},     {"root-rsapss.crt", "TLS-ROOT-RSAPSS"}, {"root-ecdsa.crt", "TLS-ROOT-ECDSA"},
        {"root-p-384.crt", "TLS-ROOT-P384"},  {"root-okp.crt", "TLS-ROOT-OKP"},
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
        {"root-mldsa.crt", "TLS-ROOT-MLDSA"}, {"root-slhdsa.crt", "TLS-ROOT-SLHDSA"},
#endif
    };

    return_t ret = errorcode_t::success;
    for (size_t i = 0; i < RTL_NUMBER_OF(root_certificates); ++i) {
        ret = load_tls_root_certificate(root_certificates[i].file, root_certificates[i].kid);
        if (errorcode_t::success != ret) {
            break;
        }
        _logger->writeln("TLS root certificate loaded: %s", root_certificates[i].file);
    }
    return ret;
}

return_t simple_http_server(void*) {
    const OPTION& option = _cmdline->value();

    return_t ret = errorcode_t::success;

    FILE* fp = fopen(FILENAME_RUN, "w");

    fclose(fp);

    __try2 {
        uint32 scheme = 0;
        const char* title = nullptr;
        if (option.flags & option_flag_trial) {
            title = "HTTP/1.1 powered by http_server";
            scheme = socket_scheme_trial;
        } else {
            title = "HTTP/1.1 powered by http_server and libssl";
            scheme = socket_scheme_openssl;
        }

        _test_case.begin(title);

        server_socket_adapter* adapter = nullptr;
        {
            server_socket_builder builder;
            adapter = builder.set(scheme).build_adapter();
        }
        if (nullptr == adapter) {
            ret = errorcode_t::internal_error;
            __leave2;
        }

        ret = load_tls_root_certificates();
        if (errorcode_t::success != ret) {
            __leave2;
        }

        {
            std::string ciphersuites;
            if (option.cs.empty()) {
                ciphersuites =
                    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:"
                    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:"
                    "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:"
                    "TLS_AES_128_CCM_SHA256";
            } else {
                ciphersuites = option.cs;
            }

            http_server_builder builder;
            builder.set(adapter)
                .enable_http(true)
                .set_port_http(option.port)
                .enable_https(true)
                .set_port_https(option.port_tls)
                .set_tls_verify_peer(0)
                .enable_ipv4(true)
                .enable_ipv6(true)
                .set_handler(consumer_routine)
                .set_tls_cipher_list(ciphersuites);

            auto lambda_set_certificate = [&](const char* crt, const char* key) -> void {
                if (crt && key) {
                    if (option.flags & option_flag_trial) {
                        load_certificate(crt, key, nullptr);
                    } else {
                        builder.set_tls_certificate(crt, key);
                    }
                }
            };

            if (option.cert == "ecdsa") {
                lambda_set_certificate("server-ecdsa.crt", "server-ecdsa.key");
            } else if (option.cert == "eddsa") {
                lambda_set_certificate("server-eddsa.crt", "server-eddsa.key");
            } else if (option.cert == "mldsa") {
                lambda_set_certificate("server-mldsa.crt", "server-mldsa.key");
            } else if (option.cert == "slhdsa") {
                lambda_set_certificate("server-slhdsa.crt", "server-slhdsa.key");
            } else if (option.cert == "rsa") {
                lambda_set_certificate("server-rsa.crt", "server-rsa.key");
            } else if (option.cert == "rsapss") {
                lambda_set_certificate("server-rsapss.crt", "server-rsapss.key");
            } else {
                if (option.flags & option_flag_trial) {
                    load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
                    load_certificate("server-eddsa.crt", "server-eddsa.key", nullptr);
                    load_certificate("server-mldsa.crt", "server-mldsa.key", nullptr);
                    load_certificate("server-slhdsa.crt", "server-slhdsa.key", nullptr);
                    load_certificate("server-rsa.crt", "server-rsa.key", nullptr);
                    load_certificate("server-rsapss.crt", "server-rsapss.key", nullptr);
                } else {
                    lambda_set_certificate("server-ecdsa.crt", "server-ecdsa.key");
                }
            }

            if (option.flags & option_flag_content_encoding) {
                builder.allow_content_encoding("deflate, gzip");
            }

            builder.get_server_conf()
                .set(netserver_config_t::serverconf_concurrent_tls_accept, 2)
                .set(netserver_config_t::serverconf_concurrent_network, 4)
                .set(netserver_config_t::serverconf_concurrent_consume, 4);

            _http_server.make_share(builder.build());
        }

        _http_server->get_http_protocol().set_constraints(protocol_constraints_t::protocol_packet_size, 1 << 14);

        // _http_server->get_ipaddr_acl().add_rule("10.10.10.10", false);  // deny

        // Basic Authentication (realm)
        std::string basic_realm = "Hello World";
        // Digest Access Authentication (realm/algorithm/qop/userhash)
        std::string digest_access_realm = "happiness";
        std::string digest_access_realm2 = "testrealm@host.com";
        std::string digest_access_alg = "SHA-256-sess";
        std::string digest_access_alg2 = "SHA-256-sess";  // chrome not support SHA-512, SHA-512-sess, ...
        std::string digest_access_qop = "auth";
        bool digest_access_userhash = true;
        // Bearer Authentication (realm)
        std::string bearer_realm = "hotplace";
        // OAuth 2.0 (realm)
        std::string oauth2_realm = "somewhere over the rainbow";
        basic_stream endpoint_url;
        basic_stream cb_url;
        endpoint_url << "https://localhost:" << option.port_tls;
        cb_url << endpoint_url << "/client/cb";

        std::function<void(network_session*, http_request*, http_response*, http_router*)> default_handler = [&](network_session* session, http_request* request,
                                                                                                                 http_response* response, http_router* router) -> void {
            basic_stream bs;
            bs << request->get_http_uri().get_uri();
            response->compose(200, "text/html", "<html><body><pre>%s</pre></body></html>", bs.c_str());
        };
        std::function<void(network_session*, http_request*, http_response*, http_router*)> error_handler = [&](network_session* session, http_request* request,
                                                                                                               http_response* response, http_router* router) -> void {
            basic_stream bs;
            bs << request->get_http_uri().get_uri();
            response->compose(200, "text/html", "<html><body>404 Not Found<pre>%s</pre></body></html>", bs.c_str());
        };
        std::function<void(network_session*, http_request*, http_response*, http_router*)> cb_handler = [&](network_session* session, http_request* request,
                                                                                                            http_response* response, http_router* router) -> void {
            skey_value& kv = request->get_http_uri().get_query_keyvalue();
            std::string code = kv.get("code");
            std::string access_token = kv.get("access_token");
            std::string error = kv.get("error");
            if (error.empty()) {
                if (code.size()) {
                    // Authorization Code Grant
                    http_client client;
                    http_request req;
                    http_response* resp = nullptr;
                    basic_stream bs;
                    bs << "/auth/token?grant_type=authorization_code&code=" << code << "&redirect_uri=" << cb_url << "&client_id=s6BhdRkqt3";

                    req.compose(http_method_t::HTTP_POST, bs.c_str(), "");                             // token endpoint
                    req.get_http_header().add("Authorization", "Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW");  // s6BhdRkqt3:gX1fBat3bV

                    client.set_url(endpoint_url.c_str());
                    client.set_wto(10 * 1000);
                    client.request(req, &resp);
                    if (resp) {
                        *response = *resp;
                        resp->release();
                    }
                } else if (access_token.size()) {
                    // Implitcit Grant
                    response->compose(200, "text/plain", "");
                }
            } else {
                response->compose(401, "text/html", "<html><body>Unauthorized</body></html>");
            }
        };

        _http_server->get_http_router()
            .get_html_documents()
            .add_documents_root("/", ".")
            .add_content_type(".css", "text/css")
            .add_content_type(".html", "text/html")
            .add_content_type(".ico", "image/image/vnd.microsoft.icon")
            .add_content_type(".jpeg", "image/jpeg")
            .add_content_type(".json", "text/json")
            .add_content_type(".js", "application/javascript")
            .set_default_document("index.html");

        _http_server
            ->get_http_router()
            // http_router
            .add("/api/html", api_response_html_handler)
            .add("/api/json", api_response_json_handler)
            .add("/api/test", default_handler)
            .add(404, error_handler)
            // basic authentication
            .add("/auth/basic", default_handler, new basic_authentication_provider(basic_realm))
            // digest access authentication
            .add("/auth/digest", default_handler, new digest_access_authentication_provider(digest_access_realm, digest_access_alg, digest_access_qop))
            .add("/auth/userhash", default_handler,
                 new digest_access_authentication_provider(digest_access_realm2, digest_access_alg2, digest_access_qop, digest_access_userhash))
            // bearer authentication
            .add("/auth/bearer", default_handler, new bearer_authentication_provider(bearer_realm))
            // callback
            .add("/client/cb", cb_handler);

        // constraints maximum packet size to 4KB
        _http_server->get_http_protocol().set_constraints(protocol_constraints_t::protocol_packet_size, 1 << 12);

        // authentication
        {
            _http_server->get_http_router()
                .get_oauth2_provider()
                .add(new oauth2_authorization_code_grant_provider)
                .add(new oauth2_implicit_grant_provider)
                .add(new oauth2_resource_owner_password_credentials_grant_provider)
                .add(new oauth2_client_credentials_grant_provider)
                .add(new oauth2_unsupported_provider)
                .set(oauth2_authorization_endpoint, "/auth/authorize")
                .set(oauth2_token_endpoint, "/auth/token")
                .set(oauth2_signpage, "/auth/sign")
                .set(oauth2_signin, "/auth/signin")
                .set_token_endpoint_authentication(new basic_authentication_provider(oauth2_realm))
                .apply(_http_server->get_http_router());

            http_authentication_resolver& resolver = _http_server->get_http_router().get_authenticate_resolver();

            resolver.get_basic_credentials(basic_realm).add("user", "password");
            resolver.get_basic_credentials(oauth2_realm).add("s6BhdRkqt3", "gX1fBat3bV");  // RFC 6749 Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
            resolver.get_digest_credentials(digest_access_realm).add(digest_access_realm, digest_access_alg, "user", "password");
            resolver.get_digest_credentials(digest_access_realm2)
                .add(digest_access_realm2, digest_access_alg2, "Mufasa", "Circle Of Life")
                .add(digest_access_realm2, digest_access_alg2, "user", "password");
            resolver.get_bearer_credentials(bearer_realm).add("clientid", "token");

            resolver.get_oauth2_credentials().insert("s6BhdRkqt3", "gX1fBat3bV", "user", "testapp", cb_url.c_str(), std::list<std::string>());
            resolver.get_custom_credentials().add("user", "password");
        }

        _http_server->start();

        while (true) {
            msleep(1000);

#if defined __linux__
            return_t chk = access(FILENAME_RUN, F_OK);
            if (errorcode_t::success != chk) {
                break;
            }
#elif defined _WIN32 || defined _WIN64
            uint32 dwAttrib = GetFileAttributes(FILENAME_RUN);
            if (INVALID_FILE_ATTRIBUTES == dwAttrib) {
                break;
            }
#endif
        }

        _http_server->stop();
    }
    __finally2 {}

    return ret;
}

void run_server() {
    thread thread1(simple_http_server, nullptr);
    // return_t ret = errorcode_t::success;

    __try2 { thread1.start(); }
    __finally2 { thread1.wait(-1); }
}
