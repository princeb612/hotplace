/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   run_server.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *      simple HTTP/2 server implementation
 * @sa  See in the following order : tcpserver1, tcpserver2, tlsserver, httpserver1, httpserver2
 *
 * Revision History
 * Date         Name                Description
 *
 * @comments
 *      debug w/ curl
 *      curl -v -k https://localhost:9000 --http2
 *      curl -v -k https://localhost:9000 --http2  --http2-prior-knowledge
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
    // netsocket_t* session_socket = (netsocket_t*)data_array[0];
    // char* buf = (char*)data_array[1];
    // size_t bufsize = (size_t)data_array[2];
    network_session* session = (network_session*)data_array[3];
    http_request* request = (http_request*)data_array[4];

    binary_t bin;
    basic_stream bs;
    std::string message;

    // const OPTION& option = _cmdline->value();

    switch (type) {
        case mux_connect:
            break;
        case mux_read:
            if (request) {
                http_response response(request);
                _http_server->get_http_router().route(session, request, &response);
                response.respond(session);
            }
            break;
        case mux_disconnect:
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

return_t simple_http2_server(void*) {
    const OPTION& option = _cmdline->value();

    return_t ret = errorcode_t::success;

    FILE* fp = fopen(FILENAME_RUN, "w");

    fclose(fp);

    __try2 {
        uint32 scheme = 0;
        const char* title = nullptr;
        if (option.flags & option_flag_trial) {
            title = "HTTP/2 powered by http_server";
            scheme = socket_scheme_trial;
        } else {
            title = "HTTP/2 powered by http_server and libssl";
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
                .enable_http(false)  // disable http scheme
                .set_port_http(option.port)
                .enable_https(true)  // enable https scheme
                .set_port_https(option.port_tls)
                .set_tls_verify_peer(0)  // self-signed certificate
                .enable_ipv4(true)       // enable IPv4
                .enable_ipv6(true)       // enable IPv6
                .enable_h2(true)         // enable HTTP/2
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
        _http_server->get_http2_protocol().set_constraints(protocol_constraints_t::protocol_packet_size, 1 << 16);  // default window size 64k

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

        // content-type, default document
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

        // router
        _http_server->get_http_router().add("/api/html", api_response_html_handler).add("/api/json", api_response_json_handler).add("/api/test", default_handler);

        _http_server->get_http_router().get_http2_serverpush().add("/index.html", "/style.css").add("/index.html", "/blah.js");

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
    thread thread1(simple_http2_server, nullptr);
    // return_t ret = errorcode_t::success;

    __try2 { thread1.start(); }
    __finally2 { thread1.wait(-1); }
}
