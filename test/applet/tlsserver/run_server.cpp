/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   run_server.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *      test.1
 *          openssl s_client -tls1_3 127.0.0.1:9000
 *          ctrl + c
 *      test.2
 *          test-tlsclient
 *      test.3
 *          ./test-tlsserver.exe -r -k -T --trace -tls13
 *          openssl s_client -connect localhost:9000 -state -msg -trace -debug -keylogfile sslkeylog -tls1_3 -groups MLKEM512:MLKEM768:MLKEM1024
 *
 * @sa  See in the following order : tcpserver1, tcpserver2, tlsserver, httpserver1, httpserver2
 *
 * Revision History
 * Date         Name                Description
 */

#include "sample.hpp"

#define FILENAME_RUN _T (".run")

class external_psk_trial_tls_server_socket : public trial_tls_server_socket {
   public:
    explicit external_psk_trial_tls_server_socket(const tls_external_psk& psk) : trial_tls_server_socket(tls1_3, tls1_3), _psk(psk) {}

    return_t tls_accept(socket_context_t** handle, socket_t cli_socket) override {
        return_t ret = trial_tls_server_socket::tls_accept(handle, cli_socket);
        if (errorcode_t::success == ret) {
            if ((nullptr == handle) || (nullptr == *handle) || (nullptr == (*handle)->handle.session)) {
                ret = errorcode_t::invalid_context;
            } else {
                ret = (*handle)->handle.session->store_external_psk(_psk);
            }
            if ((errorcode_t::success != ret) && (nullptr != handle) && (nullptr != *handle)) {
                close(*handle);
                *handle = nullptr;
            }
        }
        return ret;
    }

   private:
    tls_external_psk _psk;
};

return_t consumer_routine(uint32 type, uint32 data_count, void* data_array[], CALLBACK_CONTROL* callback_control, void* user_context) {
    return_t ret = errorcode_t::success;
    netsocket_t* session_socket = (netsocket_t*)data_array[0];
    network_session* session = (network_session*)data_array[3];
    byte_t* buf = (byte_t*)data_array[1];
    size_t bufsize = (size_t)data_array[2];

    basic_stream bs;
    std::string message;

    switch (type) {
        case mux_connect:
            _logger->writeln("connect %d", session_socket->get_event_socket());
            break;
        case mux_read:
            _logger->writeln("read %d msg [%.*s]", session_socket->get_event_socket(), (unsigned)bufsize, buf);
            // dump_memory (buf, bufsize, &bs, 16, 4);
            // std::cout << bs << std::endl;
            session->send((char*)buf, bufsize);
            break;
        case mux_disconnect:
            _logger->writeln("disconnect %d", session_socket->get_event_socket());
            break;
    }
    return ret;
}

return_t echo_server(void*) {
    return_t ret = errorcode_t::success;
    const OPTION& option = _cmdline->value();

    network_server netserver;
    network_multiplexer_context_t* handle_ipv4 = nullptr;
    network_multiplexer_context_t* handle_ipv6 = nullptr;
    uint16 port = option.port;

    FILE* fp = fopen(FILENAME_RUN, "w");

    fclose(fp);

    server_socket* tls_socket = nullptr;
    tls_external_psk external_psk;
    const bool psk_requested = (false == option.psk_hex.empty());

    __try2 {
        if (psk_requested) {
            external_psk.identity.assign(option.psk_identity.begin(), option.psk_identity.end());
            ret = resolve_external_psk_hash(option.cs, external_psk.hash);
            if (errorcode_t::success != ret) {
                __leave2;
            }
            if (false == option.cs.empty()) {
                ret = tls_advisor::get_instance()->set_ciphersuites(option.cs.c_str());
                if (errorcode_t::success != ret) {
                    __leave2;
                }
            }
            ret = parse_external_psk_hex(option.psk_hex, external_psk.psk);
            if (errorcode_t::success != ret) {
                __leave2;
            }
        }

        uint32 flags = socket_scheme_tls;
        if (option.flags & option_flag_allow_tls1_3) {
            flags |= socket_scheme_tls1_3;
        }
        if (option.flags & option_flag_allow_tls1_2) {
            flags |= socket_scheme_tls1_2;
        }

        if (option_flag_trial & option.flags) {
            if (option_flag_cert_ecdsa & option.flags) {
                // enable TLS 1.2 TLS_ECDHE_ECDSA ciphersuites
                load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
            }
            if (option_flag_cert_rsa & option.flags) {
                // enable TLS 1.2 TLS_ECDHE_RSA ciphersuites
                load_certificate("server-rsa.crt", "server-rsa.key", nullptr);
            }
            if (option_flag_cert_mldsa & option.flags) {
                // ML-DSA certificate
                load_certificate("server-mldsa.crt", "server-mldsa.key", nullptr);
            }
            flags |= socket_scheme_trial;
        } else {
            flags |= socket_scheme_openssl;
        }
        if (psk_requested) {
            if (0 == (option.flags & (option_flag_cert_rsa | option_flag_cert_ecdsa | option_flag_cert_mldsa))) {
                // Match the regular server builder's default identity for certificate-authenticated fallback.
                load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
            }
            tls_socket = new external_psk_trial_tls_server_socket(external_psk);
            _logger->writeln("TLS 1.3 external PSK enabled: identity length %zi, hash %s", external_psk.identity.size(),
                             (crypto::hash_algorithm_t::sha2_384 == external_psk.hash) ? "SHA-384" : "SHA-256");
        } else {
            std::string ciphersuites;
            if (option.cs.empty()) {
                ciphersuites += "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256";
                ciphersuites += ":";
                ciphersuites +=
                    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384:"
                    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:"
                    "TLS_ECDHE_ECDSA_WITH_AES_128_CCM:TLS_ECDHE_ECDSA_WITH_AES_256_CCM:"
                    "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8:TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8:"
                    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:"
                    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:"
                    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:"
                    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";
            } else {
                ciphersuites += option.cs;
            }
            std::string group;
            if (option.group.empty()) {
            } else {
                group += option.group;
            }

            _logger->writeln("ciphersuites %s", ciphersuites.c_str());

            server_socket_builder builder;
            builder.set(flags).set_ciphersuites(ciphersuites).set_groups(group).set_verify(0);
            if ((false == group.empty()) && (socket_scheme_trial == (socket_scheme_mask_powered_by & flags))) {
                builder.set_group_policy(tls_group_policy_t::restricted);
            }
            if (option_flag_cert_mldsa & option.flags) {
                builder.set_certificate("server-mldsa.crt", "server-mldsa.key");
            } else if (option_flag_cert_rsa & option.flags) {
                builder.set_certificate("server-rsa.crt", "server-rsa.key");
            } else {
                builder.set_certificate("server-ecdsa.crt", "server-ecdsa.key");  // default
            }
            tls_socket = builder.build();
        }

        if (nullptr == tls_socket) {
            ret = errorcode_t::out_of_memory;
            __leave2;
        }

        server_conf conf;
        conf.set(netserver_config_t::serverconf_concurrent_event, 1024)  // concurrent (linux epoll concerns, windows ignore)
            .set(netserver_config_t::serverconf_concurrent_tls_accept, 1)
            .set(netserver_config_t::serverconf_concurrent_network, 2)
            .set(netserver_config_t::serverconf_concurrent_consume, 2);

        // start server
        netserver.open(&handle_ipv4, AF_INET, port, tls_socket, &conf, consumer_routine, nullptr);
        netserver.open(&handle_ipv6, AF_INET6, port, tls_socket, &conf, consumer_routine, nullptr);

        netserver.consumer_loop_run(handle_ipv4, 2);
        netserver.consumer_loop_run(handle_ipv6, 2);
        netserver.event_loop_run(handle_ipv4, 2);
        netserver.event_loop_run(handle_ipv6, 2);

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

        netserver.event_loop_break(handle_ipv4, 2);
        netserver.event_loop_break(handle_ipv6, 2);
        netserver.consumer_loop_break(handle_ipv4, 2);
        netserver.consumer_loop_break(handle_ipv6, 2);
    }
    __finally2 {
        netserver.close(handle_ipv4);
        netserver.close(handle_ipv6);

        if (tls_socket) {
            tls_socket->release();
        }
    }

    return ret;
}

void run_server() {
    thread thread1(echo_server, nullptr);

    __try2 {
        _test_case.begin("tls server");

        thread1.start();
    }
    __finally2 { thread1.wait(-1); }
}
