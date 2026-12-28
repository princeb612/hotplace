/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sample.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 * @remarks
 *
 * Revision History
 * Date         Name                Description
 *
 *  RFC 8446
 *  RFC 5246
 *  -- RFC 8996 --
 *  RFC 4346
 *  RFC 2246
 *
 *  https://tls13.xargs.org/
 */

#include "sample.hpp"


test_case _test_case;
t_shared_instance<logger> _logger;
t_shared_instance<t_cmdline_t<OPTION>> _cmdline;

static return_t load_root_certificate(const char* file, const char* kid) {
    hotplace::crypto::crypto_keychain keychain;
    return keychain.load_file(&hotplace::net::tls_advisor::get_instance()->get_certs(), hotplace::crypto::key_certfile, file,
                              hotplace::crypto::keydesc(kid, hotplace::crypto::crypto_use_t::use_sig));
}

static void load_root_certificates() {
    return_t ret = load_root_certificate("root-rsa.crt", "TLS-ROOT-RSA");
    _test_case.test(ret, __FUNCTION__, "load RSA root certificate");

    ret = load_root_certificate("root-rsapss.crt", "TLS-ROOT-RSAPSS");
    _test_case.test(ret, __FUNCTION__, "load RSA-PSS root certificate");

    ret = load_root_certificate("root-ecdsa.crt", "TLS-ROOT-ECDSA");
    _test_case.test(ret, __FUNCTION__, "load ECDSA root certificate");

    ret = load_root_certificate("root-p-384.crt", "TLS-ROOT-P384");
    _test_case.test(ret, __FUNCTION__, "load P-384 root certificate");

    ret = load_root_certificate("root-okp.crt", "TLS-ROOT-OKP");
    _test_case.test(ret, __FUNCTION__, "load EdDSA root certificate");

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    ret = load_root_certificate("root-mldsa.crt", "TLS-ROOT-MLDSA");
    _test_case.test(ret, __FUNCTION__, "load ML-DSA root certificate");

    ret = load_root_certificate("root-slhdsa.crt", "TLS-ROOT-SLHDSA");
    _test_case.test(ret, __FUNCTION__, "load SLH-DSA root certificate");
#endif
}

return_t dump_record(const char* text, tls_session* session, tls_direction_t dir, const binary_t& bin, bool expect) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == text || nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        tls_records records;
        ret = records.read(session, dir, bin);

        if ((false == expect) && (errorcode_t::success != ret)) {
            ret = errorcode_t::expect_failure;
        }

        _test_case.test(ret, __FUNCTION__, "%s : %s", (from_client == dir) ? "C -> S" : "C <- S", text);
    }
    __finally2 {}
    return ret;
}

return_t dump_handshake(const char* text, tls_session* session, tls_direction_t dir, const binary_t& bin) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == text || nullptr == session) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        tls_handshakes handshakes;
        ret = handshakes.read(session, dir, bin);

        _test_case.test(ret, __FUNCTION__, "%s : %s", (from_client == dir) ? "C -> S" : "C <- S", text);
    }
    __finally2 {}
    return ret;
};

void test_keycalc(tls_session* session, tls_secret_t tls_secret, binary_t& secret, const char* text, const char* expect) {
    secret = session->get_tls_protection().get_secrets().get(tls_secret);
    _logger->writeln("> %s : %s", text, base16_encode(secret).c_str());
    _test_case.assert(secret == base16_decode(expect), __FUNCTION__, text);
};

void test_transcript_hash(tls_session* session, const binary_t& expect) {
    if (session) {
        auto hash = session->get_tls_protection().get_transcript_hash();
        if (hash) {
            binary_t tshash;
            hash->digest(tshash);
            hash->release();
            _logger->writeln(" > transcript hash");
            _logger->writeln("   %s", base16_encode(tshash).c_str());
            _test_case.assert(tshash == expect, __FUNCTION__, "transcript hash");
        }
    }
}

void direction_string(tls_direction_t dir, int send, std::string& s) {
    s += "{";
    if (from_client == dir) {
        if (0 == send) {
            s += "*";
        }
        s += "client->server";
        if (send) {
            s += "*";
        }
    } else {
        if (send) {
            s += "*";
        }
        s += "client<-server";
        if (0 == send) {
            s += "*";
        }
    }
    s += "}";
}

void do_cross_check_keycalc(tls_session* clisession, tls_session* svrsession, tls_secret_t secret, const char* secret_name) {
    auto& client_protection = clisession->get_tls_protection();
    auto& server_protection = svrsession->get_tls_protection();

    auto client_secret = client_protection.get_secrets().get(secret);
    auto server_secret = server_protection.get_secrets().get(secret);

    _logger->writeln("client secret %s (internal 0x%04x) (session %p) %s", secret_name, secret, svrsession, base16_encode(client_secret).c_str());
    _logger->writeln("server secret %s (internal 0x%04x) (session %p) %s", secret_name, secret, clisession, base16_encode(server_secret).c_str());

    _test_case.assert(client_secret == server_secret, __FUNCTION__, "cross-check secret %s", secret_name);
}

return_t construct_record_fragmented(tls_record* record, tls_direction_t dir, std::function<void(tls_session*, binary_t& bin)> func) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == record || nullptr == func) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        record->addref();

        ret = record->get_session()->get_dtls_record_publisher().publish(record, dir, func);

        record->release();
    }
    __finally2 {}
    return ret;
}

return_t construct_record_fragmented(tls_records* records, tls_direction_t dir, std::function<void(tls_session*, binary_t& bin)> func) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == records || nullptr == func) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        auto lambda = [&](tls_record* record) -> return_t {
            record->addref();
            ret = record->get_session()->get_dtls_record_publisher().publish(record, dir, func);
            record->release();
            return ret;
        };
        ret = records->for_each(lambda);
    }
    __finally2 {}
    return ret;
}

int main(int argc, char** argv) {
#ifdef __MINGW32__
    setvbuf(stdout, 0, _IOLBF, 1 << 20);
#endif

    _cmdline.make_share(new t_cmdline_t<OPTION>);
    (*_cmdline)
        << t_cmdarg_t<OPTION>("-v", "verbose", [](OPTION& o, const char* param) -> void { o.enable_verbose(); }).optional()
#if defined DEBUG
        << t_cmdarg_t<OPTION>("-d", "debug/trace", [](OPTION& o, const char* param) -> void { o.enable_debug(); }).optional()
        << t_cmdarg_t<OPTION>("-D", "trace level 0|2", [](OPTION& o, const char* param) -> void { o.enable_trace(atoi(param)); }).optional().preced()
        << t_cmdarg_t<OPTION>("--trace", "trace level [trace]", [](OPTION& o, const char* param) -> void { o.enable_trace(loglevel_t::loglevel_trace); }).optional()
        << t_cmdarg_t<OPTION>("--debug", "trace level [debug]", [](OPTION& o, const char* param) -> void { o.enable_trace(loglevel_t::loglevel_debug); }).optional()
#endif
        << t_cmdarg_t<OPTION>("-l", "log", [](OPTION& o, const char* param) -> void { o.log = 1; }).optional()
        << t_cmdarg_t<OPTION>("-t", "log time", [](OPTION& o, const char* param) -> void { o.time = 1; }).optional()
        << t_cmdarg_t<OPTION>("-k", "keylog", [](OPTION& o, const char* param) -> void { o.keylog = 1; }).optional()
        << t_cmdarg_t<OPTION>("-c", "dump clienthello (base16 stream)",
                              [](OPTION& o, const char* param) -> void {
                                  o.enable_debug();
                                  o.clienthello = std::move(base16_decode_rfc(param));
                              })
               .optional()
               .preced();
    _cmdline->parse(argc, argv);

    const OPTION& option = _cmdline->value();

    logger_builder builder;
    builder.set(logger_t::logger_stdout, option.verbose);
    if (option.log) {
        builder.set(logger_t::logger_flush_time, 1).set(logger_t::logger_flush_size, 1024).set_logfile("test.log").attach(&_test_case);
    }
    if (option.time) {
        builder.set_timeformat("[Y-M-D h:m:s.f]");
    }
    _logger.make_share(builder.build());

    if (option.debug) {
        auto lambda_tracedebug = [&](trace_category_t category, trace_event_t event, stream_t* s) -> void { _logger->write(s); };
        set_trace_debug(lambda_tracedebug);
        set_trace_option(trace_bt | trace_except | trace_debug);
        set_trace_level(option.trace_level);
    }

    auto lambda = [&](const char* line) -> void { _logger->writeln(line); };
    if (option.keylog) {
        auto sslkeylog = sslkeylog_exporter::get_instance();
        sslkeylog->set(lambda);
    }

    __try2 {
#if defined _WIN32 || defined _WIN64
        winsock_startup();
#endif
        openssl_startup();

        if (option.clienthello.empty()) {
#if defined DEBUG
            auto lambda = [&](const char* line) -> void { _logger->writeln(line); };
            if (check_trace_level(loglevel_t::loglevel_debug) && istraceable()) {
                auto sslkeylog = sslkeylog_exporter::get_instance();
                sslkeylog->set(lambda);
            }
#endif

            testcase_resource();  // resource validation

            testcase_understand_tls13();  // https://tls13.xargs.org/
            testcase_understand_tls12();  // https://tls12.xargs.org/
            testcase_understand_dtls();   // https://dtls.xargs.org/

            // RFC 8448 Example Handshake Traces for TLS 1.3
            testcase_rfc8448_2();

            tls_session rfc8448_session;
            testcase_rfc8448_3(&rfc8448_session);
            testcase_rfc8448_4(&rfc8448_session);

            testcase_rfc8448_5();
            testcase_rfc8448_6();
            testcase_rfc8448_7();

            testcase_pre_master_secret();  // https://github.com/syncsynchalt/illustrated-tls13/captures/

            load_root_certificates();

            load_certificate("server-rsa.crt", "server-rsa.key", nullptr);
            load_certificate("server-rsapss.crt", "server-rsapss.key", nullptr);
            load_certificate("server-ecdsa.crt", "server-ecdsa.key", nullptr);
            load_certificate("server-p-384.crt", "server-p-384.key", nullptr);
            load_certificate("server-eddsa.crt", "server-eddsa.key", nullptr);
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
            load_certificate("server-mldsa.crt", "server-mldsa.key", nullptr);
            load_certificate("server-slhdsa.crt", "server-slhdsa.key", nullptr);
#endif

            testcase_tls12_aead();
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
            testcase_mlkem_encoding();
#endif

            testcase_testvector_pcap();

            testcase_alert();

            testcase_construct_tls();
            testcase_construct_dtls13();
            testcase_dtls_record_arrange();
            testcase_construct_dtls12_1();  // generate and arrange fragmented diagrams (record-handshake multiplicity 1..1)
            testcase_construct_dtls12_2();  // (record-handshake multiplicity 1..*)

            testcase_rfc();
            testcase_gpt(_test_case);
        } else {
            dump_clienthello();
        }
    }
    __finally2 {
        openssl_cleanup();
#if defined _WIN32 || defined _WIN64
        winsock_cleanup();
#endif
    }

    _logger->flush();

    _test_case.report(5);

    _cmdline->help();
    return _test_case.result();
}
