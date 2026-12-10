/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sample.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *      test.1
 *          openssl s_client -tls1_3 127.0.0.1:9000
 *          ctrl + c
 *      test.2
 *          test-tlsclient
 *
 * @sa  See in the following order : tcpserver1, tcpserver2, tlsserver, httpserver1, httpserver2
 *
 * Revision History
 * Date         Name                Description
 */

#include "sample.hpp"

test_case _test_case;
t_shared_instance<logger> _logger;
t_shared_instance<t_cmdline_t<OPTION>> _cmdline;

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
        << t_cmdarg_t<OPTION>("-r", "run server", [](OPTION& o, const char* param) -> void { o.run = 1; }).optional()
        << t_cmdarg_t<OPTION>("-p", "port (9000)", [](OPTION& o, const char* param) -> void { o.port = atoi(param); }).optional().preced()
        << t_cmdarg_t<OPTION>("-tls13", "allow TLS 1.3", [](OPTION& o, const char* param) -> void { o.flags |= option_flag_allow_tls1_3; }).optional()
        << t_cmdarg_t<OPTION>("-tls12", "allow TLS 1.2", [](OPTION& o, const char* param) -> void { o.flags |= option_flag_allow_tls1_2; }).optional()
        << t_cmdarg_t<OPTION>("-T", "use trial adapter", [](OPTION& o, const char* param) -> void { o.flags |= option_flag_trial; }).optional()
        << t_cmdarg_t<OPTION>("-psk_identity", "TLS 1.3 external PSK identity (Trial only; default Client_identity)",
                              [](OPTION& o, const char* param) -> void {
                                  o.psk_identity = param;
                                  o.psk_identity_set = true;
                              })
               .optional()
               .preced()
        << t_cmdarg_t<OPTION>("-psk", "TLS 1.3 external PSK key in hex (Trial only; minimum 16 bytes)", [](OPTION& o, const char* param) -> void { o.psk_hex = param; })
               .optional()
               .preced()
        << t_cmdarg_t<OPTION>("-k", "keylog", [](OPTION& o, const char* param) -> void { o.flags |= option_flag_keylog; }).optional()
        << t_cmdarg_t<OPTION>("-cs", "ciphersuite", [](OPTION& o, const char* param) -> void { o.cs = param; }).optional().preced()
        << t_cmdarg_t<OPTION>("-group", "group", [](OPTION& o, const char* param) -> void { o.group = param; }).optional().preced()
        << t_cmdarg_t<OPTION>("-cert", "rsa|ecdsa|mldsa",
                              [](OPTION& o, const char* param) -> void {
                                  if (0 == stricmp(param, "ecdsa")) {
                                      o.flags |= option_flag_cert_ecdsa;
                                  } else if (0 == stricmp(param, "mldsa")) {
                                      o.flags |= option_flag_cert_mldsa;
                                  } else if (0 == stricmp(param, "rsa")) {
                                      o.flags |= option_flag_cert_rsa;
                                  }
                              })
               .optional()
               .preced();
    if (errorcode_t::success != _cmdline->parse(argc, argv)) {
        _cmdline->help();
        return 1;
    }

    const OPTION& option = _cmdline->value();
    const bool psk_requested = (false == option.psk_hex.empty()) || option.psk_identity_set;
    if (psk_requested) {
        binary_t decoded_psk;
        if ((0 == (option.flags & option_flag_trial)) || (0 == (option.flags & option_flag_allow_tls1_3)) ||
            (errorcode_t::success != parse_external_psk_hex(option.psk_hex, decoded_psk)) || (decoded_psk.size() < 16)) {
            _cmdline->help();
            return 1;
        }
    }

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
    if (option_flag_keylog & option.flags) {
        auto sslkeylog = sslkeylog_exporter::get_instance();
        sslkeylog->set(lambda);
    }

    if (option.run) {
#if defined _WIN32 || defined _WIN64
        winsock_startup();
#endif
        openssl_startup();

        run_server();

        openssl_cleanup();

#if defined _WIN32 || defined _WIN64
        winsock_cleanup();
#endif
    }

    _logger->flush();

    // _test_case.report();
    _cmdline->help();
    return _test_case.result();
}
