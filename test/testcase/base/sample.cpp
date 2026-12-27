/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   sample.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/base/sample.hpp>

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
        << t_cmdarg_t<OPTION>("-l", "log file", [](OPTION& o, const char* param) -> void { o.log = 1; }).optional()
        << t_cmdarg_t<OPTION>("-t", "log time", [](OPTION& o, const char* param) -> void { o.time = 1; }).optional()
        << t_cmdarg_t<OPTION>("-a", "attach", [](OPTION& o, const char* param) -> void { o.flags |= option_attach; }).optional()
        << t_cmdarg_t<OPTION>("-thread", "test thread", [](OPTION& o, const char* param) -> void { o.flags |= option_thread; }).optional()
        << t_cmdarg_t<OPTION>("-timecheck", "test_case_notimecheck", [](OPTION& o, const char* param) -> void { o.flags |= option_notimecheck; }).optional();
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
    _logger->setcolor(bold, cyan);

    if (option.debug) {
        auto lambda_tracedebug = [&](trace_category_t category, trace_event_t event, stream_t* s) -> void { _logger->write(s); };
        set_trace_debug(lambda_tracedebug);
        set_trace_option(trace_bt | trace_except | trace_debug);
        set_trace_level(option.trace_level);
    }

    if (option.flags & option_attach) {
        _test_case.attach(_logger);
    }

    testcase_builtinmemory();
    testcase_cmdline();
    testcase_testvector_cmdline();
    testcase_dumpmemory();
    testcase_pipeline();
    testcase_valist();
    testcase_testvector_valist();
    testcase_variant();

    testcase_graph();
    testcase_gss();

    testcase_avltree();
    testcase_binary();
    testcase_btree();
    testcase_exception();
    testcase_findlte();
    testcase_int();
    testcase_list();
    testcase_map();
    testcase_narrowcast();
    testcase_pq();
    testcase_range();
    testcase_set();
    testcase_tree();
    testcase_vector();
    testcase_bitset();
    testcase_value();

    testcase_kmp();
    testcase_testvector_kmp();
    testcase_aho_corasick();
    testcase_trie();
    testcase_suffixtree();
    testcase_ukkonen();
    testcase_aho_corasick_wildcard();
    testcase_testvector_ahocorasick();
    testcase_testvector_regex();
    testcase_wildcard();

    testcase_bufferio();
    testcase_stream();

    testcase_string();

    testcase_error();
    testcase_bignumber();
    testcase_testvector_bignumber();
    testcase_capacity();
    testcase_testvector_capacity();
    testcase_datetime();
    testcase_endian();
    testcase_floatingpoint();
    testcase_testvector_floatingpoint();
    testcase_ieee754();
    testcase_shared();
    if (option.flags & option_thread) {
        testcase_signalwait_threads();
    }
    testcase_process();

    testcase_consolecolor();
    testcase_loglevel();
    testcase_unittest();

    testcase_gpt();

    _logger->flush();

    _test_case.report(5);
    _cmdline->help();
    return _test_case.result();
}
