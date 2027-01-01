/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2017.07.13   Soo Han, Kim        prototype (codename.grape Revision 288)
 * 2023.08.15   Soo Han, Kim        reboot (codename.hotplace Revision 9)
 * 2026.10.05   Soo Han and Gemini  time representation (hotplace revision 1098)
 *
 */

#include <algorithm>
#include <fstream>
#include <functional>
#include <hotplace/sdk/base/nostd/tree.hpp>
#include <hotplace/sdk/base/string/string.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/datetime.hpp>
#include <hotplace/sdk/base/system/error.hpp>
#include <hotplace/sdk/base/system/thread.hpp>
#include <hotplace/sdk/base/unittest/testcase.hpp>
#include <hotplace/sdk/base/unittest/types.hpp>
#include <hotplace/sdk/base/xml.hpp>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

namespace hotplace {

test_case::test_case() : _logger(nullptr) { reset_time(); }

constexpr char constexpr_testcase[] = "test case";

void test_case::begin(const char* case_name, ...) {
    arch_t tid = get_thread_id();
    basic_stream topic;

    {
        if (nullptr != case_name) {
            va_list ap;
            va_start(ap, case_name);
            topic.vprintf(case_name, ap);
            va_end(ap);
        }

        critical_section_guard guard(_lock);
        if (nullptr != case_name) {
            _testcase_per_threads[tid] = topic.c_str();
        } else {
            _testcase_per_threads[tid].clear();
        }
    }

    basic_stream stream;
    t_stream_binder<basic_stream, console_color> console_colored_stream(stream);
    console_colored_stream << _concolor.turnon().set_style(console_style_t::bold).set_fgcolor(console_color_t::cyan) << "[" << constexpr_testcase << "] "
                           << topic.c_str();
    console_colored_stream << _concolor.turnoff();
    if (_logger) {
        _logger->writeln(stream);
    } else {
        std::cout << stream << std::endl;
    }

    reset_time();
}

void test_case::begin(const std::string& case_name) { begin(case_name.c_str()); }

void test_case::reset_time() {
    struct timespec now = {0};

    time_monotonic(now);

    critical_section_guard guard(_lock);

    arch_t tid = get_thread_id();

    // turn on per-thread stopwatch flag.
    _time_flag_per_threads[tid] = true;

    // update per-thread timestamp.
    _timestamp_per_threads[tid] = now;

    // clear per-thread accumulated time slices.
    _time_slice_per_threads[tid].clear();
}

void test_case::pause_time() {
    critical_section_guard guard(_lock);

    arch_t tid = get_thread_id();

    bool& flag = _time_flag_per_threads[tid];
    if (true == flag) {
        // push a time slice for the elapsed interval since last timestamp.
        struct timespec now = {0};
        time_monotonic(now);

        struct timespec& stamp = _timestamp_per_threads[tid];

        struct timespec diff = {0};
        time_diff(diff, stamp, now);
        _time_slice_per_threads[tid].push_back(diff);

        flag = false;  // turn off per-thread stopwatch flag.
    }
}

void test_case::resume_time() {
    critical_section_guard guard(_lock);

    arch_t tid = get_thread_id();

    bool& flag = _time_flag_per_threads[tid];
    if (false == flag) {
        // update timestamp on resume.
        struct timespec now = {0};
        time_monotonic(now);
        _timestamp_per_threads[tid] = now;

        flag = true;  // turn on per-thread stopwatch flag.
    }
}

void test_case::check_time(struct timespec& ts) {
    memset(&ts, 0, sizeof(ts));
    time_slice_t slices;

    {
        critical_section_guard guard(_lock);

        arch_t tid = get_thread_id();

        bool& flag = _time_flag_per_threads[tid];
        if (true == flag) {
            // Push a time slice for the elapsed interval since last timestamp.
            struct timespec now = {0};
            time_monotonic(now);

            struct timespec& stamp = _timestamp_per_threads[tid];

            struct timespec diff = {0};
            time_diff(diff, stamp, now);
            _time_slice_per_threads[tid].push_back(diff);

            stamp = now;
        }

        slices = _time_slice_per_threads[tid];
    }

    time_sum(ts, slices);
}

void test_case::record_timescope(const std::string& testcase, const std::string& name, const struct timespec& elapsed) {
    critical_section_guard guard(_lock);

    test_status_t clean_status;
    auto pib = _test_map.emplace(testcase, clean_status);
    test_status_t& status = pib.first->second;
    timescope_stat_t& scope = status._timescope_map[name];
    ++scope._count;
    scope._elapsed.tv_sec += elapsed.tv_sec;
    scope._elapsed.tv_nsec += elapsed.tv_nsec;
    if (scope._elapsed.tv_nsec >= 1000000000L) {
        scope._elapsed.tv_sec += scope._elapsed.tv_nsec / 1000000000L;
        scope._elapsed.tv_nsec %= 1000000000L;
    }

    if (true == pib.second) {
        _test_list.push_back(testcase);
    }
}

timescope::timescope(test_case& tc, const char* name) : _tc(&tc), _thread_id(get_thread_id()), _name(name ? name : "") {
    memset(&_started, 0, sizeof(_started));

    critical_section_guard guard(_tc->_lock);
    auto iter = _tc->_testcase_per_threads.find(_thread_id);
    if (iter != _tc->_testcase_per_threads.end()) {
        _testcase = iter->second;
    }

    auto& stack = _tc->_timescope_stack_per_threads[_thread_id];
    if ((false == stack.empty()) && (stack.back()._testcase == _testcase)) {
        _path = stack.back()._path + "/" + _name;
    } else {
        _path = _name;
    }

    test_case::timescope_frame_t frame;
    frame._testcase = _testcase;
    frame._path = _path;
    stack.push_back(frame);

    time_monotonic(_started);
}

timescope::timescope(test_case& tc, const std::string& name) : timescope(tc, name.c_str()) {}

timescope::~timescope() {
    if (nullptr != _tc) {
        struct timespec now = {0};
        struct timespec elapsed = {0};
        time_monotonic(now);
        time_diff(elapsed, _started, now);
        _tc->record_timescope(_testcase, _path, elapsed);

        critical_section_guard guard(_tc->_lock);
        auto iter = _tc->_timescope_stack_per_threads.find(_thread_id);
        if ((iter != _tc->_timescope_stack_per_threads.end()) && (false == iter->second.empty())) {
            iter->second.pop_back();
            if (iter->second.empty()) {
                _tc->_timescope_stack_per_threads.erase(iter);
            }
        }
    }
}

void test_case::assert(bool expect, const char* test_function, const char* message, ...) {
    va_list ap;
    va_start(ap, message);
    vassert(expect, test_function, message, ap);
    va_end(ap);
}

void test_case::vassert(bool expect, const char* test_function, const char* message, va_list ap) {
    return_t ret = errorcode_t::success;

    if (false == expect) {
        ret = errorcode_t::assert_failed;
    }

    vtest(ret, test_function, message, ap);
}

void test_case::nassert(bool expect, const char* test_function, const char* message, ...) {
    va_list ap;
    va_start(ap, message);
    vnassert(expect, test_function, message, ap);
    va_end(ap);
}

void test_case::vnassert(bool expect, const char* test_function, const char* message, va_list ap) {
    return_t ret = (false == expect) ? errorcode_t::expect_failure : errorcode_t::unexpected;
    basic_stream title;
    if (message) {
        title.vprintf(message, ap);
    }
    test(ret, test_function, title.c_str());
}

void test_case::test(return_t result, const char* test_function, const char* message, ...) {
    va_list ap;
    va_start(ap, message);
    vtest(result, test_function, message, ap);
    va_end(ap);
}

void test_case::vtest(return_t result, const char* test_function, const char* message, va_list ap) {
    struct timespec elapsed;
    arch_t tid = get_thread_id();
    std::string topic;
    error_advisor* advisor = error_advisor::get_instance();

    __try2 {
        check_time(elapsed);

        basic_stream title;
        if (message) {
            title.vprintf(message, ap);
            const size_t line_limit = 117;
            if (title.size() > line_limit) {
                title.resize(line_limit);
                title << "...";
            }
        }

        critical_section_guard guard(_lock);

        console_color_t color = console_color_t::yellow;

        unittest_item_t item;
        memcpy(&item._time, &elapsed, sizeof(elapsed));
        item._result = result;
        if (test_function) {
            item._test_function = test_function;
        }
        item._message = title.c_str();

        topic = _testcase_per_threads[tid];

        test_status_t clean_status;
        auto pib = _test_map.emplace(topic, clean_status);
        auto it = pib.first;
        test_status_t& status = it->second;

        auto hint = advisor->hintof(result);
        switch (hint->category) {
            case error_category_t::error_category_success:  // pass
                // override testcase color
                _total._count_success++;
                status._test_stat._count_success++;
                break;
            case error_category_t::error_category_expect_failure:  // pass
                color = hint->color;
                _total._count_expect_failure++;
                status._test_stat._count_expect_failure++;
                break;
            case error_category_t::error_category_severe:  // fail
                color = hint->color;
                _total._count_fail++;
                status._test_stat._count_fail++;
                break;
            case error_category_t::error_category_not_supported:  // skip
                color = hint->color;
                _total._count_not_supported++;
                status._test_stat._count_not_supported++;
                break;
            case error_category_t::error_category_low_security:  // triv
            case error_category_t::error_category_trivial:
            case error_category_t::error_category_warn:
                color = hint->color;
                _total._count_trivial++;
                status._test_stat._count_trivial++;
                break;
            default:
                // do not reach here
                color = console_color_t::white;
                break;
        }

        status._test_list.push_back(item); /* append a unittest_item_t */

        if (true == pib.second) {
            _test_list.push_back(topic); /* ordered test cases */
        }

        basic_stream stream;
        stream.printf(ANSI_ESCAPE "1;%im[%s][%08x]" ANSI_ESCAPE "33m[%s] %s" ANSI_ESCAPE "0m", CONSOLE_COLOR_FG + color, hint->testname.c_str(), result,
                      test_function ? test_function : "", title.c_str());

        if (_logger) {
            _logger->writeln(stream);
        } else {
            std::cout << stream << std::endl;
        }
    }
    __finally2 { reset_time(); }
}

void test_case::ntest(return_t result, const char* test_function, const char* message, ...) {
    va_list ap;
    va_start(ap, message);
    vntest(result, test_function, message, ap);
    va_end(ap);
}

void test_case::vntest(return_t result, const char* test_function, const char* message, va_list ap) {
    return_t ret = (errorcode_t::success != result) ? errorcode_t::expect_failure : errorcode_t::unexpected;
    vtest(ret, test_function, message, ap);
}

constexpr char constexpr_success[] = "success";
constexpr char constexpr_report[] = "report";
constexpr char constexpr_result[] = "result";
constexpr char constexpr_errorcode[] = "errorcode";
constexpr char constexpr_function[] = "test function";
constexpr char constexpr_time[] = "time";

constexpr char constexpr_message[] = "message";

static inline void cprint(t_stream_binder<basic_stream, console_color>& stream, console_color& concolor, console_color_t color1, console_color_t color2,
                          const std::string& message) {
    stream << concolor.set_fgcolor(color1) << message;
    stream << concolor.set_fgcolor(color2);  // older linux
}

void test_case::dump_list_into_stream(const unittest_list_t& array, basic_stream& stream, uint32 flags) {
    error_advisor* advisor = error_advisor::get_instance();

    console_color_t fgcolor = console_color_t::white;

    _concolor.set_style(console_style_t::bold);

    constexpr char constexpr_header[] = "%-5s|%-10s|%-20s|%-11s|%s\n";
    constexpr char constexpr_header_err[] = "%-5s|%-10s|%-32s|%-20s|%-11s|%s\n";
    constexpr char constexpr_line[] = " %-4s |0x%08x|%-20s|%-11s|%s\n";
    constexpr char constexpr_line_err[] = " %-4s |0x%08x|%-32s|%-20s|%-11s|%s\n";
    constexpr char constexpr_timefmt[] = "%lld.%09ld";
    if (testcase_dump_t::testcase_dump_error & flags) {
        stream.printf(constexpr_header_err, "result", "errorcode", "desc", "test function", "time", "message");
    } else {
        stream.printf(constexpr_header, "result", "errorcode", "test function", "time", "message");
    }

    for (const auto& item : array) {
        basic_stream error_message;
        t_stream_binder<basic_stream, console_color> console_colored_stream(error_message);

        std::string funcname;
        if (item._test_function.size() > 20) {
            funcname = item._test_function.substr(0, 18);
            funcname += "..";
        } else {
            funcname = item._test_function;
        }

        auto hint = advisor->hintof(item._result);
        cprint(console_colored_stream, _concolor, hint->color, fgcolor, hint->testname);

        std::string error_message_string;
        std::string errormsg;
        if (testcase_dump_t::testcase_dump_error & flags) {
            advisor->error_message(item._result, error_message_string);
            if (error_message_string.size() > 32) {
                errormsg = error_message_string.substr(0, 30);
                errormsg += "..";
            } else {
                errormsg = error_message_string;
            }
            stream.printf(constexpr_line_err, error_message.c_str(), item._result, errormsg.c_str(), funcname.c_str(),
                          format(constexpr_timefmt, item._time.tv_sec, item._time.tv_nsec).c_str(), item._message.c_str());
        } else {
            stream.printf(constexpr_line, error_message.c_str(), item._result, funcname.c_str(), format(constexpr_timefmt, item._time.tv_sec, item._time.tv_nsec).c_str(),
                          item._message.c_str());
        }
    }
}

void test_case::report(uint32 top_count) {
    basic_stream stream;

    // @ test case "" success 1 fail 1 skip 1 low  1
    // --------------------------------------------------------------------------------
    // result|errorcode |test function       |time       |message
    // ...
    // --------------------------------------------------------------------------------
    // @ test case "test case 1" success 1 fail 1
    // --------------------------------------------------------------------------------
    // result|errorcode |test function       |time       |message
    // ...
    // --------------------------------------------------------------------------------
    // @ test case "test case 2" success 3 fail 1
    // --------------------------------------------------------------------------------
    // result|errorcode |test function       |time       |message
    // ...
    // --------------------------------------------------------------------------------
    // @ test case "try finally" success 3
    // --------------------------------------------------------------------------------
    // result|errorcode |test function       |time       |message
    // ...
    // --------------------------------------------------------------------------------
    // # pass 8 fail 3 skip 1 low  1
    // ================================================================================
    // TEST FAILED
    report_unittest(stream);

    report_cases(stream);

    // report aggregated RAII scopes independently from individual unittest rows.
    report_timescope(stream);

    // sort by time (top 5)
    // --------------------------------------------------------------------------------
    // result|errorcode |test function       |time       |message
    report_testtime(stream, top_count);

    // 3 cases failed
    // --------------------------------------------------------------------------------
    // result|errorcode |desc                            |test function       |time       |message
    report_failed(stream);

    // redisplay – summary is not displayed on the screen when a test case is long
    basic_stream summary;
    compose_summary_line(summary);
    stream << summary;

    if (_total._count_fail) {
        print_fail(stream);
    } else {
        print_pass(stream);
    }

    {
        critical_section_guard guard(_lock);

        //
        // print
        //

        if (_logger) {
            _logger->write(stream);
        } else {
            std::cout << stream;
        }

        //
        // file
        //

        std::ofstream file(constexpr_report, std::ios::trunc);
        file << stream.c_str();
        file.close();
    }

    if (false == export_xml("test-results.xml")) {
        std::cerr << "[test_case] failed to export test-results.xml" << std::endl;
    }
}

void test_case::compose_summary_line(basic_stream& stream) {
    t_stream_binder<basic_stream, console_color> console_colored_stream(stream);
    console_color_t fgcolor = console_color_t::white;

    stream.clear();

    auto advisor = error_advisor::get_instance();
    auto hint_pass = advisor->hintof(error_category_t::error_category_success);
    auto hint_expt = advisor->hintof(error_category_t::error_category_expect_failure);
    auto hint_fail = advisor->hintof(error_category_t::error_category_severe);
    auto hint_skip = advisor->hintof(error_category_t::error_category_not_supported);
    auto hint_triv = advisor->hintof(error_category_t::error_category_trivial);  // error_category_low_security, error_category_warn

    critical_section_guard guard(_lock);

    stream << "# ";
    cprint(console_colored_stream, _concolor, hint_pass->color, fgcolor, hint_pass->testname);
    stream << " " << _total._count_success;
    if (_total._count_expect_failure) {
        stream << " ";
        cprint(console_colored_stream, _concolor, hint_expt->color, fgcolor, hint_expt->testname);
        stream << " " << _total._count_expect_failure;
    }
    if (_total._count_fail) {
        stream << " ";
        cprint(console_colored_stream, _concolor, hint_fail->color, fgcolor, hint_fail->testname);
        stream << " " << _total._count_fail;
    }
    if (_total._count_not_supported) {
        stream << " ";
        cprint(console_colored_stream, _concolor, hint_skip->color, fgcolor, hint_skip->testname);
        stream << " " << _total._count_not_supported;
    }
    if (_total._count_trivial) {
        stream << " ";
        cprint(console_colored_stream, _concolor, hint_triv->color, fgcolor, hint_triv->testname);
        stream << " " << _total._count_trivial;
    }
    stream << "\n";
}

void test_case::report_unittest(basic_stream& stream) {
    t_stream_binder<basic_stream, console_color> console_colored_stream(stream);
    console_color_t fgcolor = console_color_t::white;

    //
    // compose
    //

    auto advisor = error_advisor::get_instance();
    // auto hint_pass = advisor->hintof(error_category_t::error_category_success);
    auto hint_expt = advisor->hintof(error_category_t::error_category_expect_failure);
    auto hint_fail = advisor->hintof(error_category_t::error_category_severe);
    auto hint_skip = advisor->hintof(error_category_t::error_category_not_supported);
    auto hint_triv = advisor->hintof(error_category_t::error_category_trivial);  // error_category_low_security, error_category_warn

    critical_section_guard guard(_lock);

    console_colored_stream << _concolor.turnon().set_style(console_style_t::bold);
    stream.fill(80, '=');
    stream << "\n";
    console_colored_stream << _concolor.set_fgcolor(fgcolor) << constexpr_report;
    stream << "\n";

    for (const auto& testcase : _test_list) {
        auto map_iter = _test_map.find(testcase);
        const test_status_t& status = map_iter->second;
        // A timescope-only label has no unittest rows to display.
        if (status._test_list.empty()) {
            continue;
        }

        stream << "@ " << constexpr_testcase << " \"" << testcase.c_str() << "\" " << constexpr_success << " " << status._test_stat._count_success;
        if (status._test_stat._count_expect_failure) {
            stream << " ";
            cprint(console_colored_stream, _concolor, hint_expt->color, fgcolor, hint_expt->testname);
            stream << " " << status._test_stat._count_expect_failure;
        }
        if (status._test_stat._count_fail) {
            stream << " ";
            cprint(console_colored_stream, _concolor, hint_fail->color, fgcolor, hint_fail->testname);
            stream << " " << status._test_stat._count_fail;
        }
        if (status._test_stat._count_not_supported) {
            stream << " ";
            cprint(console_colored_stream, _concolor, hint_skip->color, fgcolor, hint_skip->testname);
            stream << " " << status._test_stat._count_not_supported;
        }
        if (status._test_stat._count_trivial) {
            stream << " ";
            cprint(console_colored_stream, _concolor, hint_triv->color, fgcolor, hint_triv->testname);
            stream << " " << status._test_stat._count_trivial;
        }
        stream << "\n";

        stream.fill(80, '-');
        stream << "\n";

        dump_list_into_stream(status._test_list, stream);

        stream.fill(80, '-');
        stream << "\n";
    }

    basic_stream summary;
    compose_summary_line(summary);
    stream << summary;

    stream.fill(80, '-');
    stream << "\n";
    if (_total._count_fail) {
        constexpr char constexpr_testfail[] = "TEST FAILED";
        cprint(console_colored_stream, _concolor, console_color_t::red, fgcolor, constexpr_testfail);
        stream << "\n";
    }

    console_colored_stream << _concolor.turnoff();
}

void test_case::report_cases(basic_stream& stream) {
    t_stream_binder<basic_stream, console_color> console_colored_stream(stream);

    //
    // compose
    //

    auto advisor = error_advisor::get_instance();
    auto hint_pass = advisor->hintof(error_category_t::error_category_success);
    auto hint_expt = advisor->hintof(error_category_t::error_category_expect_failure);
    auto hint_fail = advisor->hintof(error_category_t::error_category_severe);
    auto hint_skip = advisor->hintof(error_category_t::error_category_not_supported);
    auto hint_triv = advisor->hintof(error_category_t::error_category_trivial);  // error_category_low_security, error_category_warn

    constexpr char constexpr_brief[] = "brief";
    constexpr char constexpr_case[] = "case";

    critical_section_guard guard(_lock);

    console_colored_stream << _concolor.turnon().set_style(console_style_t::bold);

    stream << constexpr_brief << "\n";
    stream << hint_pass->testname << " " << hint_expt->testname << " " << hint_fail->testname << " " << hint_skip->testname << " " << hint_triv->testname << " "
           << constexpr_case << "\n";

    for (const auto& testcase : _test_list) {
        auto map_iter = _test_map.find(testcase);
        const test_status_t& status = map_iter->second;
        // A timescope-only label has no unittest rows to display.
        if (status._test_list.empty()) {
            continue;
        }

        console_colored_stream << _concolor.turnon();
        if (status._test_stat._count_fail) {
            console_colored_stream << _concolor.set_fgcolor(hint_fail->color);
        } else if (status._test_stat._count_expect_failure) {
            console_colored_stream << _concolor.set_fgcolor(hint_expt->color);
        } else if (status._test_stat._count_not_supported) {
            console_colored_stream << _concolor.set_fgcolor(hint_skip->color);
        } else if (status._test_stat._count_trivial) {
            console_colored_stream << _concolor.set_fgcolor(hint_triv->color);
        } else {
            console_colored_stream << _concolor.set_fgcolor(hint_pass->color);
        }

        stream.println("%4i %4i %4i %4i %4i %s", status._test_stat._count_success, status._test_stat._count_expect_failure, status._test_stat._count_fail,
                       status._test_stat._count_not_supported, status._test_stat._count_trivial, testcase.c_str());

        console_colored_stream << _concolor.set_fgcolor(console_color_t::white);
    }

    stream.fill(80, '-');
    stream << "\n";

    console_colored_stream << _concolor.turnoff();
}

void test_case::report_timescope(basic_stream& stream) {
    critical_section_guard guard(_lock);

    struct report_node_t {
        std::string _label;
        bool _testcase;
        size_t _count;
        struct timespec _elapsed;

        report_node_t() : _testcase(true), _count(0) {
            _elapsed.tv_sec = 0;
            _elapsed.tv_nsec = 0;
        }
    };

    using report_tree_t = t_tree<report_node_t>;
    using report_node = t_treenode<report_node_t>;

    report_tree_t report_tree;
    std::map<std::string, report_node*> node_index;
    bool has_timescope = false;

    auto ensure_node = [&](const std::string& key, const std::string& label, report_node* parent, bool testcase) -> report_node* {
        auto iter = node_index.find(key);
        if (iter != node_index.end()) {
            return iter->second;
        }

        report_node_t data;
        data._label = label;
        constexpr size_t max_label_width = 44;
        if (data._label.size() > max_label_width) {
            data._label.resize(max_label_width - 3);
            data._label += "...";
        }
        data._testcase = testcase;
        report_node* node = report_tree.add_node(data, parent);
        node_index[key] = node;
        return node;
    };

    auto split_path = [](const std::string& path, char delimiter, const std::function<void(const std::string&)>& visit) {
        size_t offset = 0;
        while (offset <= path.size()) {
            size_t end = path.find(delimiter, offset);
            std::string part = path.substr(offset, (std::string::npos == end) ? std::string::npos : end - offset);
            if (false == part.empty()) {
                visit(part);
            }
            if (std::string::npos == end) {
                break;
            }
            offset = end + 1;
        }
    };

    for (const auto& testcase : _test_list) {
        auto map_iter = _test_map.find(testcase);
        if ((map_iter == _test_map.end()) || map_iter->second._timescope_map.empty()) {
            continue;
        }

        has_timescope = true;
        std::string testcase_prefix;
        report_node* testcase_node = nullptr;
        auto add_testcase_part = [&](const std::string& part) {
            if (false == testcase_prefix.empty()) {
                testcase_prefix += ".";
            }
            testcase_prefix += part;
            testcase_node = ensure_node("T:" + testcase_prefix, part, testcase_node, true);
        };
        if (0 == testcase.compare(0, 4, "gpt.")) {
            split_path(testcase, '.', add_testcase_part);
        } else {
            add_testcase_part(testcase);
        }

        const test_status_t& status = map_iter->second;
        for (const auto& scope : status._timescope_map) {
            std::string scope_prefix;
            report_node* parent = testcase_node;
            split_path(scope.first, '/', [&](const std::string& part) {
                if (false == scope_prefix.empty()) {
                    scope_prefix += "/";
                }
                scope_prefix += part;
                parent = ensure_node("S:" + testcase + "|" + scope_prefix, part, parent, false);
            });

            if (parent) {
                parent->get()._count = scope.second._count;
                parent->get()._elapsed = scope.second._elapsed;
            }
        }
    }

    if (false == has_timescope) {
        return;
    }

    stream << "timescope (hierarchical elapsed; child time overlaps parent)\n";
    stream.fill(80, '-');
    stream << "\n";

    std::function<void(report_node*, const std::string&, bool)> render_node;
    render_node = [&](report_node* node, const std::string& prefix, bool last) {
        const report_node_t& item = node->get();
        stream << prefix << (last ? "\\-- " : "+-- ");
        if (true == item._testcase) {
            stream.printf("%s\n", item._label.c_str());
        } else {
            stream.printf("%s [cnt=%zi, elapsed=%lld.%09lds]\n", item._label.c_str(), item._count, static_cast<long long>(item._elapsed.tv_sec), item._elapsed.tv_nsec);
        }

        std::string child_prefix = prefix + (last ? "    " : "|   ");
        auto child = node->_children.begin();
        while (child != node->_children.end()) {
            auto next = child;
            ++next;
            render_node(*child, child_prefix, next == node->_children.end());
            child = next;
        }
    };

    auto root_child = report_tree.root()->_children.begin();
    while (root_child != report_tree.root()->_children.end()) {
        auto next = root_child;
        ++next;
        render_node(*root_child, "", next == report_tree.root()->_children.end());
        root_child = next;
    }

    stream.fill(80, '-');
    stream << "\n";
}

void test_case::report_failed(basic_stream& stream) {
    t_stream_binder<basic_stream, console_color> console_colored_stream(stream);

    error_advisor* advisor = error_advisor::get_instance();
    critical_section_guard guard(_lock);

    if (_total._count_fail) {
        unittest_list_t array;

        console_colored_stream << _concolor.turnon().set_style(console_style_t::bold);

        auto hint_pass = advisor->hintof(error_category_t::error_category_success);
        auto hint_expt = advisor->hintof(error_category_t::error_category_expect_failure);
        auto hint_fail = advisor->hintof(error_category_t::error_category_severe);
        auto hint_skip = advisor->hintof(error_category_t::error_category_not_supported);
        auto hint_triv = advisor->hintof(error_category_t::error_category_trivial);  // error_category_low_security, error_category_warn

        constexpr char constexpr_case[] = "case";

        for (const auto& pair : _test_map) {
            for (const auto& item : pair.second._test_list) {
                auto category = advisor->categoryof(item._result);
                if (error_category_t::error_category_severe == category) {
                    array.push_back(item);
                }
            }
        }

        // dump
        if (array.size()) {
            constexpr char constexpr_failed[] = " case";
            stream << array.size() << constexpr_failed;
            if (array.size() > 1) {
                stream << "s";
            }
            stream << " failed\n";

            stream << hint_pass->testname << " " << hint_expt->testname << " " << hint_fail->testname << " " << hint_skip->testname << " " << hint_triv->testname << " "
                   << constexpr_case << "\n";

            for (const auto& testcase : _test_list) {
                auto map_iter = _test_map.find(testcase);
                const test_status_t& status = map_iter->second;

                if (status._test_stat._count_fail) {
                    stream.println("%4i %4i %4i %4i %4i %s", status._test_stat._count_success, status._test_stat._count_expect_failure, status._test_stat._count_fail,
                                   status._test_stat._count_not_supported, status._test_stat._count_trivial, testcase.c_str());
                }
            }

            // stream.fill(80, '-');
            // stream << "\n";

            dump_list_into_stream(array, stream, testcase_dump_t::testcase_dump_error);

            stream.fill(80, '-');
            stream << "\n";
        }

        console_colored_stream << _concolor.turnoff();
    }
}

void test_case::report_testtime(basic_stream& stream, uint32 top_count) {
    t_stream_binder<basic_stream, console_color> console_colored_stream(stream);

    critical_section_guard guard(_lock);

    // collect pointers to avoid copying unittest_item_t (can be large due to strings).
    std::vector<const unittest_item_t*> items;
    console_colored_stream << _concolor.turnon().set_style(console_style_t::bold);

    for (const auto& pair : _test_map) {
        for (const auto& testitem : pair.second._test_list) {
            items.push_back(&testitem);
        }
    }

    auto by_time_desc = [](const unittest_item_t* a, const unittest_item_t* b) {
        if (a->_time.tv_sec != b->_time.tv_sec) {
            return a->_time.tv_sec > b->_time.tv_sec;
        }
        return a->_time.tv_nsec > b->_time.tv_nsec;
    };

    // top N
    // Note: default is (uint32)-1 meaning "all".
    if ((static_cast<uint32>(-1) != top_count) && (items.size() > top_count)) {
        std::nth_element(items.begin(), items.begin() + top_count, items.end(), by_time_desc);
        items.resize(top_count);
    }
    std::sort(items.begin(), items.end(), by_time_desc);

    // dump and cout
    if (items.size()) {
        constexpr char constexpr_timesort[] = "sort by time (top %zi)\n";
        stream.printf(constexpr_timesort, items.size());

        stream.fill(80, '-');
        stream << "\n";

        unittest_list_t array;
        for (const auto* p : items) {
            array.push_back(*p);  // dump_list_into_stream expects a list of values
        }
        dump_list_into_stream(array, stream);

        stream.fill(80, '-');
        stream << "\n";
    }

    console_colored_stream << _concolor.turnoff();
}

bool test_case::export_xml(const char* filename) {
    if ((nullptr == filename) || ('\0' == filename[0])) {
        return false;
    }

    critical_section_guard guard(_lock);

    xml_writer writer;
    return_t ret = writer.open(filename);
    if (errorcode_t::success != ret) {
        return false;
    }

    auto write = [&ret](return_t status) -> bool {
        if (errorcode_t::success != status) {
            ret = status;
        }
        return errorcode_t::success == ret;
    };
    bool success = true;
    auto write_or_stop = [&write, &success](return_t status) -> bool {
        if (false == write(status)) {
            success = false;
        }
        return success;
    };
    auto format_time = [](double elapsed) -> std::string {
        std::ostringstream stream;
        stream << std::fixed << std::setprecision(9) << elapsed;
        return stream.str();
    };

    error_advisor* advisor = error_advisor::get_instance();
    size_t total_tests = 0;
    size_t total_failures = 0;
    size_t total_skipped = 0;
    double total_time = 0;

    for (const auto& testcase : _test_list) {
        auto iter = _test_map.find(testcase);
        if (_test_map.end() != iter) {
            const test_status_t& status = iter->second;
            total_tests += status._test_list.size();
            total_failures += status._test_stat._count_fail;
            total_skipped += status._test_stat._count_not_supported;
            for (const auto& item : status._test_list) {
                total_time += static_cast<double>(item._time.tv_sec) + static_cast<double>(item._time.tv_nsec) / 1000000000.0;
            }
        }
    }

    if (false == write(writer.start_element("testsuites"))) {
        return false;
    }
    if (false == write(writer.write_attribute("tests", std::to_string(total_tests)))) {
        return false;
    }
    if (false == write(writer.write_attribute("failures", std::to_string(total_failures)))) {
        return false;
    }
    if (false == write(writer.write_attribute("skipped", std::to_string(total_skipped)))) {
        return false;
    }
    if (false == write(writer.write_attribute("time", format_time(total_time)))) {
        return false;
    }

    for (const auto& testcase : _test_list) {
        auto iter = _test_map.find(testcase);
        if ((_test_map.end() != iter) && (false == iter->second._test_list.empty())) {
            const test_status_t& status = iter->second;
            size_t suite_tests = status._test_list.size();
            size_t suite_failures = status._test_stat._count_fail;
            size_t suite_skipped = status._test_stat._count_not_supported;
            double suite_time = 0;
            for (const auto& item : status._test_list) {
                suite_time += static_cast<double>(item._time.tv_sec) + static_cast<double>(item._time.tv_nsec) / 1000000000.0;
            }

            if (false == write_or_stop(writer.start_element("testsuite"))) {
                break;
            }
            if (false == write_or_stop(writer.write_attribute("name", testcase))) {
                break;
            }
            if (false == write_or_stop(writer.write_attribute("tests", std::to_string(suite_tests)))) {
                break;
            }
            if (false == write_or_stop(writer.write_attribute("failures", std::to_string(suite_failures)))) {
                break;
            }
            if (false == write_or_stop(writer.write_attribute("skipped", std::to_string(suite_skipped)))) {
                break;
            }
            if (false == write_or_stop(writer.write_attribute("time", format_time(suite_time)))) {
                break;
            }

            for (const auto& item : status._test_list) {
                auto category = advisor->categoryof(item._result);
                std::string test_name = item._test_function.empty() ? "unnamed" : item._test_function;
                double elapsed = static_cast<double>(item._time.tv_sec) + static_cast<double>(item._time.tv_nsec) / 1000000000.0;

                if (false == write_or_stop(writer.start_element("testcase"))) {
                    break;
                }
                if (false == write_or_stop(writer.write_attribute("classname", testcase))) {
                    break;
                }
                if (false == write_or_stop(writer.write_attribute("name", test_name))) {
                    break;
                }
                if (false == write_or_stop(writer.write_attribute("time", format_time(elapsed)))) {
                    break;
                }

                if (error_category_t::error_category_severe == category) {
                    std::string error_message;
                    advisor->error_message(item._result, error_message);
                    basic_stream error_code;
                    error_code.printf("0x%08x", static_cast<uint32>(item._result));

                    if (false == write_or_stop(writer.start_element("failure"))) {
                        break;
                    }
                    if (false == write_or_stop(writer.write_attribute("message", error_message))) {
                        break;
                    }
                    if (false == write_or_stop(writer.write_attribute("type", error_code.c_str()))) {
                        break;
                    }
                    if (false == write_or_stop(writer.write_text(item._message))) {
                        break;
                    }
                    if (false == write_or_stop(writer.end_element())) {
                        break;
                    }
                } else if (error_category_t::error_category_not_supported == category) {
                    if (false == write_or_stop(writer.start_element("skipped"))) {
                        break;
                    }
                    if (false == write_or_stop(writer.write_attribute("message", item._message))) {
                        break;
                    }
                    if (false == write_or_stop(writer.end_element())) {
                        break;
                    }
                }

                if (false == write_or_stop(writer.end_element())) {
                    break;
                }
            }

            if (false == success) {
                break;
            }
            if (false == write_or_stop(writer.end_element())) {
                break;
            }
        }
    }

    if (false == success) {
        return false;
    }
    if (false == write(writer.end_element())) {
        return false;
    }
    ret = writer.close();
    return errorcode_t::success == ret;
}

int test_case::result() const { return _total._count_fail > 0 ? EXIT_FAILURE : EXIT_SUCCESS; }

void test_case::lock() { _lock.enter(); }

void test_case::unlock() { _lock.leave(); }

void test_case::attach(logger* log) { _logger = log; }

void test_case::print_pass(basic_stream& bs) {
    auto lambda_banner = [&](const char* msg) -> void { bs << ANSI_ESCAPE << "1;" << fggreen << "m" << msg << ANSI_ESCAPE << "0m\n"; };

    // https://doodlenerd.com/web-tool/figlet-generator
    lambda_banner(R"( ____                      )");
    lambda_banner(R"(|  _ \    __ _   ___   ___ )");
    lambda_banner(R"(| |_) |  / _` | / __| / __|)");
    lambda_banner(R"(|  __/  | (_| | \__ \ \__ \)");
    lambda_banner(R"(|_|      \__,_| |___/ |___/)");
    lambda_banner("- hotplace test_case prooved");
}

void test_case::print_fail(basic_stream& bs) {
    auto lambda_banner = [&](const char* msg) -> void { bs << ANSI_ESCAPE << "1;" << fgred << "m" << msg << ANSI_ESCAPE << "0m\n"; };

    // https://doodlenerd.com/web-tool/figlet-generator
    lambda_banner(R"( _____           _   _ )");
    lambda_banner(R"(|  ___|   __ _  (_) | |)");
    lambda_banner(R"(| |_     / _` | | | | |)");
    lambda_banner(R"(|  _|   | (_| | | | | |)");
    lambda_banner(R"(|_|      \__,_| |_| |_|)");
    lambda_banner("- hotplace test_case prooved");
}

}  // namespace hotplace
