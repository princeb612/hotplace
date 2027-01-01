/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_unittest.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <cstdio>
#include <fstream>
#include <hotplace/test/testcase/base/sample.hpp>
#include <iterator>
#include <string>

struct timescope_thread_context {
    test_case* tc;
    const char* testcase;
    const char* name;
};

return_t timescope_thread_routine(void* param) {
    timescope_thread_context* context = reinterpret_cast<timescope_thread_context*>(param);
    context->tc->begin(context->testcase);
    for (int i = 0; i < 2; ++i) {
        timescope scope(*context->tc, context->name);
        msleep(10);
    }
    return errorcode_t::success;
}

void test_timescope(test_case& tc) {
    tc.begin("timescope_interleaved");
    {
        timescope scope(tc, "phase");
        msleep(10);
    }

    tc.begin("timescope_other");
    {
        timescope scope(tc, "other");
        msleep(10);
    }

    tc.begin("timescope_notimecheck");
    {
        test_case_notimecheck notimecheck(tc);
        timescope scope(tc, "during_notimecheck");
        msleep(10);
    }

    tc.begin("timescope_nested");
    {
        timescope outer(tc, "outer");
        {
            timescope inner(tc, "inner");
            msleep(10);
        }
    }

    tc.begin("timescope_interleaved");
    {
        timescope scope(tc, "phase");
        msleep(10);
    }

    timescope_thread_context context1 = {&tc, "timescope_concurrent", "worker"};
    timescope_thread_context context2 = {&tc, "timescope_concurrent", "worker"};
    thread worker1(timescope_thread_routine, &context1);
    thread worker2(timescope_thread_routine, &context2);
    worker1.start();
    worker2.start();
    worker1.join();
    worker2.join();

    tc.begin("timescope_concurrent_blah_blah_blah_blah_blah_blah_blah_blah_blah");
    {
        timescope scope(tc, "worker");
        msleep(10);
    }

    tc.begin("gpt.timescope_group.parent");
    {
        timescope scope(tc, "parent_scope");
        msleep(1);
    }
    tc.begin("gpt.timescope_group.parent.child");
    {
        timescope scope(tc, "child_scope");
        msleep(1);
    }
    tc.begin("TLS 1.3 descriptive testcase");
    {
        timescope scope(tc, "version_scope");
        msleep(1);
    }

    // Verify the hierarchical report without invoking a nested full report.
    tc.begin("timescope assertions");
    basic_stream scope_report;
    tc.report_timescope(scope_report);
    std::string report_content = scope_report.c_str();
    auto find_line = [&report_content](const std::string& label) -> std::string {
        size_t offset = 0;
        while (offset < report_content.size()) {
            size_t line_end = report_content.find('\n', offset);
            std::string line = report_content.substr(offset, (std::string::npos == line_end) ? std::string::npos : line_end - offset);
            if (std::string::npos != line.find(label)) {
                return line;
            }
            if (std::string::npos == line_end) {
                break;
            }
            offset = line_end + 1;
        }
        return std::string();
    };

    tc.assert(std::string::npos != find_line("phase [cnt=2").find("phase [cnt=2"), __FUNCTION__, "same testcase timescope accumulation");
    tc.assert(std::string::npos != find_line("other [cnt=1").find("other [cnt=1"), __FUNCTION__, "interleaved testcase attribution");
    tc.assert(std::string::npos != find_line("during_notimecheck [cnt=1").find("during_notimecheck [cnt=1"), __FUNCTION__, "timescope independent of testcase pause");
    std::string outer_line = find_line("outer [cnt=1");
    std::string inner_line = find_line("inner [cnt=1");
    tc.assert(false == outer_line.empty(), __FUNCTION__, "nested outer timescope");
    tc.assert(false == inner_line.empty(), __FUNCTION__, "nested inner timescope");
    auto branch_position = [](const std::string& line) -> size_t {
        size_t branch = line.find("+--");
        size_t last = line.find("\\--");
        if (std::string::npos == branch) {
            branch = last;
        } else if ((std::string::npos != last) && (last < branch)) {
            branch = last;
        }
        return branch;
    };
    tc.assert(branch_position(inner_line) > branch_position(outer_line), __FUNCTION__, "nested scope indentation");
    tc.assert(std::string::npos != find_line("worker [cnt=4").find("worker [cnt=4"), __FUNCTION__, "concurrent timescope accumulation");
    std::string parent_scope_line = find_line("parent_scope [cnt=1");
    std::string child_scope_line = find_line("child_scope [cnt=1");
    tc.assert(branch_position(child_scope_line) > branch_position(parent_scope_line), __FUNCTION__, "dotted testcase hierarchy");
    tc.assert(false == find_line("TLS 1.3 descriptive testcase").empty(), __FUNCTION__, "preserve dotted version text in descriptive testcase");
    tc.assert(std::string::npos != report_content.find("timescope_concurrent_blah_blah_blah_blah_..."), __FUNCTION__, "long testcase name truncation");
    tc.assert(std::string::npos != report_content.find("timescope (hierarchical elapsed; child time overlaps parent)"), __FUNCTION__,
              "timescope hierarchy report header");
}

void test_xml_writer(test_case& tc) {
    tc.begin("xml_writer");

    const char* filename = "xml-writer-test.xml";
    xml_writer writer;
    return_t ret = writer.open(filename);
    if (errorcode_t::success == ret) {
        ret = writer.start_element("root");
    }
    return_t duplicate_attribute = errorcode_t::success;
    if (errorcode_t::success == ret) {
        ret = writer.write_attribute("quoted", "\"<&>'");
    }
    if (errorcode_t::success == ret) {
        duplicate_attribute = writer.write_attribute("quoted", "duplicate");
    }
    if (errorcode_t::success == ret) {
        ret = writer.write_element("text", "A&B <C>");
    }
    if (errorcode_t::success == ret) {
        ret = writer.start_element("nested");
    }
    if (errorcode_t::success == ret) {
        ret = writer.end_element();
    }
    if (errorcode_t::success == ret) {
        ret = writer.end_element();
    }
    if (errorcode_t::success == ret) {
        ret = writer.close();
    }

    tc.test(ret, __FUNCTION__, "write nested XML with escaped text and attributes");

    std::ifstream file(filename, std::ios::in | std::ios::binary);
    std::string content;
    if (file.is_open()) {
        content.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
        file.close();
    }

    tc.assert(std::string::npos != content.find("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"), __FUNCTION__, "XML declaration");
    tc.assert(std::string::npos != content.find("quoted=\"&quot;&lt;&amp;&gt;&apos;\""), __FUNCTION__, "attribute escaping");
    tc.assert(errorcode_t::invalid_parameter == duplicate_attribute, __FUNCTION__, "reject duplicate attributes");
    tc.assert(std::string::npos != content.find("A&amp;B &lt;C&gt;"), __FUNCTION__, "text escaping");
    tc.assert(std::string::npos != content.find("<nested/>"), __FUNCTION__, "empty element");

    std::remove(filename);
}

void test_testcase() {
    const OPTION& option = _cmdline->value();

    _test_case.begin("test_case");
    _test_case.test(errorcode_t::success, "function1", "case desc 1");  // pass
    // _test_case.test(errorcode_t::invalid_parameter, "function2", "case desc 2 - intentional fail");  // fail
    _test_case.test(errorcode_t::not_supported, "function3", "case desc 4");  // skip
    _test_case.test(errorcode_t::low_security, "function4", "case desc 5");   // low

    if (option.flags & option_notimecheck) {
        test_case_notimecheck notimecheck(_test_case);
        _logger->consoleln("pause, resume and estimate time");
        msleep(1000);
    }

    _test_case.test(errorcode_t::success, "function5", "case 1 desc 1");  // pass
    // _test_case.test(errorcode_t::failed, "function6", "case 1 desc 2 - intentional fail");  // fail

    _test_case.test(errorcode_t::success, "function7", "case 2 desc 1");  // pass
    _test_case.assert(true, "function8", "case 2 desc 2");                // pass
    // _test_case.assert(false, "function9", "case 2 desc 3 - intentional fail");  // fail

    const char* msg1 = "MSVC variable arguments ambiguity problem";
    _test_case.assert(true, "function10", "case 3 %s", msg1 ? msg1 : "");

    // return_t ret = _test_case.result();
    // _test_case.assert(errorcode_t::success != ret, __FUNCTION__, "result");
}

return_t function_always_fail() { return errorcode_t::internal_error; }

void test_fail() {
    _test_case.begin("test_case");
    return_t ret = errorcode_t::success;
    int test = 0;
    __try2 {
        ret = function_always_fail();
        __leave2_if_fail(ret);

        test = 1;
    }
    __finally2 { _test_case.assert(0 == test, __FUNCTION__, "__leave2_if_fail"); }
}

void test_trace() {
    _test_case.begin("test_case");
    return_t ret = errorcode_t::success;
    __try2 {
        ret = function_always_fail();
        if (errorcode_t::success != ret) {
            __leave2_trace(ret);  // PDB
        }
    }
    __finally2 { _test_case.assert(true, __FUNCTION__, "__leave2_trace"); }
}

void test_try_leave() {
    _test_case.begin("test_case");
    return_t ret = errorcode_t::success;

    __try2 {
        ret = function_always_fail();
        if (errorcode_t::success != ret) {
            __leave2_tracef(ret, "%s %f %d %s", "debugging formatted message here", 3.14, 3, "phi");
        }
    }
    __finally2 { _test_case.assert(true, __FUNCTION__, "__leave2_tracef"); }
}

void test_error() {
    _test_case.begin("test_case");
    error_advisor* advisor = error_advisor::get_instance();
    std::string code;
    std::string message;
    return_t ret = errorcode_t::invalid_parameter;
    advisor->error_code(ret, code);
    advisor->error_message(ret, message);
    _logger->writeln("code    %08x %s", ret, code.c_str());
    _logger->writeln("message %08x %s", ret, message.c_str());
}

void test_except() {
    _test_case.begin("test_case");
    int* pointer = nullptr;
    *pointer = 1;
}

void testcase_unittest() {
    test_xml_writer(_test_case);
    test_testcase();
    test_fail();
    test_trace();
    test_try_leave();
    test_error();
    test_timescope(_test_case);
}
