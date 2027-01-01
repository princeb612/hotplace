/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2017.07.13   Soo Han, Kim        prototype (codename.grape Revision 288)
 * 2023.08.15   Soo Han, Kim        reboot - assert, test, report (codename.hotplace Revision 9)
 * 2023.08.25   Soo Han, Kim        time control - reset, pause, resume (codename.hotplace Revision 97)
 * 2023.08.28   Soo Han, Kim        test_case_notimecheck (RAII) (codename.hotplace Revision 125)
 * 2024.03.25   Soo Han, Kim        failed section (codename.hotplace Revision 476)
 * 2024.05.20   Soo Han, Kim        logger integration (codename.hotplace Revision 534)
 * 2025.01.04   Soo Han, Kim        negative test - nassert, ntest (codename.hotplace Revision 681)
 * 2026.05.09   Soo Han, Kim        figlet (codename.hotplace Revision 985)
 * 2026.09.09   Soo Han, Kim        return EXIT_SUCCESS or EXIT_FAILURE (codename.hotplace Revision 1076)
 * 2026.12.10   Soo Han, Kim        timescope elapsed-time instrumentation
 *
 */

#ifndef __HOTPLACE_SDK_BASE_UNITEST_TESTCASE__
#define __HOTPLACE_SDK_BASE_UNITEST_TESTCASE__

#include <time.h>

#include <hotplace/sdk/base/charset.hpp>
#include <hotplace/sdk/base/error.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/syntax.hpp>
#include <hotplace/sdk/base/types.hpp>
#include <hotplace/sdk/base/unittest/console_color.hpp>
#include <hotplace/sdk/base/unittest/logger.hpp>
#include <list>
#include <map>
#include <string>
#include <vector>

namespace hotplace {

/**
 * @brief   unit test
 * @desc
 *  report example
 *    part of pseudo code
 *      int main (void)
 *      {
 *          test_case _test_case;
 *          _test_case.begin ("test case 1");
 *          _test_case.test (return_code, __FUNCTION__, "case 1 desc1");
 *          _test_case.test (return_code, __FUNCTION__, "case 1 desc2");
 *          _test_case.begin ("test case 2");
 *          _test_case.test (return_code, __FUNCTION__, "case 2 desc1");
 *          _test_case.test (return_code, __FUNCTION__, "case 2 desc2");
 *          _test_case.report ();
 *          return _test_case.result ();
 *      }
 *    part of report
 *      test case 1 | passfail
 *      passfail | errorcode | function | time | case 1 desc1
 *      passfail | errorcode | function | time | case 1 desc2
 *      test case 2 | passfail
 *      passfail | errorcode | function | time | case 2 desc1
 *      passfail | errorcode | function | time | case 2 desc2
 *      success / fail
 *
 *  time check
 *    case1
 *      test_case _test_case;   // reset
 *      _test_case.test (..);   // check time
 *    case2
 *      test_case _test_case;   // reset
 *      _test_case.begin (...); // reset, same in start method
 *      _test_case.test (..);   // check time, same in assert method
 *    case3
 *      test_case _test_case;   // reset
 *      _test_case.begin (...); // reset, same in start method
 *      _test_case.assert (..); // check time, same in assert method
 * @remarks
 *      MSVC variable arguments ambiguity ... / va_list
 *      so, prefixed 'v' to functions that use the va_list parameter
 */
class HOTPLACE_BASE_API test_case {
   public:
    test_case();

    /**
     * @brief   test group
     * @param[in] case_name - (const char*)
     * @desc    reset stopwatch
     */
    void begin(const char* case_name, ...);
    void begin(const std::string& case_name);
    /**
     * @brief   reset timer
     * @desc    to capture first unittest-time in thread, call reset_time at each thread startup code
     */
    void reset_time();
    /**
     * @brief   pause timer
     */
    void pause_time();
    /**
     * @brief   resume timer
     */
    void resume_time();
    /**
     * @brief   test
     * @param[in] expect - (bool)
     * @param[in] test_function - (const char*)
     * @param[in] message - (const char* optional)
     * @desc    check result and time
     * @remarks
     */
    void assert(bool expect, const char* test_function, const char* message, ...);
    void vassert(bool expect, const char* test_function, const char* message, va_list ap);
    /**
     * @brief   expect failure
     */
    void nassert(bool expect, const char* test_function, const char* message, ...);
    void vnassert(bool expect, const char* test_function, const char* message, va_list ap);
    /**
     * @brief   test
     * @param[in] result - (return_t)
     * @param[in] test_function - (const char*)
     * @param[in] message - (const char* optional)
     * @desc    check result and time
     */
    void test(return_t result, const char* test_function, const char* message, ...);
    void vtest(return_t result, const char* test_function, const char* message, va_list ap);
    /**
     * @brief   expect failure
     */
    void ntest(return_t result, const char* test_function, const char* message, ...);
    void vntest(return_t result, const char* test_function, const char* message, va_list ap);
    /**
     * @brief   report
     * @param[in] top_count - (uint32 optional) oder by test-time, and list top
     */
    void report(uint32 top_count = -1);
    bool export_xml(const char* filename);
    void report_timescope(basic_stream& stream);
    /**
     * @brief   result indicator
     * @return
     *          EXIT_SUCCESS 0
     *          EXIT_FAILURE 1
     */
    int result() const;

    void lock();
    void unlock();

    void attach(logger* log);

    // https://doodlenerd.com/web-tool/figlet-generator
    void print_pass(basic_stream& bs);
    void print_fail(basic_stream& bs);

   private:
    typedef struct _unittest_item_t {
        return_t _result;
        std::string _test_function;
        std::string _message;
        struct timespec _time;

        _unittest_item_t() : _result(0) {}
    } unittest_item_t;
    typedef std::list<unittest_item_t> unittest_list_t;
    typedef struct _test_stat_t {
        uint32 _count_success;
        uint32 _count_expect_failure;
        uint32 _count_fail;
        uint32 _count_not_supported;
        uint32 _count_low_security;
        uint32 _count_trivial;
        _test_stat_t() : _count_success(0), _count_expect_failure(0), _count_fail(0), _count_not_supported(0), _count_low_security(0), _count_trivial(0) {}
    } test_stat_t;
    typedef std::list<struct timespec> time_slice_t;
    typedef struct _timescope_stat_t {
        size_t _count;
        struct timespec _elapsed;
        _timescope_stat_t() : _count(0) {
            _elapsed.tv_sec = 0;
            _elapsed.tv_nsec = 0;
        }
    } timescope_stat_t;
    typedef std::map<std::string, timescope_stat_t> timescope_map_t;
    typedef struct _timescope_frame_t {
        std::string _testcase;
        std::string _path;
    } timescope_frame_t;
    typedef std::vector<timescope_frame_t> timescope_stack_t;
    typedef std::map<arch_t, timescope_stack_t> timescope_stack_per_thread_t;
    typedef struct _test_status_t {
        unittest_list_t _test_list;
        test_stat_t _test_stat;
        timescope_map_t _timescope_map;

        _test_status_t() {}
    } test_status_t;

    typedef std::list<std::string> unittest_index_t;             /* ordered test cases */
    typedef std::map<std::string, test_status_t> unittest_map_t; /* pair (test case, test_status_t) */
    typedef std::map<arch_t, std::string> testcase_per_thread_t;
    typedef std::map<arch_t, bool> time_flag_per_thread_t;
    typedef std::map<arch_t, struct timespec> timestamp_per_thread_t;
    typedef std::map<arch_t, time_slice_t> time_slice_per_thread_t;

   protected:
    void report_unittest(basic_stream& stream);
    void report_cases(basic_stream& stream);
    void report_failed(basic_stream& stream);
    void report_testtime(basic_stream& stream, uint32 top_count = -1);
    void compose_summary_line(basic_stream& stream);

    enum testcase_dump_t {
        testcase_dump_error = (1 << 0),
    };
    void dump_list_into_stream(const unittest_list_t& array, basic_stream& stream, uint32 flags = 0);

    void check_time(struct timespec& time);

   private:
    friend class timescope;
    void record_timescope(const std::string& testcase, const std::string& name, const struct timespec& elapsed);

    critical_section _lock;
    console_color _concolor;
    unittest_index_t _test_list;
    unittest_map_t _test_map;
    test_stat_t _total;

    testcase_per_thread_t _testcase_per_threads;
    time_flag_per_thread_t _time_flag_per_threads;
    timestamp_per_thread_t _timestamp_per_threads;
    time_slice_per_thread_t _time_slice_per_threads;
    timescope_stack_per_thread_t _timescope_stack_per_threads;

    logger* _logger;
};

/**
 * @brief   measure a named execution scope and accumulate elapsed time by testcase.
 * @remarks The testcase name is captured at construction. The referenced test_case
 *          must outlive the timescope object.
 */
class HOTPLACE_BASE_API timescope {
   public:
    timescope(test_case& tc, const char* name);
    timescope(test_case& tc, const std::string& name);
    ~timescope();

    timescope(const timescope&) = delete;
    timescope& operator=(const timescope&) = delete;

   private:
    test_case* _tc;
    arch_t _thread_id;
    std::string _testcase;
    std::string _name;
    std::string _path;
    struct timespec _started;
};

/**
 * @example
 *  // as-is
 *      _test_case.pause_time ();
 *      // do not count time this code block
 *      _test_case.resume_time ();
 *  // replace
 *      {
 *          test_case_notimecheck block (_test_case);
 *          // do not count time this code block
 *      }
 */
class HOTPLACE_BASE_API test_case_notimecheck {
   public:
    test_case_notimecheck(test_case& tc) {
        tc.pause_time();
        _tc = &tc;
    }
    ~test_case_notimecheck() { _tc->resume_time(); }
    test_case* _tc;
};

}  // namespace hotplace

#endif
