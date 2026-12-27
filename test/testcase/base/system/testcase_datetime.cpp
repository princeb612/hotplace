/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_datetime.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <errno.h>
#include <stdarg.h>

#include <cstdlib>
#include <hotplace/test/testcase/base/sample.hpp>
#include <limits>
#include <string>

class datetime_test_stream : public stream_t {
   public:
    size_t printf_calls = 0;

    byte_t* data() const override { return nullptr; }
    uint64 size() const override { return 0; }
    return_t write(const void*, size_t) override { return errorcode_t::success; }
    return_t fill(size_t, char) override { return errorcode_t::success; }
    return_t clear() override { return errorcode_t::success; }
    bool empty() const override { return true; }
    bool occupied() const override { return false; }
    return_t printf(const char*, ...) override {
        ++printf_calls;
        return errorcode_t::success;
    }
    return_t vprintf(const char*, va_list) override {
        ++printf_calls;
        return errorcode_t::success;
    }
    void autoindent(uint8) override {}
    void resize(size_t) override {}
};

#if defined __linux__
static int testcase_datetime_gettimeofday_success(struct timeval* value, struct timezone*) {
    value->tv_sec = 1234;
    value->tv_usec = 567;
    return 0;
}

static int testcase_datetime_gettimeofday_failure(struct timeval* value, struct timezone*) {
    value->tv_sec = 99;
    value->tv_usec = 999;
    errno = EIO;
    return -1;
}

static int testcase_datetime_clock_gettime_success(clockid_t, struct timespec* value) {
    value->tv_sec = 4321;
    value->tv_nsec = 7654321;
    return 0;
}

static int testcase_datetime_clock_gettime_failure(clockid_t, struct timespec* value) {
    value->tv_sec = 99;
    value->tv_nsec = 999;
    errno = ERANGE;
    return -1;
}
#endif

void do_print_datetime(datetime* d) {
    datetime_t t;
    long nsec = 0;

    d->getlocaltime(&t, &nsec);
    _logger->writeln("time %04d-%02d-%02d %02d:%02d:%02d.%ld", t.year, t.month, t.day, t.hour, t.minute, t.second, nsec);
}

void do_apply_timespan(datetime* dt, timespan_t ts) {
    return_t ret = errorcode_t::success;

    _logger->writeln("class datetime");
    do_print_datetime(dt);

    _logger->writeln("class datetime += timespan (%dd, %ds, %dms)", ts.days, ts.seconds, ts.milliseconds);
    datetime dt1(*dt);
    dt1 += ts;
    do_print_datetime(&dt1);

    _logger->writeln("class datetime -= timespan (%dd, %ds, %dms)", ts.days, ts.seconds, ts.milliseconds);
    datetime dt2(dt1);
    dt2 -= ts;
    do_print_datetime(&dt2);

    if (*dt == dt2) {
    } else {
        ret = errorcode_t::mismatch;
    }
    _test_case.test(ret, __FUNCTION__, "datetime operator ==");

    if (*dt != dt2) {
        ret = errorcode_t::mismatch;
    }
    _test_case.test(ret, __FUNCTION__, "datetime operator !=");
}

void test_time() {
    _test_case.begin("datetime");

    timespan_t ts(3, 30, 111);
    long nsec = 0;

    datetime dt1;
    do_apply_timespan(&dt1, ts);

    struct timespec spec;
    dt1.gettimespec(&spec);
    datetime dt2(spec);
    do_apply_timespan(&dt2, ts);

    datetime_t t;
    dt1.getlocaltime(&t, &nsec);
    datetime dt3(t, &nsec);
    do_apply_timespan(&dt3, ts);

    systemtime_t systemtime;
    dt1.getsystemtime(1, &systemtime);
    datetime dt4(dt1);
    do_apply_timespan(&dt4, ts);

    time_t timestamp = time(nullptr);
    datetime dt5(timestamp);
    do_print_datetime(&dt5);
}

void test_timespec() {
    _test_case.begin("datetime");

    std::list<struct timespec> slices;
    struct timespec ts1, ts2, ts3, ts4;
    struct timespec diff;
    struct timespec result;

    ts1.tv_sec = 1;
    ts1.tv_nsec = 999999999;

    ts2.tv_sec = 2;
    ts2.tv_nsec = 899999999;

    ts3.tv_sec = 0;
    ts3.tv_nsec = 100000002;

    ts4.tv_sec = 2;
    ts4.tv_nsec = 777777777;

    slices.push_back(ts1);
    slices.push_back(ts2);
    slices.push_back(ts3);
    slices.push_back(ts4);

    time_diff(diff, ts1, ts2);
    _logger->writeln("diff %zi.%ld", diff.tv_sec, diff.tv_nsec);
    _test_case.assert((0 == diff.tv_sec) && (900000000 == diff.tv_nsec), __FUNCTION__, "time_diff");

    struct timespec begin = {1, 900000000};
    struct timespec end = {2, 900000000};
    time_diff(diff, begin, end);
    _test_case.assert((1 == diff.tv_sec) && (0 == diff.tv_nsec), __FUNCTION__, "time_diff equal nanoseconds");

    end = begin;
    time_diff(diff, begin, end);
    _test_case.assert((0 == diff.tv_sec) && (0 == diff.tv_nsec), __FUNCTION__, "time_diff equal timestamps");

    struct timespec extreme_begin = {std::numeric_limits<time_t>::min(), 0};
    struct timespec extreme_end = {std::numeric_limits<time_t>::max(), 999999999};
    diff = {1, 1};
    return_t diff_ret = time_diff(diff, extreme_begin, extreme_end);
    _test_case.assert((errorcode_t::overflow == diff_ret) && (0 == diff.tv_sec) && (0 == diff.tv_nsec), __FUNCTION__, "time_diff extreme seconds overflow clears output");

    struct timespec malformed_begin = {1, -1};
    struct timespec valid_end = {2, 0};
    diff = {1, 1};
    diff_ret = time_diff(diff, malformed_begin, valid_end);
    _test_case.assert((errorcode_t::invalid_parameter == diff_ret) && (0 == diff.tv_sec) && (0 == diff.tv_nsec), __FUNCTION__, "time_diff rejects negative nanoseconds");

    malformed_begin = {1, 1000000000L};
    diff_ret = time_diff(diff, malformed_begin, valid_end);
    _test_case.assert((errorcode_t::invalid_parameter == diff_ret) && (0 == diff.tv_sec) && (0 == diff.tv_nsec), __FUNCTION__,
                      "time_diff rejects out-of-range nanoseconds");

    begin.tv_nsec = 900000000;
    end.tv_sec = 2;
    end.tv_nsec = 100000000;
    time_diff(diff, begin, end);
    _test_case.assert((0 == diff.tv_sec) && (200000000 == diff.tv_nsec), __FUNCTION__, "time_diff nanosecond borrow");

    datetime arithmetic(begin);
    timespan_t negative_ms(0, 0, -250);
    arithmetic += negative_ms;
    struct timespec adjusted;
    arithmetic.gettimespec(&adjusted);
    _test_case.assert((1 == adjusted.tv_sec) && (650000000 == adjusted.tv_nsec), __FUNCTION__, "datetime add negative milliseconds");

    arithmetic = begin;
    arithmetic -= negative_ms;
    arithmetic.gettimespec(&adjusted);
    _test_case.assert((2 == adjusted.tv_sec) && (150000000 == adjusted.tv_nsec), __FUNCTION__, "datetime subtract negative milliseconds");

    struct timespec near_boundary = {3, 900000000};
    datetime carry(near_boundary);
    timespan_t positive_ms(0, 0, 250);
    carry += positive_ms;
    carry.gettimespec(&adjusted);
    _test_case.assert((4 == adjusted.tv_sec) && (150000000 == adjusted.tv_nsec), __FUNCTION__, "datetime add positive carry");

    carry = near_boundary;
    carry -= positive_ms;
    carry.gettimespec(&adjusted);
    _test_case.assert((3 == adjusted.tv_sec) && (650000000 == adjusted.tv_nsec), __FUNCTION__, "datetime subtract positive borrow");

    const time_t maximum_seconds = std::numeric_limits<time_t>::max();
    const time_t minimum_seconds = std::numeric_limits<time_t>::min();
    struct timespec boundary = {maximum_seconds, 0};
    datetime boundary_datetime(boundary);
    boundary_datetime += timespan_t(0, 1, 0);
    boundary_datetime.gettimespec(&adjusted);
    _test_case.assert((maximum_seconds == adjusted.tv_sec) && (0 == adjusted.tv_nsec), __FUNCTION__, "datetime add seconds overflow preserves value");

    boundary = {minimum_seconds, 0};
    boundary_datetime = boundary;
    boundary_datetime += timespan_t(0, -1, 0);
    boundary_datetime.gettimespec(&adjusted);
    _test_case.assert((minimum_seconds == adjusted.tv_sec) && (0 == adjusted.tv_nsec), __FUNCTION__, "datetime add negative seconds overflow preserves value");

    boundary = {maximum_seconds, 0};
    boundary_datetime = boundary;
    boundary_datetime -= timespan_t(0, -1, 0);
    boundary_datetime.gettimespec(&adjusted);
    _test_case.assert((maximum_seconds == adjusted.tv_sec) && (0 == adjusted.tv_nsec), __FUNCTION__, "datetime subtract negative seconds overflow preserves value");

    boundary = {minimum_seconds, 0};
    boundary_datetime = boundary;
    boundary_datetime -= timespan_t(0, 1, 0);
    boundary_datetime.gettimespec(&adjusted);
    _test_case.assert((minimum_seconds == adjusted.tv_sec) && (0 == adjusted.tv_nsec), __FUNCTION__, "datetime subtract seconds underflow preserves value");

    boundary = {maximum_seconds, 900000000};
    boundary_datetime = boundary;
    boundary_datetime += timespan_t(0, 0, 250);
    boundary_datetime.gettimespec(&adjusted);
    _test_case.assert((maximum_seconds == adjusted.tv_sec) && (900000000 == adjusted.tv_nsec), __FUNCTION__, "datetime add millisecond carry overflow preserves value");

    boundary = {minimum_seconds, 100000000};
    boundary_datetime = boundary;
    boundary_datetime += timespan_t(0, 0, -250);
    boundary_datetime.gettimespec(&adjusted);
    _test_case.assert((minimum_seconds == adjusted.tv_sec) && (100000000 == adjusted.tv_nsec), __FUNCTION__,
                      "datetime add negative millisecond borrow overflow preserves value");

    boundary = {maximum_seconds, 900000000};
    boundary_datetime = boundary;
    boundary_datetime -= timespan_t(0, 0, -250);
    boundary_datetime.gettimespec(&adjusted);
    _test_case.assert((maximum_seconds == adjusted.tv_sec) && (900000000 == adjusted.tv_nsec), __FUNCTION__,
                      "datetime subtract negative millisecond carry overflow preserves value");

    boundary = {minimum_seconds, 100000000};
    boundary_datetime = boundary;
    boundary_datetime -= timespan_t(0, 0, 250);
    boundary_datetime.gettimespec(&adjusted);
    _test_case.assert((minimum_seconds == adjusted.tv_sec) && (100000000 == adjusted.tv_nsec), __FUNCTION__,
                      "datetime subtract millisecond borrow underflow preserves value");

    boundary = {maximum_seconds, 0};
    boundary_datetime = boundary;
    bool interval_updated = boundary_datetime.update_if_elapsed(1);
    boundary_datetime.gettimespec(&adjusted);
    _test_case.assert(!interval_updated && (maximum_seconds == adjusted.tv_sec) && (0 == adjusted.tv_nsec), __FUNCTION__,
                      "datetime update_if_elapsed preserves value on deadline overflow");
    _test_case.assert(!boundary_datetime.elapsed(timespan_t(0, 1, 0)), __FUNCTION__, "datetime elapsed rejects deadline overflow");

    struct timespec interval_start = {};
    return_t interval_clock_ret = system_gettime(CLOCK_REALTIME, interval_start);
    interval_start.tv_sec -= 86401;
    datetime interval_datetime(interval_start);
    interval_updated = interval_datetime.update_if_elapsed(86400001UL);
    interval_datetime.gettimespec(&adjusted);
    _test_case.assert((errorcode_t::success == interval_clock_ret) && interval_updated && (adjusted.tv_sec >= interval_start.tv_sec), __FUNCTION__,
                      "datetime update_if_elapsed splits day and millisecond interval");

    struct timespec clock_value = {1, 1};
    return_t clock_ret = system_gettime(CLOCK_REALTIME, clock_value);
    _test_case.assert((clock_ret == errorcode_t::success) && (clock_value.tv_sec > 0) && (clock_value.tv_nsec >= 0) && (clock_value.tv_nsec < 1000000000L), __FUNCTION__,
                      "system_gettime realtime");

    struct timespec refresh_initial = {123, 456};
    datetime refresh_target(refresh_initial);
    return_t refresh_ret = refresh_target.refresh();
    struct timespec refresh_value = {};
    refresh_target.gettimespec(&refresh_value);
    _test_case.assert((errorcode_t::success == refresh_ret) && (refresh_value.tv_sec > 0) && (refresh_value.tv_nsec >= 0) && (refresh_value.tv_nsec < 1000000000L),
                      __FUNCTION__, "datetime refresh reports realtime success");

#if defined __linux__
    struct timespec fallback_value = {1, 1};
    return_t fallback_ret = hotplace::detail::datetime_linux_clock_gettime(CLOCK_REALTIME, fallback_value, nullptr, testcase_datetime_gettimeofday_success);
    _test_case.assert((errorcode_t::success == fallback_ret) && (1234 == fallback_value.tv_sec) && (567000 == fallback_value.tv_nsec), __FUNCTION__,
                      "Linux realtime fallback without clock_gettime");

    fallback_value = {1, 1};
    fallback_ret = hotplace::detail::datetime_linux_clock_gettime(CLOCK_MONOTONIC, fallback_value, nullptr, testcase_datetime_gettimeofday_success);
    _test_case.assert((errorcode_t::not_supported == fallback_ret) && (0 == fallback_value.tv_sec) && (0 == fallback_value.tv_nsec), __FUNCTION__,
                      "Linux monotonic does not use realtime fallback");

    fallback_value = {1, 1};
    fallback_ret = hotplace::detail::datetime_linux_clock_gettime(CLOCK_REALTIME, fallback_value, nullptr, testcase_datetime_gettimeofday_failure);
    _test_case.assert((EIO == fallback_ret) && (0 == fallback_value.tv_sec) && (0 == fallback_value.tv_nsec), __FUNCTION__,
                      "Linux realtime fallback propagates gettimeofday failure and clears partial output");

    fallback_value = {1, 1};
    fallback_ret =
        hotplace::detail::datetime_linux_clock_gettime(CLOCK_REALTIME, fallback_value, testcase_datetime_clock_gettime_failure, testcase_datetime_gettimeofday_success);
    _test_case.assert((ERANGE == fallback_ret) && (0 == fallback_value.tv_sec) && (0 == fallback_value.tv_nsec), __FUNCTION__,
                      "Linux clock_gettime failure clears partial output");

    fallback_value = {1, 1};
    fallback_ret =
        hotplace::detail::datetime_linux_clock_gettime(CLOCK_MONOTONIC, fallback_value, testcase_datetime_clock_gettime_success, testcase_datetime_gettimeofday_success);
    _test_case.assert((errorcode_t::success == fallback_ret) && (4321 == fallback_value.tv_sec) && (7654321 == fallback_value.tv_nsec), __FUNCTION__,
                      "Linux dynamically resolved clock_gettime path");
#endif

    clock_value = {1, 1};
    clock_ret = system_gettime(CLOCK_MONOTONIC, clock_value);
    bool monotonic_result_valid =
        ((clock_ret == errorcode_t::success) && (clock_value.tv_sec >= 0) && (clock_value.tv_nsec >= 0) && (clock_value.tv_nsec < 1000000000L)) ||
        ((clock_ret == errorcode_t::not_supported) && (0 == clock_value.tv_sec) && (0 == clock_value.tv_nsec));
    _test_case.assert(monotonic_result_valid, __FUNCTION__, "system_gettime monotonic");

#if defined _MSC_VER
    clock_value = {1, 1};
    clock_ret = system_gettime(CLOCK_BOOTTIME, clock_value);
    bool boottime_result_valid =
        ((clock_ret == errorcode_t::success) && (clock_value.tv_sec >= 0) && (clock_value.tv_nsec >= 0) && (clock_value.tv_nsec < 1000000000L)) ||
        ((clock_ret == errorcode_t::not_supported) && (0 == clock_value.tv_sec) && (0 == clock_value.tv_nsec));
    _test_case.assert(boottime_result_valid, __FUNCTION__, "system_gettime boottime");
#endif

    clock_value = {1, 1};
    clock_ret = system_gettime(-1, clock_value);
    _test_case.assert((clock_ret != errorcode_t::success) && (0 == clock_value.tv_sec) && (0 == clock_value.tv_nsec), __FUNCTION__,
                      "system_gettime invalid clock clears output");

    time_sum(result, slices);
    _logger->writeln("sum  %zi.%ld", result.tv_sec, result.tv_nsec);
    _test_case.assert((7 == result.tv_sec) && (777777777 == result.tv_nsec), __FUNCTION__, "time_sum");

    std::list<struct timespec> signed_slices;
    signed_slices.push_back({-2, 500000000});
    signed_slices.push_back({0, -750000000});
    signed_slices.push_back({1, 1500000000});
    return_t sum_ret = time_sum(result, signed_slices);
    _test_case.assert((errorcode_t::success == sum_ret) && (0 == result.tv_sec) && (250000000 == result.tv_nsec), __FUNCTION__,
                      "time_sum signed seconds and nanosecond normalization");

    std::list<struct timespec> overflow_slices;
    overflow_slices.push_back({std::numeric_limits<time_t>::max(), 0});
    overflow_slices.push_back({1, 0});
    result = {1, 1};
    sum_ret = time_sum(result, overflow_slices);
    _test_case.assert((errorcode_t::overflow == sum_ret) && (0 == result.tv_sec) && (0 == result.tv_nsec), __FUNCTION__, "time_sum positive overflow clears output");

    std::list<struct timespec> underflow_slices;
    underflow_slices.push_back({std::numeric_limits<time_t>::min(), 0});
    underflow_slices.push_back({-1, 0});
    result = {1, 1};
    sum_ret = time_sum(result, underflow_slices);
    _test_case.assert((errorcode_t::overflow == sum_ret) && (0 == result.tv_sec) && (0 == result.tv_nsec), __FUNCTION__, "time_sum negative overflow clears output");

    datetime filetime_source(static_cast<time_t>(2147483648LL), nullptr);
    struct timespec filetime_input = {static_cast<time_t>(2147483648LL), 123456700};
    filetime_source = filetime_input;
    filetime_t filetime_value;
    return_t filetime_ret = filetime_source.getfiletime(&filetime_value);
    struct timespec filetime_roundtrip = {};
    if (errorcode_t::success == filetime_ret) {
        filetime_ret = datetime::filetime_to_timespec(filetime_value, filetime_roundtrip);
    }
    _test_case.assert(
        (errorcode_t::success == filetime_ret) && (filetime_input.tv_sec == filetime_roundtrip.tv_sec) && (filetime_input.tv_nsec == filetime_roundtrip.tv_nsec),
        __FUNCTION__, "FILETIME roundtrip beyond signed 32-bit seconds");

    struct timespec pre_epoch_input = {-1, 500000000};
    datetime pre_epoch(pre_epoch_input);
    filetime_ret = pre_epoch.getfiletime(&filetime_value);
    if (errorcode_t::success == filetime_ret) {
        filetime_ret = datetime::filetime_to_timespec(filetime_value, filetime_roundtrip);
    }
    _test_case.assert(
        (errorcode_t::success == filetime_ret) && (pre_epoch_input.tv_sec == filetime_roundtrip.tv_sec) && (pre_epoch_input.tv_nsec == filetime_roundtrip.tv_nsec),
        __FUNCTION__, "FILETIME pre-epoch fractional roundtrip");

    struct timespec before_filetime_epoch = {-11644473601LL, 0};
    datetime before_filetime(before_filetime_epoch);
    filetime_ret = before_filetime.getfiletime(&filetime_value);
    _test_case.assert((errorcode_t::out_of_range == filetime_ret) && (0 == filetime_value.high) && (0 == filetime_value.low), __FUNCTION__,
                      "FILETIME rejects timestamps before its epoch");

    datetime_t millisecond_date(2024, 7, 1, 12, 0, 0, 725);
    struct timespec millisecond_timestamp = {};
    return_t millisecond_ret = datetime::datetime_to_timespec(millisecond_date, millisecond_timestamp);
    datetime millisecond_datetime(millisecond_date);
    struct timespec constructor_timestamp = {};
    millisecond_datetime.gettimespec(&constructor_timestamp);
    _test_case.assert((errorcode_t::success == millisecond_ret) && (725000000 == millisecond_timestamp.tv_nsec) && (725000000 == constructor_timestamp.tv_nsec),
                      __FUNCTION__, "datetime conversion preserves milliseconds");

    datetime_t invalid_millisecond_date(2024, 7, 1, 12, 0, 0, 1000);
    millisecond_ret = datetime::datetime_to_timespec(invalid_millisecond_date, millisecond_timestamp);
    _test_case.assert((errorcode_t::invalid_parameter == millisecond_ret) && (0 == millisecond_timestamp.tv_sec) && (0 == millisecond_timestamp.tv_nsec), __FUNCTION__,
                      "datetime conversion rejects invalid milliseconds");

    std::string previous_tz;
    const char* current_tz = getenv("TZ");
    const bool had_tz = (nullptr != current_tz);
    if (had_tz) {
        previous_tz = current_tz;
    }
#if defined _WIN32 || defined _WIN64
    _putenv_s("TZ", "EST5EDT");
    _tzset();
#else
    setenv("TZ", "EST5EDT", 1);
    tzset();
#endif
    datetime_t summer_date(2024, 7, 1, 12, 0, 0);
    struct timespec summer_timestamp = {};
    return_t dst_ret = datetime::datetime_to_timespec(summer_date, summer_timestamp);
    struct tm summer_local = {};
    if (errorcode_t::success == dst_ret) {
        dst_ret = datetime::timespec_to_tm(1, summer_timestamp, &summer_local);
    }
    _test_case.assert((errorcode_t::success == dst_ret) && (12 == summer_local.tm_hour) && (1 == summer_local.tm_isdst), __FUNCTION__,
                      "local datetime conversion detects daylight saving time");

    datetime_t winter_date(2024, 1, 1, 12, 0, 0);
    struct timespec winter_timestamp = {};
    dst_ret = datetime::datetime_to_timespec(winter_date, winter_timestamp);
    struct tm winter_local = {};
    if (errorcode_t::success == dst_ret) {
        dst_ret = datetime::timespec_to_tm(1, winter_timestamp, &winter_local);
    }
    _test_case.assert((errorcode_t::success == dst_ret) && (12 == winter_local.tm_hour) && (0 == winter_local.tm_isdst), __FUNCTION__,
                      "local datetime conversion detects standard time");

    datetime_t unix_epoch_minus_one(1969, 12, 31, 23, 59, 59);
    struct timespec minus_one_timestamp = {};
    return_t minus_one_ret = datetime::gmtime_to_timespec(unix_epoch_minus_one, minus_one_timestamp);
#if defined _MSC_VER
    _test_case.assert((errorcode_t::success != minus_one_ret) && (0 == minus_one_timestamp.tv_sec) && (0 == minus_one_timestamp.tv_nsec), __FUNCTION__,
                      "MSVC CRT rejects pre-epoch UTC conversion sentinel");
    datetime_t pre_epoch_calendar(1900, 1, 2, 12, 0, 0);
    struct timespec pre_epoch_calendar_ts = {};
    return_t pre_epoch_ret = datetime::gmtime_to_timespec(pre_epoch_calendar, pre_epoch_calendar_ts);
    _test_case.assert((errorcode_t::success != pre_epoch_ret) && (0 == pre_epoch_calendar_ts.tv_sec) && (0 == pre_epoch_calendar_ts.tv_nsec), __FUNCTION__,
                      "MSVC UTC calendar conversion rejects dates before its epoch");
    struct timespec pre_epoch_local_ts = {};
    pre_epoch_ret = datetime::datetime_to_timespec(pre_epoch_calendar, pre_epoch_local_ts);
    _test_case.assert((errorcode_t::success != pre_epoch_ret) && (0 == pre_epoch_local_ts.tv_sec) && (0 == pre_epoch_local_ts.tv_nsec), __FUNCTION__,
                      "MSVC local calendar conversion rejects dates before its epoch");

    datetime_t extended_calendar(3001, 1, 2, 12, 0, 0);
    struct timespec extended_utc_ts = {};
    return_t extended_ret = datetime::gmtime_to_timespec(extended_calendar, extended_utc_ts);
    datetime_t extended_utc_roundtrip;
    if (errorcode_t::success == extended_ret) {
        extended_ret = datetime::timespec_to_datetime(0, extended_utc_ts, &extended_utc_roundtrip);
    }
    _test_case.assert(
        (errorcode_t::success == extended_ret) && (3001 == extended_utc_roundtrip.year) && (1 == extended_utc_roundtrip.month) && (2 == extended_utc_roundtrip.day),
        __FUNCTION__, "MSVC UTC calendar conversion supports extended 64-bit dates");

    struct timespec extended_local_ts = {};
    extended_ret = datetime::datetime_to_timespec(extended_calendar, extended_local_ts);
    datetime_t extended_local_roundtrip;
    if (errorcode_t::success == extended_ret) {
        extended_ret = datetime::timespec_to_datetime(1, extended_local_ts, &extended_local_roundtrip);
    }
    _test_case.assert(
        (errorcode_t::success == extended_ret) && (3001 == extended_local_roundtrip.year) && (1 == extended_local_roundtrip.month) && (2 == extended_local_roundtrip.day),
        __FUNCTION__, "MSVC local calendar conversion supports extended 64-bit dates");
#else
    _test_case.assert((errorcode_t::success == minus_one_ret) && (-1 == minus_one_timestamp.tv_sec) && (0 == minus_one_timestamp.tv_nsec), __FUNCTION__,
                      "POSIX/MinGW UTC conversion accepts valid negative one timestamp");
#endif

    datetime_t normalized_calendar(2024, 2, 30, 12, 0, 0);
    struct timespec normalized_timestamp = {};
    return_t normalized_ret = datetime::gmtime_to_timespec(normalized_calendar, normalized_timestamp);
    datetime_t normalized_result;
    if (errorcode_t::success == normalized_ret) {
        normalized_ret = datetime::timespec_to_datetime(0, normalized_timestamp, &normalized_result);
    }
    _test_case.assert((errorcode_t::success == normalized_ret) && (2024 == normalized_result.year) && (3 == normalized_result.month) && (1 == normalized_result.day),
                      __FUNCTION__, "UTC calendar conversion follows CRT normalization for an out-of-range day");
#if defined _WIN32 || defined _WIN64
    if (had_tz) {
        _putenv_s("TZ", previous_tz.c_str());
    } else {
        _putenv_s("TZ", "");
    }
    _tzset();
#else
    if (had_tz) {
        setenv("TZ", previous_tz.c_str(), 1);
    } else {
        unsetenv("TZ");
    }
    tzset();
#endif

    struct timespec out_of_range = {std::numeric_limits<time_t>::max(), 0};
    struct tm converted_tm;
    memset(&converted_tm, 0x7f, sizeof(converted_tm));
    return_t conversion_ret = datetime::timespec_to_tm(0, out_of_range, &converted_tm);
    _test_case.assert((errorcode_t::success != conversion_ret) && (0 == converted_tm.tm_year) && (0 == converted_tm.tm_mon) && (0 == converted_tm.tm_mday), __FUNCTION__,
                      "timespec_to_tm conversion failure clears output");
    datetime invalid_format_datetime(out_of_range.tv_sec, nullptr);
    basic_stream unchanged_format_output;
    unchanged_format_output << "preserve";
    invalid_format_datetime.format(0, unchanged_format_output);
    _test_case.assert(std::string("preserve") == unchanged_format_output.c_str(), __FUNCTION__, "format leaves destination unchanged when calendar conversion fails");

    datetime_test_stream unchanged_stream_output;
    return_t stream_conversion_ret = invalid_format_datetime.getgmtime(&unchanged_stream_output);
    _test_case.assert((errorcode_t::success != stream_conversion_ret) && (0 == unchanged_stream_output.printf_calls), __FUNCTION__,
                      "getgmtime(stream_t*) propagates conversion failure without writing");

    datetime_t converted_datetime;
    converted_datetime.year = 1;
    conversion_ret = datetime::timespec_to_datetime(0, out_of_range, &converted_datetime);
    _test_case.assert((errorcode_t::success != conversion_ret) && (0 == converted_datetime.year) && (0 == converted_datetime.month) && (0 == converted_datetime.day),
                      __FUNCTION__, "timespec_to_datetime conversion failure clears output");

    systemtime_t converted_systemtime;
    converted_systemtime.year = 1;
    conversion_ret = datetime::timespec_to_systemtime(0, out_of_range, &converted_systemtime);
    _test_case.assert(
        (errorcode_t::success != conversion_ret) && (0 == converted_systemtime.year) && (0 == converted_systemtime.month) && (0 == converted_systemtime.day),
        __FUNCTION__, "timespec_to_systemtime conversion failure clears output");

    struct timespec malformed_timespec = {0, -1};
    struct tm malformed_tm = {};
    long malformed_nsec = 1;
    conversion_ret = datetime::timespec_to_tm(0, malformed_timespec, &malformed_tm, &malformed_nsec);
    _test_case.assert((errorcode_t::invalid_parameter == conversion_ret) && (0 == malformed_tm.tm_year) && (0 == malformed_tm.tm_mon) && (0 == malformed_nsec),
                      __FUNCTION__, "timespec_to_tm rejects malformed nanoseconds");

    const long noncanonical_nsec_values[] = {1000000000L, 1000000001L};
    for (long nsec : noncanonical_nsec_values) {
        struct timespec noncanonical_timespec = {0, nsec};
        struct tm noncanonical_tm = {};
        long noncanonical_output_nsec = 1;
        return_t noncanonical_ret = datetime::timespec_to_tm(0, noncanonical_timespec, &noncanonical_tm, &noncanonical_output_nsec);
        _test_case.assert((errorcode_t::invalid_parameter == noncanonical_ret) && (0 == noncanonical_tm.tm_year) && (0 == noncanonical_output_nsec), __FUNCTION__,
                          "timespec_to_tm rejects nanoseconds at or above one second");

        datetime_t noncanonical_datetime;
        noncanonical_datetime.year = 1;
        noncanonical_ret = datetime::timespec_to_datetime(0, noncanonical_timespec, &noncanonical_datetime);
        _test_case.assert((errorcode_t::invalid_parameter == noncanonical_ret) && (0 == noncanonical_datetime.year), __FUNCTION__,
                          "timespec_to_datetime rejects nanoseconds at or above one second");

        systemtime_t noncanonical_systemtime;
        noncanonical_systemtime.year = 1;
        noncanonical_ret = datetime::timespec_to_systemtime(0, noncanonical_timespec, &noncanonical_systemtime);
        _test_case.assert((errorcode_t::invalid_parameter == noncanonical_ret) && (0 == noncanonical_systemtime.year), __FUNCTION__,
                          "timespec_to_systemtime rejects nanoseconds at or above one second");
    }

    if (sizeof(time_t) > 4) {
        struct timespec lower_out_of_range = {std::numeric_limits<time_t>::min(), 0};
        struct tm lower_converted_tm;
        memset(&lower_converted_tm, 0x7f, sizeof(lower_converted_tm));
        return_t lower_conversion_ret = datetime::timespec_to_tm(0, lower_out_of_range, &lower_converted_tm);
        _test_case.assert(
            (errorcode_t::success != lower_conversion_ret) && (0 == lower_converted_tm.tm_year) && (0 == lower_converted_tm.tm_mon) && (0 == lower_converted_tm.tm_mday),
            __FUNCTION__, "timespec_to_tm lower-range failure clears output");
    }

    datetime_t malformed_datetime;
    malformed_datetime.year = 1;
    conversion_ret = datetime::timespec_to_datetime(0, malformed_timespec, &malformed_datetime);
    _test_case.assert(
        (errorcode_t::invalid_parameter == conversion_ret) && (0 == malformed_datetime.year) && (0 == malformed_datetime.month) && (0 == malformed_datetime.day),
        __FUNCTION__, "timespec_to_datetime rejects malformed nanoseconds");

    systemtime_t malformed_systemtime;
    malformed_systemtime.year = 1;
    conversion_ret = datetime::timespec_to_systemtime(0, malformed_timespec, &malformed_systemtime);
    _test_case.assert(
        (errorcode_t::invalid_parameter == conversion_ret) && (0 == malformed_systemtime.year) && (0 == malformed_systemtime.month) && (0 == malformed_systemtime.day),
        __FUNCTION__, "timespec_to_systemtime rejects malformed nanoseconds");
}

void testcase_datetime() {
    test_time();
    test_timespec();
}
