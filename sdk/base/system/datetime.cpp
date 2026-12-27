/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   datetime.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2002.10.23   Soo Han, Kin        codename.hush2002
 * 2023.08.15   Soo Han, Kin        added : stopwatch
 * 2026.10.05   Soo Han and Gemini  fixed operator +=, -= (hotplace revision 1098)
 *
 */

#include <hotplace/sdk/base/basic/valist.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/datetime.hpp>
#if defined __linux__
#include <dlfcn.h>
#include <sys/time.h>
#include <unistd.h>
#endif
#include <errno.h>
#include <time.h>

#include <limits>

namespace hotplace {

static const uint64 FILETIME_EPOCH_OFFSET = 116444736000000000ULL;
static const uint64 FILETIME_TICKS_PER_SECOND = 10000000ULL;

static return_t datetime_timespec_to_filetime_ticks(const struct timespec& ts, uint64& ticks) {
    ticks = 0;
    if ((ts.tv_nsec < 0) || (ts.tv_nsec >= 1000000000L)) {
        return errorcode_t::invalid_parameter;
    }

    const uint64 fraction = static_cast<uint64>(ts.tv_nsec / 100);
    const int64 seconds = static_cast<int64>(ts.tv_sec);
    if (seconds >= 0) {
        const uint64 positive = static_cast<uint64>(seconds);
        const uint64 maximum = std::numeric_limits<uint64>::max();
        if (positive > ((maximum - FILETIME_EPOCH_OFFSET - fraction) / FILETIME_TICKS_PER_SECOND)) {
            return errorcode_t::overflow;
        }
        ticks = FILETIME_EPOCH_OFFSET + positive * FILETIME_TICKS_PER_SECOND + fraction;
    } else {
        const uint64 magnitude = static_cast<uint64>(-(seconds + 1)) + 1;
        const uint64 epoch_seconds = FILETIME_EPOCH_OFFSET / FILETIME_TICKS_PER_SECOND;
        if (magnitude > epoch_seconds) {
            return errorcode_t::out_of_range;
        }
        ticks = FILETIME_EPOCH_OFFSET - magnitude * FILETIME_TICKS_PER_SECOND + fraction;
    }
    return errorcode_t::success;
}

static return_t datetime_filetime_ticks_to_timespec(uint64 ticks, struct timespec& ts) {
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (ticks >= FILETIME_EPOCH_OFFSET) {
        const uint64 delta = ticks - FILETIME_EPOCH_OFFSET;
        const uint64 seconds = delta / FILETIME_TICKS_PER_SECOND;
        if (seconds > static_cast<uint64>(std::numeric_limits<time_t>::max())) {
            return errorcode_t::out_of_range;
        }
        ts.tv_sec = static_cast<time_t>(seconds);
        ts.tv_nsec = static_cast<long>((delta % FILETIME_TICKS_PER_SECOND) * 100);
    } else {
        const uint64 magnitude = FILETIME_EPOCH_OFFSET - ticks;
        const uint64 whole = magnitude / FILETIME_TICKS_PER_SECOND;
        const uint64 remainder = magnitude % FILETIME_TICKS_PER_SECOND;
        const int64 seconds = -static_cast<int64>(whole) - ((0 != remainder) ? 1 : 0);
        if (seconds < static_cast<int64>(std::numeric_limits<time_t>::min())) {
            return errorcode_t::out_of_range;
        }
        ts.tv_sec = static_cast<time_t>(seconds);
        ts.tv_nsec = static_cast<long>((0 != remainder) ? (FILETIME_TICKS_PER_SECOND - remainder) * 100 : 0);
    }
    return errorcode_t::success;
}

static return_t datetime_calendar_to_timespec(int mode, struct tm& tm, struct timespec& ts) {
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    errno = 0;

    time_t value = static_cast<time_t>(-1);
    if (0 == mode) {
#if defined _WIN32 || defined _WIN64
        value = _mkgmtime(&tm);
#elif defined __linux__
        value = timegm(&tm);
#else
        return errorcode_t::not_supported;
#endif
    } else if (1 == mode) {
        value = mktime(&tm);
    } else {
        return errorcode_t::invalid_parameter;
    }

    if (static_cast<time_t>(-1) == value) {
        if (0 != errno) {
            return errno;
        }
#if defined _MSC_VER
        // The MSVC CRT calendar conversion range starts at 1970-01-01, so -1
        // is only its failure sentinel. POSIX timegm(), in contrast, can
        // represent the valid instant 1969-12-31 23:59:59 when errno is zero.
        return errorcode_t::out_of_range;
#endif
    }
    ts.tv_sec = value;
    return errorcode_t::success;
}

static inline bool datetime_adjust_timespec(struct timespec& value, const timespan_t& ts, bool subtract);

datetime::datetime() {
    _timespec = {0, 0};
    refresh();
}

datetime::datetime(const datetime& other) { _timespec = other._timespec; }

datetime::datetime(const time_t& t, long* nsec) {
    _timespec.tv_sec = t;
    _timespec.tv_nsec = (nsec) ? *nsec : 0;
}

datetime::datetime(const struct timespec& ts) { _timespec = ts; }

datetime::datetime(const datetime_t& dt, long* nsec) {
    return_t ret = datetime_to_timespec(dt, _timespec);
    if ((errorcode_t::success == ret) && (nullptr != nsec)) {
        _timespec.tv_nsec = *nsec;
    }
}

datetime::datetime(const filetime_t& ft) { filetime_to_timespec(ft, _timespec); }

datetime::datetime(const systemtime_t& st) { systemtime_to_timespec(st, _timespec); }

datetime::~datetime() {}

void datetime::update() { refresh(); }

return_t datetime::refresh() {
    struct timespec current = {};
    return_t ret = system_gettime(CLOCK_REALTIME, current);
    if (errorcode_t::success == ret) {
        _timespec = current;
    }
    return ret;
}

bool datetime::update_if_elapsed(unsigned long msecs) {
    struct timespec current = {};
    if (errorcode_t::success != system_gettime(CLOCK_REALTIME, current)) {
        return false;
    }

    const uint64 milliseconds = static_cast<uint64>(msecs);
    const uint64 days = milliseconds / (24ULL * 60 * 60 * 1000);
    if (days > static_cast<uint64>(std::numeric_limits<int32>::max())) {
        return false;
    }
    const uint64 remainder = milliseconds % (24ULL * 60 * 60 * 1000);
    const timespan_t ts(static_cast<int32>(days), static_cast<int32>(remainder / 1000), static_cast<int32>(remainder % 1000));

    struct timespec deadline = _timespec;
    if (!datetime_adjust_timespec(deadline, ts, false)) {
        return false;
    }

    datetime now(current);
    datetime temp(deadline);
    if (now >= temp) {
        _timespec = current;
        return true;
    }
    return false;
}

bool datetime::elapsed(timespan_t ts) const {
    struct timespec current = {};
    if (errorcode_t::success != system_gettime(CLOCK_REALTIME, current)) {
        return false;
    }

    struct timespec deadline = _timespec;
    if (!datetime_adjust_timespec(deadline, ts, false)) {
        return false;
    }

    datetime now(current);
    datetime temp(deadline);
    return now > temp;
}

return_t datetime::gettimespec(struct timespec* ts) const {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == ts) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        *ts = _timespec;
    }
    __finally2 {}
    return ret;
}

return_t datetime::gettime(struct tm* tm, long* nsec) const { return getlocaltime(tm, nsec); }

return_t datetime::getlocaltime(struct tm* tm, long* nsec) const {
    return_t ret = errorcode_t::success;

    ret = timespec_to_tm(1, _timespec, tm, nsec);
    return ret;
}

return_t datetime::getgmtime(struct tm* tm, long* nsec) const {
    return_t ret = errorcode_t::success;

    ret = timespec_to_tm(0, _timespec, tm, nsec);
    return ret;
}

return_t datetime::gettime(datetime_t* dt, long* nsec) const { return getlocaltime(dt, nsec); }

return_t datetime::getlocaltime(datetime_t* dt, long* nsec) const {
    return_t ret = errorcode_t::success;

    ret = timespec_to_datetime(1, _timespec, dt, nsec);
    return ret;
}

return_t datetime::getgmtime(datetime_t* dt, long* nsec) const {
    return_t ret = errorcode_t::success;

    ret = timespec_to_datetime(0, _timespec, dt, nsec);
    return ret;
}

return_t datetime::getgmtime(stream_t* stream) const {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        datetime_t dt;
        ret = getgmtime(&dt);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        stream->printf("%04d-%02d-%02dT%02d:%02d:%02dZ", dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second);
    }
    __finally2 {}
    return ret;
}

return_t datetime::getfiletime(filetime_t* ft) const {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == ft) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        uint64 ticks = 0;
        ret = datetime_timespec_to_filetime_ticks(_timespec, ticks);
        if (errorcode_t::success != ret) {
            *ft = filetime_t();
            __leave2;
        }
        ft->low = static_cast<uint32>(ticks & 0xFFFFFFFFULL);
        ft->high = static_cast<uint32>(ticks >> 32);
    }
    __finally2 {}
    return ret;
}

return_t datetime::getsystemtime(int mode, systemtime_t* ft) const {
    return_t ret = errorcode_t::success;

    ret = timespec_to_systemtime(mode, _timespec, ft);
    return ret;
}

datetime& datetime::operator=(const time_t& timestamp) {
    _timespec.tv_sec = timestamp;
    _timespec.tv_nsec = 0;
    return *this;
}

datetime& datetime::operator=(const struct timespec& ts) {
    _timespec = ts;
    return *this;
}

datetime& datetime::operator=(const filetime_t& ft) {
    filetime_to_timespec(ft, _timespec);
    return *this;
}

datetime& datetime::operator=(const systemtime_t& st) {
    systemtime_to_timespec(st, _timespec);
    return *this;
}

datetime& datetime::operator>>(struct timespec& ts) {
    ts = _timespec;
    return *this;
}

datetime& datetime::operator>>(filetime_t& ft) {
    getfiletime(&ft);
    return *this;
}

datetime& datetime::operator>>(systemtime_t& st) {
    getsystemtime(1, &st);
    return *this;
}

bool datetime::operator==(const datetime& rh) const {
    bool ret = false;

    if ((_timespec.tv_sec == rh._timespec.tv_sec) && (_timespec.tv_nsec == rh._timespec.tv_nsec)) {
        ret = true;
    }
    return ret;
}

bool datetime::operator!=(const datetime& rh) const {
    bool ret = false;

    if ((_timespec.tv_sec != rh._timespec.tv_sec) || (_timespec.tv_nsec != rh._timespec.tv_nsec)) {
        ret = true;
    }
    return ret;
}

bool datetime::operator>=(const datetime& other) const {
    bool ret = false;

    if (_timespec.tv_sec > other._timespec.tv_sec) {
        ret = true;
    } else if ((_timespec.tv_sec == other._timespec.tv_sec) && (_timespec.tv_nsec >= other._timespec.tv_nsec)) {
        ret = true;
    }

    return ret;
}

bool datetime::operator>(const datetime& other) const {
    bool ret = false;

    if (_timespec.tv_sec > other._timespec.tv_sec) {
        ret = true;
    } else if ((_timespec.tv_sec == other._timespec.tv_sec) && (_timespec.tv_nsec > other._timespec.tv_nsec)) {
        ret = true;
    }

    return ret;
}

bool datetime::operator<=(const datetime& other) const {
    bool ret = false;

    if (_timespec.tv_sec < other._timespec.tv_sec) {
        ret = true;
    } else if ((_timespec.tv_sec == other._timespec.tv_sec) && (_timespec.tv_nsec <= other._timespec.tv_nsec)) {
        ret = true;
    }

    return ret;
}

bool datetime::operator<(const datetime& other) const {
    bool ret = false;

    if (_timespec.tv_sec < other._timespec.tv_sec) {
        ret = true;
    } else if ((_timespec.tv_sec == other._timespec.tv_sec) && (_timespec.tv_nsec < other._timespec.tv_nsec)) {
        ret = true;
    }

    return ret;
}

#define EXP3 1000
#define EXP6 1000000
#define EXP7 10000000
#define EXP9 1000000000

static inline void datetime_normalize_nanoseconds(long value, int64 delta, int64& seconds, long& nanoseconds) {
    int64 remainder = static_cast<int64>(value);
    seconds = remainder / EXP9;
    remainder %= EXP9;
    if (remainder < 0) {
        --seconds;
        remainder += EXP9;
    }

    remainder += delta;
    int64 adjustment = remainder / EXP9;
    remainder %= EXP9;
    if (remainder < 0) {
        --adjustment;
        remainder += EXP9;
    }
    seconds += adjustment;
    nanoseconds = static_cast<long>(remainder);
}

static inline bool datetime_adjust_seconds(time_t& value, int64 delta) {
    const int64 current = static_cast<int64>(value);
    const int64 minimum = static_cast<int64>(std::numeric_limits<time_t>::min());
    const int64 maximum = static_cast<int64>(std::numeric_limits<time_t>::max());

    if (((delta > 0) && (current > maximum - delta)) || ((delta < 0) && (current < minimum - delta))) {
        return false;
    }
    value = static_cast<time_t>(current + delta);
    return true;
}

static inline bool datetime_adjust_timespec(struct timespec& value, const timespan_t& ts, bool subtract) {
    int64 sec_adjust = 0;
    long nsec = 0;
    const int64 milliseconds = static_cast<int64>(ts.milliseconds) * EXP6;
    datetime_normalize_nanoseconds(value.tv_nsec, subtract ? -milliseconds : milliseconds, sec_adjust, nsec);

    const int64 days_seconds = static_cast<int64>(ts.days) * 60 * 60 * 24;
    const int64 duration_seconds = days_seconds + static_cast<int64>(ts.seconds);
    const int64 seconds_adjustment = subtract ? -duration_seconds + sec_adjust : duration_seconds + sec_adjust;
    time_t adjusted_seconds = value.tv_sec;
    if (!datetime_adjust_seconds(adjusted_seconds, seconds_adjustment)) {
        return false;
    }

    value.tv_sec = adjusted_seconds;
    value.tv_nsec = nsec;
    return true;
}

datetime& datetime::operator+=(const timespan_t& ts) {
    datetime_adjust_timespec(_timespec, ts, false);
    return *this;
}

datetime& datetime::operator-=(const timespan_t& ts) {
    datetime_adjust_timespec(_timespec, ts, true);
    return *this;
}

#if defined __linux__
#elif defined _WIN32 || defined _WIN64
#define gmtime_r(a, b) gmtime_s(b, a)
#define localtime_r(a, b) localtime_s(b, a)
#endif

static return_t datetime_convert_tm(int mode, time_t value, struct tm* tm_ptr) {
    if (nullptr == tm_ptr) {
        return errorcode_t::invalid_parameter;
    }
    memset(tm_ptr, 0, sizeof(struct tm));
    if ((0 != mode) && (1 != mode)) {
        return errorcode_t::invalid_parameter;
    }

    return_t ret = errorcode_t::success;
    errno = 0;
#if defined _WIN32 || defined _WIN64
    int error = (0 == mode) ? gmtime_r(&value, tm_ptr) : localtime_r(&value, tm_ptr);
    if (0 != error) {
        ret = (0 != errno) ? errno : error;
    }
#else
    struct tm* result = (0 == mode) ? gmtime_r(&value, tm_ptr) : localtime_r(&value, tm_ptr);
    if (nullptr == result) {
        ret = (0 != errno) ? static_cast<return_t>(errno) : static_cast<return_t>(errorcode_t::internal_error);
    }
#endif
    if (errorcode_t::success != ret) {
        memset(tm_ptr, 0, sizeof(struct tm));
    }
    return ret;
}

static return_t datetime_validate_timespec_nanoseconds(const struct timespec& ts) {
    if ((ts.tv_nsec < 0) || (ts.tv_nsec >= EXP9)) {
        return errorcode_t::invalid_parameter;
    }
    return errorcode_t::success;
}

return_t datetime::timespec_to_tm(int mode, const struct timespec& ts, struct tm* tm_ptr, long* nsec) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == tm_ptr) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        memset(tm_ptr, 0, sizeof(struct tm));
        if (nullptr != nsec) {
            *nsec = 0;
        }
        ret = datetime_validate_timespec_nanoseconds(ts);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        struct tm tm;
        ret = datetime_convert_tm(mode, ts.tv_sec, &tm);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        memcpy(tm_ptr, &tm, sizeof(struct tm));

        if (nullptr != nsec) {
            *nsec = ts.tv_nsec;
        }
    }
    __finally2 {}
    return ret;
}

return_t datetime::timespec_to_datetime(int mode, const struct timespec& ts, datetime_t* dt, long* nsec) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == dt) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        *dt = datetime_t();
        if (nullptr != nsec) {
            *nsec = 0;
        }
        ret = datetime_validate_timespec_nanoseconds(ts);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        struct tm tm;
        ret = datetime_convert_tm(mode, ts.tv_sec, &tm);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        dt->year = tm.tm_year + 1900;
        dt->month = tm.tm_mon + 1;
        dt->day = tm.tm_mday;
        dt->hour = tm.tm_hour;
        dt->minute = tm.tm_min;
        dt->second = tm.tm_sec;
        dt->milliseconds = ts.tv_nsec / EXP6;

        if (nullptr != nsec) {
            *nsec = ts.tv_nsec;
        }
    }
    __finally2 {}
    return ret;
}

return_t datetime::timespec_to_systemtime(int mode, const struct timespec& ts, systemtime_t* st) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == st) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        *st = systemtime_t();
        ret = datetime_validate_timespec_nanoseconds(ts);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        struct tm tm;
        ret = datetime_convert_tm(mode, ts.tv_sec, &tm);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        st->year = tm.tm_year + 1900;
        st->month = tm.tm_mon + 1;
        st->day = tm.tm_mday;
        st->hour = tm.tm_hour;
        st->minute = tm.tm_min;
        st->second = tm.tm_sec;
        st->milliseconds = t_narrow_cast(ts.tv_nsec / EXP6);
    }
    __finally2 {}
    return ret;
}

return_t datetime::datetime_to_timespec(const datetime_t& dt, struct timespec& ts) {
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (dt.milliseconds > 999) {
        return errorcode_t::invalid_parameter;
    }

    struct tm tm = {};
    tm.tm_year = static_cast<int>(dt.year) - 1900;
    tm.tm_mon = static_cast<int>(dt.month) - 1;
    tm.tm_mday = dt.day;
    tm.tm_hour = dt.hour;
    tm.tm_min = dt.minute;
    tm.tm_sec = dt.second;
    tm.tm_isdst = -1;

    return_t ret = datetime_calendar_to_timespec(1, tm, ts);
    if (errorcode_t::success == ret) {
        ts.tv_nsec = static_cast<long>(dt.milliseconds) * EXP6;
    }
    return ret;
}

return_t datetime::gmtime_to_timespec(const datetime_t& dt, struct timespec& ts) {
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (dt.milliseconds > 999) {
        return errorcode_t::invalid_parameter;
    }

    struct tm tm = {};
    tm.tm_year = static_cast<int>(dt.year) - 1900;
    tm.tm_mon = static_cast<int>(dt.month) - 1;
    tm.tm_mday = dt.day;
    tm.tm_hour = dt.hour;
    tm.tm_min = dt.minute;
    tm.tm_sec = dt.second;
    tm.tm_isdst = 0;

    return_t ret = datetime_calendar_to_timespec(0, tm, ts);
    if (errorcode_t::success == ret) {
        ts.tv_nsec = static_cast<long>(dt.milliseconds) * EXP6;
    }
    return ret;
}

return_t datetime::filetime_to_timespec(const filetime_t& ft, struct timespec& ts) {
    const uint64 ticks = (static_cast<uint64>(ft.high) << 32) | static_cast<uint64>(ft.low);
    return datetime_filetime_ticks_to_timespec(ticks, ts);
}

return_t datetime::systemtime_to_timespec(const systemtime_t& st, struct timespec& ts) {
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (st.milliseconds > 999) {
        return errorcode_t::invalid_parameter;
    }

    struct tm tm = {};
    tm.tm_year = static_cast<int>(st.year) - 1900;
    tm.tm_mon = static_cast<int>(st.month) - 1;
    tm.tm_mday = st.day;
    tm.tm_hour = st.hour;
    tm.tm_min = st.minute;
    tm.tm_sec = st.second;
    tm.tm_isdst = -1;

    return_t ret = datetime_calendar_to_timespec(1, tm, ts);
    if (errorcode_t::success == ret) {
        ts.tv_nsec = static_cast<long>(st.milliseconds) * EXP6;
    }
    return ret;
}

void datetime::format(int mode, basic_stream& bs, const std::string& fmt) const {
    datetime_t dt;
    basic_stream fmtbs;
    valist va;

    if (errorcode_t::success != timespec_to_datetime(mode, _timespec, &dt)) {
        return;
    }
    for (const auto& item : fmt) {
        switch (item) {
            case 'Y':
                fmtbs << "%04d";
                va << dt.year;
                break;
            case 'M':
                fmtbs << "%02d";
                va << dt.month;
                break;
            case 'D':
                fmtbs << "%02d";
                va << dt.day;
                break;
            case 'h':
                fmtbs << "%02d";
                va << dt.hour;
                break;
            case 'm':
                fmtbs << "%02d";
                va << dt.minute;
                break;
            case 's':
                fmtbs << "%02d";
                va << dt.second;
                break;
            case 'f':
                fmtbs << "%03d";
                va << dt.milliseconds;
                break;
            default:
                fmtbs << item;
                break;
        }
    }

    bs.vprintf(fmtbs.c_str(), va.get());
}

}  // namespace hotplace
