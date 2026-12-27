/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   datetime_api.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2002.10.23   Soo Han, Kin        codename.hush2002
 * 2023.08.15   Soo Han, Kin        added : stopwatch
 * 2026.10.05   Soo Han and Gemini  fixed time_diff, system_gettime (hotplace revision 1098)
 *
 */

#include <hotplace/sdk/base/nostd/cast.hpp>
#include <hotplace/sdk/base/system/datetime.hpp>
#if defined __linux__
#include <dlfcn.h>
#include <sys/time.h>
#include <unistd.h>

#include <hotplace/sdk/base/system/linux/datetime_clock_compat.hpp>
#endif
#include <errno.h>
#include <time.h>

#include <limits>

namespace hotplace {

#define EXP9 1000000000

return_t time_monotonic(struct timespec& ts) { return system_gettime(CLOCK_MONOTONIC, ts); }

return_t time_diff(struct timespec& ts, struct timespec begin, struct timespec end) {
    return_t ret = errorcode_t::success;
    memset(&ts, 0, sizeof(ts));

    if ((begin.tv_nsec < 0) || (begin.tv_nsec >= EXP9) || (end.tv_nsec < 0) || (end.tv_nsec >= EXP9)) {
        return errorcode_t::invalid_parameter;
    }

    if ((begin.tv_sec > end.tv_sec) || ((begin.tv_sec == end.tv_sec) && (begin.tv_nsec > end.tv_nsec))) {
        return errorcode_t::bad_request;
    }

    const int64 begin_seconds = static_cast<int64>(begin.tv_sec);
    const int64 end_seconds = static_cast<int64>(end.tv_sec);
    const int64 maximum = std::numeric_limits<int64>::max();
    if ((begin_seconds < 0) && (end_seconds > maximum + begin_seconds)) {
        return errorcode_t::overflow;
    }

    int64 seconds = end_seconds - begin_seconds;
    int64 nanoseconds = static_cast<int64>(end.tv_nsec) - static_cast<int64>(begin.tv_nsec);
    if (nanoseconds < 0) {
        --seconds;
        nanoseconds += EXP9;
    }

    if (seconds > static_cast<int64>(std::numeric_limits<time_t>::max())) {
        return errorcode_t::overflow;
    }

    ts.tv_sec = static_cast<time_t>(seconds);
    ts.tv_nsec = static_cast<long>(nanoseconds);
    return ret;
}

static bool datetime_add_int64(int64& value, int64 delta) {
    const int64 maximum = std::numeric_limits<int64>::max();
    const int64 minimum = std::numeric_limits<int64>::min();
    if (((delta > 0) && (value > maximum - delta)) || ((delta < 0) && (value < minimum - delta))) {
        return false;
    }
    value += delta;
    return true;
}

return_t time_sum(struct timespec& ts, std::list<struct timespec>& slices) {
    memset(&ts, 0, sizeof(ts));

    int64 seconds = 0;
    int64 nanoseconds = 0;
    for (const auto& item : slices) {
        const int64 item_seconds = static_cast<int64>(item.tv_sec);
        if (!datetime_add_int64(seconds, item_seconds)) {
            return errorcode_t::overflow;
        }

        const int64 item_nanoseconds = static_cast<int64>(item.tv_nsec);
        const int64 second_adjustment = item_nanoseconds / EXP9;
        const int64 nanosecond_remainder = item_nanoseconds % EXP9;
        if (!datetime_add_int64(seconds, second_adjustment)) {
            return errorcode_t::overflow;
        }
        nanoseconds += nanosecond_remainder;

        if (nanoseconds >= EXP9) {
            if (!datetime_add_int64(seconds, 1)) {
                return errorcode_t::overflow;
            }
            nanoseconds -= EXP9;
        } else if (nanoseconds < 0) {
            if (!datetime_add_int64(seconds, -1)) {
                return errorcode_t::overflow;
            }
            nanoseconds += EXP9;
        }
    }

    if ((seconds < static_cast<int64>(std::numeric_limits<time_t>::min())) || (seconds > static_cast<int64>(std::numeric_limits<time_t>::max()))) {
        return errorcode_t::overflow;
    }
    ts.tv_sec = static_cast<time_t>(seconds);
    ts.tv_nsec = static_cast<long>(nanoseconds);
    return errorcode_t::success;
}

return_t system_gettime(int clockid, struct timespec& ts) {
    return_t ret = errorcode_t::success;
    memset(&ts, 0, sizeof(ts));

#if defined __GNUC__
#if defined __linux__
// Resolve dynamically to retain compatibility with minimal Linux environments.
#define DLSYMAPI(handle, nameof_api, func_ptr) *(void**)(&func_ptr) = dlsym(handle, nameof_api)
    typedef int (*clock_gettime_t)(clockid_t clockid, struct timespec* tp);
    clock_gettime_t clock_gettime_ptr = nullptr;
    DLSYMAPI(RTLD_DEFAULT, "clock_gettime", clock_gettime_ptr);
    ret = detail::datetime_linux_clock_gettime(clockid, ts, clock_gettime_ptr, detail::datetime_gettimeofday_compat);
#else
    if (0 != clock_gettime(clockid, &ts)) {
        if (0 != errno) {
            ret = errno;
        } else {
            ret = errorcode_t::internal_error;
        }
    }
#endif
#elif defined _MSC_VER
    // CLOCK_REALTIME   GetSystemTimePreciseAsFileTime
    // CLOCK_MONOTONIC  QueryUnbiasedInterruptTimePrecise / QueryUnbiasedInterruptTime
    // CLOCK_BOOTTIME   QueryInterruptTimePrecise
    if (CLOCK_REALTIME == clockid) {
        typedef VOID(WINAPI * GETSYSTEMTIMEPRECISEASFILETIME)(LPFILETIME lpSystemTimeAsFileTime);
        GETSYSTEMTIMEPRECISEASFILETIME lpfnGetSystemTimePreciseAsFileTime = nullptr;
        DLSYM(GetModuleHandle("kernel32.dll"), "GetSystemTimePreciseAsFileTime", lpfnGetSystemTimePreciseAsFileTime);

        FILETIME ft = {};
        if (lpfnGetSystemTimePreciseAsFileTime) {
            lpfnGetSystemTimePreciseAsFileTime(&ft);
        } else {
            // Preserve realtime support on Windows versions without the precise API.
            typedef VOID(WINAPI * GETSYSTEMTIMEASFILETIME)(LPFILETIME lpSystemTimeAsFileTime);
            GETSYSTEMTIMEASFILETIME lpfnGetSystemTimeAsFileTime = nullptr;
            DLSYM(GetModuleHandle("kernel32.dll"), "GetSystemTimeAsFileTime", lpfnGetSystemTimeAsFileTime);
            if (lpfnGetSystemTimeAsFileTime) {
                lpfnGetSystemTimeAsFileTime(&ft);
            } else {
                ret = errorcode_t::not_supported;
            }
        }

        if (errorcode_t::success == ret) {
            uint64 res = ft.dwHighDateTime;
            res <<= 32;
            res |= ft.dwLowDateTime;
            res /= 10;
            res -= 11644473600000000ULL;
            ts.tv_sec = res / 1000000UL;
            ts.tv_nsec = (res % 1000000UL) * 1000ULL;
        }
    } else if (CLOCK_MONOTONIC == clockid) {
        // The unbiased interrupt-time clock excludes time spent in sleep/hibernation,
        // matching CLOCK_MONOTONIC semantics rather than QPC's suspend-inclusive count.
        typedef VOID(WINAPI * QUERYUNBIASEDINTERRUPTTIMEPRECISE)(PULONGLONG lpUnbiasedInterruptTimePrecise);
        QUERYUNBIASEDINTERRUPTTIMEPRECISE lpfnQueryUnbiasedInterruptTimePrecise = nullptr;
        DLSYM(GetModuleHandle("kernel32.dll"), "QueryUnbiasedInterruptTimePrecise", lpfnQueryUnbiasedInterruptTimePrecise);
        if (lpfnQueryUnbiasedInterruptTimePrecise) {
            ULONGLONG t = 0;
            lpfnQueryUnbiasedInterruptTimePrecise(&t);
            ts.tv_sec = t / 10000000ULL;
            ts.tv_nsec = (t % 10000000ULL) * 100;
        } else {
            // Windows 7/8.1 expose the unbiased clock without the precise variant.
            typedef BOOL(WINAPI * QUERYUNBIASEDINTERRUPTTIME)(PULONGLONG lpUnbiasedTime);
            QUERYUNBIASEDINTERRUPTTIME lpfnQueryUnbiasedInterruptTime = nullptr;
            DLSYM(GetModuleHandle("kernel32.dll"), "QueryUnbiasedInterruptTime", lpfnQueryUnbiasedInterruptTime);
            if (lpfnQueryUnbiasedInterruptTime) {
                ULONGLONG t = 0;
                if (lpfnQueryUnbiasedInterruptTime(&t)) {
                    ts.tv_sec = t / 10000000ULL;
                    ts.tv_nsec = (t % 10000000ULL) * 100;
                } else {
                    DWORD error = GetLastError();
                    if (0 != error) {
                        ret = static_cast<uint32>(error);
                    } else {
                        ret = errorcode_t::internal_error;
                    }
                }
            } else {
                ret = errorcode_t::not_supported;
            }
        }
    } else if (CLOCK_BOOTTIME == clockid) {
        // QueryInterruptTime includes time spent in sleep/hibernation, matching CLOCK_BOOTTIME.
        typedef VOID(WINAPI * QUERYINTERRUPTTIMEPRECISE)(PULONGLONG lpInterruptTimePrecise);
        QUERYINTERRUPTTIMEPRECISE lpfnQueryInterruptTimePrecise = nullptr;
        DLSYM(GetModuleHandle("kernel32.dll"), "QueryInterruptTimePrecise", lpfnQueryInterruptTimePrecise);
        ULONGLONG t = 0;
        if (lpfnQueryInterruptTimePrecise) {
            lpfnQueryInterruptTimePrecise(&t);
        } else {
            // Windows 8.1 exposes QueryInterruptTime without the precise variant.
            typedef BOOL(WINAPI * QUERYINTERRUPTTIME)(PULONGLONG lpInterruptTime);
            QUERYINTERRUPTTIME lpfnQueryInterruptTime = nullptr;
            DLSYM(GetModuleHandle("kernel32.dll"), "QueryInterruptTime", lpfnQueryInterruptTime);
            if (lpfnQueryInterruptTime) {
                if (!lpfnQueryInterruptTime(&t)) {
                    DWORD error = GetLastError();
                    if (0 != error) {
                        ret = static_cast<uint32>(error);
                    } else {
                        ret = errorcode_t::internal_error;
                    }
                }
            } else {
                ret = errorcode_t::not_supported;
            }
        }
        if (errorcode_t::success == ret) {
            ts.tv_sec = t / 10000000ULL;
            ts.tv_nsec = (t % 10000000ULL) * 100;
        }
    } else {
        ret = errorcode_t::invalid_parameter;
    }
#else
    ret = errorcode_t::not_supported;
#endif

    if (ret != errorcode_t::success) {
        memset(&ts, 0, sizeof(ts));
    }
    return ret;
}

void timespan_m(timespan_t& ts, int minutes) {
    int day = 60 * 24;
    ts.days = minutes / day;
    ts.seconds = (minutes % day) * 60;
    ts.milliseconds = 0;
}

void timespan_s(timespan_t& ts, int seconds) {
    int day = 60 * 60 * 24;
    ts.days = seconds / day;
    ts.seconds = seconds % day;
    ts.milliseconds = 0;
}

}  // namespace hotplace
