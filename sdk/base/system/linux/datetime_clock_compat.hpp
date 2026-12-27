/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
#ifndef __HOTPLACE_SDK_BASE_SYSTEM_DATETIME_CLOCK_COMPAT__
#define __HOTPLACE_SDK_BASE_SYSTEM_DATETIME_CLOCK_COMPAT__

#if defined __linux__
#include <errno.h>
#include <sys/time.h>
#include <time.h>

#include <hotplace/sdk/base/system/datetime.hpp>

namespace hotplace {
namespace detail {

typedef int (*datetime_clock_gettime_fn)(clockid_t clockid, struct timespec* value);
typedef int (*datetime_gettimeofday_fn)(struct timeval* value, void* timezone);

static inline int datetime_gettimeofday_compat(struct timeval* value, void* timezone) { return gettimeofday(value, static_cast<struct timezone*>(timezone)); }

static inline return_t datetime_linux_clock_gettime(int clockid, struct timespec& ts, datetime_clock_gettime_fn clock_gettime_api,
                                                    datetime_gettimeofday_fn gettimeofday_api) {
    ts = {0, 0};

    if (nullptr != clock_gettime_api) {
        errno = 0;
        if (0 == clock_gettime_api(static_cast<clockid_t>(clockid), &ts)) {
            return errorcode_t::success;
        }
        const return_t ret = (0 != errno) ? static_cast<return_t>(errno) : static_cast<return_t>(errorcode_t::internal_error);
        ts = {0, 0};
        return ret;
    }

    if ((CLOCK_REALTIME == clockid) && (nullptr != gettimeofday_api)) {
        struct timeval tv = {};
        errno = 0;
        if (0 == gettimeofday_api(&tv, nullptr)) {
            ts.tv_sec = tv.tv_sec;
            ts.tv_nsec = tv.tv_usec * 1000;
            return errorcode_t::success;
        }
        const return_t ret = (0 != errno) ? static_cast<return_t>(errno) : static_cast<return_t>(errorcode_t::internal_error);
        ts = {0, 0};
        return ret;
    }

    return errorcode_t::not_supported;
}

}  // namespace detail
}  // namespace hotplace
#endif

#endif
