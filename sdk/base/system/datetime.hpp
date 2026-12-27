/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   datetime.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_SYSTEM_DATETIME__
#define __HOTPLACE_SDK_BASE_SYSTEM_DATETIME__

#include <string.h>
#include <time.h>

#include <hotplace/sdk/base/basic/types.hpp>
#include <hotplace/sdk/base/stream/types.hpp>
#include <list>

namespace hotplace {

#pragma pack(push, 1)

struct systemtime_t {
    uint16 year;
    uint16 month;
    uint16 dayofweek;
    uint16 day;
    uint16 hour;
    uint16 minute;
    uint16 second;
    uint16 milliseconds;

    systemtime_t() : year(0), month(0), dayofweek(0), day(0), hour(0), minute(0), second(0), milliseconds(0) {}
    systemtime_t(uint16 yr, uint16 mo, uint16 dw, uint16 d, uint16 hr, uint16 mi, uint16 s, uint16 ms = 0)
        : year(yr), month(mo), dayofweek(dw), day(d), hour(hr), minute(mi), second(s), milliseconds(ms) {}
};

struct filetime_t {
    uint32 low;
    uint32 high;

    filetime_t() : low(0), high(0) {}
};

struct HOTPLACE_BASE_API datetime_t {
    uint16 year;
    uint16 month;
    uint16 day;
    uint16 hour;
    uint16 minute;
    uint16 second;
    uint32 milliseconds;

    datetime_t() : year(0), month(0), day(0), hour(0), minute(0), second(0), milliseconds(0) {}
    datetime_t(uint16 yr, uint16 mo, uint16 d, uint16 hr, uint16 mi, uint16 s, uint32 ms = 0)
        : year(yr), month(mo), day(d), hour(hr), minute(mi), second(s), milliseconds(ms) {}
};

struct HOTPLACE_BASE_API timespan_t {
    int32 days;
    int32 seconds;
    int32 milliseconds;

    timespan_t() : days(0), seconds(0), milliseconds(0) {}
    timespan_t(int32 d, int32 s, int32 ms) : days(d), seconds(s), milliseconds(ms) {}
};

#pragma pack(pop)

enum class DAYOFWEEK {
    SUN = 0,
    MON = 1,
    TUE = 2,
    WED = 3,
    THU = 4,
    FRI = 5,
    SAT = 6,
};

class HOTPLACE_BASE_API datetime {
   public:
    /**
     * @brief constructor
     */
    datetime();
    datetime(const datetime& other);
    datetime(const time_t& t, long* nsec = nullptr);
    datetime(const struct timespec& ts);
    datetime(const datetime_t& dt, long* nsec = nullptr);
    datetime(const filetime_t& ft);
    datetime(const systemtime_t& st);

    /**
     * @brief destructor
     */
    ~datetime();

    /**
     * @brief Best-effort legacy timestamp refresh.
     * @remarks This compatibility wrapper discards the clock status. The stored
     *          timestamp remains unchanged when the clock read fails; use refresh()
     *          when the caller needs to observe the failure.
     */
    void update();
    /**
     * @brief refresh the stored timestamp and report clock errors
     * @return success or the platform/API error; the stored value is unchanged on failure
     */
    return_t refresh();
    /**
     * @brief update
     * @param[in] msecs - (unsigned long)
     * @return if a given milliseconds elapsed return true, else false
     */
    bool update_if_elapsed(unsigned long msecs);

    bool elapsed(timespan_t ts) const;

    return_t gettimespec(struct timespec* ts) const;
    return_t gettime(struct tm* tm, long* nsec = nullptr) const;
    return_t getlocaltime(struct tm* tm, long* nsec = nullptr) const;
    return_t getgmtime(struct tm* tm, long* nsec = nullptr) const;
    return_t gettime(datetime_t* dt, long* nsec = nullptr) const;
    return_t getlocaltime(datetime_t* dt, long* nsec = nullptr) const;
    return_t getgmtime(datetime_t* dt, long* nsec = nullptr) const;
    return_t getgmtime(stream_t* stream) const;
    return_t getfiletime(filetime_t* ft) const;
    /**
     * @param[in] mode - (int) 0 gmtime, 1 localtime
     */
    return_t getsystemtime(int mode, systemtime_t* ft) const;

    datetime& operator=(const time_t& timestamp);
    datetime& operator=(const struct timespec& ts);
    datetime& operator=(const filetime_t& ft);
    datetime& operator=(const systemtime_t& st);
    datetime& operator>>(struct timespec& ts);
    datetime& operator>>(filetime_t& ft);
    datetime& operator>>(systemtime_t& st);  // localtime

    /**
     * @brief compare
     */
    bool operator==(const datetime& other) const;
    bool operator!=(const datetime& other) const;
    bool operator>=(const datetime& other) const;
    bool operator>(const datetime& other) const;
    bool operator<=(const datetime& other) const;
    bool operator<(const datetime& other) const;

    datetime& operator+=(const timespan_t& ts);
    datetime& operator-=(const timespan_t& ts);

    /**
     * @brief timespec to tm
     * @param[in] mode - (int) 0 gmtime 1 localtime
     * @param[in] ts - (const struct timespec&)
     * @param[out] target - (struct tm*)
     * @param[out] nsec - (long* optional)
     * @return error code (see error.hpp)
     */
    static return_t timespec_to_tm(int mode, const struct timespec& ts, struct tm* target, long* nsec = nullptr);
    /**
     * @brief timespec to datetime
     * @param[in] mode - (int) 0 gmtime 1 localtime
     * @param[in] ts - (const struct timespec&)
     * @param[out] dt - (datetime_t*)
     * @param[out] nsec - (long* optional)
     * @return error code (see error.hpp)
     */
    static return_t timespec_to_datetime(int mode, const struct timespec& ts, datetime_t* dt, long* nsec = nullptr);
    /**
     * @brief timespec to systemtime
     * @param[in] mode - (int) 0 gmtime 1 localtime
     * @param[in] ts - (const struct timespec&)
     * @param[out] st - (systemtime_t*)
     * @return error code (see error.hpp)
     */
    static return_t timespec_to_systemtime(int mode, const struct timespec& ts, systemtime_t* st);
    /**
     * @brief datetime to timespec
     * @param[in] ft - (const datetime_t&)
     * @param[out] ts - (struct timespec&)
     * @return error code (see error.hpp)
     * @remarks Calendar fields follow the platform CRT normalization rules;
     *          out-of-range month/day/time components may carry into adjacent
     *          calendar fields. Milliseconds must be in [0, 999].
     */
    static return_t datetime_to_timespec(const datetime_t& ft, struct timespec& ts);
    static return_t gmtime_to_timespec(const datetime_t& ft, struct timespec& ts);
    /**
     * @brief filetime to timespec
     * @param[in] ft - (const filetime_t&)
     * @param[out] ts - (struct timespec&)
     * @return error code (see error.hpp)
     */
    static return_t filetime_to_timespec(const filetime_t& ft, struct timespec& ts);
    /**
     * @brief systemtime to timespec
     * @param[in] ft - (const systemtime_t&)
     * @param[out] ts - (struct timespec&)
     * @return error code (see error.hpp)
     */
    static return_t systemtime_to_timespec(const systemtime_t& ft, struct timespec& ts);

    /**
     * @brief   formatted-print
     * @param[in] mode - (int) 0 gmtime 1 localtime
     * @param[out] bs - (basic_stream&)
     * @param[in] fmt - (const std::string&) "Y-M-D h:m:s.f" (2024-05-11 12:00:00.000)
     * @remarks If timestamp conversion fails, the destination stream is left unchanged.
     */
    void format(int mode, basic_stream& bs, const std::string& fmt = "Y-M-D h:m:s.f") const;

   protected:
   private:
    struct timespec _timespec; /* time_t tv_sec(UTC seconds) + long tv_nsec(nanoseconds) */
};

#if defined _MSC_VER
#define CLOCK_REALTIME 1
#define CLOCK_MONOTONIC 4
#define CLOCK_BOOTTIME 7
#endif
/**
 * @brief obtain a platform clock value
 * @param[in] clockid - (int) CLOCK_REALTIME, CLOCK_MONOTONIC, or CLOCK_BOOTTIME where supported
 * @param[out] ts - (struct timespec&), cleared when the operation fails
 * @return success or the platform/API error
 */
HOTPLACE_BASE_API return_t system_gettime(int clockid, struct timespec& ts);

HOTPLACE_BASE_API return_t time_monotonic(struct timespec& timespec);
/**
 * @brief   calculate difference
 * @param[out] timespec - (struct timespec&)
 * @param[in] begin - (struct timespec)
 * @param[in] end - (struct timespec)
 */
HOTPLACE_BASE_API return_t time_diff(struct timespec& timespec, struct timespec begin, struct timespec end);
/**
 * @brief   sum
 * @param[out] timespec - (struct timespec&)
 * @param[in] slices - (std::list <struct timespec>&)
 */
HOTPLACE_BASE_API return_t time_sum(struct timespec& timespec, std::list<struct timespec>& slices);

/**
 * @brief   minutes to timespan
 */
HOTPLACE_BASE_API void timespan_m(timespan_t& ts, int minutes);
/**
 * @brief   seconds to timespan
 */
HOTPLACE_BASE_API void timespan_s(timespan_t& ts, int seconds);

static inline void msleep(uint32 msecs) {
#if defined _WIN32 || defined _WIN64
    Sleep(msecs);
#elif defined __linux__
    struct timespec ts;
    ts.tv_sec = (msecs / 1000);
    ts.tv_nsec = (msecs % 1000) * 1000000;
    nanosleep(&ts, nullptr);
#endif
}

}  // namespace hotplace

#endif
