## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1105                    │
│ Source base : Revision 1158                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests    │
└──────────────────────────────────────────────┘
```

# Date and time

## 1. Role

### Introduction

`datetime` provides hotplace's common date/time abstraction around `struct timespec`, with conversion to the time representations used by POSIX and Windows code.

The central design is to keep an absolute timestamp internally and provide explicit conversion to local time, UTC, and platform-oriented structures.

## 2. Data Model

### Core representation

```text
                       datetime
                           |
                    struct timespec
                 (seconds + nanoseconds)
                           |
        +------------------+------------------+
        |                  |                  |
    datetime_t        systemtime_t       filetime_t
   calendar fields    Windows-style      Windows FILETIME
```

The public `datetime` object stores a `timespec` containing seconds and nanoseconds.

The auxiliary structures are:

- `datetime_t`: year/month/day/hour/minute/second/milliseconds
- `systemtime_t`: Windows-style calendar representation including day-of-week
- `filetime_t`: 64-bit Windows FILETIME split into high/low 32-bit values
- `timespan_t`: days/seconds/milliseconds used for date arithmetic

### Conversion

`datetime` can be constructed from or converted to several representations:

- `time_t`
- `struct timespec`
- `datetime_t`
- `systemtime_t`
- `filetime_t`
- `struct tm`

Both local-time and UTC conversion are supported. Local calendar-to-timestamp conversion asks the C runtime to determine daylight-saving status (`tm_isdst = -1`); UTC conversion uses the UTC-specific CRT/POSIX routine. Calendar fields follow the platform CRT normalization rules: an out-of-range day or time component may carry into the adjacent month/day rather than being rejected as a strict calendar-validation error. The static conversion functions make the conversion direction explicit, for example `timespec_to_datetime()`, `datetime_to_timespec()`, `filetime_to_timespec()`, and `systemtime_to_timespec()`.

The Windows FILETIME conversion combines the high/low words without pointer aliasing and uses 64-bit tick arithmetic, preserving sub-second precision beyond the signed 32-bit seconds boundary. Values before the FILETIME epoch or outside the representable range return an error.

## 3. Behavior Model

### Arithmetic and comparison

A `datetime` can be compared directly and adjusted by a `timespan_t`.

```text
datetime += timespan_t
datetime -= timespan_t
```

The implementation also provides `elapsed()` and `update_if_elapsed()` helpers for interval-oriented use. The legacy `update()` entry point remains available and delegates to `refresh()`. New code can call `refresh()` to receive the realtime clock status; it only replaces the stored timestamp after a successful clock read, preserving the previous value on failure. The interval helpers also stop without changing the stored timestamp when the realtime read fails. Their deadline calculation uses the same checked timespec-adjustment helper as the operators; `update_if_elapsed()` decomposes its unsigned millisecond interval into days, seconds, and milliseconds instead of narrowing the full value to the 32-bit `timespan_t::milliseconds` field. An unrepresentable deadline returns false without changing the object.

For raw `timespec` values, `time_diff()` calculates a difference and `time_sum()` combines signed seconds and arbitrary nanosecond offsets, normalizing the result to a non-negative nanosecond field. `time_sum()` reports `overflow` and clears its output if the accumulated seconds cannot be represented by `time_t`.

Nanosecond arithmetic is normalized across the one-second boundary. Positive and negative millisecond adjustments both use carry/borrow normalization, including negative `timespan_t::milliseconds`. The duration's day/second contribution and the normalized nanosecond carry are combined in a checked 64-bit calculation before updating `tv_sec`; if the resulting seconds are outside the platform's `time_t` range, `operator+=()` and `operator-=` leave the original `datetime` unchanged. These operators return a reference rather than a status, so overflow is represented as a transactional no-op. `time_diff()` accepts equal timestamps and produces a zero duration; equal nanosecond fields across adjacent seconds are handled without a spurious borrow. It validates both nanosecond fields, detects subtraction overflow across extreme second values, and clears its output on error.

### Practical example: calculate a deadline relative to now

```cpp
datetime now(time(nullptr));
datetime deadline(now);
deadline += timespan_t(0, 30, 0);  // add 30 seconds

bool later = deadline > now;       // true
```

The `datetime` object supports comparison and duration arithmetic directly, so callers do not need to manually add to `time_t` or manage second/nanosecond carry. The calendar representation is only needed when displaying the result; the internal timestamp remains the basis for arithmetic. This is the same `datetime += timespan_t` operation exercised by `testcase_datetime.cpp`.

### Realtime and monotonic clocks

`system_gettime()` abstracts platform-specific clock access.

On Linux, the implementation resolves `clock_gettime` dynamically. The compatibility decision is isolated in `datetime_clock_compat.hpp` so the symbol-present and symbol-absent paths can be exercised with deterministic clock callbacks. If `clock_gettime` is unavailable, the compatibility path uses `gettimeofday` only for `CLOCK_REALTIME`; it does not substitute wall-clock time for monotonic or boottime requests. A failed fallback propagates its error and clears even a partially written output. Other GCC platforms call `clock_gettime` directly. The MSVC path dynamically resolves `GetSystemTimePreciseAsFileTime` for realtime and falls back to `GetSystemTimeAsFileTime` on older Windows versions. It dynamically resolves `QueryUnbiasedInterruptTimePrecise` for monotonic time (falling back to `QueryUnbiasedInterruptTime`) and `QueryInterruptTimePrecise` for boottime (falling back to `QueryInterruptTime` where available). The dynamically resolved function pointer types use the Windows calling convention. If no suitable API is available for the requested clock, the request reports `not_supported`.

`time_monotonic()` exposes the monotonic clock path for elapsed-time measurement.

This distinction matters: realtime represents calendar time and can change with system-clock adjustments, while monotonic time is intended for measuring elapsed intervals.

### Formatting

`datetime::format()` provides a small formatting language built around:

```text
Y M D h m s f
```

The default format is:

```text
Y-M-D h:m:s.f
```

which produces values such as:

```text
2024-05-11 12:00:00.000
```

The formatter supports both UTC and local-time modes.

### Platform compatibility

One of the practical purposes of this module is to hide platform differences behind a common interface. In particular, the source contains compatibility handling for older Linux systems where `clock_gettime` may not be directly available, while the Windows implementation maps the same abstraction onto native time APIs.

The reverse calendar conversions check `mktime()`, `timegm()`, and `_mkgmtime()` failure results. POSIX `timegm()` can represent the valid UTC instant `1969-12-31 23:59:59` as `-1` when `errno` remains zero. The tested MSVC x64 CRT rejects the pre-epoch calendar cases with its `-1` sentinel even when `errno` remains clear; the sentinel is therefore treated as an out-of-range failure on that branch. The same runtime successfully converted and round-tripped the tested year-3001 UTC and local dates, so the implementation and tests do not assume a 3000-12-31 upper limit. `datetime_t` and `systemtime_t` milliseconds are validated and retained when converted to `timespec`. `timespec_to_tm()`, `timespec_to_datetime()`, and `timespec_to_systemtime()` validate that `tv_nsec` is in the canonical range [0, 999999999] and check the platform calendar-conversion result. They return an error and clear the destination when nanoseconds are malformed or the timestamp cannot be represented; `getgmtime(stream_t*)` propagates that failure without writing a formatted value, and `format()` leaves the destination stream unchanged on conversion failure. The legacy `datetime::update()` interface remains `void` for source compatibility. `datetime::refresh()` provides the status-returning alternative and preserves the previous stored timestamp if the realtime clock read fails. `system_gettime()` returns a status code and clears its output when a clock request cannot be completed. Windows performance-counter calls are checked, and unavailable precise realtime / boottime APIs are reported as unsupported rather than leaving the output unchanged. The legacy Linux realtime fallback remains; the absence of a monotonic-equivalent fallback on older systems is an explicit compatibility boundary.

## 4. Relationships

- `test/testcase/base/system/testcase_datetime.cpp` exercises construction/conversion through `timespec`, `datetime_t`, `time_t`, and system-time paths, as well as positive and negative `timespan_t` millisecond arithmetic, upper/lower `time_t` boundary failures, interval deadline overflow and long millisecond decomposition, status-returning realtime refresh, equal-time differences, equal-nanosecond second transitions, and `time_diff()` / `time_sum()` normalization. Calendar tests cover CRT normalization of an out-of-range day, valid POSIX timestamp `-1`, MSVC's pre-epoch and upper calendar limits, and no-write failure behavior for `format()` and `getgmtime(stream_t*)`. Linux tests exercise the dynamic `clock_gettime` path, the missing-symbol `gettimeofday` realtime fallback, rejection of a realtime substitute for monotonic time, and fallback error propagation. MSVC builds additionally exercise the boottime API path when supported.
- `sdk/base/system/datetime.hpp`, `datetime.cpp`, and `datetime_api.cpp` — public representation, core conversions/arithmetic, and API-level helpers.
- `sdk/base/system/datetime_clock_compat.hpp` — Linux clock symbol resolution/fallback policy, with deterministic callback-based regression coverage.
- `sdk/base/system/linux/` and `sdk/base/system/windows/` — platform-specific clock and system-time adapters.
- `sdk/base/system/uint.hpp` and endian helpers — separate wire-width conversion facilities; datetime conversion does not itself define protocol timestamp encoding.
- `test/testcase/base/system/testcase_datetime.cpp` — source-level conversions and nanosecond carry/borrow cases.
- Higher-level protocols own timestamp meaning and epoch/precision rules when they serialize time values. The common implementation is in `datetime.hpp/.cpp` and `datetime_api.cpp`, with OS-specific adapters under `linux/` and `windows/`; `testcase_datetime.cpp` covers conversions and nanosecond carry/borrow.

## 5. References

No external references are listed.
