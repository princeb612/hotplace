/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   bufferio.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_STREAM_LOWLEVEL_BUFFERIO__
#define __HOTPLACE_SDK_BASE_STREAM_LOWLEVEL_BUFFERIO__

#include <hotplace/sdk/base/basic/types.hpp>
#include <hotplace/sdk/base/stream/lowlevel/printf.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <list>

namespace hotplace {

/**
 * bufferio_context_t::flags
 */
enum bufferio_context_flag_t {
    memzero_free = (1 << 0),  // cleanse
};

/**
 * operation flags
 */
enum bufferio_flag_t {
    manual = (1 << 0),   /* extend method flag, don't pushback allocated bufferio_t into bufferio_queue */
    run_once = (1 << 1), /* replace just 1 time */
};

typedef struct _bufferio_t {
    byte_t* base_address;  ///<< base address
    size_t offset;         ///<< offset from base_address (always 0 <= offset <= limit)
    size_t limit;          ///<< limit
} bufferio_t;

typedef std::list<bufferio_t*> bufferin_queue_t;

#define BUFFERIO_CONTEXT_SIGNATURE 0x20080716

struct bufferio_context_t : printf_context_t {
    uint32 signature;
    size_t block_size;  // block size
    byte_t pad_size;    // pad bytes
    uint32 flags;       // combination of bufferio_context_flag_t

    bufferin_queue_t bufferio_queue;  // in-queue
    critical_section bufferio_lock;   // lock
    size_t bufferio_size;             // data size

    bufferio_context_t() : printf_context_t() {}
};

class HOTPLACE_BASE_API bufferio {
   public:
    bufferio();
    ~bufferio();

    /**
     * @brief open
     * @param[out] handle - (bufferio_context_t**) handle
     * @param[in] block_size - (size_t optional) block size
     * @param[in] pad_size - (byte_t optional) pad bytes
     * @param[in] flags - (uint32 optional) see bufferio_context_flag_t
     * @return error code (see error.hpp)
     */
    static return_t open(bufferio_context_t** handle, size_t block_size = (1 << 10), byte_t pad_size = 0, uint32 flags = 0);
    /**
     * @brief close
     * @param[in] handle - (bufferio_context_t*) handle
     * @return error code (see error.hpp)
     */
    static return_t close(bufferio_context_t* handle);

    static return_t clone(bufferio_context_t* oldone, bufferio_context_t** newone);

    /**
     * @brief write
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] data - (const void*) data
     * @param[in] data_size - (size_t) size
     * @return error code (see error.hpp)
     * @remarks
     */
    static return_t write(bufferio_context_t* handle, const void* data, size_t data_size);
    /**
     * @brief printf
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] fmt - (const char*) printf format
     * @return error code (see error.hpp)
     * @remarks
     */
    static return_t printf(bufferio_context_t* handle, const char* fmt, ...);
    /**
     * @brief vprintf
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] fmt - (const char*) printf format
     * @param[in] ap - (va_list)
     * @return error code (see error.hpp)
     * @remarks
     */
    static return_t vprintf(bufferio_context_t* handle, const char* fmt, va_list ap);
#if defined _WIN32 || defined _WIN64
    /**
     * @brief printf
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] fmt - (const wchar_t*) printf format
     * @return error code (see error.hpp)
     * @remarks
     */
    static return_t printf(bufferio_context_t* handle, const wchar_t* fmt, ...);
    /**
     * @brief vprintf
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] szFormat - (const wchar_t*) printf format
     * @param[in] ap - (va_list)
     * @return error code (see error.hpp)
     * @remarks
     */
    static return_t vprintf(bufferio_context_t* handle, const wchar_t* szFormat, va_list ap);
#endif
    /**
     * @brief clear
     * @param[in] handle - (bufferio_context_t*) handle
     * @return error code (see error.hpp)
     * @remarks
     */
    static return_t clear(bufferio_context_t* handle);
    /**
     * @brief empty
     * @param[in] handle - (bufferio_context_t*) handle
     * @return True when the buffer contains no data; false otherwise.
     */
    static bool empty(bufferio_context_t* handle);
    /**
     * @brief occupied
     * @param[in] handle - (bufferio_context_t*) handle
     * @return True when the buffer contains one or more bytes; false otherwise.
     * @remarks
     *      negative sentense
     *          if (false == bio.empty(handle)) { do something }
     *      positive sentense
     *          if (bio.occupied(handle)) { do something }
     */
    static bool occupied(bufferio_context_t* handle);
    /**
     * @brief size only
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[out] contents_size - (size_t*) size
     * @return error code (see error.hpp)
     * @remarks
     */
    static return_t size(bufferio_context_t* handle, size_t* contents_size);
    /**
     * @brief data and size
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[out] contents - (byte_t**) data
     * @param[out] contents_size - (size_t*) size
     * @param[in] flag - (uint32) flag
     * @return error code (see error.hpp)
     */
    static return_t get(bufferio_context_t* handle, byte_t** contents, size_t* contents_size, uint32 flag = 0);
    /**
     * @brief compare
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] data - (const void*) data
     * @param[in] data_size - (size_t) size
     * @return True when the buffer begins with the supplied byte sequence; false otherwise.
     */
    static bool compare(bufferio_context_t* handle, const void* data, size_t data_size);
    /**
     * @brief cut
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] begin_pos - (size_t) pos
     * @param[in] length - (size_t) length
     * @return error code (see error.hpp)
     */
    static return_t cut(bufferio_context_t* handle, size_t begin_pos, size_t length);
    /**
     * @brief insert
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] begin - (size_t)
     * @param[in] data - (const void*)
     * @param[in] data_size - (size_t)
     * @return error code (see error.hpp)
     */
    static return_t insert(bufferio_context_t* handle, size_t begin, const void* data, size_t data_size);
    /**
     * @brief find_first_of, find_not_first_of
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] find - (const char*)
     * @param[in] offset - (size_t optional)
     * @return The zero-based match position, or size_t(-1) when no match is found or the context is invalid.
     * @remarks
     *              size_t find_position  = stream.find_first_of(stream_handle, find_text, 0);
     *              size_t ltrim_position = stream.find_first_of(stream_handle, isspace, 0);
     */
    static size_t find_first_of(bufferio_context_t* handle, const char* find, size_t offset = 0);
    static size_t find_first_of(bufferio_context_t* handle, int (*func)(int), size_t offset = 0);
#if defined _WIN32 || defined _WIN64
    static size_t wfind_first_of(bufferio_context_t* handle, const wchar_t* find, size_t offset = 0);
    static size_t wfind_first_of(bufferio_context_t* handle, int (*func)(wint_t), size_t offset = 0);
#endif
    /**
     * @brief find_first_of, find_not_first_of
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] find - (const char*)
     * @param[in] offset - (size_t optional)
     * @return The zero-based match position, or size_t(-1) when no match is found or the context is invalid.
     * @remarks
     *      bio.printf (handle, "hello world");
     *      pos = bio.find_not_first_of (handle, "hello"); // 5
     */
    static size_t find_not_first_of(bufferio_context_t* handle, const char* find, size_t offset = 0);
    static size_t find_not_first_of(bufferio_context_t* handle, int (*func)(int), size_t offset = 0);
#if defined _WIN32 || defined _WIN64
    static size_t wfind_not_first_of(bufferio_context_t* handle, const wchar_t* find, size_t offset = 0);
    static size_t wfind_not_first_of(bufferio_context_t* handle, int (*func)(wint_t), size_t offset = 0);
#endif
    /**
     * @brief find_last_of, find_not_last_of
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] find - (const char*)
     * @return The zero-based last matching position, or size_t(-1) when no match is found or the context is invalid.
     * @remarks
     *              size_t find_position  = stream.find_last_of(stream_handle, find_text, 0);
     *              size_t rtrim_position = stream.find_last_of(stream_handle, isspace, 0);
     */
    static size_t find_last_of(bufferio_context_t* handle, const char* find);
    static size_t find_last_of(bufferio_context_t* handle, int (*func)(int));
#if defined _WIN32 || defined _WIN64
    static size_t wfind_last_of(bufferio_context_t* handle, const wchar_t* find);
    static size_t wfind_last_of(bufferio_context_t* handle, int (*func)(wint_t));
#endif
    /**
     * @brief find_last_of, find_not_last_of
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] find - (const char*)
     * @return The zero-based last position whose byte is not in find, or size_t(-1) when no such byte is found or the context is invalid.
     */
    static size_t find_not_last_of(bufferio_context_t* handle, const char* find);
    static size_t find_not_last_of(bufferio_context_t* handle, int (*func)(int));
#if defined _WIN32 || defined _WIN64
    static size_t wfind_not_last_of(bufferio_context_t* handle, const wchar_t* find);
    static size_t wfind_not_last_of(bufferio_context_t* handle, int (*func)(wint_t));
#endif

    /**
     * @brief replace
     * @param[in] handle - (bufferio_context_t*) Buffer context to modify.
     * @param[in] from - (const char*) Text to find.
     * @param[in] to - (const char*) Replacement text.
     * @param[in] begin - (size_t optional)
     * @param[in] flag - (int optional) replace a 1st case
     * @return Error code (see error.hpp) indicating the result of replacing the requested text.
     */
    static return_t replace(bufferio_context_t* handle, const char* from, const char* to, size_t begin = 0, int flag = 0);
#if defined _WIN32 || defined _WIN64
    /**
     * @brief Replace a wide-character substring in the buffer.
     * @param[in] handle - (bufferio_context_t*) Buffer context to modify.
     * @param[in] from - (const wchar_t*) Text to find.
     * @param[in] to - (const wchar_t*) Replacement text.
     * @param[in] begin - (size_t optional) Starting byte position.
     * @param[in] flag - (int optional) bufferio_flag_t::run_once limits replacement to the first match.
     * @return Error code (see error.hpp) indicating the result of replacing the requested text.
     */
    static return_t wreplace(bufferio_context_t* handle, const wchar_t* from, const wchar_t* to, size_t begin = 0, int flag = 0);
#endif

    /**
     * @brief lock
     */
    static return_t lock(bufferio_context_t* handle);
    /**
     * @brief unlock
     */
    static return_t unlock(bufferio_context_t* handle);
    /**
     * @brief auto indent (text mode)
     */
    static void autoindent(bufferio_context_t* handle, uint8 indent);

    /**
     * @brief in-class static const integral initializer
     * enum { npos = -1; }; // MSVC 6.0
     */
    // static const size_t npos = (size_t) - 1;

   protected:
    /**
     * @brief extend
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] alloc_size - (size_t) allcation size
     * @param[out] allocated_pointer - (bufferio_t**) allocated block
     * @param[in] flag - (uint32) see bufferio_flag_t
     * @return Error code (see error.hpp); returns invalid_parameter for null arguments, invalid_context for an invalid handle, or out_of_memory when allocation fails.
     * @remarks
     */
    static return_t extend(bufferio_context_t* handle, size_t alloc_size, bufferio_t** allocated_pointer, uint32 flag = 0);

    /**
     * @brief find
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] mode - (int) 1 selects find_first_of; 0 selects find_not_first_of.
     * @param[in] find - (const char*)
     * @param[in] offset - (size_t optional) Starting position in the buffer.
     * @return The zero-based match position, or size_t(-1) when no match is found or the context is invalid.
     */
    static size_t find_first_of_routine(bufferio_context_t* handle, int mode, const char* find, size_t offset = 0);
    static size_t find_first_of_routine(bufferio_context_t* handle, int mode, int (*func)(int), size_t offset = 0);
#if defined _WIN32 || defined _WIN64
    static size_t wfind_first_of_routine(bufferio_context_t* handle, int mode, const wchar_t* find, size_t offset = 0);
    static size_t wfind_first_of_routine(bufferio_context_t* handle, int mode, int (*func)(wint_t), size_t offset = 0);
#endif
    /**
     * @brief find
     * @param[in] handle - (bufferio_context_t*) handle
     * @param[in] mode - (int) 1 selects find_last_of; 0 selects find_not_last_of.
     * @param[in] find - (const char*)
     * @return The zero-based last matching position, or size_t(-1) when no match is found or the context is invalid.
     */
    static size_t find_last_of_routine(bufferio_context_t* handle, int mode, const char* find);
    static size_t find_last_of_routine(bufferio_context_t* handle, int mode, int (*func)(int));
#if defined _WIN32 || defined _WIN64
    static size_t wfind_last_of_routine(bufferio_context_t* handle, int mode, const wchar_t* find);
    static size_t wfind_last_of_routine(bufferio_context_t* handle, int mode, int (*func)(wint_t));
#endif
};

/**
 * @brief   dump memory
 * @param[in] context - (bufferio_context_t*)
 * @param[out] stream_object - (stream_t*)
 * @param[in] hex_part - (unsigned optional)
 * @param[in] indent - (unsigned optional)
 * @param[in] rebase - (size_t optional)
 * @param[in] flags - (int optional)
 */
HOTPLACE_BASE_API return_t dump_memory(bufferio_context_t* context, stream_t* stream_object, unsigned hex_part = 16, unsigned indent = 0, size_t rebase = 0x0,
                                       int flags = 0);

}  // namespace hotplace

#endif
