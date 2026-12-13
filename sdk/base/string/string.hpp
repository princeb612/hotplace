/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   string.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_STRING_STRING__
#define __HOTPLACE_SDK_BASE_STRING_STRING__

#include <hotplace/sdk/base/basic/types.hpp>
#include <string>

namespace hotplace {

/**
 * @brief   format
 * @example
 *  std::string text = format ("%s %d %1.1f\n", "sample", 1, 1.1f);
 */
HOTPLACE_BASE_API std::string format(const char* fmt, ...);
HOTPLACE_BASE_API std::string format(const char* fmt, va_list ap);

/**
 * @brief replace
 * @example
 *  std::string data ("hello world");
 *  replace (data, "world", "neighbor");
 */
HOTPLACE_BASE_API void replace(std::string& source, const std::string& a, const std::string& b);
#if defined _WIN32 || defined _WIN64
HOTPLACE_BASE_API void replace(std::wstring& source, const std::wstring& a, const std::wstring& b);
#endif

/**
 * @brief scan
 * @param[in] stream - (const char*)
 * @param[in] sizestream - (size_t)
 * @param[in] startpos - (size_t)
 * @param[out] brk - (size_t*) Receives the break position.
 * @param[in] func - (int (*)(int)) Character predicate.
 * @example
 *  const char* data = "hello world\n ";
 *  size_t pos = 0;
 *  size_t brk = 0;
 *  while (true) {
 *      ret = scan (data, strlen (data), pos, &brk, isspace);
 *      if (errorcode_t::success != ret) {
 *          break;
 *      }
 *      printf ("position isspace %zi\n", brk); // in order 6, 12, 13
 *      pos = brk + 1;
 *  }
 */
HOTPLACE_BASE_API return_t scan(const char* stream, size_t sizestream, size_t startpos, size_t* brk, int (*func)(int));
#if defined _WIN32 || defined _WIN64
HOTPLACE_BASE_API return_t scan(const wchar_t* stream, size_t sizestream, size_t startpos, size_t* brk, int (*func)(int));
#endif

/**
 * @brief scan
 * @param[in] stream - (const char*)
 * @param[in] sizestream - (size_t)
 * @param[in] startpos - (size_t)
 * @param[out] brk - (size_t*) Receives the break position.
 * @param[in] match - (const char*)
 * @example
 *  const char* data = "hello world\n wide world\n";
 *  const char* match = " ";
 *  size_t pos = 0;
 *  size_t brk = 0;
 *  while (true) {
 *      ret = scan (data, strlen (data), pos, &brk, match);
 *      if (errorcode_t::success != ret) {
 *          break;
 *      }
 *      printf ("position %zi\n", brk); // in order 7, 19
 *      pos = brk + strlen (match) + 1;
 *  }
 */
HOTPLACE_BASE_API return_t scan(const char* stream, size_t sizestream, size_t startpos, size_t* brk, const char* match);
#if defined _WIN32 || defined _WIN64
HOTPLACE_BASE_API return_t scan(const wchar_t* stream, size_t sizestream, size_t startpos, size_t* brk, const wchar_t* token);
#endif

/**
 * @brief getline
 * @example
 *  return_t ret = errorcode_t::success;
 *  const char* stream_data = " line1 \nline2 \n  line3\nline4";
 *  size_t stream_size = strlen (stream_data);
 *  size_t pos = 0;
 *  size_t brk = 0;
 *
 *  for (;;) {
 *      ret = getline (stream_data, stream_size, pos, &brk);
 *      if (errorcode_t::success != ret) {
 *          break;
 *      }
 *
 *      // line contains CR and NL
 *      //printf ("%.*s\n", brk - pos, stream_data + pos);
 *      std::string line (stream_data + pos, brk - pos);
 *      ltrim (rtrim (line));
 *      printf ("%s\n", line.c_str ());
 *
 *      pos = brk + 1;
 *  }
 */
HOTPLACE_BASE_API return_t getline(const char* stream, size_t sizestream, size_t startpos, size_t* brk);
#if defined _WIN32 || defined _WIN64
HOTPLACE_BASE_API return_t getline(const wchar_t* stream, size_t sizestream, size_t startpos, size_t* brk);
#endif

static inline int isnewline(int c) {
    int ret_value = 0;

    // match \f, \v, \r, \n
    // except space, \t
    if (0x20 != c && 0x9 != c) {
        ret_value = isspace(c);
    }
    return ret_value;
}

}  // namespace hotplace

#endif
