/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   ascii.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_ASCII__
#define __HOTPLACE_SDK_BASE_ASCII__

#include <string.h>

#include <algorithm>
#include <hotplace/sdk/base/charset.hpp>
#include <hotplace/sdk/base/error.hpp>
#include <hotplace/sdk/base/syntax.hpp>
#include <hotplace/sdk/base/types.hpp>
#include <list>
#include <string>
#include <vector>

namespace hotplace {
namespace ascii {

static inline bool isalnum(unsigned char ch) { return (('A' <= ch) && (ch <= 'Z')) || (('a' <= ch) && (ch <= 'z')) || (('0' <= ch) && (ch <= '9')); }
static inline bool isalpha(unsigned char ch) { return (('A' <= ch) && (ch <= 'Z')) || (('a' <= ch) && (ch <= 'z')); }
static inline bool isnumber(unsigned char ch) { return (('0' <= ch) && (ch <= '9')); }
static inline bool isxdigit(unsigned char ch) { return (('0' <= ch) && (ch <= '9')) || (('a' <= ch) && (ch <= 'f')) || (('A' <= ch) && (ch <= 'F')); }

}  // namespace ascii
}  // namespace hotplace

#endif
