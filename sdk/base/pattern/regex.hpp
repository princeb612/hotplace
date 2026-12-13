/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   regex.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_PATTERN_REGEX__
#define __HOTPLACE_SDK_BASE_PATTERN_REGEX__

#include <functional>
#include <hotplace/sdk/base/basic/types.hpp>
#include <hotplace/sdk/base/nostd/range.hpp>
#include <string>
#include <vector>

namespace hotplace {

//
// std::regex
//

/**
 * @brief   regular expression
 * @param[in] input - (const std::string&)
 * @param[in] expr - (const std::string&)
 * @param[out] pos - (size_t&)
 * @param[out] tokens - (std::list<std::string>&)
 * @sa      split_url
 */
HOTPLACE_BASE_API void regex_token(const std::string& input, const std::string& expr, size_t& pos, std::list<std::string>& tokens);
HOTPLACE_BASE_API void regex_token(const char* input, size_t len, const char* expr, size_t& pos, std::list<range_t>& tokens);
/**
 * @param[out] tokens - (std::list<std::map<size_t, range_t>>&) smatch, cmatch role
 */
HOTPLACE_BASE_API void regex_tokens(const char* input, size_t len, const char* expr, size_t& pos, std::list<std::map<size_t, range_t>>& tokens);

struct regex_context_t;  // encapsulation structure
/**
 * @remarks
 *          frontend    regex
 *          backend     std::regex or pcre
 *
 *          Regular expressions library (since C++11) https://en.cppreference.com/w/cpp/regex
 *          The GNU C++ standard library supports <regex>, but not until GCC version 4.9.0.
 *          undefined reference to re_expr/sregex_iterator/smatch in GCC 4.8.5 (fixed in GCC 4.9.0)
 */
class HOTPLACE_BASE_API regex final {
   public:
    regex() = default;
    ~regex() = default;

    regex(const regex&) = delete;
    regex(regex&&) = delete;

    static return_t open(regex_context_t** context, const char* expr);
    static return_t search(regex_context_t* context, const char* input, size_t size, std::list<range_t>& tokens);
    static return_t search(regex_context_t* context, const char* input, size_t size, size_t& pos, std::list<range_t>& tokens);
    static return_t close(regex_context_t* context);
};

}  // namespace hotplace

#endif
