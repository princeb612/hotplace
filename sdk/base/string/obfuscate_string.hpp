/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   obfuscate_string.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *          obfuscate string at runtime
 *          use t_constexpr_obf to obfuscate a string at compile time (c++14 required)
 *
 * Revision History
 * Date         Name                Description
 * 2014.09.03   Soo Han, Kim        implemented (codename.merlin)
 * 2015.04.22   Soo Han, Kim        random factor (codename.merlin)
 * 2023.08.28   Soo Han, Kim        refactor
 */

#ifndef __HOTPLACE_SDK_BASE_STRING_OBFUSCATESTRING__
#define __HOTPLACE_SDK_BASE_STRING_OBFUSCATESTRING__

#include <hotplace/sdk/base/stream/types.hpp>
#include <string>

namespace hotplace {

/**
 * @brief   obfuscate
 * @see     t_constexpr_obf
 * @example
 *      obfuscate_string obf;
 *      {
 *          char passwd = { 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', 0 };
 *          obf << passwd; // obf obfuscated
 *      }
 *      {
 *          std::string passwd;
 *          passwd << obf; // passwd readable, obf still obfuscated
 *      }
 *
 *      // see also
 *      #if __cplusplus >= 201402L    // c++14
 *      constexpr auto obf = t_constexpr_obf <8, 0x38>("password"); // compile time
 *      std::string passwd = obf.load_string ();
 *      #endif
 *
 */
class HOTPLACE_BASE_API obfuscate_string {
   public:
    obfuscate_string();
    obfuscate_string(const char* source);
    obfuscate_string(std::string& source);
    obfuscate_string(basic_stream& source);
    ~obfuscate_string();

    /**
     * @brief   assign
     * @param[in] source - (const char*)
     * @param[in] size - (size_t)
     * @return  obfuscate_string&
     */
    obfuscate_string& assign(const char* source, size_t size);
    /**
     * @brief   append
     * @param[in] source - (const char*)
     * @param[in] size - (size_t)
     * @return  obfuscate_string&
     */
    obfuscate_string& append(const char* source, size_t size);
    /**
     * @brief   size
     * @return  size_t
     */
    size_t size() const;
    /**
     * @brief   is empty
     * @return  bool
     */
    bool empty() const;
    /**
     * @brief   compare
     * @param[in] o - (obfuscate_string&)
     * @return  bool
     */
    bool compare(obfuscate_string& o) const;

    /**
     * @brief   assign
     * @param[in] source - (const char*) Source string to assign.
     * @return  obfuscate_string&
     */
    obfuscate_string& operator=(const char* source);
    /**
     * @brief   assign
     * @param[in] source - (std::string&)
     * @return  obfuscate_string&
     */
    obfuscate_string& operator=(std::string& source);
    /**
     * @brief   assign
     * @param[in] source - (basic_stream&)
     * @return  obfuscate_string&
     */
    obfuscate_string& operator=(basic_stream& source);
    /**
     * @brief   append
     * @param[in] source - (const char*)
     * @return  obfuscate_string&
     */
    obfuscate_string& operator+=(const char* source);
    /**
     * @brief   append
     * @param[in] source - (std::string&)
     * @return  obfuscate_string&
     */
    obfuscate_string& operator+=(std::string& source);
    /**
     * @brief   append
     * @param[in] source - (basic_stream&)
     * @return  obfuscate_string&
     */
    obfuscate_string& operator+=(basic_stream& source);
    /**
     * @brief   append
     * @param[in] source - (const char*)
     * @return  obfuscate_string&
     */
    obfuscate_string& operator<<(const char* source);
    /**
     * @brief   append
     * @param[in] source - (std::string&)
     * @return  obfuscate_string&
     */
    obfuscate_string& operator<<(std::string& source);
    /**
     * @brief   append
     * @param[in] source - (basic_stream&)
     * @return  obfuscate_string&
     */
    obfuscate_string& operator<<(basic_stream& source);

    /**
     * @brief   compare equal
     * @param[in] o - (obfuscate_string&)
     * @return  bool
     */
    bool operator==(obfuscate_string& o) const;
    /**
     * @brief   compre not equal
     * @param[in] o - (obfuscate_string&)
     * @return  bool
     */
    bool operator!=(obfuscate_string& o) const;

    /**
     * @brief   append
     * @param[out] lhs - (std::string&)
     * @param[in] rhs - (const obfuscate_string&)
     * @return  std::string&
     */
    HOTPLACE_BASE_API friend std::string& operator<<(std::string& lhs, const obfuscate_string& rhs);
    /**
     * @brief   append
     * @param[out] lhs - (std::string&)
     * @param[in] rhs - (const obfuscate_string&)
     * @return  basic_stream&
     */
    HOTPLACE_BASE_API friend basic_stream& operator<<(basic_stream& lhs, const obfuscate_string& rhs);
    /**
     * @brief   append
     * @param[out] lhs - (binary_t&)
     * @param[in] rhs - (const obfuscate_string&)
     * @return  binary_t&
     */
    HOTPLACE_BASE_API friend binary_t& operator<<(binary_t& lhs, const obfuscate_string& rhs);

   protected:
    void startup();
    void cleanup();

   private:
    uint32 _flags;
    byte_t _factor;
    binary_t _contents;
};

}  // namespace hotplace

#endif
