/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   ansi_string.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2026.05.22   Soo Han and Gemini  Refined with guidance and collaboration from Gemini
 *
 */

#ifndef __HOTPLACE_SDK_BASE_STREAM_ANSISTRING__
#define __HOTPLACE_SDK_BASE_STREAM_ANSISTRING__

#include <hotplace/sdk/base/nostd/traits_printf.hpp>
#include <hotplace/sdk/base/stream/stream_policy.hpp>
#include <hotplace/sdk/base/stream/types.hpp>
#include <ostream>

namespace hotplace {

/**
 * @brief   string
 */
class HOTPLACE_BASE_API ansi_string : public stream_t {
   public:
    ansi_string();
    ansi_string(const local_stream_policy& policy);
    ansi_string(const char* data, ...);

    /**
     * copy/move
     */
    ansi_string(const ansi_string& other);
    ansi_string(ansi_string&& other);
    ansi_string& operator=(const ansi_string& other);
    ansi_string& operator=(ansi_string&& other);

    virtual ~ansi_string();

    virtual byte_t* data() const;
    virtual uint64 size() const;
    virtual return_t write(const void* data, size_t size);
    virtual return_t fill(size_t l, char c);
    virtual return_t clear();

    virtual bool empty() const;
    virtual bool occupied() const;

    virtual return_t printf(const char* buf, ...);
    virtual return_t vprintf(const char* buf, va_list ap);
#if defined _WIN32 || defined _WIN64
    return_t printf(const wchar_t* buf, ...);
    return_t vprintf(const wchar_t* buf, va_list ap);
#endif

    return_t vaprintf(const char* fmt, valist ap);

    const char* c_str() const;
    size_t find(char* data) const;

    /**
     * @brief replace
     * @param[in] from - (const char*)
     * @param[in] to - (const char*)
     * @param[in] begin - (size_t optional)
     * @param[in] flag - (int optional) bufferio_flag_t::run_once
     */
    return_t replace(const char* from, const char* to, size_t begin = 0, int flag = 0);
    ansi_string substr(size_t begin, size_t len);
    return_t cut(size_t begin, size_t len);
    return_t trim();
    return_t ltrim();
    return_t rtrim();
    /* std::string::find */
    size_t find_first_of(const char* find, size_t offset = 0) const;
    size_t find_not_first_of(const char* find, size_t offset = 0) const;
    /* std::string::rfind */
    size_t find_last_of(const char* find) const;
    size_t find_not_last_of(const char* find) const;
    /**
     * @brief
     * @param[in] pos - (size_t) current position
     * @param[out] brk - (size_t*) next line position
     * @param[out] line - (ansi_string&) temporary
     * @example
     *        size_t pos = 0;
     *        size_t brk = 0;
     *        while (1)
     *        {
     *          ret = stream.getline(pos, &brk, line);
     *          if (errorcode_t::success != ret)
     *            break;
     *          printf("%s\n", line.c_str());
     *          pos = brk;
     *        }
     */
    return_t getline(size_t pos, size_t* brk, ansi_string& line);

    int compare(const ansi_string& buf) const;
    static int compare(const ansi_string& lhs, const ansi_string& rhs);

    virtual void autoindent(uint8 indent);
    void resize(size_t size) override;

    /**
     * delegation
     */
    template <typename T>
    ansi_string& operator=(T&& value) {
        clear();
        return *this << std::forward<T>(value);
    }
    /**
     * delegation
     */
    template <typename T>
    ansi_string& operator+=(T&& value) {
        return *this << std::forward<T>(value);
    }

    /**
     * stream implementation
     * @note
     *          [Refactoring History]
     *          - Restructured redundant SFINAE (enable_if) and std::conditional pipelines
     *            into a centralized Type Traits structure (printf_traits).
     *          - Consolidated integral, enum, and floating-point stream pipelines.
     *          - Resolved type-ambiguity and operator associativity (+=) corner cases.
     *          - Refined with guidance and collaboration from Gemini (AI Peer).
     */
    template <typename T,                                                      //
              typename std::enable_if<                                         //
                  custom::is_integral<typename std::decay<T>::type>::value ||  //
                      std::is_enum<typename std::decay<T>::type>::value ||     //
                      std::is_floating_point<typename std::decay<T>::type>::value,
                  int>::type = 0>
    ansi_string& operator<<(T value) {
        using traits = custom::printf_traits<char, T>;
        using cast_type = typename traits::cast_type;

        printf(traits::spec(), static_cast<cast_type>(value));
        return *this;
    }

    ansi_string& operator<<(char value);         // due to performance (write is faster than printf)
    ansi_string& operator<<(const char* value);  // due to performance (write is faster than printf)
#if defined _WIN32 || defined _WIN64
    ansi_string& operator<<(const wchar_t value);
    ansi_string& operator<<(const wchar_t* value);
#endif
    ansi_string& operator<<(const ansi_string& value);
    ansi_string& operator<<(const std::string& value);

    bool operator<(const ansi_string& buf) const;
    bool operator>(const ansi_string& buf) const;

    bool operator==(const ansi_string& buf) const;
    bool operator!=(const ansi_string& buf) const;

    bool operator==(const char* input);
    bool operator!=(const char* input);

    friend std::string& operator+=(std::string& lhs, const ansi_string& rhs);
    friend std::string& operator<<(std::string& lhs, const ansi_string& rhs);
    friend std::ostream& operator<<(std::ostream& lhs, const ansi_string& rhs);

   protected:
   private:
    bufferio_context_t* _handle;
};

}  // namespace hotplace

#endif
