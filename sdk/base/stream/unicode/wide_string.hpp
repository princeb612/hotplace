/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   wide_string.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2026.05.22   Soo Han and Gemini  Refined with guidance and collaboration from Gemini
 *
 */

#ifndef __HOTPLACE_SDK_BASE_STREAM_WIDESTRING__
#define __HOTPLACE_SDK_BASE_STREAM_WIDESTRING__

#include <hotplace/sdk/base/nostd/traits_printf.hpp>
#include <hotplace/sdk/base/stream/stream_policy.hpp>
#include <hotplace/sdk/base/stream/types.hpp>
#include <ostream>

namespace hotplace {

#if defined _WIN32 || defined _WIN64
/**
 * @brief   unicode string
 */
class HOTPLACE_BASE_API wide_string : public stream_t {
   public:
    wide_string();
    wide_string(const local_stream_policy& policy);
    wide_string(const wchar_t* data, ...);

    wide_string(const wide_string& other);
    wide_string(wide_string&& other);
    wide_string& operator=(const wide_string& buf);
    wide_string& operator=(wide_string&& buf);

    virtual ~wide_string();

    virtual byte_t* data() const;
    virtual uint64 size() const;
    virtual return_t write(const void* data, size_t size);
    virtual return_t fill(size_t l, char c);
    virtual return_t clear();

    virtual bool empty() const;
    virtual bool occupied() const;

    virtual return_t printf(const char* buf, ...);
    virtual return_t vprintf(const char* buf, va_list ap);
    return_t printf(const wchar_t* buf, ...);
    return_t vprintf(const wchar_t* buf, va_list ap);

    const wchar_t* c_str() const;
    size_t find(wchar_t* data) const;

    /**
     * @brief replace
     * @param[in] from - (const wchar_t*)
     * @param[in] to - (const wchar_t*)
     * @param[in] begin - (size_t optional)
     * @param[in] flag - (int optional) bufferio_flag_t::run_once
     */
    return_t replace(const wchar_t* from, const wchar_t* to, size_t begin = 0, int flag = 0);
    wide_string substr(size_t begin, size_t len);

    return_t cut(size_t begin, size_t len);
    return_t trim();
    return_t ltrim();
    return_t rtrim();

    /* std::string::find */
    size_t find_first_of(const wchar_t* find, size_t offset = 0) const;
    size_t find_not_first_of(const wchar_t* find, size_t offset = 0) const;
    /* std::string::rfind */
    size_t find_last_of(const wchar_t* find) const;
    size_t find_not_last_of(const wchar_t* find) const;

    /**
     * @brief
     * @param[in] pos - (size_t) current position
     * @param[out] brk - (size_t*) next line position
     * @param[out] line - (wide_string&) temporary
     * @example
     *        size_t pos = 0;
     *        size_t brk = 0;
     *        while (1)
     *        {
     *          ret = stream.getline(pos, &brk, line);
     *          if (errorcode_t::success != ret)
     *            break;
     *          printf(L"%s\n", line.c_str());
     *          pos = brk;
     *        }
     */
    return_t getline(size_t pos, size_t* brk, wide_string& line);

    int compare(const wide_string& buf) const;
    static int compare(const wide_string& lhs, const wide_string& rhs);

    virtual void autoindent(uint8 indent);
    void resize(size_t bytes) override;

    /**
     * delegation
     */
    template <typename T>
    wide_string& operator=(T&& value) {
        clear();
        return *this << std::forward<T>(value);
    }
    /**
     * delegation
     */
    template <typename T>
    wide_string& operator+=(T&& value) {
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
    template <typename T,                                                                          //
              typename std::enable_if<custom::is_integral<typename std::decay<T>::type>::value ||  //
                                          std::is_enum<typename std::decay<T>::type>::value ||     //
                                          std::is_floating_point<typename std::decay<T>::type>::value,
                                      int>::type = 0>
    wide_string& operator<<(T value) {
        using traits = custom::printf_traits<wchar_t, T>;
        using cast_type = typename traits::cast_type;

        printf(traits::spec(), static_cast<cast_type>(value));
        return *this;
    }

    wide_string& operator<<(const char value);
    wide_string& operator<<(const char* value);
    wide_string& operator<<(const wchar_t value);
    wide_string& operator<<(const wchar_t* value);
    wide_string& operator<<(const wide_string& value);

    bool operator<(const wide_string& other) const;
    bool operator>(const wide_string& other) const;

    bool operator==(const wide_string& other) const;
    bool operator!=(const wide_string& other) const;

    bool operator==(const wchar_t* other);
    bool operator!=(const wchar_t* other);

    friend std::wstring& operator+=(std::wstring& lhs, const wide_string& rhs);
    friend std::wstring& operator<<(std::wstring& lhs, const wide_string& rhs);
    friend std::ostream& operator<<(std::ostream& lhs, const wide_string& rhs);

   protected:
   private:
    bufferio_context_t* _handle;
};

#endif

}  // namespace hotplace

#endif
