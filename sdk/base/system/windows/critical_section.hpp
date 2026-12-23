/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   critical_section.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_SYSTEM_WINDOWS_CRITICALSECTION__
#define __HOTPLACE_SDK_BASE_SYSTEM_WINDOWS_CRITICALSECTION__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/windows/types.hpp>

namespace hotplace {

class HOTPLACE_BASE_API critical_section : public critical_section_t {
   public:
    /**
     * @brief constructor
     */
    critical_section() { startup(); }
    critical_section(const critical_section&) = delete;

    /**
     * @brief destructor
     */
    virtual ~critical_section() { cleanup(); }

    /**
     * @brief enter critical section
     */
    virtual void enter() { ::EnterCriticalSection(&m_cs); }

    /**
     * @brief leave critical section
     */
    virtual void leave() { ::LeaveCriticalSection(&m_cs); }

    bool try_enter() { return FALSE != ::TryEnterCriticalSection(&m_cs); }

    critical_section& operator=(const critical_section&) = delete;

   private:
    /**
     * @brief startup
     */
    void startup() { ::InitializeCriticalSectionAndSpinCount(&m_cs, 2048); }
    /**
     * @brief cleanup
     */
    void cleanup() { ::DeleteCriticalSection(&m_cs); }

    CRITICAL_SECTION m_cs;
};

}  // namespace hotplace

#endif
