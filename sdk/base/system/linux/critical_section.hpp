/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   critical_section.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_SYSTEM_LINUX_CRITICALSECTION__
#define __HOTPLACE_SDK_BASE_SYSTEM_LINUX_CRITICALSECTION__

#include <pthread.h>

#include <hotplace/sdk/base/system/critical_section.hpp>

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
    virtual void enter() { pthread_mutex_lock(&_mutex_handle); }

    /**
     * @brief leave critical section
     */
    virtual void leave() { pthread_mutex_unlock(&_mutex_handle); }

    bool try_enter() { return 0 == pthread_mutex_trylock(&_mutex_handle); }

    critical_section& operator=(const critical_section&) = delete;

   private:
    /**
     * @brief startup
     */
    void startup() {
        pthread_mutexattr_init(&_mutex_attributes);
        pthread_mutexattr_settype(&_mutex_attributes, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&_mutex_handle, &_mutex_attributes);
    }
    /**
     * @brief cleanup
     */
    void cleanup() { pthread_mutex_destroy(&_mutex_handle); }

    pthread_mutex_t _mutex_handle;
    pthread_mutexattr_t _mutex_attributes;
};

}  // namespace hotplace

#endif
