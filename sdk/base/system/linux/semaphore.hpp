/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   semaphore.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_SYSTEM_LINUX_SEMAPHORE__
#define __HOTPLACE_SDK_BASE_SYSTEM_LINUX_SEMAPHORE__

#include <semaphore.h>

#include <hotplace/sdk/base/error.hpp>
#include <hotplace/sdk/base/system/semaphore.hpp>

namespace hotplace {

/**
 * @brief semaphore
 */
class HOTPLACE_BASE_API semaphore : public semaphore_t {
   public:
    semaphore();
    semaphore(const semaphore&) = delete;
    virtual ~semaphore();

    /**
     * @brief signal
     */
    virtual return_t signal();
    /**
     * @brief wait
     *
     * @param[in] msec - (unsigned)
     */
    virtual return_t wait(unsigned msec);

    semaphore& operator=(const semaphore&) = delete;

   protected:
    sem_t _sem;
};

}  // namespace hotplace

#endif
