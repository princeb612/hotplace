/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   semaphore.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_SYSTEM_SEMAPHORE__
#define __HOTPLACE_SDK_BASE_SYSTEM_SEMAPHORE__

#include <hotplace/sdk/base/system/types.hpp>

namespace hotplace {

/**
 * @brief semaphore
 */
class semaphore_t {
   public:
    virtual ~semaphore_t() = default;
    /**
     * @brief signal
     */
    virtual return_t signal() = 0;
    /**
     * @brief wait
     *
     * @param[in] msec - (unsigned)
     */
    virtual return_t wait(unsigned msec) = 0;
};

}  // namespace hotplace

#if defined _WIN32 || defined _WIN64
#include <hotplace/sdk/base/system/windows/semaphore.hpp>
#elif defined __linux__
#include <hotplace/sdk/base/system/linux/semaphore.hpp>
#endif

#endif
