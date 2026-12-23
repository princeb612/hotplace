/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   critical_section.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_SYSTEM_CRITICALSECTION__
#define __HOTPLACE_SDK_BASE_SYSTEM_CRITICALSECTION__

#include <hotplace/sdk/base/basic/types.hpp>

namespace hotplace {

class critical_section_t {
   public:
    virtual ~critical_section_t() = default;
    virtual void enter() = 0;
    virtual void leave() = 0;
};

}  // namespace hotplace

#if defined _WIN32 || defined _WIN64
#include <hotplace/sdk/base/system/windows/critical_section.hpp>
#elif defined __linux__
#include <hotplace/sdk/base/system/linux/critical_section.hpp>
#endif

namespace hotplace {

class HOTPLACE_BASE_API critical_section_guard {
   public:
    critical_section_guard() : _cs(nullptr), _locked(false) {}
    explicit critical_section_guard(critical_section& cs, bool acquire = true) : _cs(&cs), _locked(false) {
        if (acquire) {
            lock();
        }
    }
    critical_section_guard(const critical_section_guard&) = delete;
    critical_section_guard& operator=(const critical_section_guard&) = delete;
    ~critical_section_guard() { unlock(); }

    void lock() {
        if (_cs && (false == _locked)) {
            _cs->enter();
            _locked = true;
        }
    }

    void enter() { lock(); }

    bool try_enter() {
        if (_cs && (false == _locked) && _cs->try_enter()) {
            _locked = true;
            return true;
        }
        return false;
    }

    void unlock() {
        if (_cs && _locked) {
            _locked = false;
            _cs->leave();
        }
    }

    void leave() { unlock(); }

    bool owns_lock() const { return _locked; }

   private:
    critical_section* _cs;
    bool _locked;
};

}  // namespace hotplace

#endif
