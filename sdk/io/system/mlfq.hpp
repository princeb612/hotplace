/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   mlfq.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_IO_SYSTEM_MLFQ__
#define __HOTPLACE_SDK_IO_SYSTEM_MLFQ__

#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/semaphore.hpp>
#include <hotplace/sdk/io/types.hpp>
#include <map>
#include <queue>

namespace hotplace {
namespace io {

enum mlfq_binder_operation_t {
    binder_p = 0, /* reference count -- */
    binder_v = 1, /* reference count ++ */
};

enum mlfq_mode_t {
    mlfq_block = 1,  // 0 block, else unblock
};

/**
 * @brief binder method manipulates the p and v operation.
 * @remarks see t_mlfq (default second template parameter)
 */
template <typename TYPENAME_T>
struct mlfq_shared_binder {
    int binder(int mode, TYPENAME_T* source, void* param) {
        int ret = 0;

        switch (mode) {
            case mlfq_binder_operation_t::binder_p:
                ret = source->release();
                break;
            case mlfq_binder_operation_t::binder_v:
                ret = source->addref();
                break;
        }
        return ret;
    }
};

template <typename TYPENAME_T>
struct mlfq_nonshared_binder {
    int binder(int mode, TYPENAME_T* source, void* param) { return 0; }
};

/**
 * @brief MFQ
 * @tparam TYPENAME_T Queue value type. Queue
 * @tparam BINDER_T Optional binder type implementing the semaphore operations. binder member manipulates the semaphore operation (p and v).
 *                                    default mlfq_shared_binder<TYPENAME_T>
 * @remarks
 *          refactored NetPriorityQueue
 *          designed MultilevelFeedbackQueue
 *          refactored MultilevelFeedbackQueue and scheduler::schedule_queue
 *
 *          2020.02.22 basically a reference counter is influenced by post and cancel method
 */
template <typename TYPENAME_T, typename BINDER_T = mlfq_shared_binder<TYPENAME_T> >
class t_mlfq {
   public:
    t_mlfq();
    ~t_mlfq();

    /**
     * @brief post
     * @param[in] pri - (int) priority
     * @param[in] source - (TYPENAME_T*) internally increase reference counter, cannot be null
     * @param[in] param - (void*) see binder(..., void* param)
     * @return error code (see error.hpp)
     * @remarks
     *          post and signal with priority, parameter
     */
    return_t post(int pri, TYPENAME_T* source, void* param = nullptr);
    return_t push(int pri, TYPENAME_T* source, void* param = nullptr);

    /**
     * @brief   operator <<
     * @param[in] source - (TYPENAME_T*) internally increase reference counter, cannot be null
     * @remarks
     *          post source into priority 0 without parameter
     */
    t_mlfq& operator<<(TYPENAME_T* source);
    /**
     * @brief   get
     * @param[in] pri - (int*)
     * @param[out] source - (TYPENAME_T**)
     * @param[in] msecs - (uint32)
     * @return  error code (see error.hpp)
     *          errorcode_t::success
     *          errorcode_t::not_ready no data
     *          ERROR_CAMCELED/errorcode_t::not_found canceled
     * @remarks
     *          wait signal with timeout and pop source from queue
     * @example
     *          ret = mfq.get(&pri, &source, 10);
     *          if (errorcode_t::success == ret)
     *          {
     *              // ...
     *              source->release();
     *          }
     */
    return_t get(int* pri, TYPENAME_T** source, uint32 msecs);
    return_t pop(int* pri, TYPENAME_T** source, uint32 msecs);

    return_t cancel(TYPENAME_T* source, void* param);

    /**
     * @brief   clear
     * @param[in] param - (void*) see binder(..., void* param)
     * @return  error code (see error.hpp)
     */
    return_t clear(void* param);

    /**
     * @brief   set
     */
    return_t set(int mode, int value);

    size_t size();

   protected:
    struct mlfq_entry_t {
        TYPENAME_T* source;
        bool active;

        explicit mlfq_entry_t(TYPENAME_T* value) : source(value), active(true) {}
    };
    typedef typename std::queue<mlfq_entry_t> mlfq_queue_t;
    typedef typename std::map<int, mlfq_queue_t> mlfq_map_t;

   private:
    BINDER_T _binder;
    semaphore _semaphore;
    critical_section _lock;
    mlfq_map_t _mfq;
    size_t _size;
    int _mode[5];
};

template <typename TYPENAME_T, typename BINDER_T>
t_mlfq<TYPENAME_T, BINDER_T>::t_mlfq() : _size(0) {
    memset(_mode, 0xff, sizeof(_mode));
}

template <typename TYPENAME_T, typename BINDER_T>
t_mlfq<TYPENAME_T, BINDER_T>::~t_mlfq() {
    clear(nullptr);
}

template <typename TYPENAME_T, typename BINDER_T>
return_t t_mlfq<TYPENAME_T, BINDER_T>::post(int pri, TYPENAME_T* source, void* param) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == source) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        critical_section_guard guard(_lock);

        if (0 == _mode[mlfq_mode_t::mlfq_block]) {
            ret = errorcode_t::blocked;
            __leave2;
        }

        _binder.binder(mlfq_binder_operation_t::binder_v, source, param);  // reference counter ++
        _size++;

        mlfq_queue_t clean_q;
        auto pib = _mfq.insert(std::make_pair(pri, clean_q));
        auto qit = pib.first;
        mlfq_queue_t& q = qit->second;
        q.push(mlfq_entry_t(source));
        _semaphore.signal();
    }
    __finally2 {}
    return ret;
}

template <typename TYPENAME_T, typename BINDER_T>
return_t t_mlfq<TYPENAME_T, BINDER_T>::push(int pri, TYPENAME_T* source, void* param) {
    return post(pri, source, param);  // given priority
}

template <typename TYPENAME_T, typename BINDER_T>
t_mlfq<TYPENAME_T, BINDER_T>& t_mlfq<TYPENAME_T, BINDER_T>::operator<<(TYPENAME_T* source) {
    post(0, source, nullptr);  // default priority (0)
    return *this;
}

template <typename TYPENAME_T, typename BINDER_T>
return_t t_mlfq<TYPENAME_T, BINDER_T>::get(int* pri, TYPENAME_T** source, uint32 timeout) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == pri || nullptr == source) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        *source = nullptr;

        uint32 wait = _semaphore.wait(timeout);
        if (0 == wait) {
            ret = errorcode_t::not_found;
            critical_section_guard guard(_lock);
            // greater number mean more priority
            typename mlfq_map_t::reverse_iterator rit;
            for (rit = _mfq.rbegin(); rit != _mfq.rend(); rit++) {
                if (false == rit->second.empty()) {
                    ret = errorcode_t::success;

                    mlfq_entry_t entry = rit->second.front();
                    rit->second.pop();
                    _size--;

                    if (false == entry.active) {
                        ret = errorcode_t::canceled;
                    } else {
                        *pri = rit->first;
                        *source = entry.source;
                        ret = errorcode_t::success;
                    }
                    break;
                }
            }
        } else {
            ret = errorcode_t::not_ready;
        }
    }
    __finally2 {}
    return ret;
}

template <typename TYPENAME_T, typename BINDER_T>
return_t t_mlfq<TYPENAME_T, BINDER_T>::pop(int* pri, TYPENAME_T** source, uint32 timeout) {
    return get(pri, source, timeout);
}

template <typename TYPENAME_T, typename BINDER_T>
return_t t_mlfq<TYPENAME_T, BINDER_T>::cancel(TYPENAME_T* source, void* param) {
    return_t ret = errorcode_t::success;

    critical_section_guard guard(_lock);
    size_t canceled = 0;
    for (auto& pair : _mfq) {
        mlfq_queue_t& q = pair.second;
        mlfq_queue_t retained;
        while (false == q.empty()) {
            mlfq_entry_t entry = q.front();
            q.pop();
            if (entry.active && source == entry.source) {
                entry.active = false;
                canceled++;
            }
            retained.push(entry);
        }
        q.swap(retained);
    }
    for (size_t i = 0; i < canceled; i++) {
        _binder.binder(mlfq_binder_operation_t::binder_p, source, param);  // reference counter --
    }
    return ret;
}

template <typename TYPENAME_T, typename BINDER_T>
size_t t_mlfq<TYPENAME_T, BINDER_T>::size() {
    critical_section_guard guard(_lock);
    return _size;
}

template <typename TYPENAME_T, typename BINDER_T>
return_t t_mlfq<TYPENAME_T, BINDER_T>::clear(void* param) {
    return_t ret = errorcode_t::success;

    critical_section_guard guard(_lock);
    for (auto& pair : _mfq) {
        auto& q = pair.second;
        while (false == q.empty()) {
            mlfq_entry_t entry = q.front();
            q.pop();
            if (entry.active) {
                _binder.binder(mlfq_binder_operation_t::binder_p, entry.source, param);  // reference counter --
            }

            // no signals to handler
        }
    }
    _size = 0;
    return ret;
}

template <typename TYPENAME_T, typename BINDER_T>
return_t t_mlfq<TYPENAME_T, BINDER_T>::set(int mode, int value) {
    return_t ret = errorcode_t::success;

    critical_section_guard guard(_lock);
    switch (mode) {
        case mlfq_mode_t::mlfq_block:  // _mode [0]
            _mode[mlfq_mode_t::mlfq_block] = value;
            break;
        default:
            break;
    }

    return ret;
}

}  // namespace io
}  // namespace hotplace

#endif
