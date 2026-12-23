/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   signalwait_threads.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_SYSTEM_SIGNALWAITTHREADS__
#define __HOTPLACE_SDK_BASE_SYSTEM_SIGNALWAITTHREADS__

#include <atomic>
#include <hotplace/sdk/base/system/semaphore.hpp>
#include <hotplace/sdk/base/system/thread.hpp>
#include <map>

namespace hotplace {

/**
 * @brief register thread-termination signal_routine and wait a signal
 * @remarks
 */
typedef return_t (*SIGNALWAITTHREADS_CALLBACK_ROUTINE)(void*);

class signalwait_threads;
class HOTPLACE_BASE_API thread_info {
   public:
    thread_info() : _thread(nullptr), _container(nullptr), _ready(false) {}

    void set_thread(thread* obj) { _thread = obj; }
    void set_container(signalwait_threads* container) { _container = container; }
    void set_ready() { _ready.store(true); }
    bool is_ready() const { return _ready.load(); }

    thread* get_thread() const { return _thread; }
    signalwait_threads* get_container() const { return _container; }

   protected:
   private:
    thread* _thread;
    signalwait_threads* _container;
    std::atomic<bool> _ready;
};

/**
 *  signalwait_threads threads;
 *
 *  int count = 4; // ex. 2 * (nr of cpu)
 *  threads.set (count, thread_routine, thread_signal, nullptr);
 *  for (int i = 0; i < count; i++) {
 *      threads.create ();
 *  }
 *
 *  // stop 1 thread
 *  threads.signal ();
 *
 *  // stop all threads
 *  threads.signal_and_wait_all ();
 */
class HOTPLACE_BASE_API signalwait_threads {
   public:
    signalwait_threads();
    ~signalwait_threads();

    /**
     * @brief call before create method.
     * @param[in] max_concurrent - (size_t) limit
     * @param[in] thread_routine - (signalwait_thread_routine) thread.handler
     * @param[in] signal_callback - (signalwait_thread_routine) stop thread
     * @param[in] thread_param - (void*) parameter
     * @return error code (see error.hpp)
     * @remarks if a threads running, it fails.
     */
    return_t set(size_t max_concurrent, SIGNALWAITTHREADS_CALLBACK_ROUTINE thread_routine, SIGNALWAITTHREADS_CALLBACK_ROUTINE signal_callback, void* thread_param);
    /**
     * @brief create a thread
     * @return error code (see error.hpp)
     * @remarks
     *          if a maximum number of threads running, it returns errorcode_t::max_reached.
     */
    return_t create();
    /**
     * @brief call (*signal_callback)(thread_param)
     */
    return_t join();
    /**
     * @brief stop all
     * @param[in] reserved - (int optional) 0
     */
    return_t signal_and_wait_all(int reserved = 0);
    /**
     * @brief limit
     */
    size_t capacity() const;
    /**
     * @brief number of threads running
     */
    size_t running() const;
    /** @brief number of Workers that have not exited; excludes completed, unjoined Workers */
     size_t active() const;
    /**
     * @brief dummy signal handler
     * @return error code (see error.hpp)
     * @remarks
     *          do nothing
     */
    static return_t dummy_signal(void* param);

    /**
     * @remarks tag
     * @example
     *          _producer_threads.set_tag("producer_threads");
     *          _consumer_threads.set_tag("consumer_threads");
     *
     *          set_trace_level(loglevel_debug);
     *
     *          log
     *          thread.create  ["producer_threads"] tid 0x134 0x27dc2d076d0
     *          thread.create  ["consumer_threads"] tid 0x138 0x27dc2d07d60
     *          thread.tryjoin ["producer_threads"] tid 0x134 0x27dc2d076d0
     *          thread.join    ["producer_threads"] tid 0x134 0x27dc2d076d0
     *          thread.tryjoin ["consumer_threads"] tid 0x138 0x27dc2d07d60
     *          thread.join    ["consumer_threads"] tid 0x138 0x27dc2d07d60
     */
    void set_tag(const std::string& name);

   protected:
    /**
     * @brief thread routine
     */
    static return_t thread_routine(void* thread_param);
    return_t thread_routine_implementation(void* param);
    /**
     * @brief join
     * @param[out] tid - (threadid_t) Receives the created worker thread identifier.
     * @return error code (see error.hpp)
     */
    return_t ready_to_join(thread_info* thread_context);
    return_t join_signaled();
    return_t join_locked();

   private:
    size_t _capacity;                                             ///<< max number of concurrent thread
    SIGNALWAITTHREADS_CALLBACK_ROUTINE _thread_callback_routine;  ///<< thread
    SIGNALWAITTHREADS_CALLBACK_ROUTINE _signal_callback_routine;  ///<< signal handler
    void* _thread_callback_param;                                 ///<< parameter

    typedef std::map<thread_info*, thread_info*> SIGNALWAITTHREADS_MAP;
    mutable critical_section _lock;
    critical_section _join_lock;
    SIGNALWAITTHREADS_MAP _container;
    mutable semaphore _sem;
    std::string _tag;
    std::atomic<bool> _failed;
};

}  // namespace hotplace

#endif
