/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   signalwait_threads.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/exception.hpp>
#include <hotplace/sdk/base/nostd/memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/datetime.hpp>
#include <hotplace/sdk/base/system/signalwait_threads.hpp>
#include <hotplace/sdk/base/system/trace.hpp>

namespace hotplace {

signalwait_threads::signalwait_threads()
    : _capacity(0), _thread_callback_routine(nullptr), _signal_callback_routine(nullptr), _thread_callback_param(nullptr), _failed(false) {}

signalwait_threads::~signalwait_threads() { signal_and_wait_all(); }

return_t signalwait_threads::set(size_t max_concurrent, SIGNALWAITTHREADS_CALLBACK_ROUTINE thread_routine, SIGNALWAITTHREADS_CALLBACK_ROUTINE signal_callback,
                                 void* thread_param) {
    return_t ret = errorcode_t::success;

    critical_section_guard guard(_lock);

    if ((nullptr == thread_routine) || (_thread_callback_routine != nullptr) || (false == _container.empty())) {
        ret = errorcode_t::not_available;
    } else {
        _capacity = max_concurrent;
        _thread_callback_routine = thread_routine;
        _signal_callback_routine = signal_callback;
        _thread_callback_param = thread_param;
    }
    return ret;
}

return_t signalwait_threads::create() {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == _thread_callback_routine) {
            ret = errorcode_t::bad_request;
            __leave2;
        }
        critical_section_guard guard(_lock);

        /*
         * Serialize failure-state observation with Worker registration.
         * A Worker publishes _failed before taking _lock to publish readiness;
         * checking only before acquiring _lock could admit a replacement after
         * that failure had already become visible.
         */
        if (_failed.load()) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        if (_container.size() < _capacity) { /* check max concurrent thread */
            auto thread_rt = custom::make_unique<thread_info>();
            auto thread_obj = custom::make_unique<thread>(thread_routine, thread_rt.get());

            // set members before thread starts
            thread_rt->set_thread(thread_obj.get());
            thread_rt->set_container(this);
            /*
             * Register ownership before starting the Worker. The Worker cannot
             * publish completion until it acquires _lock, which is held here.
             */
            _container.emplace(thread_rt.get(), thread_rt.get());
            ret = thread_obj->start(); /* CreateThread, pthread_create here */
            if (errorcode_t::success == ret) {
#if defined DEBUG
                threadid_t tid = thread_obj->gettid();
                thread_info* thread_context = thread_rt.get();
#endif
                /*
                 * Transfer ownership immediately after successful start. No
                 * later diagnostic operation may unwind into a local thread
                 * destructor while the Worker is waiting for _lock.
                 */
                thread_rt.release();
                thread_obj.release();
#if defined DEBUG
                if (istraceable(trace_category_t::trace_category_internal, loglevel_t::loglevel_debug)) {
                    trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_internal,
                                      [&](basic_stream& dbs) -> void { dbs.println(R"(thread.create  ["%s"] tid %p %p)", _tag.c_str(), tid, thread_context); });
                }
#endif
            } else {
                _container.erase(thread_rt.get());
            }
        } else {
            ret = errorcode_t::max_reached;
        }
    }
    __finally2 {}
    return ret;
}

return_t signalwait_threads::join() {
    critical_section_guard join_guard(_join_lock);
    return join_locked();
}

return_t signalwait_threads::join_locked() {
    bool should_signal = false;
    {
        critical_section_guard guard(_lock);
        bool ready = false;
        for (auto& item : _container) {
            if (item.second->is_ready()) {
                ready = true;
                break;
            }
        }
        if (!ready) {
            if (_container.empty()) {
                return errorcode_t::max_reached;
            }
            should_signal = true;
        }
    }

    if (should_signal) {
        if (nullptr == _signal_callback_routine) {
            return errorcode_t::invalid_context;
        }
        return_t signal_ret = (*_signal_callback_routine)(_thread_callback_param);
        if (errorcode_t::success != signal_ret) {
            critical_section_guard guard(_lock);
            bool ready = false;
            for (auto& item : _container) {
                if (item.second->is_ready()) {
                    ready = true;
                    break;
                }
            }
            if (!ready) {
                return signal_ret;
            }
        }
    }
    return join_signaled();
}

return_t signalwait_threads::join_signaled() {
    /*
     * Completion is stored in the pre-registered Worker record. No allocation
     * is required on the Worker exit path; the semaphore is only a wake-up hint.
     */
    thread_info* thread_context = nullptr;
    thread* thread = nullptr;
#if defined DEBUG
    threadid_t tid = 0;
#endif
    for (;;) {
        {
            critical_section_guard guard(_lock);
            for (auto& item : _container) {
                if (item.second->is_ready()) {
                    thread_context = item.second;
                    thread = thread_context->get_thread();
#if defined DEBUG
                    tid = thread->gettid();
#endif
                    break;
                }
            }
            if (nullptr != thread_context) {
                break;
            }
        }

        return_t wait_ret = _sem.wait(100);
        if ((errorcode_t::success != wait_ret) && (errorcode_t::timeout != wait_ret)
#if defined __linux__
            && (errorcode_t::eintr != wait_ret)
#endif
        ) {
            return wait_ret;
        }
    }

    if (nullptr == thread) {
        return errorcode_t::unexpected;
    }

#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_internal, loglevel_t::loglevel_debug)) {
        trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_internal,
                          [&](basic_stream& dbs) -> void { dbs.println(R"(thread.tryjoin ["%s"] tid %p %p)", _tag.c_str(), tid, thread_context); });
    }
#endif
    return_t join_ret = thread->join();
    if (errorcode_t::success != join_ret) {
        return join_ret;
    }

    return_t callback_result = errorcode_t::unexpected;
    bool result_ready = thread->get_result(&callback_result);
#if defined DEBUG
    void* thread_context_address = static_cast<void*>(thread_context);
#endif
    {
        critical_section_guard guard(_lock);
        auto iter = _container.find(thread_context);
        if ((iter == _container.end()) || (iter->second != thread_context)) {
            return errorcode_t::unexpected;
        }
        _container.erase(iter);
    }

    delete thread;
    delete thread_context;
#if defined DEBUG
    if (istraceable(trace_category_t::trace_category_internal, loglevel_t::loglevel_debug)) {
        trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_internal,
                          [&](basic_stream& dbs) -> void { dbs.println(R"(thread.join    ["%s"] tid %p %p)", _tag.c_str(), tid, thread_context_address); });
    }
#endif
    if (!result_ready) {
        return return_t(errorcode_t::unexpected);
    }
    return callback_result;
}

return_t signalwait_threads::signal_and_wait_all(int reserved) {
    critical_section_guard join_guard(_join_lock);
    return_t result = errorcode_t::success;
    for (;;) {
        size_t before = running();
        if (0 == before) {
            break;
        }
        return_t join_ret = join_locked();
        size_t after = running();
        if ((errorcode_t::success != join_ret) && (errorcode_t::success == result)) {
            result = join_ret;
        }
        /* A failed stop signal leaves the Worker active; do not spin or abandon it silently. */
        if ((errorcode_t::success != join_ret) && (after >= before)) {
            break;
        }
    }
    return result;
}

size_t signalwait_threads::capacity() const { return _capacity; }

size_t signalwait_threads::running() const {
    size_t size = 0;

    critical_section_guard guard(_lock);
    size = _container.size();
    return size;
}

size_t signalwait_threads::active() const {
    critical_section_guard guard(_lock);
    size_t count = 0;
    for (auto& item : _container) {
        if (!item.second->is_ready()) {
            ++count;
        }
    }
    return count;
}

return_t signalwait_threads::dummy_signal(void* param) { return errorcode_t::success; }

return_t signalwait_threads::thread_routine(void* thread_param) {
    return_t ret = errorcode_t::success;
    thread_info* thread_rt = (thread_info*)thread_param;
    signalwait_threads* container = thread_rt->get_container();

    ret = container->thread_routine_implementation(thread_rt);

    return ret;
}

return_t signalwait_threads::thread_routine_implementation(void* param) {
    return_t ret = errorcode_t::success;
    thread_info* thread_rt = (thread_info*)param;

    ret = _thread_callback_routine(_thread_callback_param);
    if (errorcode_t::success != ret) {
        /*
         * Serialize failure publication with create() admission. The lock
         * makes the failure transition and the admission check share one
         * ordering point.
         */
        critical_section_guard guard(_lock);
        _failed.store(true);
    }

    ready_to_join(thread_rt);

    return ret;
}

return_t signalwait_threads::ready_to_join(thread_info* thread_context) {
    if (nullptr == thread_context) {
        return errorcode_t::invalid_parameter;
    }

    critical_section_guard guard(_lock);
    auto iter = _container.find(thread_context);
    if ((iter == _container.end()) || (iter->second != thread_context)) {
        throw exception(errorcode_t::unexpected);
    }

    thread_context->set_ready();
    return _sem.signal();
}

void signalwait_threads::set_tag(const std::string& name) { _tag = name; }

}  // namespace hotplace
