/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   multiplexer_iocp.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/nostd/memory.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/base/system/trace.hpp>
#include <hotplace/sdk/io/system/multiplexer.hpp>

namespace hotplace {
namespace io {

#define MULTIPLEXER_IOCP_CONTEXT_SIGNATURE 0x20151030

typedef struct _multiplexer_iocp_context_t : public multiplexer_context_t {
    uint32 signature;
    HANDLE handle_iocp;
    multiplexer_controller_context_t* handle_controller;
    critical_section lifecycle_lock;
    bool operation_admission_open;
    multiplexer_lifecycle_state_t lifecycle_state;
    size_t outstanding_operations;
    size_t active_event_loops;
    _multiplexer_iocp_context_t()
        : signature(0),
          handle_iocp(nullptr),
          handle_controller(nullptr),
          operation_admission_open(true),
          lifecycle_state(multiplexer_lifecycle_created),
          outstanding_operations(0),
          active_event_loops(0) {}
} multiplexer_iocp_context_t;

multiplexer_iocp::multiplexer_iocp() {}

multiplexer_iocp::~multiplexer_iocp() {}

return_t multiplexer_iocp::open(multiplexer_context_t** handle, size_t concurrent) {
    return_t ret = errorcode_t::success;
    HANDLE handle_iocp = nullptr;
    multiplexer_controller_context_t* handle_controller = nullptr;
    multiplexer_controller controller;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        auto context = custom::make_unique<multiplexer_iocp_context_t>();

        ret = controller.open(&handle_controller);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        handle_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0);

        context->signature = MULTIPLEXER_IOCP_CONTEXT_SIGNATURE;
        context->handle_iocp = handle_iocp;
        context->handle_controller = handle_controller;

        *handle = context.get();

        context.release();

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_internal)) {
            trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_multiplexer,
                              [&](basic_stream& dbs) -> void { dbs.println("iocp handle %08x created", handle_iocp); });
        }
#endif
    }
    __finally2 {}

    return ret;
}

void multiplexer_iocp::release_operation_lease(multiplexer_context_t* handle) {
    multiplexer_iocp_context_t* context = static_cast<multiplexer_iocp_context_t*>(handle);
    if (nullptr == context) return;
    critical_section_guard guard(context->lifecycle_lock);
    if (context->outstanding_operations) --context->outstanding_operations;
    if ((0 == context->outstanding_operations) && (0 == context->active_event_loops)) {
        context->lifecycle_state = multiplexer_lifecycle_stopped;
    } else if ((0 == context->outstanding_operations) && (context->active_event_loops > 0) && (multiplexer_lifecycle_draining == context->lifecycle_state)) {
        context->lifecycle_state = multiplexer_lifecycle_stopping;
    }
}

return_t multiplexer_iocp::acquire_operation(multiplexer_context_t* handle, multiplexer_operation_lease* lease) {
    if ((nullptr == handle) || (nullptr == lease) || lease->valid()) return errorcode_t::invalid_parameter;
    multiplexer_iocp_context_t* context = static_cast<multiplexer_iocp_context_t*>(handle);
    if (MULTIPLEXER_IOCP_CONTEXT_SIGNATURE != context->signature) return errorcode_t::invalid_context;
    critical_section_guard guard(context->lifecycle_lock);
    if (false == context->operation_admission_open) return errorcode_t::invalid_context;
    ++context->outstanding_operations;
    context->lifecycle_state = multiplexer_lifecycle_running;
    lease->acquire(handle, &multiplexer_iocp::release_operation_lease);
    return errorcode_t::success;
}

return_t multiplexer_iocp::request_shutdown(multiplexer_context_t* handle) {
    if (nullptr == handle) return errorcode_t::invalid_parameter;
    multiplexer_iocp_context_t* context = static_cast<multiplexer_iocp_context_t*>(handle);
    if (MULTIPLEXER_IOCP_CONTEXT_SIGNATURE != context->signature) return errorcode_t::invalid_context;
    critical_section_guard lifecycle_guard(context->lifecycle_lock);
    /*
     * This gate rejects new native I/O leases and bindings. It deliberately
     * does not reject a Producer that was already created by the owner but
     * has not entered event_loop_run() yet; that Producer may be needed to
     * dispatch the operations that are already outstanding.
     */
    context->operation_admission_open = false;
    if ((multiplexer_lifecycle_draining != context->lifecycle_state) && (multiplexer_lifecycle_stopping != context->lifecycle_state) &&
        (multiplexer_lifecycle_stopped != context->lifecycle_state) && (multiplexer_lifecycle_closed != context->lifecycle_state)) {
        context->lifecycle_state = multiplexer_lifecycle_quiescing;
    }
    return errorcode_t::success;
}

return_t multiplexer_iocp::close(multiplexer_context_t* handle) {
    return_t ret = errorcode_t::success;
    multiplexer_iocp_context_t* context = (multiplexer_iocp_context_t*)handle;
    multiplexer_controller controller;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_IOCP_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        bool busy = false;
        {
            critical_section_guard guard(context->lifecycle_lock);
            context->operation_admission_open = false;
            busy = (0 != context->outstanding_operations) || (0 != context->active_event_loops);
            context->lifecycle_state =
                busy ? (context->active_event_loops ? multiplexer_lifecycle_stopping : multiplexer_lifecycle_draining) : multiplexer_lifecycle_stopped;
        }
        if (busy) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        event_loop_break(handle);
        ret = controller.close(context->handle_controller);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        CloseHandle(context->handle_iocp);

        context->signature = 0;
        {
            critical_section_guard lifecycle_guard(context->lifecycle_lock);
            context->lifecycle_state = multiplexer_lifecycle_closed;
        }
        delete context;
    }
    __finally2 {}
    return ret;
}

return_t multiplexer_iocp::bind(multiplexer_context_t* handle, handle_t eventsource, void* data) {
    return_t ret = errorcode_t::success;
    multiplexer_iocp_context_t* context = (multiplexer_iocp_context_t*)handle;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (nullptr == data) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_IOCP_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        critical_section_guard lifecycle_guard(context->lifecycle_lock);
        if (false == context->operation_admission_open) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        HANDLE handle = CreateIoCompletionPort(eventsource, context->handle_iocp, (ULONG_PTR)data, 0);
        if (nullptr == handle) {
            ret = GetLastError();
            __leave2;
        }

#if defined DEBUG
        if (istraceable(trace_category_t::trace_category_internal)) {
            trace_debug_event(trace_category_t::trace_category_internal, trace_event_t::trace_event_multiplexer,
                              [&](basic_stream& dbs) -> void { dbs.println("iocp handle %08x bind %i", context->handle_iocp, eventsource); });
        }
#endif
    }
    __finally2 {}
    return ret;
}

return_t multiplexer_iocp::unbind(multiplexer_context_t* handle, handle_t eventsource, void* data) {
    return_t ret = errorcode_t::success;

    return ret;
}

return_t multiplexer_iocp::event_loop_run(multiplexer_context_t* handle, TYPE_CALLBACK_HANDLEREXV event_callback_routine, void* parameter) {
    return_t ret = errorcode_t::success;
    multiplexer_iocp_context_t* context = (multiplexer_iocp_context_t*)handle;
    UINT_PTR token_handle = 0;
    multiplexer_controller controller;
    bool event_loop_counted = false;
    bool controller_registered = false;
    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_IOCP_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }
        {
            critical_section_guard guard(context->lifecycle_lock);
            /*
             * request_shutdown() closes native-operation admission, not the
             * drain workers' right to enter the IOCP loop. A Producer may have
             * been created before shutdown but not scheduled yet; it must still
             * be allowed to consume already-submitted completions. Once the
             * last operation lease is released, no new loop may enter.
             */
            bool draining_existing_operations =
                (false == context->operation_admission_open) && (multiplexer_lifecycle_quiescing == context->lifecycle_state) && (context->outstanding_operations > 0);
            if ((false == context->operation_admission_open) && (false == draining_existing_operations)) {
                ret = errorcode_t::invalid_context;
                __leave2;
            }
            ++context->active_event_loops;
            /* Do not overwrite Quiescing when a late-starting drain Producer enters. */
            if (context->operation_admission_open) {
                context->lifecycle_state = multiplexer_lifecycle_running;
            }
            event_loop_counted = true;
        }
        ret = controller.event_loop_new(context->handle_controller, &token_handle);
        if (errorcode_t::success != ret) {
            __leave2;
        }
        controller_registered = true;

        BOOL bRet = TRUE;
        while (true) {
            bool broken = controller.event_loop_test_broken(context->handle_controller, token_handle);
            if (true == broken) {
                break;
            }

            // GetQueuedCompletionStatus    | Windows XP    | Windows Server 2003
            // GetQueuedCompletionStatusEx  | Windows Vista | Windows Server 2008
            //                                retrieves multiple completion port
            //                                entries simultaneously
            DWORD size_transfered = 0;
            ULONG_PTR completion_key = 0;
            LPOVERLAPPED overlapped = nullptr;
            bRet = GetQueuedCompletionStatus(context->handle_iocp, &size_transfered, &completion_key, &overlapped, 10);

            if ((FALSE == bRet) && (nullptr == overlapped)) {
                ret = GetLastError();
                if (WAIT_TIMEOUT == ret) { /* timeout */
                    ret = errorcode_t::success;
                    continue;
                } else if (ERROR_SUCCESS == ret) { /* mingw environments */
                    ret = errorcode_t::success;
                    continue;
                } else {
                    break;  // GLE - Windows 2003 returns 87, Windows 7 returns 735(ERROR_ABANDONED_WAIT_0)
                }
            }
            if (0 == completion_key) {
                // response event_loop_break
                break;
            }

            void* data_vector[4] = {nullptr};
            data_vector[0] = (void*)handle;
            data_vector[1] = (void*)(arch_t)size_transfered;
            data_vector[2] = (void*)completion_key;
            data_vector[3] = (void*)overlapped;

            DWORD type = 0;
            if (FALSE == bRet) {
                /* A failed overlapped operation is reported without socket interpretation. */
                type = multiplexer_event_type_t::mux_disconnect;
            } else {
                /*
                 * A successful zero-byte completion is still a successful
                 * completion. Network Server distinguishes an empty datagram
                 * from an orderly stream shutdown using its socket ownership.
                 */
                type = multiplexer_event_type_t::mux_read;
            }

            event_callback_routine(type, 4, data_vector, nullptr, parameter);
        }
    }
    __finally2 {
        if (controller_registered) {
            controller.event_loop_close(context->handle_controller, token_handle);
        }
        if (event_loop_counted) {
            critical_section_guard guard(context->lifecycle_lock);
            if (context->active_event_loops) --context->active_event_loops;
            if (0 == context->active_event_loops) {
                if (context->outstanding_operations > 0) {
                    context->lifecycle_state = context->operation_admission_open ? multiplexer_lifecycle_running : multiplexer_lifecycle_draining;
                } else {
                    context->lifecycle_state = multiplexer_lifecycle_stopped;
                }
            }
        }
    }
    return ret;
}

return_t multiplexer_iocp::get_lifecycle_state(multiplexer_context_t* handle, multiplexer_lifecycle_state_t* state) {
    if ((nullptr == handle) || (nullptr == state)) return errorcode_t::invalid_parameter;
    multiplexer_iocp_context_t* context = static_cast<multiplexer_iocp_context_t*>(handle);
    if (MULTIPLEXER_IOCP_CONTEXT_SIGNATURE != context->signature) return errorcode_t::invalid_context;
    critical_section_guard lifecycle_guard(context->lifecycle_lock);
    *state = context->lifecycle_state;
    return errorcode_t::success;
}

return_t multiplexer_iocp::event_loop_break(multiplexer_context_t* handle, arch_t* token_handle) {
    return_t ret = errorcode_t::success;
    multiplexer_iocp_context_t* context = (multiplexer_iocp_context_t*)handle;
    multiplexer_controller controller;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_IOCP_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /* signal */
        ret = controller.event_loop_break(context->handle_controller, token_handle);
    }
    __finally2 {}
    return ret;
}

return_t multiplexer_iocp::event_loop_break_concurrent(multiplexer_context_t* handle, size_t concurrent) {
    return_t ret = errorcode_t::success;
    multiplexer_iocp_context_t* context = (multiplexer_iocp_context_t*)handle;
    multiplexer_controller controller;

    __try2 {
        if (nullptr == handle || 0 == concurrent) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_IOCP_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        /* signal */
        ret = controller.event_loop_break_concurrent(context->handle_controller, concurrent);
    }
    __finally2 {}

    return ret;
}

return_t multiplexer_iocp::post(multiplexer_context_t* handle, uint32 size_vecotor, void* data_vector[]) {
    return_t ret = errorcode_t::success;

    multiplexer_iocp_context_t* context = (multiplexer_iocp_context_t*)handle;

    __try2 {
        if (nullptr == handle) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }
        if (MULTIPLEXER_IOCP_CONTEXT_SIGNATURE != context->signature) {
            ret = errorcode_t::invalid_context;
            __leave2;
        }

        PostQueuedCompletionStatus(context->handle_iocp, (DWORD)(arch_t)data_vector[1], (ULONG_PTR)data_vector[2], (LPOVERLAPPED)data_vector[3]);
    }
    __finally2 {}
    return ret;
}

return_t multiplexer_iocp::setoption(multiplexer_context_t* handle, arch_t optionvalue, size_t size_optionvalue) {
    UNREFERENCED_PARAMETER(handle);
    UNREFERENCED_PARAMETER(optionvalue);
    UNREFERENCED_PARAMETER(size_optionvalue);
    return errorcode_t::not_supported;
}

multiplexer_type_t multiplexer_iocp::type() const { return mux_type_completionport; }

}  // namespace io
}  // namespace hotplace
