/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_error.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/base/sample.hpp>

#if defined DEBUG
namespace {
const return_t* return_t_hook_target = nullptr;
uint32 return_t_hook_previous = 0;
uint32 return_t_hook_assigned = 0;
uint32 return_t_hook_count = 0;

void test_return_t_assignment_hook(const return_t* target, uint32 previous, uint32 assigned) {
    return_t_hook_target = target;
    return_t_hook_previous = previous;
    return_t_hook_assigned = assigned;
    ++return_t_hook_count;
}
}  // namespace

void test_return_t_assignment() {
    _test_case.begin("return_t assignment hook");

    return_t_hook_target = nullptr;
    return_t_hook_previous = 0;
    return_t_hook_assigned = 0;
    return_t_hook_count = 0;

    std::vector<return_t> watched;
    watched.push_back(errorcode_t::closed);
    watched.push_back(errorcode_t::handshake_failure);
    set_return_t_assignment_hook(watched, test_return_t_assignment_hook);

    return_t value = errorcode_t::success;
    value = errorcode_t::unexpected;  // filtered out

    value = errorcode_t::closed;  // first watched code
    return_t source = errorcode_t::success;
    source = errorcode_t::handshake_failure;  // second watched code
    value = source;                           // copy assignment, second watched code

    clear_return_t_assignment_hook();
    value = errorcode_t::closed;  // disabled

    _test_case.assert(3 == return_t_hook_count, __FUNCTION__, "all watched assigned values invoke the hook");
    _test_case.assert(&value == return_t_hook_target, __FUNCTION__, "hook receives the assigned-to object");
    _test_case.assert(static_cast<uint32>(errorcode_t::closed) == return_t_hook_previous, __FUNCTION__, "hook receives previous value");
    _test_case.assert(static_cast<uint32>(errorcode_t::handshake_failure) == return_t_hook_assigned, __FUNCTION__, "hook receives assigned value");
}
#endif

void testcase_error() {
#if defined DEBUG
    test_return_t_assignment();
#endif
}
