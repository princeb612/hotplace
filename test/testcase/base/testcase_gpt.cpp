/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt.cpp
 * @author GPT
 * @desc   Test group dispatcher.
 */

#include "sample.hpp"

void testcase_gpt_graph();
void testcase_gpt_gss();
void testcase_gpt_containers();
void testcase_gpt_base_stream();
void testcase_gpt_keyvalue();
void testcase_gpt_binaries();

void testcase_gpt() {
    testcase_gpt_graph();
    testcase_gpt_gss();
    testcase_gpt_containers();
    testcase_gpt_base_stream();
    testcase_gpt_keyvalue();
    testcase_gpt_binaries();
}
