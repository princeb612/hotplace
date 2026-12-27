/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt.cpp
 * @author GPT
 * @desc   Test group dispatcher.
 */

#include "sample.hpp"

void testcase_gpt_base16();
void testcase_gpt_base64();
void testcase_gpt_huffman();
void testcase_gpt_base128();

void testcase_gpt() {
    testcase_gpt_base16();
    testcase_gpt_base64();
    testcase_gpt_huffman();
    testcase_gpt_base128();
}
