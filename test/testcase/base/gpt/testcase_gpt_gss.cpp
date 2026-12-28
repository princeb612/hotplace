/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_gss.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Graph-structured stack traversal and path reconstruction across linear and merged branches.
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/base/sample.hpp>

void gpt_test_traverse() {
    _test_case.begin("GSS traverse");
    t_gss<int, std::string> stack;

    /*
     *     n1 ("A1") \
     *   /             -> n3 ("Merge")
     * n0 ("Root")    /
     *   \         n2 ("A2") /
     */
    auto n0 = stack.create_node(0, "Root");
    auto n1 = stack.create_node(1, "A1");
    auto n2 = stack.create_node(2, "A2");
    auto n3 = stack.create_node(3, "Merge");

    n1->add_parent(n0);
    n2->add_parent(n0);
    n3->add_parent(n1);
    n3->add_parent(n2);

    stack.add_head(n3);

    std::unordered_set<std::string> visited_values;
    size_t total_visits = 0;

    // Traverse from head node (n3)
    stack.traverse_all([&](const t_gss_node<int, std::string>::ptr& node) {
        total_visits++;
        visited_values.insert(node->value);
        _logger->writeln([&node](basic_stream& dbs) -> void {
            dbs << "Visited Node - State: " << node->state << ", Value: " << node->value << ", Parent Count: " << node->parents.size();
        });
    });

    // n3, n1, n2, n0 total 4 unique nodes must be visited exactly once
    _test_case.assert(total_visits == 4, __FUNCTION__, "assert #total_visits");
    _test_case.assert(visited_values.count("Merge") == 1, __FUNCTION__, "assert #count 1");
    _test_case.assert(visited_values.count("A1") == 1, __FUNCTION__, "assert #count 2");
    _test_case.assert(visited_values.count("A2") == 1, __FUNCTION__, "assert #count 3");
    _test_case.assert(visited_values.count("Root") == 1, __FUNCTION__, "assert #count 4");
    const std::unordered_set<std::string> expected_values = {"Merge", "A1", "A2", "Root"};
    _test_case.assert(visited_values == expected_values, __FUNCTION__, "traverse_all visits the complete node set exactly once");

    // Traverse starting specifically from n3
    _logger->writeln("traverse starting from node_ptr");
    std::unordered_set<std::string> from_values;
    size_t from_visits = 0;
    stack.traverse_from(n3, [&](const t_gss_node<int, std::string>::ptr& node) {
        ++from_visits;
        from_values.insert(node->value);
    });
    _test_case.assert((4 == from_visits) && (expected_values == from_values), __FUNCTION__, "traverse_from visits the complete parent chain");

    _logger->writeln("traverse from predicator");
    std::unordered_set<std::string> where_values;
    size_t where_visits = 0;
    stack.traverse_where([](const t_gss<int, std::string>::node_ptr& node) { return node->value == "Merge"; },
                         [&](const t_gss<int, std::string>::node_ptr& node) {
                             ++where_visits;
                             where_values.insert(node->value);
                         });
    _test_case.assert((4 == where_visits) && (expected_values == where_values), __FUNCTION__, "traverse_where visits the selected node and its parent chain");

    _logger->writeln("traverse by state");
    std::unordered_set<std::string> state_values;
    size_t state_visits = 0;
    stack.traverse_by_state(3, [&](const t_gss<int, std::string>::node_ptr& node) {
        ++state_visits;
        state_values.insert(node->value);
    });
    _test_case.assert((4 == state_visits) && (expected_values == state_values), __FUNCTION__, "traverse_by_state visits the matching node and its parent chain");
}

void gpt_test_linear_retrace() {
    // Test Case 1: Simple linear stack retrace
    _test_case.begin("GSS retrace");
    t_gss<int, std::string> stack;

    auto n0 = stack.create_node(0, "Root");
    auto n1 = stack.create_node(1, "A");
    auto n2 = stack.create_node(2, "B");

    n1->add_parent(n0);
    n2->add_parent(n1);

    size_t path_count = 0;
    stack.retrace_paths(n2, 2, [&](const std::vector<t_gss_node<int, std::string>::ptr>& path) {
        path_count++;
        // Expected path: n2 -> n1 -> n0
        _test_case.assert(path.size() == 3, __FUNCTION__, "assert #1");
        _test_case.assert(path[0]->value == "B", __FUNCTION__, "assert #2");
        _test_case.assert(path[1]->value == "A", __FUNCTION__, "assert #3");
        _test_case.assert(path[2]->value == "Root", __FUNCTION__, "assert #4");
    });

    _test_case.assert(path_count == 1, __FUNCTION__, "linear retrace");
}

void gpt_test_fork_and_merge_retrace() {
    // Test Case 2: Branching and merging stack (Ambiguity simulation)
    _test_case.begin("GSS retrace - fork and merge - Ambiguity simulation");
    t_gss<int, std::string> stack;

    /*
     *     n1 ("A1") \
     *   /             -> n3 ("Merge")
     * n0 ("Root")    /
     *   \         n2 ("A2") /
     */
    auto n0 = stack.create_node(0, "Root");
    auto n1 = stack.create_node(1, "A1");
    auto n2 = stack.create_node(2, "A2");
    auto n3 = stack.create_node(3, "Merge");

    n1->add_parent(n0);
    n2->add_parent(n0);

    // Merge paths at n3
    n3->add_parent(n1);
    n3->add_parent(n2);

    size_t path_count = 0;
    stack.retrace_paths(n3, 2, [&](const std::vector<t_gss_node<int, std::string>::ptr>& path) {
        path_count++;
        _test_case.assert(path.size() == 3, __FUNCTION__, "assert #1");
        _test_case.assert(path[0]->value == "Merge", __FUNCTION__, "assert #2");
        _test_case.assert(path[2]->value == "Root", __FUNCTION__, "assert #3");
    });

    // Should find 2 distinct paths (Merge->A1->Root, Merge->A2->Root)
    _test_case.assert(path_count == 2, __FUNCTION__, "Fork and Merge Retrace");
}

void testcase_gpt_gss() {
    gpt_test_traverse();
    gpt_test_linear_retrace();
    gpt_test_fork_and_merge_retrace();
}
