/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_avltree.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <algorithm>
#include <hotplace/test/testcase/base/sample.hpp>
#include <utility>

static std::pair<int, bool> validate_avltree_node(t_avltree<int>::node_t* node) {
    if (nullptr == node) {
        return std::make_pair(-1, true);
    }
    auto left = validate_avltree_node(node->_left);
    auto right = validate_avltree_node(node->_right);
    int height = std::max(left.first, right.first) + 1;
    int balance = left.first - right.first;
    bool valid = left.second && right.second && node->_height == height && balance >= -1 && balance <= 1;
    return std::make_pair(height, valid);
}

void test_avltree() {
    _test_case.begin("AVL tree");
    {
        t_avltree<int> bt;

        int i = 0;
        for (i = 0; i < 20; i++) {
            bt.insert(i);
        }
        for (i = 0; i < 20; i++) {
            bt.insert(i);
        }

        _logger->writeln([&](basic_stream& bs) -> void {
            bs.printf("members in [ ");
            bt.for_each([&](int const& i) -> void { bs.printf("%d ", i); });
            bs.printf("]");
        });

        _test_case.assert(20 == bt.size(), __FUNCTION__, "t_avltree.insert");

        for (i = 0; i < 20; i++) {
            bt.remove(i);
        }
        _test_case.assert(0 == bt.size(), __FUNCTION__, "t_avltree.remove");
        _test_case.assert(true == bt.empty(), __FUNCTION__, "t_avltree.empty");
    }
    // case.2 - special-member and container-state behavior
    {
        auto contents = [](t_avltree<int>& tree) {
            std::string result;
            tree.for_each([&](int const& value) -> void { result += std::to_string(value) + ","; });
            return result;
        };

        t_avltree<int> source;
        for (int value = 1; value <= 15; ++value) {
            source.insert(value);
        }
        const std::string expected = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,";
        _test_case.assert(15 == source.size() && expected == contents(source), __FUNCTION__, "t_avltree special-member source");

        t_avltree<int> copied(source);
        _test_case.assert(15 == copied.size() && expected == contents(copied), __FUNCTION__, "t_avltree copy construction");
        _test_case.assert(true == validate_avltree_node(copied.root()).second, __FUNCTION__, "t_avltree clone preserves node heights");
        copied.insert(16);
        copied.insert(17);
        copied.remove(1);
        copied.remove(2);
        _test_case.assert(15 == copied.size() && "3,4,5,6,7,8,9,10,11,12,13,14,15,16,17," == contents(copied), __FUNCTION__, "t_avltree cloned tree mutation");
        _test_case.assert(true == validate_avltree_node(copied.root()).second, __FUNCTION__, "t_avltree cloned tree remains balanced after mutation");
        _test_case.assert(15 == source.size() && expected == contents(source), __FUNCTION__, "t_avltree copy independence");

        t_avltree<int> assigned;
        assigned.insert(99);
        assigned = source;
        _test_case.assert(15 == assigned.size() && expected == contents(assigned), __FUNCTION__, "t_avltree copy assignment");
        _test_case.assert(true == validate_avltree_node(assigned.root()).second, __FUNCTION__, "t_avltree copy assignment preserves node heights");
        assigned = assigned;
        _test_case.assert(15 == assigned.size() && expected == contents(assigned), __FUNCTION__, "t_avltree self-copy assignment");

        t_avltree<int> moved(std::move(source));
        _test_case.assert(expected == contents(moved), __FUNCTION__, "t_avltree move construction destination");
        _test_case.assert(true == source.empty() && 0 == source.size(), __FUNCTION__, "t_avltree move construction source empty");
        source.insert(42);
        _test_case.assert(1 == source.size() && true == source.contains(42), __FUNCTION__, "t_avltree moved-from reuse");

        t_avltree<int> move_source;
        move_source.insert(10);
        move_source.insert(20);
        move_source.insert(30);
        t_avltree<int> move_target;
        move_target.insert(90);
        move_target.insert(91);
        move_target = std::move(move_source);
        _test_case.assert("10,20,30," == contents(move_target), __FUNCTION__, "t_avltree move assignment destination");
        _test_case.assert("90,91," == contents(move_source) && 2 == move_source.size(), __FUNCTION__, "t_avltree move assignment swaps source");
        move_target = std::move(move_target);
        _test_case.assert("10,20,30," == contents(move_target) && 3 == move_target.size(), __FUNCTION__, "t_avltree self-move assignment");

        move_target.clear();
        _test_case.assert(true == move_target.empty() && 0 == move_target.size(), __FUNCTION__, "t_avltree clear resets size");
        move_target.insert(100);
        _test_case.assert(1 == move_target.size() && true == move_target.contains(100), __FUNCTION__, "t_avltree insert after clear");
    }
}

void testcase_avltree() { test_avltree(); }
