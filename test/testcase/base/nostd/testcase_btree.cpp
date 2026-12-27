/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_btree.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/base/sample.hpp>

void test_btree() {
    _test_case.begin("binary tree");
    // case.1
    {
        t_btree<int> bt;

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

        _test_case.assert(20 == bt.size(), __FUNCTION__, "t_btree.insert");

        for (i = 0; i < 20; i++) {
            bt.remove(i);
        }
        _test_case.assert(0 == bt.size(), __FUNCTION__, "t_btree.remove");
        _test_case.assert(true == bt.empty(), __FUNCTION__, "t_btree.empty");
    }
    // case.2
    {
        t_btree<std::string> bt;
        bt.insert("hello");
        bt.insert("world");
        bt.insert("t_btree");

        _logger->writeln([&](basic_stream& bs) -> void {
            bs.printf("members in [ ");
            bt.for_each([&](const std::string& s) -> void { bs.printf("%s ", s.c_str()); });
            bs.printf("]");
        });

        _test_case.assert(3 == bt.size(), __FUNCTION__, "t_btree<std::string>");
    }
    // case.3~
    {
        struct basedata {
            uint32 key;
            std::string value;

            basedata(uint32 k, const std::string& v) : key(k), value(v) {}
            basedata(const basedata& other) : key(other.key), value(other.value) {}
        };
        // 1 2 3 ...
        struct testdata1 : basedata {
            testdata1(uint32 k, const std::string& v) : basedata(k, v) {}
            testdata1(const testdata1& other) : basedata(other) {}

            bool operator<(const testdata1& other) const {
                if (key < other.key) {
                    return true;
                } else if (key == other.key) {
                    return value < other.value;
                } else {
                    return false;
                }
            }
        };
        // a b c ...
        struct testdata2 : basedata {
            testdata2(uint32 k, const std::string& v) : basedata(k, v) {}
            testdata2(const testdata2& other) : basedata(other) {}

            bool operator<(const testdata2& other) const {
                if (value < other.value) {
                    return true;
                } else if (value == other.value) {
                    return key < other.key;
                } else {
                    return false;
                }
            }
        };

        // case.3
        {
            t_btree<struct testdata1> bt;
            bt.insert(testdata1(1, "one"));
            bt.insert(testdata1(2, "two"));
            bt.insert(testdata1(3, "three"));
            bt.insert(testdata1(4, "four"));
            bt.insert(testdata1(5, "five"));

            _logger->writeln([&](basic_stream& bs) -> void {
                bs.printf("members in [ ");
                bt.for_each([&](const struct testdata1& t) -> void { bs.printf("%u %s ", t.key, t.value.c_str()); });
                bs.printf("]");
            });

            _test_case.assert(5 == bt.size(), __FUNCTION__, "t_btree<struct> #1");
        }
        // case.4
        {
            t_btree<struct testdata2> bt;
            bt.insert(testdata2(1, "one"));
            bt.insert(testdata2(2, "two"));
            bt.insert(testdata2(3, "three"));
            bt.insert(testdata2(4, "four"));
            bt.insert(testdata2(5, "five"));

            _logger->writeln([&](basic_stream& bs) -> void {
                bs.printf("members in [ ");
                bt.for_each([&](const struct testdata2& t) -> void { bs.printf("%u %s ", t.key, t.value.c_str()); });
                bs.printf("]");
            });

            _test_case.assert(5 == bt.size(), __FUNCTION__, "t_btree<struct> #2");
        }
    }
    // case.5~
    {
        constexpr char sample[] = "still a man hears what he wants to hear and disregards the rest";

        struct testdata {
            byte_t symbol;
            size_t weight;

            testdata() : symbol(0), weight(0) {}
            testdata(byte_t b) : symbol(b), weight(0) {}
            testdata(const testdata& other) : symbol(other.symbol), weight(other.weight) {}
        };

        // case.5
        {
            struct symbol_less {
                bool operator()(const testdata& lhs, const testdata& rhs) const { return lhs.symbol < rhs.symbol; }
            };
            t_btree<testdata, symbol_less> bt;
            auto lambda = [](testdata& code) -> void { code.weight++; };
            for (auto b : sample) {
                if (b) {
                    bt.insert(testdata((byte_t)b), lambda);
                }
            }
            _test_case.assert(15 == bt.size(), __FUNCTION__, "t_btree<structure, custom_compararor> insert and update");

            _logger->writeln([&](basic_stream& bs) -> void {
                bs.printf("members in [\n");
                bt.for_each([&](const testdata& t) -> void { bs.printf("%c %02x %zi\n", isprint(t.symbol) ? t.symbol : '?', t.symbol, t.weight); });
                bs.printf("]");
            });
        }
    }
    // case.6 - special-member and container-state behavior
    {
        auto contents = [](t_btree<int>& tree) {
            std::string result;
            tree.for_each([&](int const& value) -> void { result += std::to_string(value) + ","; });
            return result;
        };

        t_btree<int> source;
        for (int value : {4, 2, 6, 1, 3, 5, 7}) {
            source.insert(value);
        }
        const std::string expected = "1,2,3,4,5,6,7,";
        _test_case.assert(expected == contents(source), __FUNCTION__, "t_btree special-member source");

        t_btree<int> copied(source);
        _test_case.assert(7 == copied.size() && expected == contents(copied), __FUNCTION__, "t_btree copy construction");
        copied.insert(8);
        _test_case.assert(7 == source.size() && false == source.contains(8), __FUNCTION__, "t_btree copy independence");

        t_btree<int> assigned;
        assigned.insert(99);
        assigned = source;
        _test_case.assert(7 == assigned.size() && expected == contents(assigned), __FUNCTION__, "t_btree copy assignment");
        assigned = assigned;
        _test_case.assert(7 == assigned.size() && expected == contents(assigned), __FUNCTION__, "t_btree self-copy assignment");

        t_btree<int> chain_left;
        t_btree<int> chain_right;
        chain_left = chain_right = source;
        _test_case.assert(expected == contents(chain_left) && expected == contents(chain_right), __FUNCTION__, "t_btree chained copy assignment");

        t_btree<int> moved(std::move(source));
        _test_case.assert(expected == contents(moved), __FUNCTION__, "t_btree move construction destination");
        _test_case.assert(true == source.empty() && 0 == source.size(), __FUNCTION__, "t_btree move construction source empty");
        source.insert(42);
        _test_case.assert(1 == source.size() && true == source.contains(42), __FUNCTION__, "t_btree moved-from reuse");

        t_btree<int> move_source;
        move_source.insert(10);
        move_source.insert(20);
        t_btree<int> move_target;
        move_target.insert(90);
        move_target.insert(91);
        move_target = std::move(move_source);
        _test_case.assert("10,20," == contents(move_target), __FUNCTION__, "t_btree move assignment destination");
        _test_case.assert(true == move_source.empty() && 0 == move_source.size(), __FUNCTION__, "t_btree move assignment source empty");
        auto* self_move_target = &move_target;
        move_target = std::move(*self_move_target);
        _test_case.assert("10,20," == contents(move_target) && 2 == move_target.size(), __FUNCTION__, "t_btree self-move assignment");

        move_target.clear();
        _test_case.assert(true == move_target.empty() && 0 == move_target.size(), __FUNCTION__, "t_btree clear resets size");
        move_target.insert(100);
        _test_case.assert(1 == move_target.size() && true == move_target.contains(100), __FUNCTION__, "t_btree insert after clear");
    }
}

void testcase_btree() { test_btree(); }
