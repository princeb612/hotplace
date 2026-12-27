/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_base_containers.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Supplemental result-oriented checks for base containers.
 */

#include <hotplace/test/testcase/base/sample.hpp>

void gpt_test_avltree_order() {
    _test_case.begin("GPT AVL tree ordered iteration");
    t_avltree<int> tree;
    for (int i = 0; i < 20; ++i) tree.insert(i);
    for (int i = 0; i < 20; ++i) tree.insert(i);
    std::vector<int> actual;
    tree.for_each([&](const int& value) { actual.push_back(value); });
    std::vector<int> expected;
    for (int i = 0; i < 20; ++i) expected.push_back(i);
    _test_case.assert((20 == tree.size()) && (actual == expected), __FUNCTION__, "AVL iteration is sorted and duplicate-free");
}

void gpt_test_btree_order() {
    _test_case.begin("GPT B-tree ordered iteration");
    {
        t_btree<int> tree;
        for (int i = 0; i < 20; ++i) tree.insert(i);
        for (int i = 0; i < 20; ++i) tree.insert(i);
        std::vector<int> actual;
        tree.for_each([&](const int& value) { actual.push_back(value); });
        std::vector<int> expected;
        for (int i = 0; i < 20; ++i) expected.push_back(i);
        _test_case.assert((20 == tree.size()) && (actual == expected), __FUNCTION__, "B-tree iteration is sorted and duplicate-free");
    }
    {
        t_btree<std::string> tree;
        tree.insert("hello");
        tree.insert("world");
        tree.insert("t_btree");
        std::vector<std::string> actual;
        tree.for_each([&](const std::string& value) { actual.push_back(value); });
        const std::vector<std::string> expected = {"hello", "t_btree", "world"};
        _test_case.assert(actual == expected, __FUNCTION__, "B-tree string comparator order");
    }
    {
        struct keyed_value {
            uint32 key;
            std::string value;
            keyed_value(uint32 k, const std::string& v) : key(k), value(v) {}
            bool operator<(const keyed_value& other) const { return (key != other.key) ? (key < other.key) : (value < other.value); }
        };
        t_btree<keyed_value> tree;
        tree.insert(keyed_value(5, "five"));
        tree.insert(keyed_value(1, "one"));
        tree.insert(keyed_value(4, "four"));
        tree.insert(keyed_value(2, "two"));
        tree.insert(keyed_value(3, "three"));
        std::vector<uint32> actual;
        tree.for_each([&](const keyed_value& item) { actual.push_back(item.key); });
        const std::vector<uint32> expected = {1, 2, 3, 4, 5};
        _test_case.assert(actual == expected, __FUNCTION__, "B-tree custom key comparator order");
    }
    {
        struct symbol_weight {
            byte_t symbol;
            size_t weight;
            symbol_weight(byte_t c) : symbol(c), weight(0) {}
        };
        struct symbol_less {
            bool operator()(const symbol_weight& lhs, const symbol_weight& rhs) const { return lhs.symbol < rhs.symbol; }
        };
        const char sample[] = "still a man hears what he wants to hear and disregards the rest";
        t_btree<symbol_weight, symbol_less> tree;
        for (const char* p = sample; *p; ++p) {
            auto item = symbol_weight(static_cast<byte_t>(*p));
            tree.insert(item, [](symbol_weight& value) { ++value.weight; });
        }
        std::map<byte_t, size_t> expected;
        for (const char* p = sample; *p; ++p) ++expected[static_cast<byte_t>(*p)];
        std::map<byte_t, size_t> actual;
        tree.for_each([&](const symbol_weight& item) { actual.emplace(item.symbol, item.weight); });
        _test_case.assert(actual == expected, __FUNCTION__, "B-tree custom comparator accumulates exact symbol frequencies");
    }
}

void gpt_test_tree_walk_order() {
    _test_case.begin("GPT tree visitor and cursor order");
    using node_t = t_treenode<std::string>;
    t_tree<std::string> tree;
    tree.add("SEQUENCE", [](node_t* node) -> void {
        node->add_child("builtin type", [](node_t* child) -> void { child->add_child("name VisibleString"); }).add_child("builtin type", [](node_t* child) -> void {
            child->add_child("ok BOOLEAN");
        });
    });
    const std::vector<std::pair<std::string, int>> expected = {
        {"SEQUENCE", 0}, {"builtin type", 1}, {"name VisibleString", 2}, {"builtin type", 1}, {"ok BOOLEAN", 2},
    };
    std::vector<std::pair<std::string, int>> visited;
    t_tree_visitor<std::string> visitor([&](node_t* node) {
        if (node) visited.emplace_back(node->_data, node->depth());
    });
    visitor.visit(&tree);
    std::vector<std::pair<std::string, int>> cursor_order;
    auto cursor = tree.create_cursor();
    while (cursor.valid()) {
        cursor_order.emplace_back(cursor->get(), cursor->depth());
        cursor.next();
    }
    _test_case.assert(expected == visited, __FUNCTION__, "visitor preorder and depth");
    _test_case.assert(expected == cursor_order, __FUNCTION__, "cursor preorder and depth");
}

void gpt_test_trie_suggestions() {
    _test_case.begin("GPT trie autocomplete result set");
    t_trie<char> trie;
    const char* words[] = {"hell", "hello", "hel", "help", "helps", "helping"};
    for (const auto* word : words) trie.add(word, strlen(word));
    std::vector<std::string> suggestions;
    const bool found = trie.suggest("hel", 3, [&](const char* p, size_t size) { suggestions.emplace_back(p, size); });
    const std::set<std::string> actual(suggestions.begin(), suggestions.end());
    const std::set<std::string> expected = {"hel", "hell", "hello", "help", "helping", "helps"};
    _test_case.assert(found && (suggestions.size() == actual.size()) && (expected == actual), __FUNCTION__, "all prefix matches exactly once");
}

void gpt_test_stream_vtprintf() {
    _test_case.begin("GPT vtprintf output");
    basic_stream stream;
    variant value;
    value.set((int32)10);
    vtprintf(&stream, value);
    _test_case.assert(stream == "10", __FUNCTION__, "integer variant formatting");
    value.set_str_new("sample");
    vtprintf(&stream, value);
    _test_case.assert(stream == "10sample", __FUNCTION__, "string variant appends to output");
}

void testcase_gpt_containers() {
    gpt_test_avltree_order();
    gpt_test_btree_order();
    gpt_test_tree_walk_order();
    gpt_test_trie_suggestions();
    gpt_test_stream_vtprintf();
}
