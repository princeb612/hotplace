/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   testcase_gpt_graph.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   Graph traversal, shortest paths, disconnected components and topological-sort boundaries.
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/test/testcase/base/sample.hpp>

template <typename T>
void gpt_do_test_graph(t_graph<T>& graph, const T& start) {
    std::set<T> expected_neighbours;
    std::set<T> expected_reachable;
    std::queue<T> pending;
    expected_reachable.emplace(start);
    pending.push(start);
    for (const auto& edge : graph.get_unordered_edges()) {
        if (static_cast<T>(edge._from) == start) {
            expected_neighbours.emplace(static_cast<T>(edge._to));
        } else if ((graph_undirected == edge._direction) && (static_cast<T>(edge._to) == start)) {
            expected_neighbours.emplace(static_cast<T>(edge._from));
        }
    }
    while (false == pending.empty()) {
        const T current = pending.front();
        pending.pop();
        for (const auto& edge : graph.get_unordered_edges()) {
            if (static_cast<T>(edge._from) == current) {
                if (expected_reachable.emplace(static_cast<T>(edge._to)).second) {
                    pending.push(static_cast<T>(edge._to));
                }
            } else if ((graph_undirected == edge._direction) && (static_cast<T>(edge._to) == current)) {
                if (expected_reachable.emplace(static_cast<T>(edge._from)).second) {
                    pending.push(static_cast<T>(edge._from));
                }
            }
        }
    }

    auto verify_traversal = [&](typename t_graph<T>::graph_search* search, const std::set<T>& expected, bool includes_start, const char* description) -> void {
        std::list<T> actual;
        size_t callbacks = 0;
        bool metadata_valid = true;
        search->traverse(start, [&](const T& from, const T& to, int distance, const std::list<T>& path) -> void {
            ++callbacks;
            metadata_valid = metadata_valid && (from == start) && (to == start) && (0 == distance);
            actual = path;
        });
        const std::set<T> actual_set(actual.begin(), actual.end());
        const bool starts_at_source = (false == includes_start) || (false == actual.empty() && actual.front() == start);
        _test_case.assert((1 == callbacks) && metadata_valid, __FUNCTION__, "%s callback metadata", description);
        _test_case.assert((actual.size() == actual_set.size()) && (actual_set == expected) && starts_at_source, __FUNCTION__, "%s reachable vertices", description);
    };

    auto traverse_handler = [](const T& from, const T&, int, const std::list<T>& v) -> void {
        basic_stream bs;
        print_style_t style("", ", ", "");
        print(v, bs, style);
        basic_stream out;
        out << from << " : " << bs;
        _logger->writeln(out);
    };

    auto adj = graph.build_adjacent();
    adj->learn().infer();
    adj->traverse(traverse_handler);
    verify_traversal(adj, expected_neighbours, false, "adjacent list");
    delete adj;

    auto dfs = graph.build_dfs();
    dfs->learn().infer();
    dfs->traverse(traverse_handler);
    verify_traversal(dfs, expected_reachable, true, "DFS");
    delete dfs;

    auto bfs = graph.build_bfs();
    bfs->learn().infer();
    bfs->traverse(traverse_handler);
    verify_traversal(bfs, expected_reachable, true, "BFS");
    delete bfs;
}

template <typename T>
std::map<T, int> gpt_expected_graph_distances(const t_graph<T>& graph, const T& start) {
    using graph_search_t = typename t_graph<T>::graph_search;
    const int infinity = graph_search_t::graph_infinite;
    std::map<T, int> distances;
    for (const auto& vertex : graph.get_unordered_vertices()) {
        distances.emplace(static_cast<T>(vertex), infinity);
    }
    distances[start] = 0;

    // Bellman-Ford provides an independent shortest-distance oracle for these
    // non-negative test graphs; undirected edges are already stored both ways.
    for (size_t i = 1; i < distances.size(); ++i) {
        bool changed = false;
        for (const auto& edge : graph.get_unordered_edges()) {
            const T from = static_cast<T>(edge._from);
            const T to = static_cast<T>(edge._to);
            auto from_it = distances.find(from);
            auto to_it = distances.find(to);
            if ((distances.end() != from_it) && (distances.end() != to_it) && (infinity != from_it->second) && (to_it->second > from_it->second + edge._weight)) {
                to_it->second = from_it->second + edge._weight;
                changed = true;
            }
            if (graph_undirected == edge._direction) {
                if ((distances.end() != from_it) && (distances.end() != to_it) && (infinity != to_it->second) && (from_it->second > to_it->second + edge._weight)) {
                    from_it->second = to_it->second + edge._weight;
                    changed = true;
                }
            }
        }
        if (false == changed) {
            break;
        }
    }
    return distances;
}

template <typename T>
bool gpt_graph_path_matches_weight(const t_graph<T>& graph, const std::list<T>& path, int expected_weight) {
    if (path.empty()) {
        return false;
    }

    int actual_weight = 0;
    auto current = path.begin();
    auto next = current;
    for (++next; path.end() != next; ++current, ++next) {
        bool found = false;
        for (const auto& edge : graph.get_unordered_edges()) {
            if (((static_cast<T>(edge._from) == *current) && (static_cast<T>(edge._to) == *next)) ||
                ((graph_undirected == edge._direction) && (static_cast<T>(edge._to) == *current) && (static_cast<T>(edge._from) == *next))) {
                actual_weight += edge._weight;
                found = true;
                break;
            }
        }
        if (false == found) {
            return false;
        }
    }
    return actual_weight == expected_weight;
}

template <typename T>
void gpt_do_test_graph_shortest_path(t_graph<T>& graph, const T& start) {
    auto expected = gpt_expected_graph_distances(graph, start);
    using graph_search_t = typename t_graph<T>::graph_search;
    std::set<T> expected_destinations;
    for (const auto& item : expected) {
        if ((item.first != start) && (graph_search_t::graph_infinite != item.second)) {
            expected_destinations.emplace(item.first);
        }
    }

    std::set<T> actual_destinations;
    size_t callbacks = 0;
    bool routes_valid = true;
    auto shortest = graph.build_dijkstra();
    shortest->learn().infer();
    shortest->traverse(start, [&](const T& from, const T& to, int distance, const std::list<T>& path) -> void {
        ++callbacks;
        auto expected_it = expected.find(to);
        const bool distance_valid = (expected.end() != expected_it) && (expected_it->second == distance);
        const bool path_valid = (false == path.empty()) && (path.front() == start) && (path.back() == to) && gpt_graph_path_matches_weight(graph, path, distance);
        routes_valid = routes_valid && (from == start) && distance_valid && path_valid;
        actual_destinations.emplace(to);
    });
    _test_case.assert(routes_valid, __FUNCTION__, "Dijkstra routes contain valid paths and shortest distances");
    _test_case.assert(actual_destinations == expected_destinations, __FUNCTION__, "Dijkstra returns every reachable destination");
    delete shortest;
}

template <typename T>
void gpt_do_test_graph_shortest_path(t_graph<T>& graph, const T& start, const T& end) {
    auto expected = gpt_expected_graph_distances(graph, start);
    using graph_search_t = typename t_graph<T>::graph_search;
    auto expected_it = expected.find(end);
    bool route_valid = (expected.end() != expected_it) && (graph_search_t::graph_infinite != expected_it->second);
    size_t callbacks = 0;
    auto shortest = graph.build_dijkstra();
    shortest->learn().infer();
    shortest->traverse(start, end, [&](const T& from, const T& to, int distance, const std::list<T>& path) -> void {
        ++callbacks;
        route_valid = route_valid && (from == start) && (to == end) && (distance == expected_it->second) && (false == path.empty()) && (path.front() == start) &&
                      (path.back() == end) && gpt_graph_path_matches_weight(graph, path, distance);
    });
    _test_case.assert((callbacks > 0) && route_valid, __FUNCTION__, "Dijkstra selected route matches the independent shortest-distance oracle");
    delete shortest;
}

template <typename T>
void gpt_do_test_graph_topological_sort(t_graph<T>& g, const std::list<T>& expect) {
    std::list<T> sorted;
    const bool sorted_successfully = g.topological_sort(sorted);
    basic_stream bs;
    auto lambda = [](typename std::list<T>::const_iterator it, basic_stream& dbs) -> void { dbs << *it; };
    print(sorted, bs, lambda);
    _logger->writeln(bs);

    _test_case.assert(sorted_successfully && (expect == sorted), __FUNCTION__, "topological sort");
}

void gpt_test_graph1() {
    _test_case.begin("graph<int>");

    // Data Structures and Algorithm Analysis in C++, 9 Graph Algorithms
    // directed.jpg
    t_graph<int> g;
    g.add_edge(1, 2)
        .add_directed_edge(1, 3)
        .add_directed_edge(1, 4)
        .add_directed_edge(2, 4)
        .add_directed_edge(2, 5)
        .add_directed_edge(3, 6)
        .add_directed_edge(4, 3)
        .add_directed_edge(4, 6)
        .add_directed_edge(4, 7)
        .add_directed_edge(5, 4)
        .add_directed_edge(5, 7)
        .add_directed_edge(7, 6);
    std::list<int> expect = {1, 2, 5, 4, 3, 7, 6};
    gpt_do_test_graph_topological_sort(g, expect);

    // Shortest-Path Algorithms
    // undirected.jpg
    t_graph<int> g2;
    g2.add_undirected_edge(0, 1, 4)
        .add_undirected_edge(0, 7, 8)
        .add_undirected_edge(1, 7, 11)
        .add_undirected_edge(1, 2, 8)
        .add_undirected_edge(7, 8, 7)
        .add_undirected_edge(7, 6, 1)
        .add_undirected_edge(2, 8, 2)
        .add_undirected_edge(8, 6, 6)
        .add_undirected_edge(2, 3, 7)
        .add_undirected_edge(2, 5, 4)
        .add_undirected_edge(6, 5, 2)
        .add_undirected_edge(3, 5, 14)
        .add_undirected_edge(3, 4, 9)
        .add_undirected_edge(5, 4, 10);

    gpt_do_test_graph<int>(g, 1);
    for (auto i = 1; i <= 7; i++) {
        gpt_do_test_graph_shortest_path<int>(g, i);
    }
    gpt_do_test_graph<int>(g2, 1);
    for (auto i = 0; i <= 8; i++) {
        gpt_do_test_graph_shortest_path<int>(g2, i);
    }

    t_graph<int> g3;
    g3.add_undirected_edge(1, 2)
        .add_undirected_edge(2, 3)
        .add_undirected_edge(3, 4)
        .add_undirected_edge(4, 5)
        .add_undirected_edge(5, 6)
        .add_undirected_edge(6, 3)
        .add_undirected_edge(3, 7)
        .add_undirected_edge(7, 1);
    gpt_do_test_graph<int>(g3, 1);
    for (auto i = 1; i <= 7; i++) {
        gpt_do_test_graph_shortest_path<int>(g3, i);
    }
    gpt_do_test_graph_shortest_path<int>(g3, 1, 5);

    t_graph<char> g4;
    g4.add_undirected_edge('A', 'B')
        .add_undirected_edge('A', 'E')
        .add_undirected_edge('A', 'F')
        .add_undirected_edge('B', 'C')
        .add_undirected_edge('B', 'F')
        .add_undirected_edge('C', 'D')
        .add_undirected_edge('C', 'G')
        .add_undirected_edge('D', 'G')
        .add_undirected_edge('D', 'H')
        .add_undirected_edge('E', 'F')
        .add_undirected_edge('E', 'I')
        .add_undirected_edge('F', 'I')
        .add_undirected_edge('G', 'J')
        .add_undirected_edge('G', 'K')
        .add_undirected_edge('G', 'L')
        .add_undirected_edge('H', 'L')
        .add_undirected_edge('I', 'M')
        .add_undirected_edge('I', 'J')
        .add_undirected_edge('I', 'N')
        .add_undirected_edge('J', 'K')
        .add_undirected_edge('K', 'N')
        .add_undirected_edge('K', 'O')
        .add_undirected_edge('L', 'P')
        .add_undirected_edge('M', 'N')
        .add_undirected_edge('O', 'P');
    gpt_do_test_graph<char>(g4, 'A');
    gpt_do_test_graph_shortest_path<char>(g4, 'A', 'P');
}

/*
 *  @sa     User-defined literals (since C++11)
 */
static inline int operator"" _min(unsigned long long int x) { return t_narrow_cast(x); }
static inline int operator"" _hour(unsigned long long int x) { return t_narrow_cast(x * 60); }
static inline int operator"" _hour(long double x) { return t_narrow_cast(x * 60); }

void gpt_test_graph2() {
    _test_case.begin("graph<std::string>");
    t_graph<std::string> g;

    g.add_edge("get up", "eat breakfast", 15_min);

    g.add_edge("eat breakfast", "brush teeth (morning)", 3_min);
    g.add_edge("eat breakfast", "go to work", 1_hour);

    g.add_edge("go to work", "work", 8_hour);
    g.add_edge("work", "go home", 1_hour);

    g.add_edge("go home", "shower", 15_min);
    g.add_edge("shower", "eat dinner", 15_min);

    g.add_edge("eat dinner", "brush teeth (evening)", 3_min);
    g.add_edge("eat dinner", "watch tv", 1.5_hour);
    g.add_edge("eat dinner", "go to bed", 0.5_hour);

    g.add_edge("go to bed", "dream", 3_min);

    gpt_do_test_graph<std::string>(g, "get up");
    gpt_do_test_graph_shortest_path<std::string>(g, "get up");
    gpt_do_test_graph_shortest_path<std::string>(g, "get up", "dream");

    std::list<std::string> expect =  //
        {"get up", "eat breakfast", "brush teeth (morning)", "go to work", "work",     "go home",
         "shower", "eat dinner",    "brush teeth (evening)", "go to bed",  "watch tv", "dream"};
    gpt_do_test_graph_topological_sort(g, expect);
}

void gpt_test_graph_disconnected_components() {
    _test_case.begin("graph disconnected components");

    t_graph<int> graph;
    graph.add_undirected_edge(1, 2, 4).add_undirected_edge(3, 4, 6).add_vertex(5);

    gpt_do_test_graph(graph, 1);
    gpt_do_test_graph_shortest_path(graph, 1);

    auto shortest = graph.build_dijkstra();
    shortest->learn().infer();
    size_t callbacks = 0;
    shortest->traverse(1, 3, [&](const int&, const int&, int, const std::list<int>&) { ++callbacks; });
    _test_case.assert(0 == callbacks, __FUNCTION__, "Dijkstra does not report a route between disconnected components");
    delete shortest;
}

void gpt_test_graph_topological_sort_boundaries() {
    _test_case.begin("graph topological sort boundaries");

    t_graph<int> empty;
    std::list<int> sorted = {99};
    bool ret = empty.topological_sort(sorted);
    _test_case.assert(ret && sorted.empty(), __FUNCTION__, "empty graph has an empty topological order");

    t_graph<int> singleton;
    singleton.add_vertex(7);
    sorted = {99};
    ret = singleton.topological_sort(sorted);
    _test_case.assert(ret && (std::list<int>{7} == sorted), __FUNCTION__, "isolated vertex is included");

    t_graph<int> cycle;
    cycle.add_directed_edge(1, 2).add_directed_edge(2, 3).add_directed_edge(3, 1);
    sorted = {99};
    ret = cycle.topological_sort(sorted);
    _test_case.assert((false == ret) && sorted.empty(), __FUNCTION__, "cycle is rejected and partial output is cleared");
}

void testcase_gpt_graph() {
    gpt_test_graph1();
    gpt_test_graph2();
    gpt_test_graph_disconnected_components();
    gpt_test_graph_topological_sort_boundaries();
}
