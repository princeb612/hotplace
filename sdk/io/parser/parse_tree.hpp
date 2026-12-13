/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   parse_tree.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 * 2026-09-02   Soo Han and Gemini  study
 *
 */

#ifndef __HOTPLACE_SDK_IO_PARSER_PARSERTREE__
#define __HOTPLACE_SDK_IO_PARSER_PARSERTREE__

#include <hotplace/sdk/base/nostd/tree.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/io/parser/cfg_grammar.hpp>
#include <hotplace/sdk/io/parser/types.hpp>
#include <memory>
#include <stack>

namespace hotplace {
namespace io {

struct parse_treenode {
    std::string symbol;
    std::string value;
    std::list<parse_treenode*> children;
    uint32 rule_id;  // to avoid performing an additional lookup for the non-terminal (LHS).

    parse_treenode(const std::string& sym, const std::string& val = "");
    ~parse_treenode();

    parse_treenode(const parse_treenode&) = delete;
    parse_treenode& operator=(const parse_treenode&) = delete;

    bool is_terminal() const;
    // if 0 == sizeof_rhs then is_terminal == true
    // if 0 != sizeof_rhs then is_nonterminal == true
    size_t sizeof_rhs() const;

    void print(basic_stream& bs, int depth = 0) const;
};

class HOTPLACE_IO_API parse_tree {
   public:
    parse_tree() = default;
    ~parse_tree();

    void clear();
    /**
     * shift: creates an input token as a terminal node and pushes it onto the node stack.
     */
    void on_shift(const std::string& token_symbol, const std::string& token_value);
    /**
     * 1. Pop $k$ child nodes from the node stack, which is the number of symbols on the right side of the production.
     * 2. Create a parent node $A$ (Non-Terminal) and connect the popped nodes as its children.
     * 3. Push the newly created parent node $A$ back onto the node stack.
     */
    void on_reduce(const std::string& lhs_symbol, size_t rhs_count);
    // set_parser first then on_reduce(rule_id, lhs, rhs_count);
    void on_reduce(uint32 rule_id, const std::string& lhs_symbol, size_t rhs_count);

    parse_treenode* get_root() const;

    return_t accept(parse_tree_visitor* visitor) const;
    return_t accept(parse_tree_visitor* visitor, uint32 initial_state) const;

    /*
     * @brief   attach parser object
     * @remarks preparations for using a 'flat map'
     *          // sketch
     *          std::vector<handler_t> table;  // flat map
     *          auto handler = table[rule_id];
     *          handler(parameter);
     * @example
     *          // sketch
     *          auto parser = get_parser();
     *          if (parser) {
     *              auto& cfg = parser->get_cfg_grammar();
     *              auto rule = cfg.get_production(rule_id);
     *              auto ruleid = cfg.get_production_id(rule);
     *          }
     */
    void set_parser(parser_t* parser);
    parser_t* get_parser() const;

    /**
     * @brief   print
     * @param[in] mode - (int) 0 re-trace, 1 graph, otherwise re-trace
     * @param[out] bs - (basic_stream&) Receives the rendered parse tree.
     */
    void print(int mode, basic_stream& bs) const;

   protected:
    return_t visit(parse_treenode* node, parse_tree_visitor* visitor, uint32 state) const;

   private:
    std::list<parse_treenode*> _node_stack;
    parser_t* _parser{nullptr};
};

/**
 * @@brief  post-order traversal
 * @remarks if the visitor callback routine returns error, the visit is aborted.
 * @example
 *          _logger->colorln("replay");
 *          int idx = 0;
 *          auto lambda = [&idx](parser_action_t type, parse_treenode* node) -> return_t {
 *              _logger->writeln([&](basic_stream& dbs) -> void {
 *                  dbs << "[" << idx++ << "] ";
 *                  switch (type) {
 *                      case parser_action_t::shift:
 *                          dbs << "shift  ";
 *                          break;
 *                      case parser_action_t::reduce:
 *                          dbs << "reduce ";
 *                          break;
 *                      default:
 *                          break;
 *                  }
 *                  valist va;
 *                  va << node->symbol << node->value;
 *                  dbs.vaprintf("{1}", va);
 *                  if ((false == node->value.empty()) && (node->symbol != node->value)) {
 *                      dbs.vaprintf(" ({2})", va);
 *                  }
 *                  if (parser_action_t::reduce == type) {
 *                      dbs << " RHS [" << node->children.size() << "]";
 *                  }
 *              });
 *              return errorcode_t::success;
 *          };
 *          parse_tree_visitor visitor(lambda);
 *          pt.accept(&visitor);
 */
class HOTPLACE_IO_API parse_tree_visitor {
   public:
    parse_tree_visitor(std::function<return_t(parser_action_t, parse_treenode*, uint32)>);
    parse_tree_visitor(std::function<return_t(parser_action_t, parse_treenode*, uint32)>, std::function<return_t(parse_treenode*, uint32&)>);
    ~parse_tree_visitor() = default;

    return_t on_visit(parse_treenode* node, uint32& state);
    return_t on_shift(parse_treenode* node, uint32 state);
    return_t on_reduce(parse_treenode* node, uint32 state);

   private:
    std::function<return_t(parser_action_t, parse_treenode*, uint32)> _func;
    std::function<return_t(parse_treenode*, uint32&)> _hook;
};

}  // namespace io
}  // namespace hotplace

#endif
