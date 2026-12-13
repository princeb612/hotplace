/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   lexical_analyzer.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_IO_PARSER_LEXICALANALYZER__
#define __HOTPLACE_SDK_IO_PARSER_LEXICALANALYZER__

#include <hotplace/sdk/base/nostd/keyvalue.hpp>
#include <hotplace/sdk/base/pattern/trie.hpp>
#include <hotplace/sdk/base/stream/types.hpp>
#include <hotplace/sdk/base/system/critical_section.hpp>
#include <hotplace/sdk/io/parser/types.hpp>
#include <hotplace/sdk/io/types.hpp>
#include <map>
#include <vector>

namespace hotplace {
namespace io {

enum parser_flag_t {
    flat_lookup_readonly = 1,  // see lexical_context::parse
    flag_repeat,
};

struct token_description {
    size_t idx;
    size_t index;
    uint32 type;
    // uint32 tag;
    size_t pos;
    size_t size;
    size_t line;
    const char* p;
};

struct search_result {
    bool match;
    const char* p;
    size_t size;
    size_t pos;
    size_t begidx;
    size_t endidx;

    search_result() : match(false), p(nullptr), size(0), pos(-1), begidx(-1), endidx(-1) {}
};

class lexical_token;
class lexical_context;
class lexical_analyzer;

/**
 * @brief   lexical token
 * @sa      lexical_analyzer::parse
 */
class HOTPLACE_IO_API lexical_token {
    friend class lexical_context;

   public:
    lexical_token();
    lexical_token(const lexical_token& other);

    lexical_token& init();
    lexical_token& increase();
    lexical_token& set_type(uint32 type);
    // lexical_token& set_tag(uint32 tag);
    lexical_token& update_pos(size_t pos);
    lexical_token& update_size(size_t size);
    lexical_token& newline();

    lexical_token& set_index(uint32 idx);
    uint32 get_index() const;
    uint32 get_tokenid() const;
    // uint32 get_tag() const;
    size_t get_pos() const;
    size_t get_size() const;
    size_t get_line() const;
    bool empty() const;
    size_t size() const;

    std::string as_string(const char* p) const;
    bool visit(const char* p, std::function<bool(const lexical_token* t)> f) const;

    lexical_token* clone() const;

   private:
    uint32 _tokenid;
    size_t _pos;
    size_t _size;
    size_t _line;
    uint32 _index;  // 0 reserved, start with 1
};

class HOTPLACE_IO_API lexical_context {
    friend class lexical_analyzer;

   public:
    lexical_context();
    ~lexical_context();

    void clear();

    void for_each(std::function<bool(const token_description* desc)> f) const;
    void for_each(const search_result& res, std::function<bool(const token_description* desc)> f) const;
    void walk(std::function<void(const char* p, const lexical_token*)> f);
    template <typename F>
    void reverse_for_each(F&& func) {
        bool keep_going = false;
        for (auto iter = _lextoken.rbegin(); iter != _lextoken.rend(); ++iter) {
            keep_going = std::forward<F>(func)(*iter);
            if (false == keep_going) break;
        }
    }
    void reverse_for_each(std::function<bool(lexical_token*)> func);

    return_t get(size_t index, token_description* desc);

   protected:
    return_t init(const char* p, size_t size);

    return_t add_context_lextoken(const lexical_token& token, std::function<bool(int, lexical_token*)> hook = nullptr);
    lexical_token* last_lextoken();

   private:
    lexical_analyzer* _parser;
    const char* _p;
    size_t _size;
    std::vector<lexical_token*> _lextoken;  // lexical tokens
};

struct tokenptr_to_int_t {
    uint32 operator()(lexical_token* const* source, size_t index) const {
        const lexical_token* t = source[index];
        return t->get_tokenid();
    }
};

class HOTPLACE_IO_API lexical_analyzer {
    friend class lexical_context;

   public:
    lexical_analyzer();
    ~lexical_analyzer();

    lexical_analyzer(lexical_analyzer&& other) = delete;

    /**
     * @brief   add token
     * @param[in] token - (const std::string&)
     * @param[in] tokenid - (uint32) Token identifier assigned to the text.

     * @sample
     *          p.add_token("::=", token_assign).add_token("--", token_comments);
     */
    lexical_analyzer& add_token(const std::string& token, uint32 tokenid);
    std::string nameof_token(uint32 token);

    lexical_analyzer& clear();
    /* load token */
    lexical_analyzer& prepare();

    /*
     * @brief   parse
     * @param[out] context - (lexical_context&)
     * @param[in] p - (const char*)
     * @param[in] size - (size_t) Number of input bytes.
     * @param[in] flags - (uint32) Parser options from parser_flag_t.
     * @remarks
     */
    return_t parse(lexical_context& context, const char* p, size_t size, uint32 flags = 0);
    return_t parse(lexical_context& context, const char* p, uint32 flags = 0);
    return_t parse(lexical_context& context, const std::string& p, uint32 flags = 0);
    return_t parse(lexical_context& context, const basic_stream& p, uint32 flags = 0);

    /**
     * @brief   context-aware lexing
     * @sample
     *          // handle_token
     *          p.get_config().set("handle_token", 1);
     *          // "..." as token_quot_string
     *          p.get_config().set("handle_quoted", 1);
     *          // '...' as token_squot_string
     *          p.get_config().set("handle_squoted", 1);
     *          // --    as token_comments
     *          p.get_config().set("handle_comments", 1);
     *          // "..." as token_emphasis
     *          p.get_config().set("handle_quot_as_unquoted", 1);
     *          // When `type ::= VisibleString`,
     *          // a value of 0 is treated as `token_lvalue token_assign token_visiblestring`,
     *          // whereas a value of 1 is treated as `token_usertype token_assign token_visiblestring`.
     *          p.get_config().set("handle_lvalue_usertype", 1);
     *          // when `'01 02'H` is provided:
     *          // if the value is 0, it is processed as `'num space num' id`;
     *          // if the value is 1, it is merged and processed as a hex string.
     *          p.get_config().set("handle_hexstring", 1);
     *
     *          constexpr char input[] = R"a(product ::= SET "[" name cstring, price number "]" -- sample)a";
     *          p.add_token("::=", token_assign);
     *          p.parse(input); // ::= (token_assign), -- sample (token_comments)
     *          p.get_config().set("handle_quot_as_unquoted", 1);
     *          p.parse(input); // [ ]
     *          p.get_config().set("handle_quot_as_unquoted", 0);
     *          p.parse(input); // "[" "]"
     */
    t_key_value<std::string, uint16>& get_config();

    /**
     * @brief   debug dump
     */
    void dump(const lexical_context& context, basic_stream& bs);

   protected:
    /**
     * @brief   lookup
     * @param[in] word - (const std::string&)
     * @param[out] idx - (int&)
     * @param[in] flags - (uint32 optional)
     */
    bool lookup(const std::string& word, int& idx, uint32 flags = 0);
    /**
     * @brief   lookup
     * @param[in] index - (int)
     * @param[out] word - (std::string&)
     */
    bool rlookup(int index, std::string& word);
    /**
     * @brief   lookup
     * @param[in] p - (const char*)
     * @param[in] size - (size_t)
     * @param[out] token_name - (std::string&)
     * @param[out] token_type - (uint32&)
     */
    bool lookup(const char* p, size_t size, std::string& token_name, uint32& token_type /*, uint32& token_tag*/);

   private:
    mutable critical_section _lock;

    struct token_attr_tag {
        uint32 attr;
        token_attr_tag(uint32 attr) : attr(attr) {}
    };

    t_trie<char, char, token_attr_tag> _lextoken;  // add_token, lookup
    t_trie<char> _dictionary;                      // lookup, rlookup

    t_key_value<std::string, uint16> _keyvalue;  // get_config

    // debug
    typedef std::map<uint32, std::string> debug_info;
    debug_info _token_dbg;  // nameof_token
    int _load;
};

}  // namespace io
}  // namespace hotplace

#endif
