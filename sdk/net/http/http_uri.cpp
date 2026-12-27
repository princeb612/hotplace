/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_uri.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 2068 Hypertext Transfer Protocol -- HTTP/1.1
 *  RFC 2616 Hypertext Transfer Protocol -- HTTP/1.1
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/io/string/string.hpp>
#include <hotplace/sdk/net/http/http_uri.hpp>

namespace hotplace {
namespace net {

http_uri::http_uri() { _shared.make_share(this); }

http_uri::http_uri(const http_uri& object) {
    _shared.make_share(this);
    _uri = object._uri;
    _uripath = object._uripath;
    _query = object._query;
    _query_kv = object._query_kv;
    _query_multiplicity = object._query_multiplicity;
}

http_uri::~http_uri() {}

return_t http_uri::open(const std::string& uri) { return open(uri.c_str()); }

return_t http_uri::open(const char* uri) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == uri) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        close();

        url_info_t url_info;
        ret = split_url(uri, &url_info);
        if (errorcode_t::success != ret) {
            __leave2;
        }

        _uri = url_info.uri;
        _uripath = url_info.uripath;
        _query = url_info.query;
        parse_query(_query, _query_kv, &_query_multiplicity);
    }
    __finally2 {}

    return ret;
}

void http_uri::close() {
    _uri.clear();
    _query.clear();
    _query_kv.clear();
    _query_multiplicity.clear();
}

return_t http_uri::set_query(const char* query) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == query) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        // _query = query;

        ret = parse_query(query, _query_kv, &_query_multiplicity);
    }
    __finally2 {}
    return ret;
}

return_t http_uri::set_query(const std::string& query) {
    return_t ret = errorcode_t::success;
    ret = parse_query(query, _query_kv, &_query_multiplicity);
    return ret;
}

const char* http_uri::get_uri() const {
    const char* ret_value = nullptr;

    ret_value = _uri.c_str();
    return ret_value;
}

const char* http_uri::get_uripath() const {
    const char* ret_value = nullptr;

    ret_value = _uripath.c_str();
    return ret_value;
}

const char* http_uri::get_query() const {
    const char* ret_value = nullptr;

    ret_value = _query.c_str();
    return ret_value;
}

return_t http_uri::query(const std::string& key, std::string& value) const {
    return_t ret = errorcode_t::success;
    ret = _query_kv.query(key, value);
    return ret;
}

size_t http_uri::countof_query() const { return _query_kv.size(); }

size_t http_uri::countof_query(const std::string& key) const {
    auto iter = _query_multiplicity.find(key);
    return (_query_multiplicity.end() == iter) ? 0 : iter->second;
}

return_t http_uri::to_keyvalue(const std::string& value, skey_value& kv) { return parse_query(value, kv, nullptr); }

return_t http_uri::parse_query(const std::string& value, skey_value& kv, std::map<std::string, size_t>* multiplicity) {
    return_t ret = errorcode_t::success;

    std::string input;
    std::string token;
    std::string k;
    std::string v;
    size_t pos = 0;

    input = tokenize(value, "?", pos); /* until '?' character */
    if (std::string::npos != pos) {
        input = value.substr(pos);
    }

    pos = 0;
    while (true) {
        token = tokenize(input, "&", pos);

        if (token.size() && (std::string::npos != token.find("="))) {
            ltrim(rtrim(token));

            size_t tpos = 0;
            k = tokenize(token, "=", tpos);
            v = tokenize(token, "=", tpos);

            kv.set(k, v);
            if (multiplicity) {
                ++(*multiplicity)[k];
            }
        }

        if ((size_t)-1 == pos) {
            break;
        }
    }
    return ret;
}

skey_value& http_uri::get_query_keyvalue() { return _query_kv; }

http_uri& http_uri::operator=(const http_uri& other) {
    _uri = other._uri;
    _uripath = other._uripath;
    _query = other._query;
    _query_kv = other._query_kv;
    _query_multiplicity = other._query_multiplicity;
    return *this;
}

void http_uri::addref() { _shared.addref(); }

void http_uri::release() { _shared.delref(); }

}  // namespace net
}  // namespace hotplace
