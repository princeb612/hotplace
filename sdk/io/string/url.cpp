/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   url.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/encoding/base16.hpp>
#include <hotplace/sdk/base/pattern/regex.hpp>
#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/io/string/string.hpp>
#include <set>

namespace hotplace {
namespace io {

return_t escape_url(const char* url, stream_t* s, uint32 flags) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == url || nullptr == s) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        s->clear();

        // RFC 2396 URI Generic Syntax
        std::set<char> charmap;
        constexpr char lowalpha[] = "abcdefghijklmnopqrstuvwxyz";
        constexpr char upalpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        constexpr char digit[] = "0123456789";
        constexpr char reserved[] = ";/?:@&=+$,";  // RFC 2396 2.2. Reserved Characters
        constexpr char mark[] = "-_.!~*'()";       // RFC 2396 2.3. Unreserved Characters
        constexpr char delims[] = "<>#%%\"";       // RFC 2396 2.4.3. Excluded US-ASCII Characters

        for (const auto& elem : lowalpha) {
            charmap.insert(elem);
        }
        for (const auto& elem : upalpha) {
            charmap.insert(elem);
        }
        for (const auto& elem : digit) {
            charmap.insert(elem);
        }

        for (const auto& elem : reserved) {
            charmap.insert(elem);
        }
        for (const auto& elem : mark) {
            charmap.insert(elem);
        }

        for (const auto& elem : delims) {
            charmap.insert(elem);
        }

        size_t size = strlen(url);

        for (unsigned i = 0; i < size; i++) {
            char c = url[i];
            auto iter = charmap.find(c);
            if (charmap.end() == iter) {
                // 2.4.1. Escaped Encoding
                s->printf("%%");
                base16_encode((byte_t*)&c, 1, s, encoding_flag_t::encoding_notrunc | encoding_flag_t::encoding_base16_capital);
            } else {
                s->printf("%c", c);
            }
        }
    }
    __finally2 {}
    return ret;
}

return_t unescape_url(const char* url, stream_t* s) {
    return_t ret = errorcode_t::success;
    __try2 {
        if (nullptr == url || nullptr == s) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        s->clear();

        size_t size = strlen(url);

        for (unsigned i = 0; i < size; i++) {
            char c = url[i];
            if ('%' == c) {
                if (size >= i + 2) {
                    base16_decode(url + (i + 1), 2, s, encoding_flag_t::encoding_notrunc);
                    i += 2;
                }
            } else {
                s->printf("%c", c);
            }
        }
    }
    __finally2 {}
    return ret;
}

// RFC 2068 3.2 Uniform Resource Identifiers
// 3.2.1 General Syntax
// 3.2.2 http URL
return_t split_url(const char* src, url_info_t* info) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == src || nullptr == info) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        info->clear();

        basic_stream stream;
        unescape_url(src, &stream);
        const char* url = stream.c_str();

        /*
         *  http_URL       = "http:" "//" host [ ":" port ] [ abs_path ]
         *  URI            = ( absoluteURI | relativeURI ) [ "#" fragment ]
         *  absoluteURI    = scheme ":" *( uchar | reserved )
         *  relativeURI    = net_path | abs_path | rel_path
         *  net_path       = "//" net_loc [ abs_path ]
         *  abs_path       = "/" rel_path
         *  rel_path       = [ path ] [ ";" params ] [ "?" query ]
         */

        size_t pos = 0;
        std::list<std::string> tokens;

        regex_token(url, "^[a-z].*://[a-zA-Z0-9@:._]*", pos, tokens);
        if (tokens.size()) {
            size_t tpos = 0;
            std::list<std::string> tokens1;
            regex_token(*tokens.begin(), "[a-zA-Z0-9.]*", tpos, tokens1);

            if (tokens1.size() >= 2) {
                auto iter = tokens1.begin();
                info->scheme = *iter++;
                info->host = *iter++;
                if (tokens1.size() > 2) {
                    info->port = atoi(iter->c_str());
                } else {
                    if ("http" == info->scheme) {
                        info->port = 80;
                    } else if ("https" == info->scheme) {
                        info->port = 443;
                    } else if ("ftp" == info->scheme) {
                        info->port = 21;
                    }
                }
            }
        }

        info->uri = url + pos;

        // regex_token() scans all remaining matches. Anchor each component at
        // the current position so slashes in a query value cannot be mistaken
        // for another path segment.

        // constexpr char reserved[] = ";/?:@&=+$,";  // RFC 2396 2.2. Reserved Characters
        // constexpr char mark[] = "-_.!~*'()";       // RFC 2396 2.3. Unreserved Characters
        // constexpr char delims[] = "<>#%%\"";       // RFC 2396 2.4.3. Excluded US-ASCII Characters

        size_t component_pos = 0;
        regex_token(url + pos, "^/[a-zA-Z0-9-_.!~*'()/]*", component_pos, tokens);  // unreserved characters
        if (tokens.size()) {
            info->uripath = *tokens.begin();
            pos += component_pos;
        }

        component_pos = 0;
        regex_token(url + pos, "^\\?[a-zA-Z0-9&%+-./:=_]*", component_pos, tokens);
        if (tokens.size()) {
            info->query = *tokens.begin();
            info->query.erase(info->query.begin());  // "?" query
            pos += component_pos;
        }

        component_pos = 0;
        regex_token(url + pos, "^#[a-zA-Z0-9+_]*", component_pos, tokens);
        if (tokens.size()) {
            info->fragment = *tokens.begin();
            info->fragment.erase(info->fragment.begin());  // "#" fragment
            pos += component_pos;
        }
    }
    __finally2 {}
    return ret;
}

}  // namespace io
}  // namespace hotplace
