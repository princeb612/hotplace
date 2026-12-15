/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_protocol.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 2068 Hypertext Transfer Protocol -- HTTP/1.1
 *  RFC 2616 Hypertext Transfer Protocol -- HTTP/1.1
 *
 * Revision History
 * Date         Name                Description
 */

#include <hotplace/sdk/base/stream/basic_stream.hpp>
#include <hotplace/sdk/net/http/http1/http_protocol.hpp>
#include <limits>
#include <string>
#include <vector>

namespace hotplace {
namespace net {

namespace {

class http_protocol_session : public network_protocol_session {
   public:
    http_protocol_session() : _continue_sent(false), _close_after_write(false), _control_response(control_response_t::none) {}

    void on_state(protocol_state_t state) override {
        switch (state) {
            case protocol_state_t::header:
                if (false == _continue_sent) {
                    _control_response = control_response_t::continue_response;
                    _continue_sent = true;
                }
                break;
            case protocol_state_t::complete:
            case protocol_state_t::complete_close:
                _continue_sent = false;
                _control_response = control_response_t::none;
                break;
            case protocol_state_t::expectation_failed:
                _continue_sent = false;
                _control_response = control_response_t::expectation_failed;
                _close_after_write = true;
                break;
            case protocol_state_t::forged:
                _continue_sent = false;
                _control_response = control_response_t::bad_request;
                _close_after_write = true;
                break;
            case protocol_state_t::crash:
            case protocol_state_t::large:
                _continue_sent = false;
                _control_response = control_response_t::none;
                _close_after_write = true;
                break;
            default:
                break;
        }
    }

    return_t take_control_output(basic_stream* output, bool* close_after_write) override {
        return_t ret = errorcode_t::success;
        if (nullptr == output || nullptr == close_after_write) {
            ret = errorcode_t::invalid_parameter;
        } else {
            static const char continue_response[] = "HTTP/1.1 100 Continue\r\n\r\n";
            static const char expectation_failed[] = "HTTP/1.1 417 Expectation Failed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
            static const char bad_request[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
            const char* response = nullptr;
            size_t response_size = 0;

            *close_after_write = false;
            ret = output->clear();
            if (errorcode_t::success == ret) {
                switch (_control_response) {
                    case control_response_t::continue_response:
                        response = continue_response;
                        response_size = sizeof(continue_response) - 1;
                        break;
                    case control_response_t::expectation_failed:
                        response = expectation_failed;
                        response_size = sizeof(expectation_failed) - 1;
                        break;
                    case control_response_t::bad_request:
                        response = bad_request;
                        response_size = sizeof(bad_request) - 1;
                        break;
                    default:
                        break;
                }
                if (response) {
                    ret = output->write(response, response_size);
                }
                if (errorcode_t::success == ret) {
                    _control_response = control_response_t::none;
                    *close_after_write = _close_after_write;
                    _close_after_write = false;
                }
            }
        }
        return ret;
    }

   private:
    enum class control_response_t {
        none,
        continue_response,
        expectation_failed,
        bad_request,
    };

    bool _continue_sent;
    bool _close_after_write;
    control_response_t _control_response;
};

}  // namespace

namespace detail {
class http_message_framing {
    struct framing_headers_t {
        bool has_content_length;
        size_t content_length;
        bool has_transfer_encoding;
        std::vector<std::string> transfer_codings;
        bool has_expect_100_continue;
        bool has_unsupported_expectation;
        bool connection_close;
        bool connection_keep_alive;

        framing_headers_t()
            : has_content_length(false),
              content_length(0),
              has_transfer_encoding(false),
              has_expect_100_continue(false),
              has_unsupported_expectation(false),
              connection_close(false),
              connection_keep_alive(false) {}
    };

    enum chunked_parse_state_t {
        chunked_incomplete,
        chunked_complete,
        chunked_invalid,
    };

   public:
    explicit http_message_framing(const std::string& message, bool close_after_message, const std::string& request_method = std::string(), bool end_of_stream = false)
        : _message(message), _close_after_message(close_after_message), _request_method(request_method), _end_of_stream(end_of_stream) {}

    void parse(size_t header_end, size_t stream_size, size_t* request_size, protocol_state_t* state) const {
        framing_headers_t headers;
        if (false == parse_framing_headers(header_end, &headers)) {
            *state = protocol_state_t::forged;
            return;
        }

        if (_close_after_message && headers.has_unsupported_expectation) {
            *state = protocol_state_t::expectation_failed;
            return;
        }
        if (_close_after_message && headers.has_expect_100_continue && false == is_http11_request()) {
            *state = protocol_state_t::expectation_failed;
            return;
        }

        const size_t body_begin = header_end + 4;
        if (false == _close_after_message) {
            int status_code = 0;
            if (false == parse_http_response_status_code(&status_code)) {
                *state = protocol_state_t::forged;
                return;
            }

            const bool response_to_head = ("HEAD" == _request_method);
            const bool informational = (100 <= status_code && status_code < 200);
            const bool successful_connect = ("CONNECT" == _request_method && 200 <= status_code && status_code < 300);
            if (response_to_head || informational || 204 == status_code || 304 == status_code || successful_connect) {
                *request_size = body_begin;
                *state = protocol_state_t::complete;
                return;
            }
        }

        if (headers.has_transfer_encoding) {
            size_t chunked_count = 0;
            for (size_t i = 0; i < headers.transfer_codings.size(); ++i) {
                if ("chunked" == headers.transfer_codings[i]) {
                    ++chunked_count;
                }
            }
            if (chunked_count > 1 || (chunked_count > 0 && "chunked" != headers.transfer_codings.back())) {
                *state = protocol_state_t::forged;
                return;
            }
            if (headers.transfer_codings.empty() || "chunked" != headers.transfer_codings.back()) {
                *state = protocol_state_t::forged;
                return;
            }

            size_t framed_size = 0;
            const chunked_parse_state_t chunked_state = parse_chunked_body(body_begin, &framed_size);
            if (chunked_invalid == chunked_state) {
                *state = protocol_state_t::forged;
            } else if (chunked_complete == chunked_state) {
                *request_size = framed_size;
                *state = completed_request_state(headers);
            } else if (_close_after_message && headers.has_expect_100_continue) {
                *state = protocol_state_t::header;
            }
            return;
        }

        if (headers.has_content_length) {
            if (headers.content_length > std::numeric_limits<size_t>::max() - body_begin) {
                *state = protocol_state_t::forged;
                return;
            }

            const size_t message_size = body_begin + headers.content_length;
            if (message_size <= stream_size) {
                *request_size = message_size;
                *state = completed_request_state(headers);
            } else if (_close_after_message && headers.has_expect_100_continue && 0 < headers.content_length) {
                *state = protocol_state_t::header;
            }
            return;
        }

        if (_close_after_message) {
            *request_size = body_begin;
            *state = completed_request_state(headers);
        } else if (_end_of_stream) {
            *request_size = stream_size;
            *state = protocol_state_t::complete;
        }
    }

   private:
    static std::string trim_http_ows(const std::string& value) {
        size_t begin = 0;
        size_t end = value.size();

        while (begin < end && (' ' == value[begin] || '\t' == value[begin])) {
            ++begin;
        }
        while (end > begin && (' ' == value[end - 1] || '\t' == value[end - 1])) {
            --end;
        }
        return value.substr(begin, end - begin);
    }

    static bool is_http_token_char(unsigned char ch) {
        bool valid = false;

        if (('0' <= ch && ch <= '9') || ('A' <= ch && ch <= 'Z') || ('a' <= ch && ch <= 'z')) {
            valid = true;
        } else {
            switch (ch) {
                case '!':
                case '#':
                case '$':
                case '%':
                case '&':
                case 0x27:
                case '*':
                case '+':
                case '-':
                case '.':
                case '^':
                case '_':
                case 0x60:
                case '|':
                case '~':
                    valid = true;
                    break;
                default:
                    break;
            }
        }
        return valid;
    }

    static bool valid_http_field_name(const std::string& value) {
        bool valid = false;
        if (false == value.empty()) {
            valid = true;
            for (size_t i = 0; i < value.size(); ++i) {
                if (false == is_http_token_char(static_cast<unsigned char>(value[i]))) {
                    valid = false;
                    break;
                }
            }
        }
        return valid;
    }

    static bool valid_http_field_value(const std::string& value) {
        bool valid = true;
        for (size_t i = 0; i < value.size(); ++i) {
            const unsigned char ch = static_cast<unsigned char>(value[i]);
            if ('\t' != ch && ' ' != ch && (0x21 > ch || 0x7e < ch) && 0x80 > ch) {
                valid = false;
                break;
            }
        }
        return valid;
    }

    static std::string lowercase_http_token(const std::string& value) {
        std::string result = value;
        for (size_t i = 0; i < result.size(); ++i) {
            unsigned char ch = static_cast<unsigned char>(result[i]);
            if ('A' <= ch && ch <= 'Z') {
                result[i] = static_cast<char>(ch - 'A' + 'a');
            }
        }
        return result;
    }

    static bool parse_http_decimal(const std::string& value, size_t* parsed) {
        bool valid = false;
        size_t number = 0;

        if (nullptr != parsed && false == value.empty()) {
            valid = true;
            for (size_t i = 0; i < value.size(); ++i) {
                const unsigned char ch = static_cast<unsigned char>(value[i]);
                if ('0' > ch || ch > '9') {
                    valid = false;
                    break;
                }

                const size_t digit = ch - '0';
                if (number > (std::numeric_limits<size_t>::max() - digit) / 10) {
                    valid = false;
                    break;
                }
                number = number * 10 + digit;
            }
        }

        if (valid) {
            *parsed = number;
        }
        return valid;
    }

    static bool parse_http_hexadecimal(const std::string& value, size_t* parsed) {
        bool valid = false;
        size_t number = 0;

        if (nullptr != parsed && false == value.empty()) {
            valid = true;
            for (size_t i = 0; i < value.size(); ++i) {
                const unsigned char ch = static_cast<unsigned char>(value[i]);
                size_t digit = 0;

                if ('0' <= ch && ch <= '9') {
                    digit = ch - '0';
                } else if ('a' <= ch && ch <= 'f') {
                    digit = ch - 'a' + 10;
                } else if ('A' <= ch && ch <= 'F') {
                    digit = ch - 'A' + 10;
                } else {
                    valid = false;
                    break;
                }

                if (number > (std::numeric_limits<size_t>::max() - digit) / 16) {
                    valid = false;
                    break;
                }
                number = number * 16 + digit;
            }
        }

        if (valid) {
            *parsed = number;
        }
        return valid;
    }

    static bool is_http_quoted_text(unsigned char ch) {
        return ('\t' == ch || ' ' == ch || 0x21 == ch || (0x23 <= ch && ch <= 0x5b) || (0x5d <= ch && ch <= 0x7e) || 0x80 <= ch);
    }

    static bool is_http_quoted_pair_char(unsigned char ch) { return ('\t' == ch || ' ' == ch || (0x21 <= ch && ch <= 0x7e) || 0x80 <= ch); }

    static bool parse_http_quoted_string(const std::string& value, size_t* cursor) {
        bool valid = (nullptr != cursor && *cursor < value.size() && '"' == value[*cursor]);
        if (valid) {
            ++(*cursor);
            bool closed = false;
            while (*cursor < value.size()) {
                const unsigned char ch = static_cast<unsigned char>(value[*cursor]);
                if ('"' == ch) {
                    ++(*cursor);
                    closed = true;
                    break;
                }
                if ('\\' == ch) {
                    ++(*cursor);
                    if (*cursor >= value.size() || false == is_http_quoted_pair_char(static_cast<unsigned char>(value[*cursor]))) {
                        valid = false;
                        break;
                    }
                } else if (false == is_http_quoted_text(ch)) {
                    valid = false;
                    break;
                }
                ++(*cursor);
            }
            valid = valid && closed;
        }
        return valid;
    }

    static bool parse_http_chunk_extensions(const std::string& line, size_t cursor) {
        bool valid = true;
        size_t extension_count = 0;

        while (valid && cursor < line.size()) {
            while (cursor < line.size() && (' ' == line[cursor] || '\t' == line[cursor])) {
                ++cursor;
            }
            if (cursor >= line.size() || ';' != line[cursor]) {
                valid = false;
                break;
            }
            ++cursor;

            while (cursor < line.size() && (' ' == line[cursor] || '\t' == line[cursor])) {
                ++cursor;
            }

            const size_t name_begin = cursor;
            while (cursor < line.size() && is_http_token_char(static_cast<unsigned char>(line[cursor]))) {
                ++cursor;
            }
            if (name_begin == cursor) {
                valid = false;
                break;
            }

            const size_t after_name = cursor;
            while (cursor < line.size() && (' ' == line[cursor] || '\t' == line[cursor])) {
                ++cursor;
            }
            if (cursor == line.size() && cursor != after_name) {
                valid = false;
                break;
            }

            if (cursor < line.size() && '=' == line[cursor]) {
                ++cursor;
                while (cursor < line.size() && (' ' == line[cursor] || '\t' == line[cursor])) {
                    ++cursor;
                }
                if (cursor >= line.size()) {
                    valid = false;
                    break;
                }

                if ('"' == line[cursor]) {
                    valid = parse_http_quoted_string(line, &cursor);
                } else {
                    const size_t value_begin = cursor;
                    while (cursor < line.size() && is_http_token_char(static_cast<unsigned char>(line[cursor]))) {
                        ++cursor;
                    }
                    valid = (value_begin != cursor);
                }
                if (false == valid) {
                    break;
                }

                const size_t after_value = cursor;
                while (cursor < line.size() && (' ' == line[cursor] || '\t' == line[cursor])) {
                    ++cursor;
                }
                if (cursor == line.size() && cursor != after_value) {
                    valid = false;
                    break;
                }
            }

            ++extension_count;
            if (cursor < line.size() && ';' != line[cursor]) {
                valid = false;
            }
        }

        return valid && extension_count > 0;
    }

    static bool parse_http_chunk_size_line(const std::string& line, size_t* chunk_size) {
        bool valid = false;
        const size_t extension = line.find(';');
        size_t size_end = (std::string::npos == extension) ? line.size() : extension;

        if (std::string::npos != extension) {
            while (size_end > 0 && (' ' == line[size_end - 1] || '\t' == line[size_end - 1])) {
                --size_end;
            }
        }

        if (size_end > 0) {
            const std::string size_text = line.substr(0, size_end);
            valid = parse_http_hexadecimal(size_text, chunk_size);
            if (valid && std::string::npos != extension) {
                valid = parse_http_chunk_extensions(line, extension);
            }
        }
        return valid;
    }

    static bool parse_http_transfer_coding(const std::string& value, std::string* coding_name) {
        bool valid = (nullptr != coding_name);
        size_t cursor = 0;

        while (valid && cursor < value.size() && (' ' == value[cursor] || '\t' == value[cursor])) {
            ++cursor;
        }

        const size_t coding_begin = cursor;
        while (valid && cursor < value.size() && is_http_token_char(static_cast<unsigned char>(value[cursor]))) {
            ++cursor;
        }
        if (coding_begin == cursor) {
            valid = false;
        }

        const std::string parsed_name = value.substr(coding_begin, cursor - coding_begin);

        while (valid && cursor < value.size()) {
            while (cursor < value.size() && (' ' == value[cursor] || '\t' == value[cursor])) {
                ++cursor;
            }
            if (cursor == value.size()) {
                break;
            }
            if (';' != value[cursor]) {
                valid = false;
                break;
            }
            ++cursor;

            while (cursor < value.size() && (' ' == value[cursor] || '\t' == value[cursor])) {
                ++cursor;
            }

            const size_t parameter_begin = cursor;
            while (cursor < value.size() && is_http_token_char(static_cast<unsigned char>(value[cursor]))) {
                ++cursor;
            }
            if (parameter_begin == cursor) {
                valid = false;
                break;
            }

            while (cursor < value.size() && (' ' == value[cursor] || '\t' == value[cursor])) {
                ++cursor;
            }
            if (cursor >= value.size() || '=' != value[cursor]) {
                valid = false;
                break;
            }
            ++cursor;

            while (cursor < value.size() && (' ' == value[cursor] || '\t' == value[cursor])) {
                ++cursor;
            }
            if (cursor >= value.size()) {
                valid = false;
                break;
            }

            if ('"' == value[cursor]) {
                valid = parse_http_quoted_string(value, &cursor);
            } else {
                const size_t parameter_value_begin = cursor;
                while (cursor < value.size() && is_http_token_char(static_cast<unsigned char>(value[cursor]))) {
                    ++cursor;
                }
                valid = (parameter_value_begin != cursor);
            }
        }

        if (valid) {
            *coding_name = lowercase_http_token(parsed_name);
        }
        return valid;
    }

    static bool parse_http_transfer_coding_list(const std::string& value, std::vector<std::string>* codings) {
        bool valid = (nullptr != codings);
        size_t item_begin = 0;
        bool quoted = false;
        bool escaped = false;

        for (size_t i = 0; valid && i <= value.size(); ++i) {
            const bool at_end = (i == value.size());
            const char ch = at_end ? '\0' : value[i];

            if (quoted) {
                if (escaped) {
                    escaped = false;
                } else if ('\\' == ch) {
                    escaped = true;
                } else if ('"' == ch) {
                    quoted = false;
                } else if (at_end) {
                    valid = false;
                }
            } else if ('"' == ch) {
                quoted = true;
            } else if (',' == ch || at_end) {
                const std::string item = value.substr(item_begin, i - item_begin);
                std::string coding_name;
                if (false == parse_http_transfer_coding(item, &coding_name) || ("chunked" == coding_name && std::string::npos != item.find(';'))) {
                    valid = false;
                    break;
                }
                codings->push_back(coding_name);
                item_begin = i + 1;
            }
        }

        if (quoted || escaped) {
            valid = false;
        }
        return valid;
    }

    bool parse_http_response_status_code(int* status_code) const {
        bool valid = (nullptr != status_code);
        const size_t line_end = _message.find("\r\n");
        if (std::string::npos == line_end) {
            valid = false;
        }

        if (valid) {
            const std::string status_line = _message.substr(0, line_end);
            const size_t version_end = status_line.find(' ');
            const size_t status_begin = (std::string::npos == version_end) ? status_line.size() : version_end + 1;
            if (std::string::npos == version_end || 0 == version_end || status_line.size() < status_begin + 3) {
                valid = false;
            } else {
                int parsed = 0;
                for (size_t i = status_begin; i < status_begin + 3; ++i) {
                    const unsigned char ch = static_cast<unsigned char>(status_line[i]);
                    if ('0' > ch || ch > '9') {
                        valid = false;
                        break;
                    }
                    parsed = parsed * 10 + (ch - '0');
                }
                if (valid && status_line.size() > status_begin + 3 && ' ' != status_line[status_begin + 3]) {
                    valid = false;
                }
                if (valid) {
                    *status_code = parsed;
                }
            }
        }
        return valid;
    }

    bool is_http11_request() const {
        const size_t line_end = _message.find("\r\n");
        if (std::string::npos == line_end) {
            return false;
        }

        const std::string request_line = _message.substr(0, line_end);
        static const std::string http11_version = " HTTP/1.1";
        return request_line.size() >= http11_version.size() &&
               request_line.compare(request_line.size() - http11_version.size(), http11_version.size(), http11_version) == 0;
    }

    protocol_state_t completed_request_state(const framing_headers_t& headers) const {
        const bool close_requested = (headers.has_transfer_encoding && headers.has_content_length) || headers.connection_close ||
                                     (false == is_http11_request() && false == headers.connection_keep_alive);
        return (_close_after_message && close_requested) ? protocol_state_t::complete_close : protocol_state_t::complete;
    }

    static bool parse_http_connection_options(const std::string& value, framing_headers_t* headers) {
        bool valid = (nullptr != headers) && (false == value.empty());
        size_t item_begin = 0;

        while (valid && item_begin <= value.size()) {
            size_t item_end = value.find(',', item_begin);
            if (std::string::npos == item_end) {
                item_end = value.size();
            }

            const std::string item = trim_http_ows(value.substr(item_begin, item_end - item_begin));
            if (item.empty()) {
                valid = false;
                break;
            }

            for (unsigned char ch : item) {
                if (false == is_http_token_char(ch)) {
                    valid = false;
                    break;
                }
            }
            if (false == valid) {
                break;
            }

            const std::string option = lowercase_http_token(item);
            if ("close" == option) {
                headers->connection_close = true;
            } else if ("keep-alive" == option) {
                headers->connection_keep_alive = true;
            }

            if (item_end == value.size()) {
                break;
            }
            item_begin = item_end + 1;
        }

        return valid;
    }

    static bool parse_http_expectation_list(const std::string& value, framing_headers_t* headers) {
        bool valid = (nullptr != headers);
        size_t item_begin = 0;
        bool quoted = false;
        bool escaped = false;

        for (size_t i = 0; valid && i <= value.size(); ++i) {
            const bool at_end = (i == value.size());
            const char ch = at_end ? '\0' : value[i];

            if (quoted) {
                if (escaped) {
                    escaped = false;
                } else if ('\\' == ch) {
                    escaped = true;
                } else if ('"' == ch) {
                    quoted = false;
                } else if (at_end) {
                    valid = false;
                }
            } else if ('"' == ch) {
                quoted = true;
            } else if (',' == ch || at_end) {
                const std::string item = trim_http_ows(value.substr(item_begin, i - item_begin));
                if (item.empty()) {
                    valid = false;
                    break;
                }
                if ("100-continue" == lowercase_http_token(item)) {
                    headers->has_expect_100_continue = true;
                } else {
                    headers->has_unsupported_expectation = true;
                }
                item_begin = i + 1;
            }
        }

        return valid && false == quoted && false == escaped;
    }

    bool parse_framing_headers(size_t header_end, framing_headers_t* headers) const {
        bool valid = (nullptr != headers);
        size_t line_begin = _message.find("\r\n");
        std::string pending_field_name;
        std::string pending_field_value;

        auto consume_pending_field = [&]() {
            if (false == valid || pending_field_name.empty()) {
                return;
            }

            const std::string field_name = lowercase_http_token(pending_field_name);
            const std::string field_value = trim_http_ows(pending_field_value);
            if ("content-length" == field_name) {
                size_t value_begin = 0;
                while (value_begin <= field_value.size()) {
                    size_t value_end = field_value.find(',', value_begin);
                    if (std::string::npos == value_end) {
                        value_end = field_value.size();
                    }

                    size_t parsed = 0;
                    const std::string item = trim_http_ows(field_value.substr(value_begin, value_end - value_begin));
                    if (false == parse_http_decimal(item, &parsed)) {
                        valid = false;
                        break;
                    }
                    if (headers->has_content_length && headers->content_length != parsed) {
                        valid = false;
                        break;
                    }

                    headers->has_content_length = true;
                    headers->content_length = parsed;

                    if (value_end == field_value.size()) {
                        break;
                    }
                    value_begin = value_end + 1;
                }
            } else if ("transfer-encoding" == field_name) {
                headers->has_transfer_encoding = true;
                valid = parse_http_transfer_coding_list(field_value, &headers->transfer_codings);
            } else if ("expect" == field_name) {
                valid = parse_http_expectation_list(field_value, headers);
            } else if ("connection" == field_name) {
                valid = parse_http_connection_options(field_value, headers);
            }

            pending_field_name.clear();
            pending_field_value.clear();
        };

        if (std::string::npos == line_begin || line_begin > header_end) {
            valid = false;
        } else {
            line_begin += 2;
        }

        while (valid && line_begin < header_end) {
            size_t line_end = _message.find("\r\n", line_begin);
            if (std::string::npos == line_end || line_end > header_end) {
                valid = false;
                break;
            }

            if (line_end == line_begin) {
                break;
            }

            const std::string line = _message.substr(line_begin, line_end - line_begin);
            if ((' ' == line[0]) || ('\t' == line[0])) {
                if (pending_field_name.empty()) {
                    valid = false;
                    break;
                }

                size_t fold_pos = 0;
                while ((fold_pos < line.size()) && ((' ' == line[fold_pos]) || ('\t' == line[fold_pos]))) {
                    ++fold_pos;
                }
                const std::string continuation = line.substr(fold_pos);
                if (false == valid_http_field_value(continuation)) {
                    valid = false;
                    break;
                }
                // Collapse the field's trailing OWS and the continuation's leading RWS to one SP.
                while ((false == pending_field_value.empty()) && ((' ' == pending_field_value.back()) || ('\t' == pending_field_value.back()))) {
                    pending_field_value.pop_back();
                }
                pending_field_value += ' ';
                pending_field_value += continuation;
            } else {
                consume_pending_field();
                if (false == valid) {
                    break;
                }

                const size_t colon = line.find(':');
                if (std::string::npos == colon || 0 == colon) {
                    valid = false;
                    break;
                }

                const std::string raw_field_name = line.substr(0, colon);
                if (false == valid_http_field_name(raw_field_name)) {
                    valid = false;
                    break;
                }

                const std::string raw_field_value = line.substr(colon + 1);
                if (false == valid_http_field_value(raw_field_value)) {
                    valid = false;
                    break;
                }

                pending_field_name = raw_field_name;
                pending_field_value = raw_field_value;
            }

            line_begin = line_end + 2;
        }

        consume_pending_field();
        return valid;
    }

   public:
    return_t decode_chunked_body(size_t body_begin, std::string* decoded_body) const {
        if (nullptr == decoded_body) {
            return errorcode_t::invalid_parameter;
        }
        decoded_body->clear();
        size_t message_size = 0;
        const chunked_parse_state_t state = parse_chunked_body(body_begin, &message_size, decoded_body);
        if (chunked_complete == state) {
            return errorcode_t::success;
        }
        decoded_body->clear();
        return (chunked_invalid == state) ? errorcode_t::bad_data : errorcode_t::more_data;
    }

   private:
    chunked_parse_state_t parse_chunked_body(size_t body_begin, size_t* message_size, std::string* decoded_body = nullptr) const {
        chunked_parse_state_t result = chunked_incomplete;
        size_t cursor = body_begin;

        while (cursor <= _message.size()) {
            const size_t line_end = _message.find("\r\n", cursor);
            if (std::string::npos == line_end) {
                break;
            }

            const std::string chunk_line = _message.substr(cursor, line_end - cursor);
            size_t chunk_size = 0;
            if (false == parse_http_chunk_size_line(chunk_line, &chunk_size)) {
                result = chunked_invalid;
                break;
            }

            cursor = line_end + 2;
            if (0 == chunk_size) {
                bool trailers_valid = true;
                while (cursor <= _message.size()) {
                    const size_t trailer_end = _message.find("\r\n", cursor);
                    if (std::string::npos == trailer_end) {
                        trailers_valid = false;
                        break;
                    }
                    if (trailer_end == cursor) {
                        if (nullptr != message_size) {
                            *message_size = trailer_end + 2;
                        }
                        result = chunked_complete;
                        break;
                    }

                    const std::string trailer = _message.substr(cursor, trailer_end - cursor);
                    const size_t colon = trailer.find(':');
                    if (std::string::npos == colon || false == valid_http_field_name(trailer.substr(0, colon)) ||
                        false == valid_http_field_value(trailer.substr(colon + 1))) {
                        result = chunked_invalid;
                        trailers_valid = false;
                        break;
                    }
                    cursor = trailer_end + 2;
                }
                if (false == trailers_valid && chunked_invalid != result) {
                    result = chunked_incomplete;
                }
                break;
            }

            if (cursor > _message.size() || chunk_size > _message.size() - cursor) {
                break;
            }
            const size_t chunk_data_begin = cursor;
            cursor += chunk_size;

            if (_message.size() - cursor < 2) {
                break;
            }
            if (0 != _message.compare(cursor, 2, "\r\n")) {
                result = chunked_invalid;
                break;
            }
            if (nullptr != decoded_body) {
                decoded_body->append(_message, chunk_data_begin, chunk_size);
            }
            cursor += 2;
        }

        return result;
    }

    const std::string& _message;
    bool _close_after_message;
    std::string _request_method;
    bool _end_of_stream;
};

return_t decode_http1_chunked_body(const std::string& message, size_t body_begin, std::string* decoded_body) {
    http_message_framing framing(message, false);
    return framing.decode_chunked_body(body_begin, decoded_body);
}
}  // namespace detail

http_protocol::http_protocol() : http_protocol(http_message_type_t::request) {}

http_protocol::http_protocol(http_message_type_t type) : http_protocol(type, std::string()) {}

http_protocol::http_protocol(http_message_type_t type, const std::string& request_method)
    : network_protocol(), _message_type(type), _request_method(request_method), _end_of_stream(false) {}

http_protocol::~http_protocol() {}

return_t http_protocol::is_kind_of(void* stream, size_t stream_size) const {
    return_t ret = errorcode_t::success;
    bool found = false;

    __try2 {
        if (nullptr == stream) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        if (stream_size < 14) { /* at least need 'GET / HTTP/1.1' */
            ret = errorcode_t::more_data;
            __leave2;
        }

        struct _HTTP_TOKEN {
            size_t length;
            const char* method;
        };
        struct _HTTP_TOKEN _http_token[] = {
            {4, "HTTP"}, {3, "GET"}, {4, "POST"}, {3, "PUT"}, {6, "DELETE"}, {4, "HEAD"}, {7, "OPTIONS"}, {5, "TRACE"},
        };

        for (int i = 0; i < (int)RTL_NUMBER_OF(_http_token); i++) {
            if (stream_size >= _http_token[i].length) {
                int ret_compare = strnicmp((char*)stream, _http_token[i].method, _http_token[i].length);
                if (0 == ret_compare) {
                    found = true;
                    break;
                }
            }
        }

        if (false == found) {
            ret = errorcode_t::mismatch;
            __leave2;
        }
    }
    __finally2 {}

    return ret;
}

return_t http_protocol::read_stream(basic_stream* stream, size_t* request_size, protocol_state_t* state, int* priority) {
    return_t ret = errorcode_t::success;

    __try2 {
        if (nullptr == stream || nullptr == request_size || nullptr == state) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        *request_size = 0;
        *state = protocol_state_t::data;
        if (nullptr != priority) {
            *priority = 0;
        }

        const uint64 stream_length = stream->size();
        if (stream_length > static_cast<uint64>(std::numeric_limits<size_t>::max())) {
            *state = protocol_state_t::large;
            __leave2;
        }

        const size_t stream_size = static_cast<size_t>(stream_length);
        const size_t packet_size = get_constraints(protocol_constraints_t::protocol_packet_size);
        if (packet_size && stream_size > packet_size) {
            *state = protocol_state_t::large;
            __leave2;
        }

        if (0 == stream_size) {
            __leave2;
        }

        const char* stream_data = reinterpret_cast<const char*>(stream->data());
        if (nullptr == stream_data) {
            ret = errorcode_t::invalid_parameter;
            __leave2;
        }

        const std::string message(stream_data, stream_size);
        const size_t header_end = message.find("\r\n\r\n");
        if (std::string::npos == header_end) {
            __leave2;
        }

        detail::http_message_framing framing(message, http_message_type_t::request == _message_type, _request_method, _end_of_stream);
        framing.parse(header_end, stream_size, request_size, state);
    }
    __finally2 {}

    return ret;
}

network_protocol_session* http_protocol::create_session() const { return (http_message_type_t::request == _message_type) ? new http_protocol_session : nullptr; }

void http_protocol::set_end_of_stream(bool value) { _end_of_stream = value; }

const char* http_protocol::protocol_id() const { return "http"; }

}  // namespace net
}  // namespace hotplace
