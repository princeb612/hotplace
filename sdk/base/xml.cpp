/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   xml.cpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   simple XML writer for exporting internal information.
 */

#include <hotplace/sdk/base/xml.hpp>

namespace hotplace {

xml_writer::xml_writer() : _start_element_open(false), _root_written(false) {}

xml_writer::~xml_writer() {
    if (_file.is_open()) {
        _file.close();
    }
}

return_t xml_writer::open(const char* filename) {
    if ((nullptr == filename) || ('\0' == filename[0])) {
        return errorcode_t::invalid_parameter;
    }
    if (_file.is_open()) {
        return errorcode_t::invalid_context;
    }

    _elements.clear();
    _start_element_open = false;
    _root_written = false;

    _file.clear();
    _file.open(filename, std::ios::out | std::ios::trunc | std::ios::binary);
    if (false == _file.is_open()) {
        return errorcode_t::internal_error;
    }

    _file << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    if (false == _file.good()) {
        return errorcode_t::internal_error;
    }
    return errorcode_t::success;
}

return_t xml_writer::close() {
    if (false == _file.is_open()) {
        return errorcode_t::invalid_context;
    }
    if (false == _elements.empty()) {
        return errorcode_t::invalid_context;
    }
    if (false == _root_written) {
        _file.close();
        return errorcode_t::invalid_context;
    }

    _file << "\n";
    bool good = _file.good();
    _file.close();
    if (false == _file.good()) {
        good = false;
    }
    return good ? errorcode_t::success : errorcode_t::internal_error;
}

return_t xml_writer::start_element(const std::string& name) {
    if (false == _file.is_open()) {
        return errorcode_t::invalid_context;
    }
    if (false == valid_name(name)) {
        return errorcode_t::invalid_parameter;
    }
    if (_elements.empty()) {
        if (_root_written) {
            return errorcode_t::invalid_context;
        }
        _root_written = true;
    } else {
        if (errorcode_t::success != close_start_element()) {
            return errorcode_t::internal_error;
        }
        _file << "\n";
        write_indent(_elements.size());
        _elements.back()._has_child = true;
    }

    _file << "<" << name;
    _elements.emplace_back(name);
    _start_element_open = true;
    return _file.good() ? errorcode_t::success : errorcode_t::internal_error;
}

return_t xml_writer::end_element() {
    if (false == _file.is_open()) {
        return errorcode_t::invalid_context;
    }
    if (_elements.empty()) {
        return errorcode_t::invalid_context;
    }

    element_t element = _elements.back();
    if (_start_element_open) {
        _file << "/>";
        _start_element_open = false;
    } else {
        if (element._has_child) {
            _file << "\n";
            write_indent(_elements.size() - 1);
        }
        _file << "</" << element._name << ">";
    }

    _elements.pop_back();
    return _file.good() ? errorcode_t::success : errorcode_t::internal_error;
}

return_t xml_writer::write_attribute(const std::string& name, const std::string& value) {
    if (false == _file.is_open()) {
        return errorcode_t::invalid_context;
    }
    if ((false == _start_element_open) || _elements.empty()) {
        return errorcode_t::invalid_context;
    }
    if (false == valid_name(name)) {
        return errorcode_t::invalid_parameter;
    }

    bool duplicate = false;
    for (const auto& attribute : _elements.back()._attributes) {
        if (attribute == name) {
            duplicate = true;
            break;
        }
    }
    if (duplicate) {
        return errorcode_t::invalid_parameter;
    }

    _file << " " << name << "=\"";
    write_escaped(value, true);
    _file << "\"";
    if (_file.good()) {
        _elements.back()._attributes.push_back(name);
    }
    return _file.good() ? errorcode_t::success : errorcode_t::internal_error;
}

return_t xml_writer::write_text(const std::string& value) {
    if (false == _file.is_open()) {
        return errorcode_t::invalid_context;
    }
    if (_elements.empty()) {
        return errorcode_t::invalid_context;
    }
    if (errorcode_t::success != close_start_element()) {
        return errorcode_t::internal_error;
    }

    write_escaped(value, false);
    return _file.good() ? errorcode_t::success : errorcode_t::internal_error;
}

return_t xml_writer::write_element(const std::string& name, const std::string& value) {
    return_t ret = start_element(name);
    if (errorcode_t::success == ret) {
        ret = write_text(value);
    }
    if (errorcode_t::success == ret) {
        ret = end_element();
    }
    return ret;
}

bool xml_writer::is_open() const { return _file.is_open(); }

bool xml_writer::valid_name(const std::string& name) {
    if (name.empty()) {
        return false;
    }

    bool result = true;
    for (size_t i = 0; i < name.size(); ++i) {
        unsigned char ch = static_cast<unsigned char>(name[i]);
        bool valid = false;
        if (0 == i) {
            valid = (':' == ch) || ('_' == ch) || (('A' <= ch) && ('Z' >= ch)) || (('a' <= ch) && ('z' >= ch)) || (ch >= 0x80);
        } else {
            valid = (':' == ch) || ('_' == ch) || ('-' == ch) || ('.' == ch) || (('A' <= ch) && ('Z' >= ch)) || (('a' <= ch) && ('z' >= ch)) ||
                    (('0' <= ch) && ('9' >= ch)) || (ch >= 0x80);
        }
        if (false == valid) {
            result = false;
            break;
        }
    }
    return result;
}

void xml_writer::write_indent(size_t depth) {
    for (size_t i = 0; i < depth; ++i) {
        _file << "  ";
    }
}

void xml_writer::write_escaped(const std::string& value, bool attribute) {
    for (unsigned char ch : value) {
        switch (ch) {
            case '&':
                _file << "&amp;";
                break;
            case '<':
                _file << "&lt;";
                break;
            case '>':
                _file << "&gt;";
                break;
            case '"':
                _file << (attribute ? "&quot;" : "\"");
                break;
            case '\'':
                _file << (attribute ? "&apos;" : "'");
                break;
            case '\t':
                _file << (attribute ? "&#x9;" : "\t");
                break;
            case '\n':
                _file << (attribute ? "&#xA;" : "\n");
                break;
            case '\r':
                _file << (attribute ? "&#xD;" : "\r");
                break;
            default:
                if (ch >= 0x20) {
                    _file << static_cast<char>(ch);
                }
                break;
        }
    }
}

return_t xml_writer::close_start_element() {
    if (_start_element_open) {
        _file << ">";
        _start_element_open = false;
    }
    return _file.good() ? errorcode_t::success : errorcode_t::internal_error;
}

}  // namespace hotplace
