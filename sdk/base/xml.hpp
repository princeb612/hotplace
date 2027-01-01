/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   xml.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc   simple XML writer for exporting internal information.
 */

#ifndef __HOTPLACE_SDK_BASE_XML__
#define __HOTPLACE_SDK_BASE_XML__

#include <fstream>
#include <hotplace/sdk/base/error.hpp>
#include <string>
#include <vector>

namespace hotplace {

/**
 * @brief Write a small, well-formed XML document to a file.
 *
 * The writer provides element, attribute, and text output with XML escaping.
 * It is intended for exporting internal information, not for parsing or
 * manipulating general XML documents. Input strings are expected to be UTF-8.
 */
class HOTPLACE_BASE_API xml_writer {
   public:
    xml_writer();
    ~xml_writer();

    return_t open(const char* filename);
    return_t close();

    return_t start_element(const std::string& name);
    return_t end_element();
    return_t write_attribute(const std::string& name, const std::string& value);
    return_t write_text(const std::string& value);
    return_t write_element(const std::string& name, const std::string& value);

    bool is_open() const;

   private:
    struct element_t {
        std::string _name;
        bool _has_child;
        std::vector<std::string> _attributes;
        element_t(const std::string& name) : _name(name), _has_child(false) {}
    };

    static bool valid_name(const std::string& name);
    void write_indent(size_t depth);
    void write_escaped(const std::string& value, bool attribute);
    return_t close_start_element();

    std::ofstream _file;
    std::vector<element_t> _elements;
    bool _start_element_open;
    bool _root_written;
};

}  // namespace hotplace

#endif
