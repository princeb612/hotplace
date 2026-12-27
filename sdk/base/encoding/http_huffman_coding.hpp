/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   http_huffman_coding.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 */

#ifndef __HOTPLACE_SDK_BASE_ENCODING_HTTPHUFFMANCODING__
#define __HOTPLACE_SDK_BASE_ENCODING_HTTPHUFFMANCODING__

#include <hotplace/sdk/base/encoding/huffman_coding.hpp>

namespace hotplace {

/*
 * @brief   RFC 7541 Appendix B. Huffman Code
 * @sample
 *          huffman_coding huff;
 *          huff.imports(_h2hcodes);
 */
class HOTPLACE_BASE_API http_huffman_coding : public huffman_coding {
   public:
    static http_huffman_coding* get_instance();

    template <typename T, typename std::enable_if<custom::encoder_stream_traits<T>::value, int>::type = 0>
    return_t decode(T& streambuf, const byte_t* source, size_t size, uint32 flags = 0) const {
        return huffman_coding::decode(streambuf, source, size, flags | huffman_coding_flags::rfc7541_decode);
    }

    template <typename T, typename std::enable_if<custom::encoder_stream_traits<T>::value, int>::type = 0>
    return_t decoding(T& streambuf, std::string& que, const byte_t* source, size_t size) const {
        return huffman_coding::decoding(streambuf, que, source, size, huffman_coding_flags::rfc7541_decode);
    }

   protected:
    http_huffman_coding();

    virtual void load();

   private:
    critical_section _lock;
    static http_huffman_coding _instance;
};

}  // namespace hotplace

#endif
