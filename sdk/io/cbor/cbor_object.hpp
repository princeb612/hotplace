/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   cbor_object.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *  RFC 7049 Concise Binary Object Representation (CBOR)
 *  RFC 8949 Concise Binary Object Representation (CBOR)
 *
 * Revision History
 * Date         Name                Description
 *
 */

#ifndef __HOTPLACE_SDK_IO_CBOR_CBOROBJECT__
#define __HOTPLACE_SDK_IO_CBOR_CBOROBJECT__

#include <hotplace/sdk/io/cbor/cbor.hpp>

namespace hotplace {
namespace io {

enum cbor_flag : uint8 {
    cbor_data_flag_nint = 1 << 0,  // see cbor_data
};

/*
 *  cbor_object
 *  \_ cbor_data
 *     - variant_t
 *  \_ cbor_bstrings
 *     - list <cbor_data*>
 *  \_ cbor_tstrings
 *     - list <cbor_data*>
 *  \_ cbor_pair
 *     - cbor_data*, cbor_object*
 *  \_ cbor_map
 *     - map <cbor_pair*>
 *  \_ cbor_array
 *     - list <cbor_object*>
 */
class HOTPLACE_IO_API cbor_object {
    friend class cbor_array;
    friend class cbor_pair;
    friend class cbor_encode;
    friend class cbor_publisher;
    friend class cbor_reader;
    friend class cbor_concise_visitor;
    friend class cbor_diagnostic_visitor;

   public:
    cbor_object();
    cbor_object(cbor_type_t type, uint32 flags = 0);
    cbor_object(const cbor_object& other);
    virtual ~cbor_object();

    /*
     * @brief   add
     * @param[in] object - (cbor_object*)
     * @param[in] extra - (cbor_object* optional) ignored
     * @return  error code (see error.hpp)
     * @sa      check cbor_map::join
     */
    virtual return_t join(cbor_object* object, cbor_object* extra = nullptr);
    cbor_object& add(cbor_object* object, cbor_object* extra = nullptr);

    cbor_type_t type() const;
    virtual size_t size() const;
    void set_flags(uint32 flags);
    uint32 get_flags() const;

    void tag(cbor_tag_t tag);
    bool tagged() const;
    cbor_tag_t tag_value() const;

    cbor_object& operator=(const cbor_object& other);

    virtual int addref();
    virtual int release();

   protected:
    void reserve(size_t size);  ///<< reserve a capacity while parsing
    size_t capacity() const;    ///<< reserved size

    virtual void accept(cbor_visitor* v);
    virtual void represent(stream_t* s);
    virtual void represent(binary_t* b);

    t_shared_reference<cbor_object> _shared;

   private:
    cbor_type_t _type;
    uint32 _flags;
    cbor_tag_t _tag;
    uint64 _reserved_size;
};

/**
 * @brief   conversion w/ typecheck
 */
template <typename T>
T* cbor_typeof(cbor_object* object, cbor_type_t type) {
    T* ret_value = nullptr;
    __try2 {
        if (nullptr == object) {
            __leave2;
        }
        if (type == object->type()) {
            ret_value = static_cast<T*>(object);
        }
    }
    __finally2 {}
    return ret_value;
}

}  // namespace io
}  // namespace hotplace

#endif
