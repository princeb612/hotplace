/* vim: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab smarttab : */
/**
 * @file   asn1_object.hpp
 * @author Soo Han, Kim (princeb612.kr@gmail.com)
 * @desc
 *
 * Revision History
 * Date         Name                Description
 *
 * see README.md
 */

#ifndef __HOTPLACE_SDK_IO_ASN1_BASIC_SEMANTIC_ASN1OBJECT__
#define __HOTPLACE_SDK_IO_ASN1_BASIC_SEMANTIC_ASN1OBJECT__

#include <hotplace/sdk/base/basic/variant.hpp>
#include <hotplace/sdk/base/system/shared_instance.hpp>
#include <hotplace/sdk/io/asn.1/basic/semantic/constraints/asn1_constraints.hpp>
#include <hotplace/sdk/io/asn.1/basic/semantic/types.hpp>
#include <hotplace/sdk/io/asn.1/runtime/types.hpp>

namespace hotplace {
namespace io {

struct asn1_default_t {
    t_value<variant> value;

    asn1_default_t() {}

    asn1_default_t(const asn1_default_t& other) { value = other.value; }
    asn1_default_t(asn1_default_t&& other) { value = std::move(other.value); }

    asn1_default_t& operator=(const asn1_default_t& other) {
        value = other.value;
        return *this;
    }
    asn1_default_t& operator=(asn1_default_t&& other) {
        value = std::move(other.value);
        return *this;
    }
};

struct asn1_option {
    uint16 type;
    asn1_default_t* defvalue;

    asn1_option() : type(0), defvalue(nullptr) {}
    ~asn1_option() {
        if (defvalue) delete defvalue;
    }
    asn1_option(const asn1_option& other) { *this = other; }
    asn1_option(asn1_option&& other) { *this = std::move(other); }

    asn1_option& operator=(const asn1_option& other) {
        clear();
        type = other.type;
        if (other.defvalue) defvalue = new asn1_default_t(*other.defvalue);
        return *this;
    }
    asn1_option& operator=(asn1_option&& other) {
        clear();
        type = other.type;
        defvalue = other.defvalue;
        other.release();
        return *this;
    }

    // releases the ownership
    void release() { defvalue = nullptr; }
    void clear() {
        type = 0;
        if (defvalue) {
            delete defvalue;
            defvalue = nullptr;
        }
    }
};

/**
 * @brief   ASN.1
 */
class HOTPLACE_IO_API asn1_object {
    friend class asn1_module;
    friend class asn1_referenced_type;
    friend class asn1_tagged_type;
    friend class asn1_container;
    friend class asn1_container_of;
    friend class asn1_der_visitor;
    friend class asn1_notation_visitor;
    friend class asn1_weakly_typed;
    friend class asn1_strongly_typed;
    friend class asn1_parameterized_type;
    friend class asn1_specialized_type;

   public:
    virtual ~asn1_object();

    asn1_object& operator=(const asn1_object& other);

    virtual asn1_object* clone();
    asn1_value* instantiate();
    virtual asn1_object* addref();
    virtual void release();

    void publish(binary_t* b);
    void publish(stream_t* s);

    asn1_object& set_name(const std::string& name);
    virtual void set_parent(asn1_object* parent);

    uint8 get_ident() const;
    asn1_object* get_parent() const;
    asn1_object* get_object() const;
    const std::string& get_name() const;
    asn1_entity_t get_entity() const;
    virtual asn1_entity_t get_component_entity() const;  // redefine entity as syntax entity
    uint16 get_component_type() const;
    asn1_tag* get_tag() const;
    variant get_default_value() const;
    asn1_object& set_default_value(const variant& value);
    asn1_object& set_default_value(variant&& value);
    asn1_object& set_default_value(const t_value<variant>& value);
    asn1_object& set_default_value(t_value<variant>&& value);
    asn1_object& set_option(asn1_option& option);
    std::string resolve_name() const;

    // NamedType ::= identifier Type
    bool is_named_type() const;
    // P/C bit 0
    bool is_primitive() const;
    // P/C bit 1
    bool is_constructed() const;
    // TaggedType
    bool is_tagged() const;
    // DEFAULT
    bool is_default() const;
    bool is_optional() const;

    asn1_object& as_default();
    asn1_object& as_optional();

    asn1_object& as_primitive();
    asn1_object& as_constructed();

    // IMPLICIT
    void suppress();
    // EXPLICIT
    void unsuppress();
    // is IMPLICIT
    bool is_suppressed() const;

    /**
     * @brief   constraints
     * @example
     *          auto cons_sequence_of_range =
     *              asn1_referenced_type::define("Numbers",
     *                  asn1_builder::build(new asn1_sequence_of(asn1_entity_integer),
     *                              [&](asn1_object* builtin) -> void {
     *                                  builtin->get_constraints().add(
     *                                      new asn1_constraint_size_i(
     *                                          new asn1_constraint_range_i(1, 4)));
     *                              }));
     */
    asn1_constraints& get_constraints();
    const asn1_constraints& get_constraints() const;
    virtual bool have_constraints() const;
    bool validate(const asn1_value* value);

    virtual void update_linkage(asn1_module* module);
    asn1_object* get_root();

   protected:
    asn1_object(asn1_entity_t entity, const std::string& name = "", asn1_object* object = nullptr, asn1_tag* tag = nullptr);
    asn1_object(const asn1_object& other);

    asn1_object& set_entity(asn1_entity_t entity);
    void set_tag(asn1_tag* tag);
    void set_object(asn1_object* object);
    asn1_default_t* get_default() const;

    /**
     * @brief   accept (asn1_ast_visitor, asn1_notation_visitor)
     * @param[out] s - (stream_t*)
     * @param[in] value - (const asn1_value* optional)
     */
    virtual void represent(stream_t* s, const asn1_value* value = nullptr) const;
    /**
     * @brief   accept (asn1_der_visitor)
     * @param[out] b - (binary_t*)
     * @param[in] value - (const asn1_value* optional)
     * @param[in] flags - (uint16 optional) see asn1_visitor_set_of
     */
    virtual bool represent(binary_t* b, const asn1_value* value = nullptr, uint16 flags = 0) const;
    /**
     * @brief   validate constraints
     */
    bool validate_node(const asn1_object* node, const asn1_value* value) const;
    /**
     * @brief   validate type
     * @remarks
     *          for example ...
     *          If BOOLEAN, only TRUE or FALSE are permitted;
     *          if NumericString, numeric characters are allowed, but non-numeric characters are not.
     */
    bool validate_type(const asn1_value* value) const;

   private:
    uint8 _ident;
    std::string _name;
    asn1_entity_t _entity;   //
    uint16 _component_type;  // default, optional
    bool _suppress;

    asn1_object* _parent;      // parent (bottom-up)
    asn1_tag* _tag;            // tagged type
    asn1_object* _object;      // inner TLV (top-down)
    asn1_default_t* _default;  // default value

    asn1_constraints _constraints;
    t_shared_reference<asn1_object> _shared;
};

}  // namespace io
}  // namespace hotplace

#endif
