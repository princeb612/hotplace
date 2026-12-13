# ASN.1 Parser → Semantic Construction → Module Model

> **Review baseline:** Revision 1149
> **Source base : Revision 1149**

## Review thesis

**The important ASN.1 parser milestone is not broader grammar coverage by itself, but the point where production rules became a stable vocabulary for reconstructing semantic runtime objects and opening a concrete path toward the loader.**

## Architectural view

```text
ASN.1 notation
      ↓
lexing / parsing
      ↓
production / rule
      ↓
LALR(1) / GLR
      ↓
semantic reconstruction
      ↓
asn1_object / referenced type
      ↓
asn1_module schema/type lookup
      ↓
runtime ASN.1 object
```

This makes the parser more than a syntax recognizer. The grammar now provides the structure from which the semantic ASN.1 model can be reconstructed, while the runtime provides the destination in which that model can be represented and used.

## From grammar vocabulary to semantic objects

The notation path can be followed through a concrete production hierarchy, using revision 1102 as the historical checkpoint for the grammar and module changes described in this section:

```text
Statement
  ↓
Assignment
  ↓
TypeAssignment
  ↓
Type
  ├── SimpleTypeSpec
  ├── TaggedTypeSpec
  ├── ReferencedTypeSpec
  ├── EnumeratedType
  ├── SequenceTypeSpec
  ├── SequenceOfTypeSpec
  ├── SetTypeSpec
  ├── SetOfTypeSpec
  └── ChoiceTypeSpec
        ↓
semantic reconstruction
        ↓
asn1_object / referenced type
```

For constructed types, the component vocabulary carries the structure needed by semantic construction:

```text
SequenceTypeSpec / SetTypeSpec / ChoiceTypeSpec
        ↓
ComponentTypeLists
        ↓
ComponentTypeList
        ↓
ComponentType
        ↓
NamedType + Constraint / OptionalitySpec
        ↓
constructed ASN.1 runtime object
```

The significance of these names is not that the grammar has become easier to read. The significance is that the same structural units can now be followed from parsing into semantic reconstruction. The production vocabulary therefore becomes an architectural seam between syntax and meaning.

## The runtime side

The `testcase_basic2.cpp` path provides a compact example of the semantic destination:

```text
Person ::= SEQUENCE {
    name VisibleString,
    age INTEGER DEFAULT 20
}
        ↓
semantic ASN.1 objects
        ↓
asn1_module
```

Within that construction model, `define()` establishes a referenced type together with its object, while `refer()` represents a reference by name. `asn1_module::add_schema()` provides the separate schema registration step.

This distinction matters because parsing does not directly create an undifferentiated “runtime object.” The semantic layer first establishes definitions, references, constructed objects, and their relationships; the runtime then provides lookup and schema-level use.

## From runtime registry to ASN.1 module model

- **Revision 1102**
  - Renames `asn1_runtime` to `asn1_module`, better expressing the module's responsibility.
  - Retains definitions, schema text, and values while adding module-level metadata and cross-module symbol relationships.

```text
asn1_module
  ├── local type dictionary / schema registrations
  ├── EXPORTS metadata
  ├── IMPORTS metadata
  ├── symbol lookup across registered modules
  └── reference linkage / resolvability
          ├── is_resolvable(...)
          ├── resolve(...)
          └── update_linkage(...)
```

`asn1_modules` is the process-wide singleton registry for named module instances, including the default module. This creates an integration seam between a module's local symbol table and symbols imported from another registered module. `resolve` and `is_resolvable` make dependency status explicit; `update_linkage` handles reference-linkage updates and constructed-bit propagation.

These are module-model capabilities, not proof that arbitrary ASN.1 module sets can already be loaded and resolved end to end. The parser, semantic publisher, module context, import/export rules, and loader must still agree on the supported language subset.

- **Revision 1102**
  - Changes the parameterized grammar vocabulary (`ParameterizedAssignment`, `ParameterizedType`, and `ParameterizedValue`) and the surrounding lexical handling.
  - Removes the dedicated `handle_asn1parameterized` lexer path because parameterized-value handling remains limited.
  - Adds explicit lexer handlers for single-quoted and hexadecimal strings.

These changes should be read as grammar/lexer evolution, not as a claim of complete parameterized ASN.1 support.

## LALR(1) and GLR are different parts of the architecture

The two parser paths should not be described simply as two interchangeable implementations of the same grammar.

```text
LALR(1)
  └── ASN.1 notation-oriented grammar
       └── semantic reconstruction

GLR
  └── broader ASN.1 grammar
       ├── ModuleDefinition
       ├── EXPORTS / IMPORTS
       ├── parameterized assignments
       ├── ValueAssignment
       ├── ObjectClassAssignment
       └── InformationObjectAssignment
```

The GLR grammar provides the broader language structure needed for the loader direction, while the LALR(1) grammar provides the more focused notation-oriented reconstruction path. Revision 1097's production-level switching is therefore significant because it lets parser selection participate in the semantic reconstruction strategy rather than treating parser choice as an isolated implementation detail. At Revision 1149, `asn1_module::add_schema()` selects GLR for module/schema construction, while the notation-oriented providers retain LALR build/import paths.

## Constraint semantics fit below the parser

The constraint path reinforces the same boundary:

```text
ASN.1 grammar
    ↓
Constraint / ConstraintSpec / SubtypeElement...
    ↓
asn1_constraint_evaluator
    ↓
set / range semantics
```

The parser identifies the structure of a constraint. Semantic evaluation gives that structure a value-domain meaning. The reusable set model can then operate without knowing that its input originated in ASN.1.

This is an important complement to the parser/runtime relationship: **the parser is responsible for structure, while semantic layers translate that structure into domain objects and operations.**

## Loader: the new integration edge

The loader is where the broader parser and semantic model begin to meet an external ASN.1 source entry point:

```text
ASN.1 source
    ↓
loader entry
    ↓
broader parser / GLR grammar
    ↓
semantic reconstruction
    ↓
runtime schema/type objects
```

The integration progressed through several distinct semantic-construction steps:

- **Loader and module path**
  - Revisions 1097–1102 established the beginning of this integration, not a completed module loader.
  - Revision 1103 fixed `TypeAssignment` handling in `asn1_publisher`.
  - Revision 1104 introduced prototypes for `asn1_parameterized_type::define` and `asn1_parameter::value`, and renamed the module registry to `asn1_modules`.
- **Parameterized definition reconstruction**
  - Revision 1123 reconstructs a parameterized type definition and its formal parameter list into the semantic model.
- **Parameterized instantiation path**
  - Revision 1124 adds the instantiation counterpart: `parse_tree` carries a state value through traversal, and `parse_tree_visitor` exposes a pre-visit hook that can set state for a node's descendants.
  - The ASN.1 publisher marks `ParameterizedType` as an instantiation context, collects actual type parameters from `SimpleTypeSpec` and value parameters from `ValueElement`, and specializes the referenced parameterized type.
  - The `test_parameterized2` path now checks the module representation of a concrete `FRAME` instantiation.
  - This is a material end-to-end step for the tested form; grammar coverage, other parameter forms, module linkage, and complete ASN.1 language support remain distinct levels of support.

The parsing resources also have different roles:

```text
asn1notation.ptb → notation parsing / semantic construction (binary parsing-table revision 3)
asn1.ptb         → broader loader grammar (binary parsing-table revision 4)
```

That distinction prevents the existence of a parse table from being mistaken for complete language support.

## Semantic construction → value validation

The later semantic-validation work adds a distinct step after the schema/object model has been reconstructed. A value is no longer considered valid merely because it can be associated with a semantic object: the object model checks the value against its built-in type and then applies any declared constraints.

```text
semantic ASN.1 object
        |
        v
asn1_object::validate(...)
        |
        v
built-in type/value check
(validate_type)
        |
        v
declared constraint evaluation
        |
        v
accepted / rejected value
```

Revisions 1118–1119 strengthen this boundary through two related changes:

- **Revision 1118**
  - Adds `asn1_object::validate_type` for built-in type/value validation.
  - Corrects ENUMERATED validation in `asn1_constraints::do_validate`.
- **Revision 1119**
  - Adds the OID header dependency used by the type-validation implementation.

The checks cover concrete type expectations—for example, boolean and integer value forms, string character/content constraints, and OID-shaped values—before the constraint layer decides whether a declared restriction accepts the value.

This is an architectural extension of the syntax-to-runtime path, not evidence of complete ASN.1 conformance. Built-in type checking, constraint evaluation, successful parsing, and end-to-end encoding/decoding remain separate capabilities; support should be described according to the implemented and tested paths rather than inferred from the existence of `validate()`.

## Why this architecture matters

The architectural value of the 1097 change is the creation of a continuous path:

```text
syntax
  ↓
production vocabulary
  ↓
semantic reconstruction
  ↓
runtime representation
  ↓
loader integration
```

Previously, these concerns could be understood as separate parser, semantic, runtime, and loader pieces. The production vocabulary now provides a concrete way to reason about how they connect. That makes further ASN.1 implementation work incremental: new grammar coverage can be evaluated not only by whether it parses, but by whether it has a semantic reconstruction path and a runtime destination.

## Strengths

- Parser productions have become useful semantic vocabulary rather than remaining opaque parsing machinery.
- LALR(1) and GLR can serve different stages of the ASN.1 processing path.
- Semantic construction provides an explicit boundary between syntax and runtime representation.
- The runtime model already has distinct notions of definition, reference, and schema registration that the parser can reconstruct toward.
- The loader now has a concrete direction from source input through parsing and semantic reconstruction.

## Costs and limitations

The architecture introduces several layers that must remain synchronized: grammar productions, semantic reconstruction actions, runtime object relationships, and loader behavior. A grammar production can therefore exist without having complete semantic support, and semantic construction can exist without implying complete module loading.

The distinction is important enough to state explicitly:

```text
grammar coverage
      ≠
semantic implementation
      ≠
complete loader support
```

Revisions through 1125 establish stronger connections between syntax, semantic reconstruction, and runtime objects, including formal parameter definition reconstruction, actual-argument collection, and move-aware specialization. The active `test_parameterized2()` and `test_parameterized3()` paths cover selected `FRAME`/MyPacket and module reconstruction cases. They do not claim that every ASN.1 language feature or every parameterized form is fully supported.

## Loader and Parser Error-Propagation Boundary

The source-input and convenience-schema paths have a narrow error-propagation
caveat:

- `asn1_loader::load_file()` calls `asn1file_to_tokens()` but does not branch
  on its return value before passing the token vector to `to_parsetree()`.
  The lower helper can return an error from file opening or memory mapping.
- `asn1_module::add_schema()` invokes `asn1_parser::parse()` but does not
  branch on that return value before invoking the publisher.

These are unchecked intermediate return values in the current Revision 1149
source. This review records the call-path fact only; it does not infer the
subsequent parse/publish result for every failure mode, and it does not change
the source implementation. A focused correction should preserve the original
I/O or parse error rather than replacing it with a later-stage result.

Source anchors:

- `sdk/io/asn.1/loader/asn1_loader.cpp`
- `sdk/io/asn.1/runtime/asn1_module.cpp`
- `sdk/io/asn.1/runtime/asn1_parser.cpp`

## Current state

The current implementation state is described by the following revision-specific steps. The public changelog records no later ASN.1 implementation milestone after Revision 1125 through the current BUILD 1132; this review was rechecked against that current source baseline:

- **Revision 1118** — Adds built-in ASN.1 type/value validation through `asn1_object::validate_type` and corrects ENUMERATED validation in `asn1_constraints::do_validate`.
- **Revision 1119** — Adds the OID-related adjustment to the built-in validation path.
- **Revision 1120** — Records runtime parameterized type specialization/instantiation and parameter-dependent validation work.
- **Revision 1122** — Advances parameterized specialization/instantiation and its verification, including the removal of the future/promise behavior from `t_value`.
- **Revision 1123** — Reconstructs parameterized type definitions and formal parameter lists in the loader/publisher semantic model.
- **Revision 1124** — Extends the syntax → semantic construction → module/runtime path beyond formal parameter reconstruction. State propagation in `parse_tree`/`parse_tree_visitor` lets the publisher distinguish a `ParameterizedType` instantiation subtree without creating a separate reconstruction context. The publisher gathers type/value actual arguments and calls `specialize()`; `test_parameterized2()` verifies the resulting module representation.
- **Revision 1125** — Adds move-aware specialization overloads so collected parameter values can be transferred into the specialized object.

At the current Revision 1149 source base, `test_parameterized2()` calls `asn1_loader::load()` for inline `FRAME`/`MyPacket` notation and then calls `asn1_publisher::build()`. `test_parameterized3()` calls `asn1_loader::load_file()` for `example6.asn1`, then publishes the parse tree and checks the module kind, module name, and reconstructed `Envelope {INTEGER}` representation. Both are active through `testcase_parameterized()`; the broader `example7.asn1` vector remains commented out. These are selected integration cases, not complete support for all parameterized ASN.1 notation.

### Related source / documents

- `sdk/io/asn.1/`
- `test/testcase/asn.1/testcase_basic2.cpp`
- `test/testcase/asn.1/testcase_basic3.cpp`
- `test/testcase/asn.1/testcase_construct.cpp`
- `test/testcase/asn.1/testcase_constraints.cpp`
- `asn1notation.ptb` — binary parsing-table revision 3 (unchanged in Revision 1124)
- `asn1.ptb` — binary parsing-table revision 4 (advanced in Revision 1124)
- ASN.1 loader/compiler/runtime documentation

---

**GPT Review**

Reviewed against the hotplace source/documentation state through **Revision 1149**.
