# ASN.1 Semantic Construction — Notation to Runtime Object

**Edition 1 · Revision 1149**

> Source base : Revision 1149

## Context

The ASN.1 work has reached a useful boundary: ASN.1 notation can be parsed and reconstructed into the semantic `asn1_object*` model and module-level representation, including constraints.

This document owns the question:

> How does textual ASN.1 become a semantic runtime schema?

It connects the parser, parse tree, semantic construction, runtime ASN.1 types, and constraint model. Encoding/decoding behavior remains owned by the corresponding ASN.1 runtime topics and tests.

For a reader, the important transition is **syntax → meaning**. The parser can
recognize the notation, but it does not by itself create the runtime type/reference
relationships that the rest of ASN.1 processing needs.

## Why this boundary exists

The existing ASN.1 runtime already knows how to represent types, references, tags, and constraints. The missing bridge was a reliable way to take **human-written ASN.1 notation** and construct those semantic objects.

That is why the work proceeds in stages:

```text
ASN.1 text
   ↓
parser understands syntax
   ↓
parse tree preserves structure
   ↓
publisher interprets meaning
   ↓
runtime owns the resulting schema
```

Reading the document in that direction explains why `parse_tree`, `asn1_publisher`, and `asn1_module` are separate concerns rather than three names for the same operation.

## Learning Path

Read ASN.1 from its semantic model back toward the notation that constructs
it:

```text
runtime type / value model
          ▲
          │
semantic object and constraints
          ▲
          │
module registration / references
          ▲
          │
publisher interprets parse structure
          ▲
          │
parse tree retains grammar structure
          ▲
          │
LALR / GLR parser recognizes notation
          ▲
          │
ASN.1 text
```

The runtime model explains what the language needs to express: built-in and
referenced types, tags, constraints, named definitions, and values. The parser
then recognizes the notation and preserves its structure in a `parse_tree`.
The publisher interprets that structure and creates semantic
`asn1_object` instances and module-level results. `asn1_module` provides
the environment for definitions, imports/exports, and reference resolution.

A useful first pass is to understand a non-parameterized module and its
references. Then follow constraints and runtime value validation. Only after
those concepts are clear should the parameterized path be studied, because it
adds two distinct operations:

- **Definition reconstruction** — recover a parameterized type and its formal
  parameter list from notation.
- **Instantiation** — collect actual type/value arguments from a use site and
  specialize the referenced parameterized type.

The active `test_parameterized2()` and `test_parameterized3()` examples are
useful worked paths for inline `FRAME` notation and file-based
`example6.asn1` reconstruction. They illustrate selected parser/loader/
publisher flows; they are not an exhaustive definition of every ASN.1
parameterized construct.

## Conceptual

Parsing and construction are different concerns.

```text
ASN.1 notation
      │
      ▼
 lexical analysis
      │
      ▼
    tokens
      │
      ▼
  LALR / GLR parsing
      │
      ▼
  parse tree
      │
      ▼
semantic construction
      │
      ▼
  asn1_object*
```

The parse tree represents the syntactic result. Semantic construction interprets grammar productions and combines their semantic values into objects that have meaning in the ASN.1 runtime model.

The important boundary is therefore:

```text
syntax
  → parse structure
  → semantic value
  → runtime object
```

A grammar symbol does not necessarily become an `asn1_object*`. Some symbols carry textual values, some carry ASN.1 options, and constraint productions carry typed constraint objects. The semantic stack is the temporary state that allows these different values to participate in the same reduce process.

### Semantic node

`asn1_semantic_node` combines the information needed during reconstruction:

```text
asn1_semantic_node
 ├── symbol / value          parse-tree information
 ├── object                  asn1_object*
 ├── option                  ASN.1 field/type option
 └── constraint state
      ├── variant values
      ├── category
      └── typed constraint pointer
```

The node is therefore not simply a parse-tree node. It is a temporary semantic value whose contents depend on the grammar production currently being reduced.

### Reduction is semantic construction

For a reduction:

```text
A → B C D
```

the publisher consumes the semantic values produced for `B`, `C`, and `D`, interprets the production, and pushes one semantic value for `A`.

Conceptually:

```text
shift:
    token / node
       ↓
    semantic stack

reduce:
    RHS semantic values
       ↓
    production handler
       ↓
    semantic value
       ↓
    semantic stack
```

This makes the LALR reduction sequence useful beyond syntax recognition: it supplies the order in which semantic components are assembled.

### Runtime object is the result

The final result is an `asn1_object*`, not a parse tree.

The existing runtime hierarchy supplies the semantic representation for builtin and constructed types, referenced types, tagging, and constraints. `asn1_builder` is the public construction entry point; its parse-tree overload delegates to `asn1_publisher`.

## Structural

### Publisher and semantic stack

The central relationship is:

```text
parse_tree
    │
    ▼
parse_tree_visitor
    │
    ├── shift ──→ push asn1_semantic_node
    │
    └── reduce ─→ handler(node, context)
                         │
                         ▼
                  pop RHS semantic values
                         │
                         ▼
                  construct semantic value
                         │
                         ▼
                     push result
```

`asn1_publisher` owns the handler map and the construction process. `asn1_publisher_context` owns the temporary semantic stack.

`asn1_semantic_node` uses reference-counted ownership for the runtime object and constraint pointer, allowing semantic values to be copied while retaining the underlying object.

### Production handlers

Handlers are registered by grammar symbol. The current implementation separates ordinary ASN.1 construction from constraint construction.

Representative semantic productions include:

```text
StatementSequence
StatementSequenceOf
StatementSet
StatementSetOf
StatementChoice
FieldList
Field
FieldOpt

TypeSpec
TypeBase
ReferencedType
TaggedType
TagPrefix
EnumType
EnumList
EnumItem
SimpleType
```

Constraint productions are handled separately:

```text
Constraint
ConstraintExpr
SubtypeElementSet
SubtypeElement
PrimaryElement
ValueElement
```

The distinction matters because a constraint reduction does not immediately have to become the final ASN.1 type. It first produces a typed constraint semantic value that can later be attached to the relevant ASN.1 object.

### Constraints

The constraint path has its own semantic composition.

```text
Constraint
    ↓
ConstraintExpr
    ↓
SubtypeElementSet
    ↓
SubtypeElement
    ↓
PrimaryElement
    ↓
ValueElement
```

Combinations such as union, intersection, and EXCEPT are converted into typed constraint objects. Range boundaries are represented with their inclusive/exclusive semantics, while string ranges use the corresponding string constraint representation.

The constraint-supporting structure uses `string_set` range operations such as `erase_range` and `intersect`.

The important conceptual point is that constraints are not retained merely as source text. They become semantic objects that belong to the runtime ASN.1 model.

### Runtime value validation

Semantic construction and value validation are separate responsibilities. The
constructed `asn1_object` model can now validate a supplied `asn1_value` against
its built-in ASN.1 type before applying any attached constraints:

```text
asn1_object::validate(value)
        │
        ▼
asn1_object::validate_type(value)
        │
        ├── built-in value representation / syntax checks
        │
        ▼
attached constraints, when present
        │
        ▼
valid / invalid
```

The built-in checks cover type-specific representations such as BOOLEAN,
INTEGER, REAL, OCTET STRING, BIT STRING, NULL, OID/RELATIVE-OID, and selected
character-string types. OID validation uses the project's OID parser rather
than treating every string as a valid identifier. The constraint path also
handles ENUMERATED values when no explicit constraint list is attached; the current validation path handles that case as part of the built-in type/value checks.

This is a runtime value check, not a claim of complete ASN.1 conformance or
complete BER/DER encoding and decoding. It should be read alongside the
existing type/constraint model and its tests.

### Builder boundary

The public path is:

```text
asn1_parser
    │
    ▼
parse_tree
    │
    ▼
asn1_builder::build(parse_tree, object)
    │
    ▼
asn1_publisher::build
    │
    ▼
asn1_object*
```

`asn1_builder` also provides direct object-building helpers for ASN.1 entities and tags. The parse-tree overload is specifically the bridge from notation-derived syntax to runtime semantic construction.

## Flow

A complete reconstruction flow can be viewed as two passes over different representations:

```text
                 PASS 1
        notation → parse structure
                 │
                 ▼
        lexical analyzer
                 │
                 ▼
             LALR / GLR parser
                 │
                 ▼
             parse_tree

                 PASS 2
        parse structure → meaning
                 │
                 ▼
        parse_tree_visitor
                 │
          shift / reduce
                 │
                 ▼
        asn1_publisher_context
                 │
                 ▼
        production handlers
                 │
                 ├── type/object
                 ├── option
                 └── constraint
                 │
                 ▼
             asn1_object*
```

The second pass does not need to rediscover the grammar. It reuses the parser's recorded shift/reduce structure and attaches semantic actions to reductions.

For a constructed type, the process is therefore conceptually:

```text
child type semantics
       +
field name / option
       +
constructed-type production
       ↓
constructed ASN.1 object
```

For a constrained type:

```text
constraint syntax
       ↓
constraint semantic object
       ↓
type/field construction
       ↓
runtime ASN.1 object with constraint
```

## Study Path

The ASN.1 parser test path provides a direct reconstruction experiment.

The test parses notation into a `parse_tree`, traces the tree using `parse_tree_visitor`, and then calls:

```text
asn1_builder::build(&pt, &obj)
```

The resulting object is published back to notation and compared with the input notation when an expected normalized form is not supplied.

The current parser test exercises publisher coverage for:

```text
StatementSequence / SequenceOf
StatementSet / SetOf
StatementChoice
Field / FieldOpt
TypeSpec / TypeBase
ReferencedType
TaggedType / TagPrefix
EnumType / EnumList / EnumItem
SimpleType
```

Constraint work is exercised separately through the ASN.1 constraint test area and the parser reconstruction path.

This gives a useful verification loop:

```text
notation
   ↓
parse
   ↓
parse_tree
   ↓
semantic construction
   ↓
asn1_object*
   ↓
publish notation
   ↓
compare
```

The loop verifies structural reconstruction rather than only parser acceptance.


