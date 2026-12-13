# Parser — Grammar to Parse Structure

**Edition 1 · Revision 1132**

> Source base : Revision 1132

## Context

The parser work grew from a notation-oriented path into a broader grammar model. LALR and GLR provide distinct execution mechanisms; the reader-facing boundary is simpler: turn language structure into a parse result that later stages can interpret.

This document owns the parser question:

> How does a grammar become an executable parser, and how does the parser expose enough structure for semantic construction?

The ASN.1 parser supports selectable LALR(1) and GLR paths. In the current source, `asn1_module::add_schema()` selects GLR, while advisor-provided parser instances retain the distinct build/import and notation/general-parser roles. Do not describe GLR as merely an unused experiment or claim every parser entry point uses the same path.

## Learning Path

The parser can be learned as a sequence of increasingly meaningful
representations:

```text
grammar / CFG
    ↓
parser mechanism
    ├── LALR: deterministic action path
    └── GLR: multiple viable action paths
    ↓
parse_tree
    ↓
semantic publisher
    ↓
ASN.1 module / runtime objects
```

Begin with the grammar and its productions, then compare how LALR and GLR
consume that grammar. The graph-structured stack (GSS) is the key idea behind
the GLR path: parser branches can share stack nodes while retaining multiple
parent paths for later reduction and reconstruction.

Next, follow the parse tree into semantic construction. A parser result
preserves recognized structure; `asn1_publisher` interprets that structure
and constructs semantic objects. The integrated module/schema path selects
GLR through `asn1_module::add_schema()`, while notation-oriented provider
paths retain LALR.

Parameterized notation adds a second semantic step. The publisher must
reconstruct formal parameters from a definition, then collect actual
type/value arguments at an instantiation site and specialize the referenced
type. The active `test_parameterized2()` and `test_parameterized3()`
examples are useful bounded walkthroughs for inline `FRAME` and
file-based `example6.asn1` cases.

## Why the parser has become a separate study topic

The parser became a distinct topic because ASN.1 work reached a point where recognizing notation and understanding its meaning could no longer be treated as one operation. The project first needed a reusable grammar/parser boundary, then a parse-tree boundary, and only after that a semantic-construction boundary.

That gives the reader the important direction of the work:

```text
text
 ↓
recognize grammar
 ↓
retain structure
 ↓
interpret meaning
```

LALR and GLR are mechanisms inside the first step. Both remain relevant to the current parser paths, but the reason for the parser work is the boundary it creates for semantic construction.

## Conceptual

The parser has several distinct responsibilities:

```text
grammar
   ↓
CFG representation
   ↓
parser mechanism
   ├── LALR  → deterministic action selection
   └── GLR   → multiple valid action paths when needed
   ↓
parse result
   ↓
semantic construction
```

The distinction between parser mechanism and semantic construction is important. LALR and GLR determine how grammar alternatives are explored; `asn1_publisher` determines what those reductions mean in the ASN.1 runtime model.

### LALR path

The LALR path remains available for notation-focused parsing:

```text
ASN.1 notation
      ↓
 lexical analyzer
      ↓
   CFG tables
      ↓
  lalr1_parser
      ↓
  parse_tree
      ↓
 asn1_publisher
      ↓
 asn1_object*
```

The integrated module/schema path is different: `asn1_module::add_schema()` creates an `asn1_parser` configured for GLR and passes the resulting parse tree through the shared `asn1_publisher`. Parser instances are supplied through `asn1_advisor`; LALR(1) and GLR remain distinct selectable paths rather than one universal parser object.

### GLR path

The GLR path is used by the integrated module/schema flow, where broader grammar coverage requires it:

```text
broader ASN.1 CFG
      ↓
   glr_parser
      ↓
 multiple parse paths
      ↓
 parse result / ambiguity handling
      ↓
 semantic construction
```

This does not mean every parser entry point uses GLR. The notation-oriented provider paths still expose LALR, while the integrated module/schema path selects GLR. Parameterized semantic instantiation is integrated for a bounded path: visitor state is propagated to descendants, actual arguments are collected at the instantiation node, and the referenced type is specialized. The active `test_parameterized2()` and `test_parameterized3()` cases illustrate selected inline `FRAME` and file-based `example6.asn1` reconstructions. The broader grammar and semantic edge cases remain separate coverage questions.

The GLR path makes the broader grammar executable where a deterministic LALR table would otherwise require grammar-specific conflict avoidance or restructuring.

### Graph-structured stack

The graph-structured stack (GSS) represents shared stack nodes while preserving multiple parent paths. This gives GLR reductions a way to retain alternative parses without duplicating every linear stack. The integrated module/schema path selects GLR; LALR remains available as a separate parser path.

Conceptually:

```text
GLR parser
    ↓
GSS node graph
    ├── shared stack nodes
    ├── multiple parent paths
    └── path reconstruction
             ↓
        parse structure
```

The GLR parse-tree path preserves the structure needed for later semantic publication. The `asn1_module` layer records imports/exports and supports reference-resolution checks.

A GLR parse does not by itself create an ASN.1 runtime object. The resulting semantic alternatives still need a construction policy.

## Structural

### CFG as the common grammar description

The parser layer provides `cfg_grammar` as the grammar representation used to describe productions and terminals. The ASN.1 work is extending that description from notation toward larger language units such as modules and parameterized constructs.

Conceptually:

```text
ASN.1 language
 ├── notation
 ├── module
 ├── parameterized construct
 └── information object class
              │
              ▼
          one CFG model
              │
       ┌──────┴──────┐
       ▼             ▼
     LALR           GLR
   notation       module /
   provider       schema path
```

The unified CFG and its parser providers feed a module path that selects GLR for `add_schema()`. Grammar coverage and semantic coverage are not identical: the active publisher path collects actual type/value parameters and specializes a referenced parameterized type, and the parameterized testcase examples check concrete reconstructions. This does not establish complete parameter binding/substitution for every grammar form.

### Parser result and semantic construction

The parse tree is a boundary between syntax processing and meaning construction.

```text
parser
  ↓
parse structure
  ↓
asn1_publisher
  ↓
semantic value
  ↓
asn1_object*
```

This preserves the existing design direction from the ASN.1 semantic-construction study: parser reductions expose structure; publisher handlers interpret that structure.

Publisher coverage must track grammar coverage, but recognition and semantic instantiation are distinct. Module and TypeAssignment publication are exercised. Parameterized definitions and instantiations now have publisher handlers; the active `test_parameterized2()` path checks a parsed `FRAME` definition and `MyPacket ::= FRAME{ OCTET STRING, 1024 }` reconstruction, while `test_parameterized3()` checks a parameterized module. These tests establish selected integration paths, not complete parameter binding, substitution, or instantiated-object behavior across all ASN.1 forms.

### Context-aware parser switching

Context-aware parser switching allows parser behavior to be selected from grammar or language context rather than hard-coding one parser mechanism for every fragment.

This remains useful because the parser providers preserve a notation-oriented LALR path while the integrated module/schema path uses GLR. The two paths can coexist without treating one as a universal replacement for the other.

## Flow

The notation and module/schema paths should be kept visually separate; both parser engines are present in active source paths:

```text
                    ASN.1 notation
                          │
                          ▼
                    lexical analysis
                          │
                          ▼
                  integrated CFG model
                     │           │
             notation path       module/schema path
                     ▼           ▼
                   LALR         GLR
                     │           │
                     └─────┬─────┘
                           ▼
                      parse result
                           │
                           ▼
                   semantic construction
                           │
                    asn1_publisher
                           │
                           ▼
                      runtime model
```

The notation-oriented provider path:

```text
asn1_advisor notation parser provider
        ↓
LALR(1) table build or import
        ↓
parse_tree
        ↓
syntax result
```

The integrated module/schema path:

```text
asn1_module::add_schema()
        ↓
asn1_parser(parser_type_t::glr, true)
        ↓
glr_parser
        ↓
parse_tree
        ↓
asn1_publisher
        ↓
asn1_object* / module schema
```

The parameterized loader/publisher integration path:

```text
asn1_loader::load()
        ↓
parse_tree
        ↓
asn1_publisher::build()
        ↓
collect actual type/value parameters
        ↓
specialize parameterized type
        ↓
module representation comparison
```

The loader path carries input through parser and publisher into module-level information, including IMPORTS/EXPORTS and resolvability checks. The parameterized path is exercised for selected definitions and instantiations; complete support for all parameter forms remains a separate coverage question.

## Study Path

Read the parser implementation in this order:

1. **CFG** — understand how terminals and productions describe notation,
   modules, parameterized constructs, and information object classes.
2. **LALR** — follow the notation-oriented parser build/import path.
3. **GLR** — follow the module/schema path and the GSS representation of
   alternative parse paths.
4. **Parse tree** — identify what syntax structure is retained for later use.
5. **Publisher** — follow how reductions become semantic ASN.1 objects.
6. **Parameterized examples** — trace actual type/value arguments from a
   parsed instantiation into specialization.
7. **Module integration** — connect the resulting objects to definitions,
   IMPORTS/EXPORTS, and reference resolution.

The central distinction is that a successful parse result is syntax
recognition; semantic publication is the next interpretation step.

```text
CFG → parser → parse_tree → publisher → semantic module
```

## Related topics

- [ASN.1 Semantic Construction](../../asn.1/README.md)
- `sdk/io/parser/cfg_grammar.*`
- `sdk/io/parser/lalr1_parser.*`
- `sdk/io/parser/glr_parser.*`
- `sdk/io/parser/parse_tree.*`
- `sdk/io/asn.1/runtime/asn1_module.*`
- `sdk/io/asn.1/runtime/asn1_publisher.*`
- `sdk/io/asn.1/loader/asn1_loader.*`
