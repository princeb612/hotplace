# Document Guide

Edition 1 · Based on hotplace Revision 1149

> Source base : Revision 1149

## Purpose

Hotplace has three complementary documentation views. They answer different
questions and should not repeat one another:

```text
source-tree docs       /docs                  /review
"What is here?"        "How did I learn?"     "How are things connected?"
module identity       learning progression   architecture / relationships
source details        concepts / examples    boundaries / evolution
```

This guide defines the role and writing structure of `/docs`. It is not a
source inventory or an architecture-review template.

## Study Document Structure

Use the sections that help a reader understand the topic. A typical document
follows this order:

```text
Context
   ↓
Learning Path
   ↓
Conceptual Model
   ↓
Structural Model
   ↓
Flow / Worked Example
   ↓
Further Study
   ↓
Related Topics
```

- **Context** — the problem or question that makes the topic worth studying.
- **Learning Path** — the order in which the concepts become understandable.
- **Conceptual Model** — the terms, rules, and distinctions the reader needs.
- **Structural Model** — how the concepts fit together in the implementation,
  without turning the section into a file-by-file inventory.
- **Flow / Worked Example** — a concrete exchange, transformation, or
  step-by-step explanation. Prefer diagrams when they make boundaries clearer.
- **Further Study** — RFC examples, source anchors, test fixtures, captures, or
  applets that help the reader reproduce the reasoning.
- **Related Topics** — links to the documents that own adjacent concepts.

A topic may use different headings when its subject needs them. The order should
still move from meaning to relationships, then to concrete realization.

## History and Development

Development history belongs primarily in `/review`. A study document may
include a short historical explanation when it helps explain why a concept
exists or why the learning path takes a particular turn. Do not turn that
section into a revision-by-revision changelog or a list of completed tasks.

The learning sequence is not necessarily a source dependency graph or a
chronological release history.

## Examples, Tests, and Captures

Executable examples, RFC traces, test fixtures, PCAP files, and replay inputs
can be useful study material. Explain **what concept the example demonstrates
and how to read it**.

Do not use `/docs` as a verification report. In particular, avoid:

- pass/fail counters and dated test-run reports;
- release-build or CI execution results;
- regression-test completion matrices;
- lists of findings and their lifecycle states;
- claims that a source-level testcase proves a runtime or interoperability
  result.

Those records belong in the appropriate project verification or review
documents. A test source may be linked as a worked example, but its execution
result is not part of the study narrative.

## Current Implementation Boundaries

A current implementation boundary may be stated when it prevents a reader from
misunderstanding the concept—for example, distinguishing an HTTP/3 frame model
from an end-to-end HTTP/3 server path. Explain the boundary in the relevant
conceptual or flow section.

Do not add a standalone `Status` table. Do not describe a boundary as an
engineering task list. Cross-module design findings and implementation defects
belong in `/review`.

## Semantic First

Prefer:

```text
problem → meaning → relationship → structure → behavior → example
```

Class, function, and testcase names are navigation anchors, not the narrative
subject. Start with the concept and introduce source names when they help the
reader follow the implementation.

## Topic Ownership

Each document owns a set of learning questions. Introduce adjacent topics only
to establish context, then link to the document that owns their concepts.
Avoid repeating a neighboring document's detailed explanation.

## Document Relationships

Use real relative Markdown links. The study route is a reading aid, not a
dependency hierarchy. Keep the distinction between conceptual relationships,
source organization, and development chronology explicit.

## Revision / Source Baseline

At the start of a documentation pass, read the repository's root
`version.txt`. Its `VERSION_BUILD` value is the current source workspace
baseline; `CHANGELOG.md` is corroborating history, not a substitute.

Each topic records the source revision actually inspected for its factual
implementation claims. Update that marker only after checking those claims
against the selected source. A document that has not been re-audited retains
its older source baseline; do not raise every marker merely because the
workspace baseline advanced.

```text
Edition: 1
Source base: Revision <inspected source baseline>
Workspace baseline: version.txt VERSION_BUILD
```

## Reading Density

Prefer compact paragraphs, meaningful diagrams, and links to the owning topic.
Avoid repeated status summaries, source dumps, and revision histories that
belong elsewhere.

## Signature

```text
┌──────────────────────────────────────┐
│ hotplace study                       │
│ Edition 1 · Revision 1149            │
│ Documented with GPT-6                │
│ — concepts, learning & examples      │
└──────────────────────────────────────┘
```
