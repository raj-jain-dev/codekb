# Language parsing harness: design

CodeKB turns source files into components (classes, functions, methods and so on)
and call edges between them. This harness checks that it does so correctly for
every supported language, and that it keeps doing so as the parsers and grammars
change. For how to write a case, see [README.md](README.md).

## The idea in one paragraph

A test case is a few small source files plus a description of what a correct
analysis should produce. The harness writes the files to a temporary directory,
runs the same analysis code production uses, and compares the result with the
description. On top of that, it runs a fixed set of general checks on every case
that need no description at all. What to test comes from the tree-sitter grammars:
every syntax form a grammar defines is listed, and each one that matters to CodeKB
must be covered by a case.

## Pieces

```mermaid
flowchart LR
    G[Grammar inventory<br/>inventory/*.yaml] -. which syntax to cover .-> C
    D[Dimensions<br/>dimensions.yaml] -. which concepts to cover .-> C
    C[Cases<br/>cases/&lt;language&gt;/*.yaml] --> H[harness.py]
    H --> A[CodeAnalyzer +<br/>FlowAnalyzer]
    A --> R[Components and<br/>call edges]
    R --> H
    H --> T[pytest results<br/>and report]
    C -- e2e: true --> E[tests/e2e/parsing_cases.json]
    E --> P[parsing phase of<br/>codekb_regression.py]
```

| Piece | What it is |
|---|---|
| `inventory/<language>.yaml` | Every node kind the loaded grammar defines, each with a role: declaration, container, call site, reference, import, irrelevant or unsupported. Generated from the grammar, roles assigned by hand. |
| `dimensions.yaml` | Concepts that are not one syntax form but matter in every language: same names in different files, overloads, `self` and `super` calls, imports, encodings. Each language must cover each one or say why it does not apply. |
| `cases/<language>/*.yaml` | The test cases. |
| `harness.py` | Loads cases, runs the analysis, runs the checks, writes the report and the e2e export. |
| `inventory.py` | Reads the grammars and keeps the inventories in step with them. |
| `../test_langharness.py` | The pytest entry point (`pytest -m langharness`). |

## What happens for one case

1. Write the case's files into a fresh temporary directory.
2. Analyze it with `CodeAnalyzer.analyze_directory`, then `FlowAnalyzer.build_call_graph`, exactly as space creation does. No AWS calls are made.
3. Compare the components and edges with the case's expectations.
4. Run the invariants on the same output.
5. Run each metamorphic relation, which means analyzing a transformed copy of the case and comparing the two results.

## Three kinds of checks

**Expectations** are written per case. They name components by kind, name, parent,
file and line rather than by ID, so they don't depend on how IDs are built. By
default the list of edges is complete: any edge the case doesn't list is a failure.
That is how calls that link to the wrong target get caught.

**Invariants** must hold for any input. Examples: no component is overwritten by
another with the same ID, every edge points at a real component, names are legal
identifiers, line numbers are inside the file.

**Metamorphic relations** compare two analyses, so they need no expected output.
Examples:

- Adding blank lines changes line numbers only.
- Converting line endings changes nothing.
- Adding a copy of the files in another directory leaves the original edges alone.
- Refreshing a space gives the same result as analyzing it from scratch.
- Reversing the order files are read in changes nothing.

## Known gaps

Many cases describe behavior CodeKB doesn't have yet. Such a case keeps its correct
expectation and also records today's exact behavior under `current`. The test
passes while today's behavior holds. It fails if the bug is fixed (so the case gets
promoted) and also if the behavior changes in some other way (so a different
regression is still caught). Metamorphic relations that fail because of a known
defect are recorded the same way, under `metamorphic_gaps`.

## Staying in step with the grammars

A test compares each inventory with the grammar installed in the environment. When
a grammar upgrade adds or removes node kinds, the test fails until someone runs
`python -m test.langharness.inventory --update` and assigns roles to the new kinds.
The report shows which relevant node kinds no case covers yet.

## Determinism

CodeKB reads files in whatever order the filesystem returns, and some call
resolution depends on that order. The harness reads files in sorted order so that
results are the same on every machine, and one relation checks the reversed order
to expose order-dependent behavior.

## End-to-end bridge

The in-process run can't see upload, storage or the API. Cases marked `e2e: true`
are exported to `tests/e2e/parsing_cases.json`. The `parsing` phase of
`tests/e2e/codekb_regression.py` uploads them as one space to a running server, then
checks the same expectations over REST and MCP. Two harness tests keep this honest:

- The exported cases still pass when analyzed together as one tree.
- The e2e phase's matching code agrees with the harness's.

## Why YAML, and why there is so much of it

A case is data, not code. Writing it in YAML means adding a case needs no Python,
the source sits next to its expectations in one place, and a reviewer reads one
small block per construct. pytest turns each case into its own test.

The case files add up to about 17,800 lines across 675 cases, about 26 lines each:

| Part of a case | Share of lines |
|---|---|
| Source files | 46% |
| Expectations | 26% |
| Metadata (id, intent, constructs, status, gap descriptions) | 18% |
| Today's behavior for known gaps (`current`) | 8% |

Most of the bulk is the source itself. Each case is a separate small program on
purpose, so that a failure points at one construct in one language. The inventories
add about 2,600 more lines, one per grammar node kind, and are generated rather
than written.
