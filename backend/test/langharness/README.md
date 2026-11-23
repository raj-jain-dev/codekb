# Language parsing harness

Regression tests for component extraction and call-graph construction, rooted in
the tree-sitter grammars CodeKB loads. `test/test_langharness.py` runs everything
here; select it with `pytest -m langharness`.

## Layout

- `cases/<language>/*.yaml`: construct cases. Each file is a list of cases.
- `inventory/<language>.yaml`: every named node kind of the loaded grammar, with a role.
- `dimensions.yaml`: the cross-language dimensions (`DIM-*`) and the ones that do not apply per language.
- `harness.py`: case loading, analysis, expectations, invariants, metamorphic relations, report, e2e export.
- `inventory.py`: grammar introspection and the inventory update tool.

## Writing a case

```yaml
- id: java/identity/overload-arity          # <language>/<group>/<slug>, unique
  intent: Overloads that differ by arity stay distinct, and each call reaches its own overload.
  constructs: [method_declaration, DIM-ID-4]  # dimension IDs and node kinds from inventory/<language>.yaml
  status: pass                              # or known_gap
  files:
    src/a/OrderService.java: |
      package a;
      class OrderService {
        void save(int u) {}
        void save(int u, boolean force) {}
        void run(int u) { save(u); save(u, true); }
      }
  expect:
    components:
      - {kind: method, name: save, parent: OrderService, line: 3}
      - {kind: method, name: save, parent: OrderService, line: 4}
    edges:
      - {from: {name: run}, to: {name: save, line: 3}}
      - {from: {name: run}, to: {name: save, line: 4}}
```

Locators refer to components without raw IDs. Keys: `kind`, `name` (simple name),
`parent` (the parent's simple name, or `null` for none), `file`, `line`, `end_line`,
`language`. A `components` entry may add `count` (default 1) and `attrs`
(`visibility`, `is_static`, `is_abstract`, `is_final`, `accessor_kind`,
`return_type`, `decorators`, `parameters` as a list of names).

Expectation keys:

- `components`: each locator matches exactly `count` components.
- `absent`: no component matches.
- `edges`: `from` and `to` each match exactly one component, and the edge exists.
- `no_edges`: no edge between any component matching `from` and any matching `to`.
- `closed_edges` (default `true`): every edge in the output must be listed under `edges`. Wrong-target edges fail this way.
- `open_callers`: locators whose outgoing edges are exempt from `closed_edges`.

Write `expect` as what a correct analysis produces for the language, not what CodeKB
does today. When a call cannot be resolved with confidence, the correct result is
no edge: assert `no_edges` to the wrong candidates.

Files can be plain strings, or `{text, encoding, bom, newline}` for encoding cases.
Encodings: `utf-8`, `latin-1`, `cp1252`, `utf-16-le`, `utf-16-be`. Newlines: `lf`, `crlf`, `cr`.

## Known gaps

When CodeKB does not meet `expect`, keep `expect` and pin today's behavior:

```yaml
  status: known_gap
  gap: Overloads share one ID, so one is dropped and its call edge is lost.
  current:
    components: [...]          # what CodeKB produces today
    edges: [...]
    invariants_violated: [INV-1]
```

The case fails if `expect` starts passing (promote it to `pass`), or if `current`
stops matching (the behavior changed, possibly for the worse).

## Invariants

Checked on every case; a `pass` case must violate none.

| ID | Rule |
|---|---|
| INV-1 | No component overwritten by another with the same ID; IDs unique |
| INV-2 | Every call-graph endpoint is a component |
| INV-3 | A parent is a component or a prefix of the child's ID; a child never partly overlaps its parent's lines |
| INV-4 | Line ranges are inside the file |
| INV-5 | Names are legal identifiers for the language, not keywords |
| INV-6 | Analysis raised on no file |
| INV-8 | Every component's file is inside the analyzed root |
| INV-9 | A component's language matches its file extension |

## Metamorphic relations

Run on every case, with no extra expectations.

| ID | Transformation | Must hold |
|---|---|---|
| INV-7 | Analyze twice | Identical output |
| MR-1 | Prepend a comment and blank lines to every file | Same IDs and edges; lines shift by 3 |
| MR-2 | Convert LF to CRLF | Identical output |
| MR-4 | Add a copy of every file under `aaa_shadow/`, in its own namespace where the language declares one | Original components and their outgoing edges unchanged |
| MR-8a | Refresh from a tree holding only the copies to the case tree | Same as a full index |
| MR-8b | Refresh after reformatting the first file | Same as a full index |
| MR-8c | Refresh after removing the copies | Same as a full index |

If a relation fails because of a CodeKB defect, list it under `metamorphic_gaps`
with a description; the test then fails when the relation starts holding. Use
`metamorphic_skip` only when the relation cannot apply to the input, with the reason.

## Rules for case content

- No internal ticket IDs, ticket links, customer names, or customer code. Write a
  minimal, neutral input that shows the behavior. `TestHygiene` enforces the ID rule.
- A case may link a public GitHub issue with `issues: [<number>]`.
- Keep each case to one construct and about 20 lines of source.
- Avoid path segments that the default exclusions drop, such as `test/`, `tests/`,
  `__tests__/`, `node_modules/`, `build/`, `dist/` and `venv/` (see `analysis.exclude_patterns` in `src/core/default.yaml`).

## Commands (from `backend/`)

```bash
.venv/bin/python -m pytest -m langharness -q                    # everything
.venv/bin/python -m test.langharness.harness --show java/         # what CodeKB produces for matching cases
.venv/bin/python -m test.langharness.harness --check java/        # expectations, invariants and relations
.venv/bin/python -m test.langharness.harness --report /tmp/lh     # report.json and report.md
.venv/bin/python -m test.langharness.harness --export-e2e ../tests/e2e/parsing_cases.json
.venv/bin/python -m test.langharness.inventory --update           # after a grammar version change
```

Cases marked `e2e: true` are exported to `tests/e2e/parsing_cases.json` for the
`parsing` phase of `tests/e2e/codekb_regression.py`. They must be `pass` cases with
plain UTF-8 files, and their component names must not appear in any other e2e case,
because the e2e phase uploads them all into one space.
