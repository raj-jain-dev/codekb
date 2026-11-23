"""Grammar-rooted parser regression harness.

Construct cases live in ``cases/<language>/*.yaml``. Each file holds a list of
cases; each case writes a few source files to a temp directory, analyzes them
through the production path (CodeAnalyzer, then FlowAnalyzer), and checks the
expectations, the invariants and the metamorphic relations.

From ``backend/``:
    python -m test.langharness.harness --report OUT_DIR
    python -m test.langharness.harness --export-e2e ../tests/e2e/parsing_cases.json
"""

import argparse
import codecs
import copy
import json
import logging
import os
import re
import tempfile
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import yaml

from src.analysis.code_analyzer import CodeAnalyzer
from src.analysis.content_hash import backfill_component_hashes
from src.analysis.refresh_orchestrator import RefreshOrchestrator
from src.catalog.component_catalog import ComponentCatalog
from src.core.config import get_config
from src.core.models import ChangeType, Component, FileChange, simple_name
from src.core.tree_sitter_wrapper import TreeSitterWrapper
from src.flow.flow_analyzer import FlowAnalyzer

from . import inventory

HARNESS_DIR = Path(__file__).parent
CASES_DIR = HARNESS_DIR / "cases"
DIMENSIONS_PATH = HARNESS_DIR / "dimensions.yaml"
E2E_EXPORT_PATH = HARNESS_DIR.parent.parent.parent / "tests" / "e2e" / "parsing_cases.json"
SPACE_ID = "lh"
SHADOW_DIR = "aaa_shadow"
E2E_ROOT = "parsing-cases"
PREPENDED_LINES = 3

CASE_KEYS = {
    "id", "language", "intent", "constructs", "status", "gap", "issues", "files",
    "expect", "current", "metamorphic_skip", "metamorphic_gaps", "e2e",
}
EXPECTATION_KEYS = {
    "components", "absent", "edges", "no_edges", "closed_edges", "open_callers",
    "invariants_violated",
}
LOCATOR_KEYS = {"kind", "name", "parent", "file", "line", "end_line", "language", "count", "attrs"}
ATTRIBUTE_KEYS = {
    "visibility", "is_static", "is_abstract", "is_final", "accessor_kind", "return_type",
    "decorators", "parameters",
}
FILE_SPEC_KEYS = {"text", "encoding", "bom", "newline"}
STATUSES = ("pass", "known_gap")
METAMORPHIC_RELATIONS = ("INV-7", "MR-1", "MR-2", "MR-4", "MR-8a", "MR-8b", "MR-8c")
INVARIANTS = ("INV-1", "INV-2", "INV-3", "INV-4", "INV-5", "INV-6", "INV-8", "INV-9")
NEWLINES = {"lf": "\n", "crlf": "\r\n", "cr": "\r"}
BOMS = {
    "utf-8": codecs.BOM_UTF8,
    "utf-16-le": codecs.BOM_UTF16_LE,
    "utf-16-be": codecs.BOM_UTF16_BE,
}
HASH_COMMENT_LANGUAGES = {"python", "ruby"}
NAMESPACE_REWRITES = {
    "java": [(re.compile(r"^package\s+([\w.]+)", re.M), r"package aaa_shadow.\1")],
    "kotlin": [(re.compile(r"^package\s+([\w.]+)", re.M), r"package aaa_shadow.\1")],
    "csharp": [(re.compile(r"\bnamespace\s+([\w.]+)"), r"namespace AaaShadow.\1")],
    "cpp": [(re.compile(r"\bnamespace\s+(\w+)"), r"namespace aaa_shadow_\1")],
    "php": [(re.compile(r"^namespace\s+([\w\\]+)", re.M), r"namespace AaaShadow\\\1")],
    "ruby": [(re.compile(r"\A"), "module AaaShadow\n"), (re.compile(r"\Z"), "\nend\n")],
}
SIM_ID_PATTERN = re.compile(r"\b[PDV]\d{9,10}\b|t\.corp\.amazon\.com|sim\.amazon\.com")

FILE_QUALIFIED_ID = re.compile(r"^[^:]+::[^.]+_[0-9a-f]{12}\.")
IDENTIFIER = r"[^\W\d]\w*"
NAME_PATTERNS = {
    "javascript": re.compile(r"^#?[\w$]+$"),
    "typescript": re.compile(r"^#?[\w$]+$"),
    "php": re.compile(rf"^\$?{IDENTIFIER}$"),
    "ruby": re.compile(rf"^(?:{IDENTIFIER}[?!=]?|\[\]=?|[+\-*/%<>=!~^&|]+@?)$"),
    "cpp": re.compile(rf"^(?:~?{IDENTIFIER}|operator\s*\S.*)$"),
    "csharp": re.compile(rf"^(?:~?{IDENTIFIER}|operator\s*\S.*)$"),
    "c": re.compile(rf"^{IDENTIFIER}$"),
    "kotlin": re.compile(rf"^(?:{IDENTIFIER}|`[^`]+`)$"),
    "terraform": re.compile(r"^[\w\-]+(?:\.[\w\-]+)*$"),
    "dart": re.compile(r"^(?:[^\W\d][\w$]*|\$[\w$]*|operator.+)$"),
}
DEFAULT_NAME_PATTERN = re.compile(rf"^{IDENTIFIER}$")
KEYWORDS = {
    "python": {"def", "class", "return", "if", "else", "for", "while", "import", "from", "lambda", "pass", "None"},
    "javascript": {"function", "class", "return", "const", "let", "var", "if", "else", "new", "async", "await", "export", "default"},
    "typescript": {"function", "class", "return", "const", "let", "var", "if", "else", "new", "async", "await", "export", "default", "interface", "enum", "abstract"},
    "java": {"class", "interface", "enum", "public", "private", "protected", "static", "void", "return", "new", "final"},
    "kotlin": {"fun", "class", "interface", "object", "val", "var", "return", "public", "private", "override"},
    "go": {"func", "type", "struct", "interface", "var", "const", "return", "package"},
    "csharp": {"class", "interface", "enum", "struct", "public", "private", "static", "void", "return", "new", "Task", "async"},
    "rust": {"fn", "struct", "enum", "trait", "impl", "pub", "let", "mod", "return"},
    "cpp": {"class", "struct", "namespace", "void", "int", "return", "static", "virtual", "public", "private", "const"},
    "c": {"struct", "void", "int", "return", "static", "const", "char", "unsigned"},
    "php": {"function", "class", "public", "private", "static", "return", "new", "namespace"},
    "ruby": {"def", "class", "module", "end", "return", "self"},
    "dart": {"class", "void", "return", "const", "final", "var"},
    "terraform": set(),
}

@dataclass
class Case:
    id: str
    language: str
    intent: str
    constructs: list[str]
    status: str
    files: dict[str, Any]
    expect: dict
    source: Path
    current: dict | None = None
    gap: str | None = None
    issues: list[Any] = field(default_factory=list)
    metamorphic_skip: dict[str, str] = field(default_factory=dict)
    metamorphic_gaps: dict[str, str] = field(default_factory=dict)
    e2e: bool = False


@dataclass
class Analysis:
    root: Path
    components: list[Component]
    graph: dict[str, set[str]]
    overwritten: int
    unparsed_files: list[str]
    file_bytes: dict[str, bytes]

    def __post_init__(self) -> None:
        self.by_id = {component.id: component for component in self.components}

    def relative_file(self, component: Component) -> str:
        return relative_path(component.file_path, self.root)


@dataclass
class CaseResult:
    case: Case
    outcome: str
    problems: list[str]


class CaseDefinitionError(ValueError):
    pass


# ── Case loading ────────────────────────────────────────────────────────────


def load_dimensions() -> dict:
    return yaml.safe_load(DIMENSIONS_PATH.read_text())


def load_cases(cases_dir: Path = CASES_DIR) -> list[Case]:
    cases = []
    seen_ids: dict[str, Path] = {}
    for case_file in sorted(cases_dir.glob("*/*.yaml")):
        entries = yaml.safe_load(case_file.read_text()) or []
        if not isinstance(entries, list):
            raise CaseDefinitionError(f"{case_file}: top level must be a list of cases")
        for entry in entries:
            case = _build_case(entry, case_file)
            if case.id in seen_ids:
                raise CaseDefinitionError(f"{case_file}: duplicate case id {case.id} (also in {seen_ids[case.id]})")
            seen_ids[case.id] = case_file
            cases.append(case)
    return cases


def _build_case(entry: dict, case_file: Path) -> Case:
    unknown = set(entry) - CASE_KEYS
    if unknown:
        raise CaseDefinitionError(f"{case_file}: unknown keys {sorted(unknown)} in case {entry.get('id')}")
    for required in ("id", "intent", "constructs", "status", "files", "expect"):
        if required not in entry:
            raise CaseDefinitionError(f"{case_file}: case {entry.get('id')} is missing {required!r}")
    case = Case(
        id=entry["id"],
        language=entry.get("language", case_file.parent.name),
        intent=entry["intent"],
        constructs=list(entry["constructs"]),
        status=entry["status"],
        files=entry["files"],
        expect=entry["expect"] or {},
        source=case_file,
        current=entry.get("current"),
        gap=entry.get("gap"),
        issues=list(entry.get("issues") or []),
        metamorphic_skip=dict(entry.get("metamorphic_skip") or {}),
        metamorphic_gaps=dict(entry.get("metamorphic_gaps") or {}),
        e2e=bool(entry.get("e2e", False)),
    )
    if case.status not in STATUSES:
        raise CaseDefinitionError(f"{case.id}: status must be one of {STATUSES}")
    if case.status == "known_gap" and (not case.gap or case.current is None):
        raise CaseDefinitionError(f"{case.id}: a known_gap case needs 'gap' and 'current'")
    if case.status == "pass" and (case.current is not None or case.gap):
        raise CaseDefinitionError(f"{case.id}: a pass case must not have 'current' or 'gap'")
    for relation in [*case.metamorphic_skip, *case.metamorphic_gaps]:
        if relation not in METAMORPHIC_RELATIONS:
            raise CaseDefinitionError(f"{case.id}: unknown metamorphic relation {relation}")
    if set(case.metamorphic_skip) & set(case.metamorphic_gaps):
        raise CaseDefinitionError(f"{case.id}: a relation cannot be both skipped and a known gap")
    for name, expectation in (("expect", case.expect), ("current", case.current)):
        if expectation is not None:
            _validate_expectation(case.id, name, expectation)
    for path, spec in case.files.items():
        if isinstance(spec, dict) and set(spec) - FILE_SPEC_KEYS:
            raise CaseDefinitionError(f"{case.id}: file {path} has unknown keys {sorted(set(spec) - FILE_SPEC_KEYS)}")
    return case


def _validate_expectation(case_id: str, name: str, expectation: dict) -> None:
    unknown = set(expectation) - EXPECTATION_KEYS
    if unknown:
        raise CaseDefinitionError(f"{case_id}: {name} has unknown keys {sorted(unknown)}")
    if name == "expect" and "invariants_violated" in expectation:
        raise CaseDefinitionError(f"{case_id}: invariants_violated belongs in 'current', not 'expect'")
    locators = list(expectation.get("components", [])) + list(expectation.get("absent", []))
    locators += list(expectation.get("open_callers", []))
    for edge in list(expectation.get("edges", [])) + list(expectation.get("no_edges", [])):
        if set(edge) != {"from", "to"}:
            raise CaseDefinitionError(f"{case_id}: {name} edge must have exactly 'from' and 'to': {edge}")
        locators += [edge["from"], edge["to"]]
    for locator in locators:
        unknown = set(locator) - LOCATOR_KEYS
        if unknown:
            raise CaseDefinitionError(f"{case_id}: {name} locator has unknown keys {sorted(unknown)}")
        unknown = set(locator.get("attrs") or {}) - ATTRIBUTE_KEYS
        if unknown:
            raise CaseDefinitionError(f"{case_id}: {name} attrs has unknown keys {sorted(unknown)}")
    for invariant in expectation.get("invariants_violated", []):
        if invariant not in INVARIANTS:
            raise CaseDefinitionError(f"{case_id}: unknown invariant {invariant}")


# ── Files and analysis ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class FileSpec:
    text: str
    encoding: str = "utf-8"
    bom: bool = False
    newline: str = "lf"

    def to_bytes(self) -> bytes:
        data = self.text.replace("\n", NEWLINES[self.newline]).encode(self.encoding)
        return (BOMS[self.encoding] + data) if self.bom else data


def file_specs(files: dict[str, Any]) -> dict[str, FileSpec]:
    return {
        path: FileSpec(text=spec) if isinstance(spec, str) else FileSpec(**spec)
        for path, spec in files.items()
    }


def write_tree(root: Path, specs: dict[str, FileSpec]) -> dict[str, bytes]:
    written = {}
    for relative, spec in specs.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        data = spec.to_bytes()
        target.write_bytes(data)
        written[relative] = data
    return written


def relative_path(file_path: Path, root: Path) -> str:
    file_path = Path(file_path)
    if not file_path.is_absolute():
        return file_path.as_posix()
    try:
        return file_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


_OS_WALK = os.walk


@contextmanager
def scan_order(reverse: bool = False):
    """Enumerate directories and files in sorted order, so results do not depend on the filesystem."""

    def ordered_walk(top, *args, **kwargs):
        for current_root, directories, files in _OS_WALK(top, *args, **kwargs):
            directories.sort(reverse=reverse)
            files.sort(reverse=reverse)
            yield current_root, directories, files

    with patch.object(os, "walk", ordered_walk):
        yield


def _full_index(root: Path):
    catalog = ComponentCatalog(None)
    analyzer = CodeAnalyzer(catalog)
    knowledge_base = analyzer.analyze_directory(root, SPACE_ID)
    flow_analyzer = FlowAnalyzer(catalog)
    graph = flow_analyzer.build_call_graph(knowledge_base.components, tree_cache=analyzer.take_parsed_trees())
    return catalog, analyzer, knowledge_base, flow_analyzer, graph


def analyze_specs(specs: dict[str, FileSpec], reverse_scan: bool = False) -> Analysis:
    with tempfile.TemporaryDirectory(prefix="langharness-") as temp_dir:
        root = Path(temp_dir) / "repo"
        root.mkdir()
        written = write_tree(root, specs)
        with scan_order(reverse=reverse_scan):
            catalog, analyzer, knowledge_base, _, graph = _full_index(root)
        for component in knowledge_base.components:
            component.file_path = Path(relative_path(component.file_path, root))
        return Analysis(
            root=root,
            components=list(knowledge_base.components),
            graph={caller: set(callees) for caller, callees in graph.items()},
            overwritten=catalog.get_statistics()["overwritten_components"],
            unparsed_files=list(analyzer._unparsed_files),
            file_bytes=written,
        )


# ── Locators and expectations ───────────────────────────────────────────────


def parent_name(component: Component, analysis: Analysis) -> str | None:
    if component.parent_component is None:
        return None
    parent = analysis.by_id.get(component.parent_component)
    return parent.get_simple_name() if parent else simple_name(component.parent_component.split("::")[-1])


def component_matches(component: Component, locator: dict, analysis: Analysis) -> bool:
    if "kind" in locator and component.type.value != locator["kind"]:
        return False
    if "name" in locator and component.get_simple_name() != str(locator["name"]):
        return False
    if "parent" in locator and parent_name(component, analysis) != locator["parent"]:
        return False
    if "file" in locator and analysis.relative_file(component) != locator["file"]:
        return False
    if "line" in locator and component.line_number != locator["line"]:
        return False
    if "end_line" in locator and component.end_line_number != locator["end_line"]:
        return False
    if "language" in locator and component.language != locator["language"]:
        return False
    return True


def find_components(locator: dict, analysis: Analysis) -> list[Component]:
    return [component for component in analysis.components if component_matches(component, locator, analysis)]


def describe_locator(locator: dict) -> str:
    parts = [str(locator.get("kind", "any")), str(locator.get("name", "*"))]
    details = [f"{key}={locator[key]}" for key in ("parent", "file", "line", "end_line", "language") if key in locator]
    return " ".join(parts) + (f" ({', '.join(details)})" if details else "")


def describe_component(component: Component, analysis: Analysis) -> str:
    parent = parent_name(component, analysis)
    location = f"{analysis.relative_file(component)}:{component.line_number}-{component.end_line_number}"
    return f"{component.type.value} {component.get_simple_name()}" + (f" parent={parent}" if parent else "") + f" @ {location}"


def attribute_problems(component: Component, attrs: dict, analysis: Analysis) -> list[str]:
    problems = []
    attributes = component.attributes
    readers = {
        "visibility": lambda: attributes.visibility.value,
        "is_static": lambda: attributes.is_static,
        "is_abstract": lambda: attributes.is_abstract,
        "is_final": lambda: attributes.is_final,
        "accessor_kind": lambda: attributes.accessor_kind,
        "return_type": lambda: attributes.return_type,
        "decorators": lambda: list(attributes.decorators or []),
        "parameters": lambda: [parameter.name for parameter in attributes.parameters or []],
    }
    for key, expected in attrs.items():
        actual = readers[key]()
        if actual != expected:
            problems.append(f"{describe_component(component, analysis)}: {key} is {actual!r}, expected {expected!r}")
    return problems


def evaluate(expectation: dict, analysis: Analysis) -> list[str]:
    problems = []
    for locator in expectation.get("components", []):
        matches = find_components(locator, analysis)
        expected_count = locator.get("count", 1)
        if len(matches) != expected_count:
            found = "; ".join(describe_component(match, analysis) for match in matches) or "none"
            problems.append(f"expected {expected_count} x {describe_locator(locator)}, found {len(matches)}: {found}")
            continue
        for match in matches:
            problems += attribute_problems(match, locator.get("attrs") or {}, analysis)
    for locator in expectation.get("absent", []):
        for match in find_components(locator, analysis):
            problems.append(f"expected no {describe_locator(locator)}, found {describe_component(match, analysis)}")
    expected_edges = set()
    for edge in expectation.get("edges", []):
        callers = find_components(edge["from"], analysis)
        callees = find_components(edge["to"], analysis)
        if len(callers) != 1 or len(callees) != 1:
            problems.append(
                f"edge {describe_locator(edge['from'])} -> {describe_locator(edge['to'])}: "
                f"locators match {len(callers)} caller(s) and {len(callees)} callee(s), need exactly 1 each"
            )
            continue
        caller, callee = callers[0], callees[0]
        expected_edges.add((caller.id, callee.id))
        if callee.id not in analysis.graph.get(caller.id, set()):
            problems.append(
                f"missing edge {describe_component(caller, analysis)} -> {describe_component(callee, analysis)}"
            )
    for edge in expectation.get("no_edges", []):
        for caller in find_components(edge["from"], analysis):
            for callee in find_components(edge["to"], analysis):
                if callee.id in analysis.graph.get(caller.id, set()):
                    problems.append(
                        f"unexpected edge {describe_component(caller, analysis)} -> {describe_component(callee, analysis)}"
                    )
    if expectation.get("closed_edges", True):
        open_callers = {
            component.id
            for locator in expectation.get("open_callers", [])
            for component in find_components(locator, analysis)
        }
        for caller_id, callee_ids in sorted(analysis.graph.items()):
            if caller_id in open_callers:
                continue
            for callee_id in sorted(callee_ids):
                if (caller_id, callee_id) in expected_edges:
                    continue
                caller, callee = analysis.by_id.get(caller_id), analysis.by_id.get(callee_id)
                if caller is None or callee is None:
                    continue
                problems.append(
                    f"edge not listed in expectations: {describe_component(caller, analysis)} -> "
                    f"{describe_component(callee, analysis)}"
                )
    return problems


# ── Invariants ──────────────────────────────────────────────────────────────


def _extension_languages() -> dict[str, str]:
    mapping = {}
    for language, config in get_config("analysis.supported_languages", {}).items():
        for extension in config.get("extensions", []):
            mapping[extension] = language
    return mapping


def name_is_legal(name: str, language: str) -> bool:
    if not name or name in KEYWORDS.get(language, set()):
        return False
    return bool(NAME_PATTERNS.get(language, DEFAULT_NAME_PATTERN).match(name))


def invariant_problems(analysis: Analysis) -> dict[str, list[str]]:
    problems: dict[str, list[str]] = {invariant: [] for invariant in INVARIANTS}
    if analysis.overwritten:
        problems["INV-1"].append(f"{analysis.overwritten} component(s) overwritten by a later one with the same ID")
    seen_ids = set()
    for component in analysis.components:
        if component.id in seen_ids:
            problems["INV-1"].append(f"duplicate ID {component.id}")
        seen_ids.add(component.id)
    for caller_id, callee_ids in analysis.graph.items():
        for endpoint in [caller_id, *callee_ids]:
            if endpoint not in analysis.by_id:
                problems["INV-2"].append(f"call-graph endpoint {endpoint} is not a component")
    extension_languages = _extension_languages()
    type_names = {
        component.get_simple_name()
        for component in analysis.components
        if component.type.value in ("class", "interface", "enum")
    }
    for component in analysis.components:
        described = describe_component(component, analysis)
        if component.parent_component is not None:
            parent = analysis.by_id.get(component.parent_component)
            if parent is None:
                if not component.id.startswith(component.parent_component + "."):
                    problems["INV-3"].append(
                        f"{described}: parent {component.parent_component} is neither a component nor a prefix of its ID"
                    )
                elif FILE_QUALIFIED_ID.match(component.parent_component) and parent_name(component, analysis) in type_names:
                    problems["INV-3"].append(
                        f"{described}: parent {component.parent_component} has no component, "
                        "while a type with that name is declared elsewhere"
                    )
            elif analysis.relative_file(parent) == analysis.relative_file(component):
                starts_inside = parent.line_number <= component.line_number <= parent.end_line_number
                ends_inside = parent.line_number <= component.end_line_number <= parent.end_line_number
                if starts_inside != ends_inside:
                    problems["INV-3"].append(f"{described}: overlaps parent {describe_component(parent, analysis)}")
        relative = analysis.relative_file(component)
        data = analysis.file_bytes.get(relative)
        if data is None:
            problems["INV-8"].append(f"{described}: file is outside the analyzed root")
        else:
            line_count = max(1, len(data.splitlines()))
            if not (1 <= component.line_number <= component.end_line_number <= line_count + 1):
                problems["INV-4"].append(f"{described}: line range outside 1..{line_count}")
        if not name_is_legal(component.get_simple_name(), component.language):
            problems["INV-5"].append(f"{described}: {component.get_simple_name()!r} is not a legal {component.language} name")
        expected_language = extension_languages.get(Path(relative).suffix.lower())
        if expected_language and component.language != expected_language:
            problems["INV-9"].append(f"{described}: language {component.language}, extension maps to {expected_language}")
    for unparsed in analysis.unparsed_files:
        problems["INV-6"].append(f"analysis raised on {unparsed}")
    return {invariant: found for invariant, found in problems.items() if found}


# ── Running a case ──────────────────────────────────────────────────────────


def check_case(case: Case, analysis: Analysis | None = None) -> CaseResult:
    analysis = analysis or analyze_specs(file_specs(case.files))
    expectation_problems = evaluate(case.expect, analysis)
    violated = invariant_problems(analysis)
    if case.status == "pass":
        problems = list(expectation_problems)
        for invariant, found in violated.items():
            problems += [f"{invariant}: {problem}" for problem in found]
        return CaseResult(case, "pass" if not problems else "fail", problems)
    current = case.current or {}
    problems = []
    if not expectation_problems and not violated:
        problems.append("known gap now meets its expectations: move the case to status: pass and drop 'current'")
    problems += [f"current behavior changed: {problem}" for problem in evaluate(current, analysis)]
    expected_violations = set(current.get("invariants_violated", []))
    for invariant in sorted(set(violated) - expected_violations):
        problems += [f"{invariant}: {problem}" for problem in violated[invariant]]
    for invariant in sorted(expected_violations - set(violated)):
        problems.append(f"{invariant} was expected to be violated by the current behavior but holds")
    return CaseResult(case, "known_gap" if not problems else "fail", problems)


def format_failure(result: CaseResult) -> str:
    case = result.case
    lines = [f"case {case.id} ({case.source.name}): {case.intent}"]
    if case.gap:
        lines.append(f"known gap: {case.gap}")
    for path, spec in file_specs(case.files).items():
        lines.append(f"--- {path}")
        lines += [f"{number:4} | {text}" for number, text in enumerate(spec.text.splitlines(), start=1)]
    lines.append("problems:")
    lines += [f"  - {problem}" for problem in result.problems]
    return "\n".join(lines)


# ── Metamorphic relations ───────────────────────────────────────────────────


def _language_of(path: str) -> str | None:
    return _extension_languages().get(Path(path).suffix.lower())


def prepend_comment(spec: FileSpec, path: str) -> FileSpec:
    if _language_of(path) in HASH_COMMENT_LANGUAGES:
        inserted = "# langharness formatting probe\n\n\n"
    else:
        inserted = "/* langharness formatting probe */\n\n\n"
    text = spec.text
    first_line, separator, rest = text.partition("\n")
    if first_line.startswith(("<?php", "#!")):
        text = first_line + separator + inserted + rest
    else:
        text = inserted + text
    return FileSpec(text, spec.encoding, spec.bom, spec.newline)


def records(analysis: Analysis, line_offset: int = 0) -> set[tuple]:
    return {
        (
            component.id,
            component.type.value,
            component.get_simple_name(),
            component.parent_component,
            analysis.relative_file(component),
            component.line_number - line_offset,
            component.end_line_number - line_offset,
        )
        for component in analysis.components
    }


def edges(analysis: Analysis) -> set[tuple[str, str]]:
    return {(caller, callee) for caller, callees in analysis.graph.items() for callee in callees}


def _diff(label: str, expected: set, actual: set) -> list[str]:
    problems = [f"{label} missing: {item}" for item in sorted(expected - actual, key=str)]
    problems += [f"{label} unexpected: {item}" for item in sorted(actual - expected, key=str)]
    return problems


def _shadowed(specs: dict[str, FileSpec]) -> dict[str, FileSpec]:
    return {f"{SHADOW_DIR}/{path}": spec for path, spec in specs.items()}


def _independent_shadows(specs: dict[str, FileSpec]) -> dict[str, FileSpec]:
    shadows = {}
    for path, spec in specs.items():
        text = spec.text
        for pattern, replacement in NAMESPACE_REWRITES.get(_language_of(path), ()):
            text = pattern.sub(replacement, text)
        shadows[f"{SHADOW_DIR}/{path}"] = FileSpec(text, spec.encoding, spec.bom, spec.newline)
    return shadows


def _refresh(prior_specs: dict[str, FileSpec], current_specs: dict[str, FileSpec], changes: list[FileChange]):
    with tempfile.TemporaryDirectory(prefix="langharness-refresh-") as temp_dir:
        prior_root, clone_root = Path(temp_dir) / "prior", Path(temp_dir) / "clone"
        prior_root.mkdir()
        clone_root.mkdir()
        write_tree(prior_root, prior_specs)
        written = write_tree(clone_root, current_specs)
        with scan_order():
            return _refresh_in(prior_root, clone_root, changes, written)


def _refresh_in(prior_root: Path, clone_root: Path, changes: list[FileChange], written: dict[str, bytes]) -> Analysis:
    _, _, prior_kb, prior_flow, _ = _full_index(prior_root)
    prior_kb.call_graph = dict(prior_flow._call_graph)
    backfill_component_hashes(prior_root, prior_kb.components)
    for component in prior_kb.components:
        component.file_path = Path(relative_path(component.file_path, prior_root))
    orchestrator = RefreshOrchestrator(
        space_id=SPACE_ID,
        prior_status={"git_commit_hash": "prior"},
        kb_manager=MagicMock(),
        vectors_client=MagicMock(),
        codekb_service=MagicMock(),
        git_ops=MagicMock(),
    )
    orchestrator.kb_manager.import_knowledge_base.return_value = prior_kb
    orchestrator._clone_dir = clone_root
    orchestrator._file_changes = changes
    orchestrator._step_parse_changed()
    orchestrator._step_merge()
    orchestrator._step_rebuild_call_graph()
    refreshed = orchestrator._prior_kb
    graph: dict[str, set[str]] = defaultdict(set)
    for caller, calls in (refreshed.call_graph or {}).items():
        graph[caller].update(callee if isinstance(callee, str) else callee[0] for callee in calls)
    return Analysis(clone_root, list(refreshed.components), dict(graph), 0, [], written)


def check_metamorphic(case: Case, relation: str) -> list[str]:
    specs = file_specs(case.files)
    base = analyze_specs(specs)
    if relation == "INV-7":
        again = analyze_specs(specs, reverse_scan=True)
        return _diff("component", records(base), records(again)) + _diff("edge", edges(base), edges(again))
    if relation == "MR-1":
        moved = analyze_specs({path: prepend_comment(spec, path) for path, spec in specs.items()})
        return _diff("component", records(base), records(moved, PREPENDED_LINES)) + _diff(
            "edge", edges(base), edges(moved)
        )
    if relation == "MR-2":
        converted = analyze_specs(
            {path: FileSpec(spec.text, spec.encoding, spec.bom, "crlf" if spec.newline == "lf" else spec.newline) for path, spec in specs.items()}
        )
        return _diff("component", records(base), records(converted)) + _diff("edge", edges(base), edges(converted))
    if relation == "MR-4":
        widened = analyze_specs({**_independent_shadows(specs), **specs})
        base_records = records(base)
        kept_records = {record for record in records(widened) if not record[4].startswith(f"{SHADOW_DIR}/")}
        base_callers = {caller for caller, _ in edges(base)} | set(base.graph)
        widened_edges = {(caller, callee) for caller, callee in edges(widened) if caller in base_callers}
        problems = _diff("component", base_records, kept_records) + _diff("edge from original", edges(base), widened_edges)
        if widened.overwritten > 2 * base.overwritten:
            problems.append(
                f"{widened.overwritten} component(s) overwritten after adding the shadow copies, "
                f"{base.overwritten} before"
            )
        return problems
    if relation in ("MR-8a", "MR-8b", "MR-8c"):
        if relation == "MR-8a":
            prior = _shadowed(specs)
            changes = [FileChange(path, ChangeType.REMOVED) for path in prior]
            changes += [FileChange(path, ChangeType.ADDED) for path in specs]
        elif relation == "MR-8b":
            first = next(iter(specs))
            prior = {**specs, first: prepend_comment(specs[first], first)}
            changes = [FileChange(first, ChangeType.MODIFIED)]
        else:
            prior = {**_shadowed(specs), **specs}
            changes = [FileChange(path, ChangeType.REMOVED) for path in _shadowed(specs)]
        refreshed = _refresh(prior, specs, changes)
        return _diff("component", records(base), records(refreshed)) + _diff("edge", edges(base), edges(refreshed))
    raise ValueError(f"unknown metamorphic relation {relation}")


# ── Coverage, report and e2e export ─────────────────────────────────────────


def case_node_kinds(case: Case) -> dict[str, set[str]]:
    wrapper = TreeSitterWrapper()
    kinds: dict[str, set[str]] = defaultdict(set)
    for path, spec in file_specs(case.files).items():
        language = _language_of(path)
        parser = wrapper.parsers.get(language)
        if parser is None:
            continue
        stack = [parser.parse(spec.to_bytes()).root_node]
        while stack:
            node = stack.pop()
            if node.is_named:
                kinds[language].add(node.type)
            stack.extend(node.children)
    return kinds


def build_report(cases: list[Case]) -> dict:
    dimensions = load_dimensions()
    results = [check_case(case) for case in cases]
    languages = sorted(set(inventory.GRAMMARS) | {case.language for case in cases})
    report: dict[str, Any] = {"languages": {}}
    for language in languages:
        language_results = [result for result in results if result.case.language == language]
        not_applicable = (dimensions.get("not_applicable") or {}).get(language, {})
        matrix = {}
        for dimension in dimensions["dimensions"]:
            outcomes = {result.outcome for result in language_results if dimension in result.case.constructs}
            if dimension in not_applicable:
                matrix[dimension] = "n/a"
            elif "fail" in outcomes:
                matrix[dimension] = "fail"
            elif "known_gap" in outcomes:
                matrix[dimension] = "known_gap"
            elif "pass" in outcomes:
                matrix[dimension] = "pass"
            else:
                matrix[dimension] = "missing"
        coverage = {}
        if language in inventory.GRAMMARS:
            relevant = inventory.relevant_kinds(inventory.load_inventory(language))
            seen: set[str] = set()
            for case in cases:
                seen |= case_node_kinds(case).get(language, set())
            coverage = {
                "relevant": len(relevant),
                "covered": len(relevant & seen),
                "uncovered": sorted(relevant - seen),
            }
        report["languages"][language] = {
            "cases": {
                outcome: sum(1 for result in language_results if result.outcome == outcome)
                for outcome in ("pass", "known_gap", "fail")
            },
            "failures": {result.case.id: result.problems for result in language_results if result.outcome == "fail"},
            "known_gaps": {result.case.id: result.case.gap for result in language_results if result.outcome == "known_gap"},
            "dimensions": matrix,
            "inventory_coverage": coverage,
        }
    return report


def report_markdown(report: dict) -> str:
    lines = ["# Language parsing harness report", "", "| Language | Pass | Known gap | Fail | Dimensions covered | Grammar kinds covered |", "|---|---|---|---|---|---|"]
    for language, entry in report["languages"].items():
        dimensions = entry["dimensions"]
        applicable = [status for status in dimensions.values() if status != "n/a"]
        covered = sum(1 for status in applicable if status != "missing")
        coverage = entry["inventory_coverage"]
        kinds = f"{coverage['covered']}/{coverage['relevant']}" if coverage else "-"
        counts = entry["cases"]
        lines.append(f"| {language} | {counts['pass']} | {counts['known_gap']} | {counts['fail']} | {covered}/{len(applicable)} | {kinds} |")
    for language, entry in report["languages"].items():
        if not entry["known_gaps"] and not entry["failures"]:
            continue
        lines += ["", f"## {language}"]
        for case_id, gap in entry["known_gaps"].items():
            lines.append(f"- Known gap `{case_id}`: {gap}")
        for case_id, problems in entry["failures"].items():
            lines.append(f"- Failing `{case_id}`: {problems[0]}")
    return "\n".join(lines) + "\n"


def build_e2e_export(cases: list[Case]) -> dict:
    selected = [case for case in cases if case.e2e]
    exported = []
    owners: dict[str, str] = {}
    for case in selected:
        if case.status != "pass":
            raise CaseDefinitionError(f"{case.id}: only pass cases can be exported to the e2e suite")
        if any(not isinstance(spec, str) for spec in case.files.values()):
            raise CaseDefinitionError(f"{case.id}: e2e cases must use plain UTF-8 text files")
        analysis = analyze_specs(file_specs(case.files))
        for component in analysis.components:
            name = component.get_simple_name()
            if owners.setdefault(name, case.id) != case.id:
                raise CaseDefinitionError(
                    f"{case.id}: component name {name!r} also appears in e2e case {owners[name]}; "
                    "e2e cases share one space, so their names must not overlap"
                )
        exported.append(
            {
                "id": case.id,
                "root": e2e_case_root(case.id),
                "language": case.language,
                "intent": case.intent,
                "files": case.files,
                "components": case.expect.get("components", []),
                "absent": case.expect.get("absent", []),
                "edges": case.expect.get("edges", []),
                "no_edges": case.expect.get("no_edges", []),
            }
        )
    return {
        "generated_by": "backend/test/langharness/harness.py --export-e2e",
        "cases": exported,
    }


def e2e_case_root(case_id: str) -> str:
    return f"{E2E_ROOT}/{case_id.replace('/', '__')}"


def analyze_e2e_bundle(bundle: dict) -> Analysis:
    return analyze_specs(
        {
            f"{case['root']}/{path}": FileSpec(text)
            for case in bundle["cases"]
            for path, text in case["files"].items()
        }
    )


def check_e2e_bundle(bundle: dict) -> list[str]:
    """Analyze every e2e case in one tree, as the e2e phase does, and check each case's expectations."""
    combined = analyze_e2e_bundle(bundle)
    problems = []
    for case in bundle["cases"]:
        prefix = case["root"] + "/"
        members = []
        for component in combined.components:
            relative = combined.relative_file(component)
            if relative.startswith(prefix):
                member = copy.copy(component)
                member.file_path = Path(relative[len(prefix):])
                members.append(member)
        member_ids = {member.id for member in members}
        view = Analysis(
            root=combined.root,
            components=members,
            graph={caller: callees & member_ids for caller, callees in combined.graph.items() if caller in member_ids},
            overwritten=0,
            unparsed_files=[],
            file_bytes={},
        )
        expectation = {key: case[key] for key in ("components", "absent", "edges", "no_edges")}
        expectation["closed_edges"] = False
        problems += [f"{case['id']}: {problem}" for problem in evaluate(expectation, view)]
    if combined.overwritten:
        problems.append(f"{combined.overwritten} component(s) overwritten in the combined bundle")
    return problems


def render_e2e_export(cases: list[Case]) -> str:
    return json.dumps(build_e2e_export(cases), indent=2, sort_keys=False) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--report", type=Path, help="write report.json and report.md to this directory")
    parser.add_argument("--export-e2e", type=Path, help="write the e2e case bundle to this path")
    parser.add_argument("--check", metavar="PREFIX", help="run cases whose id starts with PREFIX and print the results")
    parser.add_argument("--show", metavar="PREFIX", help="print what CodeKB produces for cases whose id starts with PREFIX")
    args = parser.parse_args()
    logging.getLogger("src").setLevel(logging.CRITICAL)
    cases = load_cases()
    if args.show:
        for case in (case for case in cases if case.id.startswith(args.show)):
            analysis = analyze_specs(file_specs(case.files))
            print(f"== {case.id}")
            for component in analysis.components:
                print(f"  {describe_component(component, analysis)}")
            for caller, callee in sorted(edges(analysis)):
                endpoints = [
                    describe_component(analysis.by_id[endpoint], analysis) if endpoint in analysis.by_id else endpoint
                    for endpoint in (caller, callee)
                ]
                print(f"  edge {endpoints[0]} -> {endpoints[1]}")
            for invariant, problems in invariant_problems(analysis).items():
                print(f"  {invariant}: " + "; ".join(problems))
    if args.check:
        selected = [case for case in cases if case.id.startswith(args.check)]
        for case in selected:
            result = check_case(case)
            print(f"{result.outcome.upper():9} {case.id}")
            if result.outcome == "fail":
                print(format_failure(result))
            for relation in METAMORPHIC_RELATIONS:
                if relation in case.metamorphic_skip:
                    continue
                problems = check_metamorphic(case, relation)
                if relation in case.metamorphic_gaps:
                    if not problems:
                        print(f"  {relation}: listed in metamorphic_gaps but now holds")
                elif problems:
                    print(f"  {relation} FAILS:")
                    print("\n".join(f"    {problem}" for problem in problems))
        print(f"{len(selected)} case(s) checked")
    if args.report:
        report = build_report(cases)
        args.report.mkdir(parents=True, exist_ok=True)
        (args.report / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        (args.report / "report.md").write_text(report_markdown(report))
        print(f"wrote {args.report / 'report.json'} and {args.report / 'report.md'}")
    if args.export_e2e:
        args.export_e2e.write_text(render_e2e_export(cases))
        print(f"wrote {args.export_e2e}")


if __name__ == "__main__":
    main()
