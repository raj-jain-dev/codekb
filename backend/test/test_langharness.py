"""Grammar-rooted language parsing harness. Cases live in test/langharness/cases."""

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from test.langharness import harness, inventory

pytestmark = pytest.mark.langharness

CASES = harness.load_cases()
DIMENSIONS = harness.load_dimensions()


def _metamorphic_params():
    for case in CASES:
        for relation in harness.METAMORPHIC_RELATIONS:
            reason = case.metamorphic_skip.get(relation)
            marks = [pytest.mark.skip(reason=reason)] if reason else []
            yield pytest.param(case, relation, id=f"{case.id}:{relation}", marks=marks)


class TestInventory:
    @pytest.mark.parametrize("language", sorted(inventory.GRAMMARS))
    def test_inventory_matches_loaded_grammar(self, language):
        drift = inventory.inventory_drift(language)
        assert not drift, (
            f"{language} grammar differs from its inventory. Run "
            f"`python -m test.langharness.inventory --update {language}` from backend/, then "
            "classify the new kinds:\n" + "\n".join(drift)
        )

    @pytest.mark.parametrize("language", sorted(inventory.GRAMMARS))
    def test_every_node_kind_is_classified(self, language):
        problems = inventory.classification_problems(language)
        assert not problems, "\n".join(problems)


class TestCaseDefinitions:
    def test_cases_exist_for_every_inventoried_language(self):
        languages = {case.language for case in CASES}
        assert set(inventory.GRAMMARS) <= languages, sorted(set(inventory.GRAMMARS) - languages)

    @pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
    def test_constructs_name_real_dimensions_and_node_kinds(self, case):
        known_dimensions = set(DIMENSIONS["dimensions"])
        grammar_kinds = set(inventory.load_inventory(case.language)["node_kinds"]) if case.language in inventory.GRAMMARS else set()
        unknown = [
            construct
            for construct in case.constructs
            if construct not in known_dimensions and construct not in grammar_kinds
        ]
        assert not unknown, f"{case.id}: constructs are neither dimensions nor {case.language} node kinds: {unknown}"

    def test_not_applicable_entries_name_real_dimensions(self):
        known_dimensions = set(DIMENSIONS["dimensions"])
        for language, entries in DIMENSIONS["not_applicable"].items():
            assert set(entries) <= known_dimensions, (language, sorted(set(entries) - known_dimensions))


class TestConstructCases:
    @pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
    def test_case(self, case):
        result = harness.check_case(case)
        assert result.outcome != "fail", harness.format_failure(result)


class TestMetamorphicRelations:
    @pytest.mark.parametrize("case,relation", list(_metamorphic_params()))
    def test_relation_holds(self, case, relation):
        problems = harness.check_metamorphic(case, relation)
        gap = case.metamorphic_gaps.get(relation)
        if gap:
            assert problems, f"{relation} now holds on {case.id}; remove it from metamorphic_gaps ({gap})"
            return
        assert not problems, f"{relation} on {case.id} ({case.intent}):\n" + "\n".join(problems)


class TestHygiene:
    def test_no_internal_ticket_references(self):
        scanned = [Path(__file__), *harness.HARNESS_DIR.rglob("*"), harness.E2E_EXPORT_PATH]
        offenders = []
        for path in scanned:
            if not path.is_file() or path.suffix not in (".py", ".yaml", ".json", ".md"):
                continue
            for number, line in enumerate(path.read_text(errors="replace").splitlines(), start=1):
                if harness.SIM_ID_PATTERN.search(line):
                    offenders.append(f"{path}:{number}: {line.strip()}")
        assert not offenders, "internal ticket references are not allowed in the harness:\n" + "\n".join(offenders)


class TestE2eExport:
    def test_export_is_current(self):
        assert harness.E2E_EXPORT_PATH.exists(), "run `python -m test.langharness.harness --export-e2e ../tests/e2e/parsing_cases.json`"
        assert harness.E2E_EXPORT_PATH.read_text() == harness.render_e2e_export(CASES), (
            "tests/e2e/parsing_cases.json is stale. From backend/ run "
            "`python -m test.langharness.harness --export-e2e ../tests/e2e/parsing_cases.json`"
        )

    def test_bundle_holds_when_all_cases_share_one_space(self):
        problems = harness.check_e2e_bundle(harness.build_e2e_export(CASES))
        assert not problems, "\n".join(problems)

    def test_e2e_phase_matching_agrees_with_the_harness(self):
        spec = importlib.util.spec_from_file_location("codekb_regression", harness.E2E_EXPORT_PATH.parent / "codekb_regression.py")
        regression = importlib.util.module_from_spec(spec)
        sys.modules.setdefault(spec.name, regression)
        spec.loader.exec_module(regression)
        bundle = json.loads(harness.E2E_EXPORT_PATH.read_text())
        analysis = harness.analyze_e2e_bundle(bundle)
        components = [component.to_dict() for component in analysis.components]

        class DependencyClient:
            def get(self, path, **_):
                component_id = regression.urllib.parse.unquote(path.split("/components/", 1)[1].rsplit("/deps", 1)[0])
                body = {"direct_dependencies": sorted(analysis.graph.get(component_id, set()))}
                return regression.Response(200, {}, json.dumps(body).encode())

        ctx = SimpleNamespace(client=DependencyClient(), parsing_space_id=harness.SPACE_ID)
        by_id = {component["id"]: component for component in components}
        problems = {
            case["id"]: regression.parsing_case_problems(ctx, case, components, by_id, {})
            for case in bundle["cases"]
        }
        assert not any(problems.values()), {case_id: found for case_id, found in problems.items() if found}
