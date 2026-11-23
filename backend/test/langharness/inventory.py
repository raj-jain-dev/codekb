"""Grammar-rooted construct inventory: every node kind each loaded grammar defines.

Run ``python -m test.langharness.inventory --update`` from ``backend/`` after a
grammar version change. New node kinds are written as ``unclassified`` and kinds
the grammar dropped are removed; a reviewer then assigns each new kind a role.
"""

import argparse
import importlib
import importlib.metadata
from dataclasses import dataclass
from pathlib import Path

import yaml
from tree_sitter import Language

INVENTORY_DIR = Path(__file__).parent / "inventory"

ROLES = (
    "declaration",
    "container",
    "call_site",
    "reference",
    "import",
    "irrelevant",
    "unsupported",
)
UNCLASSIFIED = "unclassified"


@dataclass(frozen=True)
class Grammar:
    language: str
    module: str
    entry_point: str
    distribution: str


GRAMMARS = {
    grammar.language: grammar
    for grammar in (
        Grammar("python", "tree_sitter_python", "language", "tree-sitter-python"),
        Grammar("javascript", "tree_sitter_javascript", "language", "tree-sitter-javascript"),
        Grammar("typescript", "tree_sitter_typescript", "language_typescript", "tree-sitter-typescript"),
        Grammar("java", "tree_sitter_java", "language", "tree-sitter-java"),
        Grammar("kotlin", "tree_sitter_kotlin", "language", "tree-sitter-kotlin"),
        Grammar("go", "tree_sitter_go", "language", "tree-sitter-go"),
        Grammar("csharp", "tree_sitter_c_sharp", "language", "tree-sitter-c-sharp"),
        Grammar("rust", "tree_sitter_rust", "language", "tree-sitter-rust"),
        Grammar("cpp", "tree_sitter_cpp", "language", "tree-sitter-cpp"),
        Grammar("c", "tree_sitter_c", "language", "tree-sitter-c"),
        Grammar("php", "tree_sitter_php", "language_php", "tree-sitter-php"),
        Grammar("ruby", "tree_sitter_ruby", "language", "tree-sitter-ruby"),
        Grammar("terraform", "tree_sitter_hcl", "language", "tree-sitter-hcl"),
        Grammar("dart", "tree_sitter_dart", "language", "tree-sitter-dart"),
    )
}


def load_language(language: str) -> Language:
    grammar = GRAMMARS[language]
    module = importlib.import_module(grammar.module)
    return Language(getattr(module, grammar.entry_point)())


def grammar_version(language: str) -> str:
    return importlib.metadata.version(GRAMMARS[language].distribution)


def grammar_node_kinds(language: str) -> list[str]:
    grammar_language = load_language(language)
    return sorted(
        {
            grammar_language.node_kind_for_id(kind_id)
            for kind_id in range(grammar_language.node_kind_count)
            if grammar_language.node_kind_is_named(kind_id)
            and grammar_language.node_kind_is_visible(kind_id)
        }
    )


def grammar_fields(language: str) -> list[str]:
    grammar_language = load_language(language)
    return sorted(
        {
            grammar_language.field_name_for_id(field_id)
            for field_id in range(1, grammar_language.field_count + 1)
            if grammar_language.field_name_for_id(field_id)
        }
    )


def inventory_path(language: str) -> Path:
    return INVENTORY_DIR / f"{language}.yaml"


def load_inventory(language: str) -> dict:
    return yaml.safe_load(inventory_path(language).read_text())


def relevant_kinds(inventory: dict) -> set[str]:
    return {kind for kind, role in inventory["node_kinds"].items() if role != "irrelevant"}


def inventory_drift(language: str) -> list[str]:
    """Differences between the checked-in inventory and the loaded grammar."""
    inventory = load_inventory(language)
    problems = []
    version = grammar_version(language)
    if inventory["version"] != version:
        problems.append(f"version: inventory {inventory['version']}, installed {version}")
    listed_kinds = set(inventory["node_kinds"])
    loaded_kinds = set(grammar_node_kinds(language))
    for kind in sorted(loaded_kinds - listed_kinds):
        problems.append(f"node kind missing from inventory: {kind}")
    for kind in sorted(listed_kinds - loaded_kinds):
        problems.append(f"node kind no longer in grammar: {kind}")
    listed_fields = set(inventory["fields"])
    loaded_fields = set(grammar_fields(language))
    for field_name in sorted(loaded_fields - listed_fields):
        problems.append(f"field missing from inventory: {field_name}")
    for field_name in sorted(listed_fields - loaded_fields):
        problems.append(f"field no longer in grammar: {field_name}")
    return problems


def classification_problems(language: str) -> list[str]:
    inventory = load_inventory(language)
    problems = []
    unsupported = inventory.get("unsupported") or {}
    for kind, role in inventory["node_kinds"].items():
        if role == UNCLASSIFIED:
            problems.append(f"{kind}: unclassified")
        elif role not in ROLES:
            problems.append(f"{kind}: unknown role {role!r}")
        elif role == "unsupported" and not unsupported.get(kind):
            problems.append(f"{kind}: unsupported without a reason")
    for kind in unsupported:
        if inventory["node_kinds"].get(kind) != "unsupported":
            problems.append(f"{kind}: has an unsupported reason but role is not unsupported")
    return problems


def update_inventory(language: str) -> list[str]:
    """Rewrite one inventory to match the loaded grammar, keeping existing roles."""
    path = inventory_path(language)
    existing = yaml.safe_load(path.read_text()) if path.exists() else {}
    roles = existing.get("node_kinds") or {}
    unsupported = existing.get("unsupported") or {}
    kinds = grammar_node_kinds(language)
    added = [kind for kind in kinds if kind not in roles]
    inventory = {
        "language": language,
        "distribution": GRAMMARS[language].distribution,
        "version": grammar_version(language),
        "fields": grammar_fields(language),
        "node_kinds": {kind: roles.get(kind, UNCLASSIFIED) for kind in kinds},
        "unsupported": {kind: reason for kind, reason in unsupported.items() if kind in kinds},
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(inventory, sort_keys=False, width=100))
    return added


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update", action="store_true", help="rewrite inventories from the loaded grammars")
    parser.add_argument("languages", nargs="*", help="limit to these languages")
    args = parser.parse_args()
    languages = args.languages or list(GRAMMARS)
    for language in languages:
        if args.update:
            added = update_inventory(language)
            print(f"{language}: {len(added)} new node kinds to classify")
        else:
            problems = inventory_drift(language) + classification_problems(language)
            print(f"{language}: {'ok' if not problems else ''}")
            for problem in problems:
                print(f"  {problem}")


if __name__ == "__main__":
    main()
