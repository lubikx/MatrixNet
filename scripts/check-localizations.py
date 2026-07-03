#!/usr/bin/env python3
"""Guard the String Catalogs against two shipping hazards:

1. A catalog key that is missing a translation for a supported language.
2. A ``LocalizedStringKey`` referenced in source that is absent from every
   catalog — SwiftUI silently falls back to the English key, so such a string
   shows up untranslated in *every* locale (e.g. a `Button("Done")` whose key
   was never added). The per-key translation check in (1) cannot catch this
   because the key simply isn't there to inspect.

Run in CI so a newly-added UI string can't ship untranslated or uncatalogued.

Usage: python3 scripts/check-localizations.py
"""
import json
import re
import sys
from pathlib import Path

REQUIRED = {"zh-Hans", "zh-Hant", "ja", "ko", "fr", "de", "es"}
# Brand name and bare identifiers intentionally share the English source.
SKIP_KEYS = {"", "MatrixNet", "PID"}
CATALOGS = [
    "App/Resources/Localizable.xcstrings",
    "Widget/Resources/Localizable.xcstrings",
]
SOURCE_DIRS = ["App/Sources", "Widget/Sources"]

# SwiftUI initializers / view modifiers whose leading string literal argument is
# a LocalizedStringKey. A literal here that is absent from the catalog renders
# verbatim in every locale. `Text(verbatim:)` lines are excluded by the caller.
_LOCALIZED_PATTERNS = [
    re.compile(r'\b%s\(\s*"((?:[^"\\]|\\.)*)"' % name)
    for name in (
        "Text", "Button", "Label", "Toggle", "Picker", "Section", "Menu",
        "Stepper", "TextField", "Link", "DatePicker", "LocalizedStringKey",
        "LabeledContent", "GroupBox", "ProgressView", "DisclosureGroup",
        "Gauge", "Tab", "Toggle", "Stepper",
    )
] + [
    re.compile(r'\.%s\(\s*"((?:[^"\\]|\\.)*)"' % name)
    for name in (
        "navigationTitle", "navigationSubtitle", "help", "confirmationDialog",
        "alert", "accessibilityLabel", "badge",
    )
] + [
    re.compile(r'searchable\([^)]*prompt:\s*"((?:[^"\\]|\\.)*)"'),
    re.compile(r'String\(\s*localized:\s*"((?:[^"\\]|\\.)*)"'),
]


def check(path: str) -> list[str]:
    doc = json.loads(Path(path).read_text())
    problems = []
    for key, entry in doc.get("strings", {}).items():
        if key in SKIP_KEYS:
            continue
        locs = entry.get("localizations", {})
        for lang in sorted(REQUIRED):
            unit = locs.get(lang, {}).get("stringUnit", {})
            if unit.get("state") != "translated" or not unit.get("value"):
                problems.append(f"{path}: '{key}' missing/untranslated for {lang}")
    return problems


def _key_present(literal: str, keys: set) -> bool:
    """Whether a source literal maps to a catalog key.

    Exact match, or — for interpolated literals like ``"…for \\(n) days"`` whose
    catalog form is ``"…for %lld days"`` — a catalog key sharing the literal
    prefix before the first interpolation and carrying a printf placeholder.
    """
    if literal in keys:
        return True
    if "\\(" in literal:
        prefix = literal.split("\\(")[0]
        return any(k.startswith(prefix) and "%" in k for k in keys)
    return False


def check_code_references(keys: set) -> list[str]:
    problems = []
    for source_dir in SOURCE_DIRS:
        root = Path(source_dir)
        if not root.exists():
            continue
        for swift in sorted(root.rglob("*.swift")):
            for lineno, line in enumerate(swift.read_text(encoding="utf-8").splitlines(), 1):
                if "verbatim" in line:
                    continue
                for pattern in _LOCALIZED_PATTERNS:
                    for match in pattern.finditer(line):
                        literal = match.group(1)
                        if not literal or literal.isspace() or literal.startswith("\\("):
                            continue
                        if not _key_present(literal, keys):
                            problems.append(
                                f"{swift}:{lineno}: '{literal}' referenced in code "
                                f"but absent from every catalog"
                            )
    return problems


def main() -> int:
    all_problems = []
    catalog_keys: set = set()
    for catalog in CATALOGS:
        if not Path(catalog).exists():
            print(f"warning: {catalog} not found", file=sys.stderr)
            continue
        all_problems.extend(check(catalog))
        catalog_keys |= set(json.loads(Path(catalog).read_text()).get("strings", {}).keys())

    reference_problems = check_code_references(catalog_keys)
    all_problems.extend(reference_problems)

    if all_problems:
        print("Localization problems:\n" + "\n".join(all_problems), file=sys.stderr)
        return 1
    print(
        f"All catalog keys translated into: {', '.join(sorted(REQUIRED))}; "
        "every referenced LocalizedStringKey is catalogued."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
