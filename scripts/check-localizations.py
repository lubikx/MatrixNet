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
# verbatim in every locale. `Text(verbatim:)` never matches: the patterns
# require the quote to open right after `(` (whitespace/newlines only), so a
# `verbatim:` label breaks the match.
_INITIALIZERS = (
    "Text", "Button", "Label", "Toggle", "Picker", "Section", "Menu",
    "Stepper", "TextField", "Link", "DatePicker", "LocalizedStringKey",
    "LabeledContent", "GroupBox", "ProgressView", "DisclosureGroup",
    "Gauge", "Tab", "ContentUnavailableView",
)
_MODIFIERS = (
    "navigationTitle", "navigationSubtitle", "help", "confirmationDialog",
    "alert", "accessibilityLabel", "badge",
)
# Whole-file scan: `\s*` spans newlines, so a first argument on its own line
# (the multi-line call style) still matches. The literal itself cannot contain
# a raw newline (Swift single-line strings), hence `[^"\\\n]`. A triple-quote
# opener matches as an empty literal here and is skipped; the multiline
# pattern below handles it.
_SINGLE_LINE_PATTERNS = [
    re.compile(
        r'(?:\b(?:' + "|".join(_INITIALIZERS) + r')|\.(?:' + "|".join(_MODIFIERS) + r"))"
        r'\(\s*"((?:[^"\\\n]|\\.)*)"'
    ),
    re.compile(r'searchable\([^)]*prompt:\s*"((?:[^"\\\n]|\\.)*)"'),
    re.compile(r'String\(\s*localized:\s*"((?:[^"\\\n]|\\.)*)"'),
]
# `Text("""…""")` and friends: capture the body, then rebuild the key with
# Swift's multiline-literal semantics (strip the closing delimiter's
# indentation; a trailing backslash joins lines without a newline).
_MULTILINE_PATTERN = re.compile(
    r'\b(?:' + "|".join(_INITIALIZERS) + r')\(\s*"""\n(.*?)"""', re.S
)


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


def _static_segments(literal: str) -> list[str]:
    """The literal's static text split around ``\\(…)`` interpolations.

    Interpolation bodies may nest parentheses (``\\(f(x))``), so spans are
    tracked with a depth counter rather than a regex. The returned list always
    has one more element than the number of interpolations; segments may be
    empty (leading/adjacent interpolations).
    """
    segments: list[str] = []
    current = ""
    index = 0
    while index < len(literal):
        if literal.startswith("\\(", index):
            segments.append(current)
            current = ""
            depth = 1
            index += 2
            while index < len(literal) and depth:
                if literal[index] == "(":
                    depth += 1
                elif literal[index] == ")":
                    depth -= 1
                index += 1
        else:
            current += literal[index]
            index += 1
    segments.append(current)
    return segments


def _key_present(literal: str, keys: set) -> bool:
    """Whether a source literal maps to a catalog key.

    Exact match, or — for interpolated literals like ``"…for \\(n) days"`` whose
    catalog form is ``"…for %lld days"`` — a catalog key that carries a printf
    placeholder and contains every static segment of the literal, in order,
    anchored at whichever end of the literal is static. A prefix-only check
    would degenerate to "any key with a %" for interpolation-leading literals
    like ``"\\(count) records"``, which is why segments are matched instead.
    """
    if literal in keys:
        return True
    if "\\(" not in literal:
        return False

    segments = _static_segments(literal)
    non_empty = [segment for segment in segments if segment]
    if not non_empty:
        return True  # pure interpolation ("\(x)") — verbatim content, no key of its own

    def matches(key: str) -> bool:
        if "%" not in key:
            return False
        if segments[0] and not key.startswith(segments[0]):
            return False
        if segments[-1] and not key.endswith(segments[-1]):
            return False
        position = 0
        for segment in non_empty:
            found = key.find(segment, position)
            if found < 0:
                return False
            position = found + len(segment)
        return True

    return any(matches(key) for key in keys)


def _swift_multiline_key(body: str) -> str:
    """Rebuild the catalog key a Swift triple-quoted literal produces.

    The closing delimiter's indentation (the body's final line) is stripped
    from every line; a line ending in ``\\`` continues onto the next with no
    newline (the space *before* the backslash is preserved); other lines are
    joined with a newline.
    """
    lines = body.split("\n")
    indent = lines[-1]  # whitespace preceding the closing """
    parts = []
    for line in lines[:-1]:
        stripped = line[len(indent):] if line.startswith(indent) else line.lstrip()
        if stripped.endswith("\\"):
            parts.append(stripped[:-1])
        else:
            parts.append(stripped + "\n")
    key = "".join(parts)
    return key[:-1] if key.endswith("\n") else key


def check_code_references(keys: set) -> list[str]:
    problems = []
    for source_dir in SOURCE_DIRS:
        root = Path(source_dir)
        if not root.exists():
            continue
        for swift in sorted(root.rglob("*.swift")):
            content = swift.read_text(encoding="utf-8")
            found: list[tuple[int, str]] = []  # (offset, literal)
            for pattern in _SINGLE_LINE_PATTERNS:
                for match in pattern.finditer(content):
                    literal = match.group(1)
                    if not literal or literal.isspace():
                        continue
                    found.append((match.start(), literal))
            for match in _MULTILINE_PATTERN.finditer(content):
                found.append((match.start(), _swift_multiline_key(match.group(1))))
            for offset, literal in found:
                if not _key_present(literal, keys):
                    lineno = content.count("\n", 0, offset) + 1
                    label = literal if len(literal) <= 80 else literal[:77] + "..."
                    problems.append(
                        f"{swift}:{lineno}: '{label}' referenced in code "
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
