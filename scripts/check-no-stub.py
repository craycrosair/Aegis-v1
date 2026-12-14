#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
"""No-stub check (WP-0.1; acceptance AT-14).

Fails when shipped code holds a stub, a debugging leftover or a marker of
unfinished work: `todo!`, `unimplemented!`, `dbg!`, `TODO`, `FIXME`, `mock`,
`placeholder` or `lorem`. Test and fixture paths may use them.

The HTML `placeholder` attribute and the CSS `::placeholder` and
`:placeholder-shown` selectors are the standard input hint, not placeholder
content, so they are not reported.

Usage: check-no-stub.py [repository-root]
"""

import pathlib
import re
import subprocess
import sys

CODE_SUFFIXES = {
    ".rs", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".css", ".html",
    ".py", ".sh", ".toml", ".json", ".yml", ".yaml", ".desktop",
}

# Generated or vendored files that no one writes by hand.
SKIP_FILES = {"apps/desktop/package-lock.json", "Cargo.lock"}

# Paths whose purpose is testing. A file is skipped when any of these matches.
TEST_PATH = re.compile(
    r"(^|/)(tests?|fixtures?|__tests__|e2e|benches|fuzz)/"
    r"|\.test\.(ts|tsx|js|mjs)$"
    r"|(^|/)scripts/(test-|mutate-|fuzz-)"
)

# The check itself names the markers it looks for.
SELF = "scripts/check-no-stub.py"

MARKERS = re.compile(
    r"\btodo!|\bunimplemented!|\bdbg!|\bTODO\b|\bFIXME\b|mock|placeholder|lorem",
    re.IGNORECASE,
)

# Standard input hints: the attribute, the property and the CSS selectors.
ALLOWED_PLACEHOLDER = re.compile(
    r"\bplaceholder=|::placeholder\b|:placeholder-shown\b|\.placeholder\b(?=\s*=)"
)


def tracked_files(root: pathlib.Path) -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=root, check=True, capture_output=True,
    ).stdout.decode()
    return [p for p in out.split("\0") if p]


def findings(root: pathlib.Path) -> list[str]:
    problems = []
    for rel in tracked_files(root):
        path = root / rel
        if rel == SELF or rel in SKIP_FILES or TEST_PATH.search(rel):
            continue
        if path.suffix not in CODE_SUFFIXES or not path.is_file():
            continue
        if rel.startswith(".claude/"):
            continue  # Development skills: instructions, not shipped code.
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            cleaned = ALLOWED_PLACEHOLDER.sub("", line)
            match = MARKERS.search(cleaned)
            if match:
                problems.append(f"{rel}:{number}: '{match.group(0)}': {line.strip()[:120]}")
    return problems


def main() -> int:
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    problems = findings(root)
    for problem in problems:
        print(problem)
    if problems:
        print(f"check-no-stub: {len(problems)} finding(s) in shipped code", file=sys.stderr)
        return 1
    print("check-no-stub: passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
