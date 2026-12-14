#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 craycrosair
# SPDX-License-Identifier: LicenseRef-Proprietary
"""Checks the project skills in .claude/skills.

Vendored files must equal the reviewed upstream bytes once the marked local
override is removed. No skill may carry executables, hooks, MCP configuration,
hidden characters or unlisted files.
"""

import hashlib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / ".claude" / "skills"
OVERRIDE = re.compile(r"<!-- aegis-override:begin -->\n.*?<!-- aegis-override:end -->\n", re.S)
HIDDEN = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩\U000e0000-\U000e007f]")


def main() -> int:
    problems = []
    vendored = {}
    for line in (ROOT / "THIRD_PARTY" / "upstream.sha256").read_text().splitlines():
        digest, path = line.split()
        vendored[path] = digest
    for path, digest in vendored.items():
        text = OVERRIDE.sub("", (ROOT / path).read_text())
        if hashlib.sha256(text.encode()).hexdigest() != digest:
            problems.append(f"{path}: differs from the reviewed upstream file")

    for file in sorted(p for p in ROOT.rglob("*") if p.is_file() or p.is_symlink()):
        rel = file.relative_to(ROOT).as_posix()
        if rel.startswith("THIRD_PARTY/"):
            continue
        skill = rel.split("/")[0]
        if file.is_symlink() or file.stat().st_mode & 0o111 or file.suffix != ".md":
            problems.append(f"{rel}: only plain Markdown files are allowed")
            continue
        if not skill.startswith("aegis-") and rel not in vendored:
            problems.append(f"{rel}: third-party file that was not reviewed")
        text = file.read_text()
        if HIDDEN.search(text):
            problems.append(f"{rel}: hidden or direction-changing characters")
        if file.name == "SKILL.md":
            head = text.split("\n---\n")[0]
            if not re.search(rf"^name: {re.escape(skill)}$", head, re.M):
                problems.append(f"{rel}: name must match the folder")
            if not re.search(r"^description: ", head, re.M):
                problems.append(f"{rel}: needs a description")
            if skill.startswith("aegis-"):
                for target in re.findall(r"`((?:crates|apps|docs|scripts|fuzz)/[^`*{<\s]+)`", text):
                    if not (ROOT.parent.parent / target.split(":")[0]).exists():
                        problems.append(f"{rel}: names a missing path {target}")

    if problems:
        print("skill check FAILED:", *problems, sep="\n  - ", file=sys.stderr)
        return 1
    skills = len(list(ROOT.glob("*/SKILL.md")))
    print(f"skill check passed: {skills} skills, {len(vendored)} vendored files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
