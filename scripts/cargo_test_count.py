#!/usr/bin/env python3
"""The count guard of a cargo test run: python3 scripts/cargo_test_count.py <cargo test log> <minimum passed>

Sums every `test result: <state>. <passed> passed; <failed> failed` line of the log (ANSI colour codes removed) and
exits 0 only when at least one such line was read, nothing failed and at least <minimum passed> tests passed. A log
with no result line is a failure (a run that ran no test is not a pass). One line on stdout says what it counted.
This file is a shared copy: every repository that holds it has the same bytes (ALICE-Law conformance/shared-files.toml).
"""
import re
import sys

RESULT = re.compile(r"test result: \w+\. (\d+) passed; (\d+) failed")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def count(text: str) -> tuple[int, int, int]:
    """(result lines, passed, failed) in a cargo test log"""
    rows = RESULT.findall(ANSI.sub("", text))
    return len(rows), sum(int(p) for p, _ in rows), sum(int(f) for _, f in rows)


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not argv[1].isdigit():
        print("usage: cargo_test_count.py <cargo test log> <minimum passed>", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        print(f"tests: cannot read {argv[0]}: {e}")
        return 1
    lines, passed, failed = count(text)
    minimum = int(argv[1])
    print(f"tests: {passed} passed, {failed} failed in {lines} result line(s) (at least {minimum})")
    return 0 if lines > 0 and failed == 0 and passed >= minimum else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
