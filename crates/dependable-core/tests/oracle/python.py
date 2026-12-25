"""Prints what Python's own `packaging` answers for generated specifiers.

To regenerate: uv run --no-project --with packaging python <this file> > python.tsv
"""

import random

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

rand = random.Random(7)
pick = rand.choice
NUMBERS = ["0", "1", "1", "2", "3", "10"]


def version():
    text = pick(["", "", "", "", "", "1!"])
    text += ".".join(pick(NUMBERS) for _ in range(pick([1, 2, 2, 3, 3, 4])))
    text += pick(["", "", "", "", "a1", "b2", "rc1", ".alpha3", "-c2"])
    text += pick(["", "", "", "", ".post1", "-1"])
    text += pick(["", "", "", "", ".dev3"])
    return text + pick(["", "", "", "", "+cu118", "+local.2"])


def clause():
    op = pick(["==", "==", "!=", ">=", ">=", "<=", "<", "<", ">", "~=", "~=", "==="])
    text = op + pick(["", "", " "]) + version()
    if op in ("==", "!=") and rand.random() < 0.35:
        text = op + ".".join(pick(NUMBERS) for _ in range(pick([1, 2, 3]))) + ".*"
    return text


def specifier():
    return pick([",", ", "]).join(clause() for _ in range(pick([1, 1, 2, 3])))


for _ in range(4000):
    text = specifier()
    try:
        spec = SpecifierSet(text)
    except InvalidSpecifier:
        print(text, "invalid", sep="\t")
        continue
    versions = [version() for _ in range(12)]
    marks = ["+" if spec.contains(v, prereleases=True) else "-" for v in versions]
    print(text, " ".join(m + v for m, v in zip(marks, versions)), sep="\t")

for _ in range(4000):
    a, b = (pick([version, version, lambda: "2004d", lambda: "1.0-legacy_x"])() for _ in "ab")
    try:
        order = "<" if Version(a) < Version(b) else ">" if Version(a) > Version(b) else "="
    except InvalidVersion:
        order = "?"
    print("order", a, order, b, sep="\t")
