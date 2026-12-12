"""Repo-level quality checks that `sigma check` doesn't cover.

Every detection must ship as a complete unit: a Sigma rule with the metadata a
reviewer needs, a native KQL query, a README a responder can use, and tests
that prove it fires on bad and stays quiet on normal.

    python -m tools.validate
"""

from __future__ import annotations

import re
import sys
import uuid
from collections import Counter

from tools.repo import find_detections

REQUIRED_FIELDS = ["title", "id", "status", "description", "author", "date", "level", "tags", "falsepositives", "references"]
ALLOWED_STATUS = {"experimental", "test", "stable", "deprecated", "unsupported"}
ALLOWED_LEVEL = {"informational", "low", "medium", "high", "critical"}
TECHNIQUE_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
README_SECTIONS = ["## What it detects", "## Triage", "## False positives", "## Known gaps", "## Lab validation"]


def check_detection(det) -> list[str]:
    errors: list[str] = []
    where = f"{det.category}/{det.name}"

    for part in (det.rule_file, det.kql_file, det.readme, det.tests_file):
        if not part.exists():
            errors.append(f"{where}: missing {part.name}")
    if errors:
        return errors

    for path in sorted(det.path.rglob("*")):
        if path.is_file() and "TODO" in path.read_text(encoding="utf-8"):
            errors.append(f"{where}: {path.relative_to(det.path)} still has TODO placeholders")

    docs = det.documents()
    for doc in docs:
        try:
            uuid.UUID(str(doc.get("id")))
        except ValueError:
            errors.append(f"{where}: '{doc.get('title')}' has no valid UUID id")
        if doc.get("status") not in ALLOWED_STATUS:
            errors.append(f"{where}: '{doc.get('title')}' status must be one of {sorted(ALLOWED_STATUS)}")
        if doc.get("level") not in ALLOWED_LEVEL:
            errors.append(f"{where}: '{doc.get('title')}' level must be one of {sorted(ALLOWED_LEVEL)}")

    primary = det.primary()
    for key in REQUIRED_FIELDS:
        if not primary.get(key):
            errors.append(f"{where}: alerting rule is missing '{key}'")
    tags = primary.get("tags") or []
    if not any(TECHNIQUE_TAG.match(t) for t in tags):
        errors.append(f"{where}: alerting rule needs at least one ATT&CK technique tag (attack.tNNNN)")

    # Native KQL must query the table the Sigma log source maps to
    kql_lines = [
        line.strip()
        for line in det.kql_file.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("//")
    ]
    if not kql_lines:
        errors.append(f"{where}: query.kql is empty")
    elif det.table() and det.table() not in "\n".join(kql_lines):
        errors.append(f"{where}: query.kql never references table {det.table()}")

    readme = det.readme.read_text(encoding="utf-8")
    for section in README_SECTIONS:
        if section not in readme:
            errors.append(f"{where}: README.md is missing the '{section}' section")

    cases = det.cases()
    if not any(c.get("expect_alerts", 0) > 0 for c in cases):
        errors.append(f"{where}: tests.yaml needs at least one case that expects an alert")
    if not any(c.get("expect_alerts", 0) == 0 and not c.get("known_gap") for c in cases):
        errors.append(f"{where}: tests.yaml needs at least one benign case that expects no alert")
    referenced = set()
    for case in cases:
        for key in ("name", "samples", "expect_alerts"):
            if key not in case:
                errors.append(f"{where}: a test case is missing '{key}'")
        sample = det.path / case.get("samples", "")
        referenced.add(sample.resolve())
        if not sample.is_file():
            errors.append(f"{where}: sample file not found: {case.get('samples')}")
    for sample in (det.path / "samples").glob("*.jsonl"):
        if sample.resolve() not in referenced:
            errors.append(f"{where}: sample {sample.name} isn't used by any test case")

    return errors


def main() -> int:
    detections = find_detections()
    errors: list[str] = []
    ids = Counter()
    for det in detections:
        errors.extend(check_detection(det))
        if det.rule_file.exists():
            ids.update(str(d.get("id")) for d in det.documents())
    errors.extend(f"duplicate rule id {i}" for i, n in ids.items() if n > 1)

    if not detections:
        errors.append("no detections found under detections/<category>/<name>/<name>.yml")
    for err in errors:
        print(f"ERROR  {err}")
    print(f"{len(detections)} detections checked, {len(errors)} problems")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
