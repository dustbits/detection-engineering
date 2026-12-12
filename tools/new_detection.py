"""Start a new detection from the template.

    python -m tools.new_detection identity entra_conditional_access_policy_changed

Creates detections/<category>/<name>/ with a fresh UUID and today's date. The
validator fails until every TODO is filled in, which is the point.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
import uuid
from datetime import date

from tools.repo import DETECTIONS, ROOT

NAME = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)+$")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    category, name = argv
    if not NAME.match(name) or len(name) < 10:
        print("name must be snake_case, at least 10 characters, e.g. entra_mfa_method_removed")
        return 2
    target = DETECTIONS / category / name
    if target.exists():
        print(f"{target.relative_to(ROOT)} already exists")
        return 1
    shutil.copytree(ROOT / "templates" / "detection", target)
    (target / "__NAME__.yml").rename(target / f"{name}.yml")
    author = os.environ.get("DETECTION_AUTHOR", "TODO your name or handle")
    for path in target.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            text = (
                text.replace("__UUID__", str(uuid.uuid4()))
                .replace("__DATE__", date.today().isoformat())
                .replace("__AUTHOR__", author)
            )
            path.write_text(text, encoding="utf-8")
    print(f"created {target.relative_to(ROOT)}")
    print("next: write the rule, add sample events, then run `make test`")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
