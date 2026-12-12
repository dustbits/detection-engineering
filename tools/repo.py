"""Shared helpers: find detections and read their parts."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from tools.sigma_eval import load_rule_documents

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS = ROOT / "detections"

# Sigma logsource -> Sentinel table, matching pipelines/sentinel_tables.yml
LOGSOURCE_TABLES = {
    ("azure", "signinlogs"): "SigninLogs",
    ("azure", "auditlogs"): "AuditLogs",
    ("azure", "activitylogs"): "AzureActivity",
}


@dataclass
class Detection:
    path: Path

    @property
    def name(self) -> str:
        return self.path.name

    @property
    def category(self) -> str:
        return self.path.parent.name

    @property
    def rule_file(self) -> Path:
        return self.path / f"{self.name}.yml"

    @property
    def kql_file(self) -> Path:
        return self.path / "query.kql"

    @property
    def readme(self) -> Path:
        return self.path / "README.md"

    @property
    def tests_file(self) -> Path:
        return self.path / "tests.yaml"

    def documents(self) -> list[dict]:
        return load_rule_documents(self.rule_file)

    def primary(self) -> dict:
        """The document that raises alerts: the correlation if there is one."""
        docs = self.documents()
        for doc in docs:
            if "correlation" in doc:
                return doc
        return docs[0]

    def logsource(self) -> dict:
        for doc in self.documents():
            if "logsource" in doc:
                return doc["logsource"]
        return {}

    def table(self) -> str | None:
        ls = self.logsource()
        return LOGSOURCE_TABLES.get((ls.get("product"), ls.get("service")))

    def cases(self) -> list[dict]:
        with open(self.tests_file, encoding="utf-8") as fh:
            return (yaml.safe_load(fh) or {}).get("cases") or []


def find_detections(root: Path = DETECTIONS) -> list[Detection]:
    """A detection is any folder holding a <folder-name>.yml rule file."""
    found = []
    for rule in sorted(root.glob("*/*/*.yml")):
        if rule.stem == rule.parent.name:
            found.append(Detection(rule.parent))
    return found
