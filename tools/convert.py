"""Convert every Sigma rule to KQL (Sentinel) and SPL (Splunk) under build/.

    python -m tools.convert

This proves the rules are portable across more than one platform. The SPL
output uses the Sentinel field names as written; a real Splunk deployment
would add a field mapping pipeline for its own add-ons.

The Kusto backend can't convert Sigma correlation rules, which is why those
detections also ship a hand-written query.kql.
"""

from __future__ import annotations

import sys

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.pipelines.azuremonitor import azure_monitor_pipeline
from sigma.processing.pipeline import ProcessingPipeline

from tools.repo import ROOT, find_detections

BUILD = ROOT / "build"


def kusto_backend() -> KustoBackend:
    routing = ProcessingPipeline.from_yaml((ROOT / "pipelines" / "sentinel_tables.yml").read_text(encoding="utf-8"))
    return KustoBackend(processing_pipeline=routing + azure_monitor_pipeline())


def main() -> int:
    failures = 0
    (BUILD / "kql").mkdir(parents=True, exist_ok=True)
    (BUILD / "spl").mkdir(parents=True, exist_ok=True)
    for det in find_detections():
        text = det.rule_file.read_text(encoding="utf-8")
        has_correlation = any("correlation" in d for d in det.documents())

        # KQL
        out = BUILD / "kql" / f"{det.name}.kql"
        if has_correlation:
            out.write_text(
                "// Sigma correlation rules can't be converted by the Kusto backend.\n"
                f"// Use the hand-written detections/{det.category}/{det.name}/query.kql\n",
                encoding="utf-8",
            )
            print(f"skip  kql  {det.name} (correlation, native query.kql)")
        else:
            try:
                queries = kusto_backend().convert(SigmaCollection.from_yaml(text))
                out.write_text("\n\n".join(queries) + "\n", encoding="utf-8")
                print(f"ok    kql  {det.name}")
            except SigmaError as exc:
                failures += 1
                print(f"FAIL  kql  {det.name}: {exc}")

        # SPL
        out = BUILD / "spl" / f"{det.name}.spl"
        try:
            queries = SplunkBackend().convert(SigmaCollection.from_yaml(text))
            out.write_text("\n\n".join(q for q in queries if q.strip()) + "\n", encoding="utf-8")
            print(f"ok    spl  {det.name}")
        except SigmaError as exc:
            failures += 1
            print(f"FAIL  spl  {det.name}: {exc}")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
