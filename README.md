# Detection Engineering

[![detections](https://github.com/dustbits/detection-engineering/actions/workflows/detections.yml/badge.svg)](https://github.com/dustbits/detection-engineering/actions/workflows/detections.yml)

Detection-as-code for Microsoft Sentinel and Defender. Each detection is a Sigma rule plus a native KQL query, mapped to MITRE ATT&CK, with triage notes, false positive and gap analysis, and replay tests that run against sample telemetry on every push. The focus is identity and cloud: Entra ID and Azure.

> **Status:** the four detections here are starter examples that show the layout and the testing approach, and they are marked `experimental`. All sample data is synthetic: names use `contoso.com` and IPs use documentation ranges. No real tenant data is committed.

## What makes a detection "done" here

Every detection ships as one folder with five parts, and CI fails if any are missing:

| Part | Why it's there |
|---|---|
| `<name>.yml` | The logic as a [Sigma](https://github.com/SigmaHQ/sigma-specification) rule, so it isn't tied to one SIEM |
| `query.kql` | The production query for Sentinel, with the triage context a responder needs |
| `tests.yaml` + `samples/` | Sample events that must alert, look-alikes that must not, and documented misses |
| `README.md` | What it detects, triage steps, false positives, known gaps, lab validation |
| ATT&CK tags | Feed the [coverage report](docs/coverage.md) and an ATT&CK Navigator layer |

## ATT&CK coverage

| Detection | Technique | Tactics | Table | Level | Test cases | Known gaps |
|---|---|---|---|---|---|---|
| [Entra ID password spray from a single IP](detections/identity/entra_password_spray/) | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | credential-access | SigninLogs | medium | 5 | 1 |
| [Credential added to an app or service principal](detections/identity/entra_app_credential_added/) | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) Additional Cloud Credentials | persistence, privilege-escalation | AuditLogs | medium | 2 | 0 |
| [Domain federation settings modified](detections/identity/entra_federation_trust_modified/) | [T1484.002](https://attack.mitre.org/techniques/T1484/002/) Trust Modification | defense-impairment, privilege-escalation | AuditLogs | high | 2 | 0 |
| [Diagnostic setting deleted](detections/cloud/azure_diagnostic_settings_deleted/) | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) Disable or Modify Cloud Log | defense-impairment | AzureActivity | medium | 2 | 0 |

Tags follow ATT&CK v20, which split Defense Evasion into Stealth and Defense Impairment. The generated report is [docs/coverage.md](docs/coverage.md). Load [docs/attack-layer.json](docs/attack-layer.json) in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to see coverage as a heat map.

## Layout

```
detections/<category>/<name>/   one folder per detection
  <name>.yml                      Sigma rule
  query.kql                       native Sentinel query
  README.md                       what it detects, triage, false positives, known gaps, lab validation
  tests.yaml                      test cases: sample file + expected alert count
  samples/*.jsonl                 sample events, one JSON object per line
pipelines/sentinel_tables.yml   routes Sigma log sources to Sentinel tables
tools/                          replay engine, validators, coverage report, conversion, scaffolding
tests/                          pytest suites (engine + every detection case)
templates/detection/            skeleton used by `make new`
docs/                           coverage report, Navigator layer, detection lifecycle
exercises/                      weekly detection exercises
.github/workflows/              CI
```

## How the pipeline works

```
 Sigma rule ──► sigma check ──► repo checks ──► replay tests ──► convert to KQL + SPL
  (+ KQL)        syntax,         metadata,        sample events      artifacts on
                 ATT&CK tags     README, tests    must / must not    every run
                                                  alert
```

1. **Lint.** `sigma check` validates syntax and ATT&CK tags against the current ATT&CK data, so a retired technique or tactic fails the build.
2. **Repo checks.** `tools/validate.py` enforces the five parts above, required metadata, README sections, unique IDs, no leftover `TODO`s, and that every sample file is used by a test.
3. **Replay tests.** `tools/sigma_eval.py` runs each Sigma rule over its sample events, including correlation rules with thresholds and time windows, and checks the alert count. A small engine is used so tests run in seconds with no SIEM.
4. **Coverage.** `tools/coverage.py --check` fails if the coverage report or the Navigator layer is stale.
5. **Conversion.** Every rule converts to KQL (Sentinel) and SPL (Splunk) with pySigma. The output is uploaded as the `converted-queries` build artifact.

## Run the tests in GitHub Actions

The [detections workflow](.github/workflows/detections.yml) runs all five steps on Python 3.12 for every push to `main` and every pull request. Results are in the **Actions** tab, or from a terminal with the [GitHub CLI](https://cli.github.com/):

```bash
gh run list --workflow detections.yml          # recent runs and their status
gh run view <run-id> --log-failed              # why a run failed
gh run download <run-id> -n converted-queries  # the converted KQL and SPL
```

## Run the tests locally

Needs Python 3.12. The `make` targets wrap the same commands CI runs; without `make` (for example on Windows), run the `python -m ...` commands directly.

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
make install
make check                         # everything CI runs
```

Step by step:

```bash
make lint                          # sigma check; downloads ATT&CK data, so needs internet
make validate                      # python -m tools.validate
make test                          # python -m pytest -q
python -m tools.run_tests          # readable PASS/FAIL per test case
python -m tools.run_tests spray    # only detections whose name contains "spray"
make coverage                      # python -m tools.coverage --check
make convert                       # python -m tools.convert, writes build/
```

## Add a detection

1. Scaffold it from the template. This creates `detections/<category>/<name>/` with a new UUID and today's date:

   ```bash
   DETECTION_AUTHOR="your-handle" make new CATEGORY=identity NAME=entra_conditional_access_policy_changed
   # without make: python -m tools.new_detection identity entra_conditional_access_policy_changed
   ```

2. Write the Sigma rule in `<name>.yml`: the logic, ATT&CK tags (`attack.<tactic>` plus `attack.tNNNN.NNN`), level, false positives and references.
3. Write `query.kql`: the query you would run in Sentinel, with any joins or enrichment Sigma can't express.
4. Add sample events in `samples/`: at least one file that must alert (`tp_...jsonl`) and one with the closest legitimate look-alike that must not (`tn_...jsonl`). If the rule misses something by design, add a file for it (`gap_...jsonl`) and mark its case `known_gap: true`.
5. List each sample file in `tests.yaml` with the expected alert count.
6. Fill in every section of the detection README. The validator fails while any `TODO` is left.
7. Regenerate the coverage files and run everything:

   ```bash
   python -m tools.coverage
   make check
   ```

8. Open a pull request. The PR template carries the review checklist.

## Design decisions

- **Sigma and native KQL side by side.** Sigma keeps the logic portable. KQL is what actually runs, with joins and enrichment Sigma can't express. The password spray rule shows why: the Kusto backend can't convert Sigma correlations, and the native query adds a check for any account that then signed in from the same IP.
- **Known gaps are tests.** The spray rule misses low and slow sprays by design. That miss is a test case marked `known_gap`, so the tradeoff is written down and a future rule can close it.
- **Look-alikes, not random noise.** Negative tests use the closest legitimate activity: the office NAT after a password reset, Azure's `Start` event for the same delete, a failed federation change.

## Roadmap

- Endpoint detections from Defender for Endpoint (`DeviceProcessEvents`) and CrowdStrike
- Detections for developer and AI tooling: secrets in CI, new personal access tokens, agent and MCP server abuse
- Attack emulation in a lab with Atomic Red Team, linked from each detection's lab validation notes
- Deploy to a Sentinel lab workspace from CI as scheduled analytics rules
- KQL execution tests against the Azure Data Explorer emulator

See [docs/detection-lifecycle.md](docs/detection-lifecycle.md) for how a detection moves from idea to retirement, and [exercises/](exercises/) for the weekly exercises.
