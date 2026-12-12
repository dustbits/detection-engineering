# Detection Engineering Portfolio

Detections for Microsoft Sentinel and Defender, written as code, mapped to MITRE ATT&CK, and tested on every commit against sample telemetry. Identity and cloud first: Entra ID and Azure are where most modern intrusions start.

> **Status:** the four detections here are starter examples that show the layout and the testing approach. New detections are added weekly; see [exercises/](exercises/).

## What makes a detection "done" here

Every detection ships as one folder with five parts, and CI fails if any are missing:

| Part | Why it's there |
|---|---|
| `<name>.yml` | The logic as a [Sigma](https://github.com/SigmaHQ/sigma-specification) rule, so it isn't tied to one SIEM |
| `query.kql` | The production query for Sentinel, with the triage context a responder needs |
| `tests.yaml` + `samples/` | Sample events that must alert, look-alikes that must not, and documented misses |
| `README.md` | What it detects, triage steps, false positives, tuning, known gaps |
| ATT&CK tags | Feeds the [coverage report](docs/coverage.md) and an ATT&CK Navigator layer |

## Detections

| Detection | ATT&CK | Data |
|---|---|---|
| [Entra ID password spray from a single IP](detections/identity/entra_password_spray/) | T1110.003 | SigninLogs |
| [Credential added to an app or service principal](detections/identity/entra_app_credential_added/) | T1098.001 | AuditLogs |
| [Domain federation settings modified](detections/identity/entra_federation_trust_modified/) | T1484.002 | AuditLogs |
| [Diagnostic setting deleted](detections/cloud/azure_diagnostic_settings_deleted/) | T1685.002 | AzureActivity |

Full table with test counts and known gaps: [docs/coverage.md](docs/coverage.md).

## How the pipeline works

```
 Sigma rule ──► sigma check ──► repo checks ──► replay tests ──► convert to KQL + SPL
  (+ KQL)        syntax,         metadata,        sample events      artifacts on
                 ATT&CK tags     README, tests    must / must not    every run
                                                  alert
```

1. **Lint.** `sigma check` validates syntax and ATT&CK tags.
2. **Repo checks.** `tools/validate.py` enforces the five parts above, unique IDs, and that every sample file is used by a test.
3. **Replay tests.** `tools/sigma_eval.py` runs each Sigma rule over its sample events, including correlation rules with thresholds and time windows, and checks the alert count. A small engine is used so tests run in seconds with no SIEM.
4. **Coverage.** `tools/coverage.py` regenerates the coverage report and an [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer. CI fails if they're stale.
5. **Conversion.** Every rule converts to KQL (Sentinel) and SPL (Splunk) with pySigma. Results are uploaded as a build artifact.

## Design decisions

- **Sigma and native KQL side by side.** Sigma keeps the logic portable. KQL is what actually runs, with joins and enrichment Sigma can't express. The password spray rule shows why: the Kusto backend can't convert Sigma correlations, and the native query adds a check for any account that then signed in from the same IP.
- **Known gaps are tests.** The spray rule misses low and slow sprays by design. That miss is a test case marked `known_gap`, so the tradeoff is written down and a future rule can close it.
- **Look-alikes, not random noise.** Negative tests use the closest legitimate activity: the office NAT after a password reset, Azure's `Start` event for the same delete, a failed federation change.
- **Sample data is synthetic.** Names use `contoso.com`, IPs use documentation ranges. No real tenant data is ever committed.

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
make install
make check          # everything CI runs
python -m tools.run_tests          # readable pass/fail per test case
make new CATEGORY=identity NAME=entra_conditional_access_policy_changed
```

`make lint` downloads MITRE ATT&CK data to validate tags, so it needs internet access.

## Layout

```
detections/<category>/<name>/   one folder per detection
pipelines/sentinel_tables.yml   routes Sigma log sources to Sentinel tables
tools/                          test engine, validators, coverage, conversion
tests/                          pytest suites (engine + every detection case)
templates/detection/            skeleton used by `make new`
docs/                           coverage report, Navigator layer, lifecycle
exercises/                      weekly detection exercises
```

## Roadmap

- Endpoint detections from Defender for Endpoint (`DeviceProcessEvents`) and CrowdStrike
- Detections for developer and AI tooling: secrets in CI, new personal access tokens, agent and MCP server abuse
- Attack emulation in a lab with Atomic Red Team, linked from each detection's lab validation notes
- Deploy to a Sentinel lab workspace from CI as scheduled analytics rules
- KQL execution tests against the Azure Data Explorer emulator

See [docs/detection-lifecycle.md](docs/detection-lifecycle.md) for how a detection moves from idea to retirement.
