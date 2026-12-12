# Detection lifecycle

How a detection moves from an idea to production and, eventually, out.

## 1. Hypothesis
Start from something concrete: an incident write-up, a red team finding, threat intel, or an odd pattern in the logs. Write one sentence: *"An attacker who has X will do Y, and it shows up in table Z as ..."*. Pick the ATT&CK technique.

## 2. Look at the data first
Before writing logic, query the table in the lab and answer:
- Which fields carry the signal, and what values do they really take?
- How often does the legitimate version happen? That's the baseline.
- What's missing? Fields that are empty, delayed, or only in another table.

## 3. Write it
- Sigma rule for the portable logic.
- `query.kql` for what actually runs: thresholds as `let` variables, the context a responder needs (who, from where, against what), and severity logic.

## 4. Test it
- At least one sample that must alert and one close look-alike that must not.
- Any known miss you accept goes in as a `known_gap` case.
- `make check` passes.

## 5. Review
Open a pull request. The template's checklist is the review: data checked, thresholds explained, false positives and gaps written down, triage steps a responder can follow.

## 6. Deploy and tune
Start in `experimental`. Watch volume and true positive rate for two weeks, tune with allow lists by identity rather than by target, then promote:

| Status | Meaning |
|---|---|
| experimental | New, may be noisy, alerts reviewed by the author |
| test | Tuned, volume understood, alerts go to the queue |
| stable | Trusted, triage steps proven in real investigations |
| deprecated | Replaced or no longer useful, kept for history |

## 7. Retire
Retire a detection when the data source goes away, a better detection replaces it, or it hasn't produced a true positive and can't be validated by emulation. Set `status: deprecated` and say why in the README.
