# Entra ID domain federation settings modified

| | |
|---|---|
| ATT&CK | T1484.002 Trust Modification |
| Data | Entra ID `AuditLogs` |
| Severity | High |
| Status | Experimental (starter example) |

## What it detects
A domain switched to federated authentication (`Set domain authentication`) or a change to its federation settings (`Set federation settings on domain`), such as a new token signing certificate or issuer.

## Triage
1. Was there a planned change? This is rare enough that the identity team should know about it.
2. Who is `Initiator`, and did they recently get Global Administrator or Hybrid Identity Administrator?
3. Compare `Changes` with the known identity provider. A new issuer URI or signing certificate you don't recognise is the critical signal.
4. If it isn't planned, treat it as an incident: whoever holds the new signing key can sign in as any user on the domain.

## False positives
- Identity provider migrations and planned certificate renewals on the federation trust.

## Tuning
Usually none. Volume is low enough to alert on every event.

## Known gaps
- `Add unverified domain` and `Verify domain` are often the steps right before a backdoor federation. They're in the negative test on purpose, as a lower severity follow-up rule.
- Changes made directly on an on premises federation server don't appear in Entra ID audit logs.

## Lab validation
Only in an isolated lab tenant. Never change federation on a production tenant to test this.
