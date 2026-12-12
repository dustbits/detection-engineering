# Entra ID password spray from a single IP

| | |
|---|---|
| ATT&CK | T1110.003 Password Spraying |
| Data | Entra ID `SigninLogs` |
| Severity | Medium, High if any account then signs in from the same IP |
| Status | Experimental (starter example) |

## What it detects
One source IP with failed password checks against 10 or more distinct accounts inside an hour. Sprays try one or two common passwords across many accounts, so no single account hits lockout.

## Triage
1. Look at `TargetedUsers`. A list of real, active accounts in alphabetical order points to a harvested user list.
2. Check `AnySuccess`. If an account signed in from the same IP, treat it as compromised: revoke sessions, reset the password, check MFA registration changes.
3. Look up the IP: hosting provider, VPN exit, or known scanner. A residential or office IP you own changes the story.
4. Check `UserAgents` and `Apps`. Legacy protocols and scripted agents such as `python-requests` or `BAV2ROPC` are common in sprays.

## False positives
- Shared egress IPs (office NAT, VPN, proxy) right after a forced password reset. The test `tn_office_nat_below_threshold` shows why the threshold sits at 10.
- A service or script cycling through stale credentials. The user list is usually small and repeats on a schedule.

## Tuning
- Raise or lower `min_distinct_users` from a baseline: run the summarize part over 30 days and look at the distribution of `DistinctUsers` per IP.
- Exclude known egress IPs with a Sentinel watchlist rather than hard coding them.
- Add `50034` (user not found) if attackers spray invented usernames in your tenant.

## Known gaps
- **Low and slow sprays** that stay under 10 accounts an hour. Covered by the `gap_low_and_slow` test, which expects no alert on purpose. A 24 hour version with a lower threshold is the follow-up detection.
- **Distributed sprays** across many IPs. Grouping by IP can't see them. Group by password failure timing or user agent instead.
- Sign-ins that never reach Entra ID (federated domains authenticating on premises) aren't in `SigninLogs`.

## Lab validation
Generate failures in a lab tenant with test accounts only, never real users, and run `query.kql` in Log Analytics. Record what you saw in the PR.
