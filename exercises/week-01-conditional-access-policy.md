# Week 1: Conditional Access policy deleted or disabled

**ATT&CK:** T1556.009 Modify Authentication Process: Conditional Access Policies
**Table:** `AuditLogs`
**Time:** about 3 to 4 hours

## Why this one
Conditional Access is what enforces MFA and blocks risky sign-ins. An attacker with admin rights who wants to keep using a stolen session or a password without MFA will often disable or delete the policy in the way, do their work, and sometimes turn it back on. It's a short, high value rule with a real judgment call in it, which makes it a good first one.

## Your goal
A complete detection folder that passes `make check`:

```bash
make new CATEGORY=identity NAME=entra_conditional_access_policy_changed
```

## Steps

1. **Look at the data.** In your lab workspace, run:
   ```kql
   AuditLogs
   | where LoggedByService == "Conditional Access"
   | project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
   | take 50
   ```
   Then create a throwaway policy in your lab tenant, turn it on, switch it to report-only, turn it off, and delete it. Find each of those events. Note the exact `OperationName` values and where the policy state shows up.

2. **Decide what alerts.** Write your answers in the README before writing the rule:
   - Deleting a policy: alert?
   - Turning a policy off: alert?
   - Switching a policy to report-only: it still logs but no longer blocks. Alert?
   - Adding a user or group to a policy's exclusions: that also turns enforcement off for that person. Alert here, or is it a separate rule?

3. **Write the Sigma rule.** Match on `OperationName` and `Result`. For the state, nested fields inside `TargetResources` won't convert to KQL (try it and read the error), so match on `TargetResources|contains` and accept that Sigma is an approximation here.

4. **Write `query.kql`.** This is where you get precise: `mv-expand` the target, `parse_json` the `newValue` of the modified properties, and pull out the policy name, the old state and the new state. Add `Initiator` and `InitiatorIP`.

5. **Write the samples.** Build events by hand from the shapes you saw in step 1, with `contoso.com` names and `198.51.100.x` IPs. Never paste real events from a work tenant. You need at least:
   - one delete that alerts
   - one policy turned off that alerts
   - one ordinary update (a renamed policy, or a new app added to scope) that doesn't

6. **Fill in the README** using the other detections as the model, including Known gaps.

7. **Run it.** `python -m tools.run_tests conditional` until it passes, then `make check`.

## Done when
- [ ] `make check` passes (run `make lint` where you have internet access)
- [ ] Your answers to the four questions in step 2 are in the README, with the reason for each
- [ ] The KQL shows the old and new state of the policy
- [ ] At least one `known_gap` case, or a line in Known gaps saying why there isn't one

## Then send it over
Paste the folder (or the diff) into the chat. I'll review it the way a senior detection engineer would review a pull request: logic, noise, what it misses, and whether a responder could act on it.

## Stretch
Write a follow-up rule: a policy turned off and turned back on by the same person within an hour. That's the "do the work and cover tracks" pattern, and it needs either a Sigma correlation or a KQL self join.
