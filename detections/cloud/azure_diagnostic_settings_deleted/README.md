# Azure or Entra ID diagnostic setting deleted

| | |
|---|---|
| ATT&CK | T1562.008 Disable or Modify Cloud Logs |
| Data | `AzureActivity` |
| Severity | Medium, High for security relevant resources |
| Status | Experimental (starter example) |

## What it detects
A successful delete of a diagnostic setting on an Azure resource (`microsoft.insights`) or on Entra ID itself (`microsoft.aadiam`). Diagnostic settings are what send logs to Sentinel, so deleting one quietly removes visibility.

## Triage
1. Which resource lost logging? `_ResourceId` names it. Key vaults, Entra ID and firewalls matter most.
2. Was it a planned change? Look for a matching change ticket or pipeline run under the same `Caller`.
3. What did the `Caller` do just before and after? Deleting logs right before touching a key vault is the pattern to fear.

## False positives
- Resource decommissioning and logging changes made through infrastructure as code. These usually run as a known service principal.

## Tuning
- Allow list the deployment service principal by `Caller`, and keep alerting on humans.
- Only `Success` events alert. Azure also writes a `Start` event for the same operation, which would double every alert (see the negative test).

## Known gaps
- Edits that keep the setting but drop log categories (`/DIAGNOSTICSETTINGS/WRITE`) aren't covered. That needs a comparison of old and new settings.
- A pairing rule should watch for the table going quiet: a log source that stops sending is the other half of this detection.

## Lab validation
Create a diagnostic setting on a throwaway resource in a lab subscription, delete it, and confirm one alert, not two.
