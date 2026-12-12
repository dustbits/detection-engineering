# Credential added to an Entra ID application or service principal

| | |
|---|---|
| ATT&CK | T1098.001 Additional Cloud Credentials |
| Data | Entra ID `AuditLogs` |
| Severity | Medium, High for apps with privileged Graph permissions |
| Status | Experimental (starter example) |

## What it detects
A new client secret or certificate on an app registration (`Update application – Certificates and secrets management`) or on a service principal (`Add service principal credentials`).

## Triage
1. Who is `Initiator`, and do they own this app? An owner rotating their own app's secret is normal. A user who never touched the app is not.
2. What can the app do? Check its API permissions. Credentials on an app with `Mail.Read`, `Directory.ReadWrite.All` or similar are worth escalating.
3. Look for sign-ins by the service principal (`AADServicePrincipalSignInLogs`) after the change, especially from new IPs.
4. Service principal credentials are rarer than app registration credentials and are a known persistence trick. Weigh them higher.

## False positives
- Planned secret or certificate rotation by app owners.
- Automation that rotates credentials on a schedule. It runs as the same identity every time and is easy to allow list.

## Tuning
- Allow list rotation automation by initiator, not by app, so a stolen app owner account still alerts.
- Join to a list of high privilege apps and raise severity for those.

## Known gaps
- Federated identity credentials (workload identity federation) show up as a different change and aren't covered yet.
- Consent grants that give an existing app new permissions are a separate technique and need their own rule.

## Lab validation
Create a test app registration in a lab tenant, add a secret, and confirm the event and the `CredentialType` column.
