# 05 — The Microsoft half: Sentinel + Entra ID + Defender (free E5 dev tenant)

Small footprint, disproportionate résumé value: this is where *Sentinel,
KQL, Defender, Entra ID, cloud* come from.

## Tenant
1. Get a free, renewable **Microsoft 365 E5 Developer** tenant
   (Microsoft 365 Developer Program).
2. In Azure, create a subscription (free trial / pay-as-you-go), a resource
   group, and a **Log Analytics workspace**.
3. Add **Microsoft Sentinel** onto that workspace.

## Connect data
- **Entra ID**: Sentinel → Data connectors → *Microsoft Entra ID* → connect
  **SignInLogs** and **AuditLogs**.
- **Defender for Endpoint** (optional, RAM permitting): onboard WS01 via the
  MDE onboarding script; connect the *Microsoft Defender XDR* connector.

## Three KQL analytics rules
Create as Scheduled analytics rules (Sentinel → Analytics → Create):
```kql
// 1. Impossible travel / atypical sign-in
SigninLogs
| where ResultType == 0
| summarize Countries=dcount(LocationDetails.countryOrRegion) by UserPrincipalName, bin(TimeGenerated, 1h)
| where Countries > 1

// 2. Burst of failed sign-ins (possible password spray)
SigninLogs
| where ResultType != 0
| summarize Failures=count() by UserPrincipalName, bin(TimeGenerated, 10m)
| where Failures > 10

// 3. New OAuth consent grant
AuditLogs
| where OperationName has "Consent to application"
```

## Defender Advanced Hunting
The rules in `detections/sentinel/defender_advanced_hunting.kql` run directly
in *Microsoft 365 Defender → Advanced hunting* against the `Device*` tables.

## Milestone
One Entra sign-in event in Sentinel *Logs*, and one analytics rule that
fires on a test sign-in. Screenshot it for the repo.
