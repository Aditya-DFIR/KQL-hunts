# Family of Client IDs (FoCI) OAuth Token Abuse Hunt

* **MITRE ATT&CK:** Defense Evasion — Use Alternate Authentication Material: Application Access Token (`T1550.001`)
* **Data Source:** Microsoft Entra ID (`AuditLogs`)
* **Severity:** High

---

## Attacker Behavior

Microsoft's **Family of Client IDs (FoCI)** allows specific first-party Microsoft applications (such as Microsoft Office, Teams, Outlook, OneDrive, and SharePoint) to share refresh tokens. After obtaining a single refresh token via phishing, an adversary can silently request access tokens for other apps in the FoCI family—gaining broad Microsoft Graph, Exchange Online, and SharePoint Online permissions without triggering additional MFA prompts.

---

## Hunting Query

```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has "Consent to application"
| extend InitiatedByIP = tostring(InitiatedBy.user.ipAddress)
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| where tostring(AdditionalDetails) has "FoCI"
| project 
    TimeGenerated,
    Actor,
    InitiatedByIP,
    OperationName,
    TargetResources,
    AdditionalDetails
| sort by TimeGenerated desc
```

---

## Triage & Investigation Steps

1. **Inspect Consented Applications & Scopes:** Review `TargetResources` and `AdditionalDetails` to see which first-party apps and high-privilege scopes (`Mail.ReadWrite`, `Files.Read.All`, `Sites.Read.All`) were accessed.
2. **Correlate Source IP:** Compare `InitiatedByIP` against the user's known corporate or residential IP baseline.
3. **Audit Post-Consent Activity:** Pivot to `OfficeActivity` using `InitiatedByIP` to identify unauthorized email reads or SharePoint/OneDrive file downloads.
4. **Revoke Refresh Tokens:** Immediately revoke all Entra ID refresh tokens (`Revoke-MgUserSignInSession`) for the compromised user to invalidate the shared FoCI token family.

---

## False Positives

* Legitimate users signing into newly provisioned laptops or mobile devices where multiple Microsoft 365 desktop/mobile apps initialize simultaneously.

