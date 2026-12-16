# Family of Client IDs (FoCI) OAuth Token Abuse Hunt

* **MITRE ATT&CK:** Defense Evasion — Use Alternate Authentication Material: Application Access Token (`T1550.001`)
* **Data Source:** Microsoft Entra ID (`AuditLogs`)
* **Severity:** High

---

## Attacker Behavior

Microsoft's **Family of Client IDs (FoCI)** is a legitimate single-sign-on feature that allows specific first-party Microsoft client applications to share refresh tokens. After obtaining a single refresh token (such as via Device Code phishing), an adversary can silently exchange that token across the FoCI app family without triggering additional MFA prompts—gaining broad delegated permissions across Microsoft Graph, Exchange Online, and SharePoint Online.

### Common FoCI Client Applications & Delegated Permissions Abused

| Client Application | Target Resource | Typical Delegated Permissions Observed |
| :--- | :--- | :--- |
| **Microsoft Office** | Microsoft Graph | `User.Read`, `Mail.Read`, `Mail.ReadWrite` |
| **Microsoft Teams** | Microsoft Graph | `User.Read`, `Mail.Read`, `Mail.ReadWrite`, `Files.Read.All` |
| **Microsoft Outlook** | Office 365 Exchange Online | `User.Read`, `Mail.Read`, `Mail.ReadWrite`, `Files.Read.All`, `Files.ReadWrite.All` |
| **OneDrive** | Office 365 SharePoint Online | `User.Read`, `Mail.Read`, `Mail.ReadWrite`, `Files.Read.All`, `Files.ReadWrite.All`, `Sites.Read.All` |
| **SharePoint** | Office 365 SharePoint Online | `User.Read`, `Mail.Read`, `Mail.ReadWrite`, `Files.Read.All`, `Files.ReadWrite.All`, `Sites.Read.All` |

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

1. **Identify Rapid Cross-App Consents:** Check if multiple first-party Microsoft applications (Office, Teams, Outlook, OneDrive, SharePoint) recorded `Consent to application` events with `ConsentType: FoCI` within seconds or minutes of each other.
2. **Correlate Source IP:** Compare `InitiatedByIP` against the user's normal corporate or residential IP baseline and check if it matches a recent `deviceCode` sign-in in `SigninLogs`.
3. **Audit Post-Consent Data Access:** Pivot to `OfficeActivity` using `InitiatedByIP` to hunt for high-volume `MailItemsAccessed` or `FileDownloaded` events enabled by the `Mail.Read` and `Files.Read.All` permissions.
4. **Revoke Refresh Tokens:** Immediately revoke all Entra ID refresh tokens (`Revoke-MgUserSignInSession`) for the compromised user to invalidate the entire shared FoCI token family.

---

## False Positives

* Legitimate users signing into newly provisioned laptops or mobile devices where multiple Microsoft 365 desktop/mobile apps initialize simultaneously from a trusted corporate IP.
