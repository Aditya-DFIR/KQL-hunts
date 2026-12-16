# Device Code Phishing Authentication Hunt

* **MITRE ATT&CK:** Credential Access — Steal Application Access Token (`T1528`)
* **Data Source:** Microsoft Entra ID (`SigninLogs`)
* **Severity:** High

---

## Attacker Behavior

Adversaries bypass traditional Multi-Factor Authentication (MFA) protections by tricking victims into authenticating via the **OAuth 2.0 Device Authorization Grant (`deviceCode`)** flow. The attacker generates a device code, sends a phishing lure containing the verification URL, and captures valid OAuth access and refresh tokens once the user approves the prompt on their trusted device.

---

## Hunting Query

```kql
SigninLogs
| where TimeGenerated > ago(30d)
| where AuthenticationProtocol == "deviceCode"
| where ResultType == 0
| project 
    TimeGenerated,
    UserPrincipalName,
    IPAddress,
    Location,
    AppDisplayName,
    ClientAppUsed,
    UserAgent
| sort by TimeGenerated desc
```

---

## Triage & Investigation Steps

1. **Validate Baseline:** Verify whether the `UserPrincipalName` legitimately uses headless CLI tools (such as Azure CLI or PowerShell) that rely on device code authentication.
2. **Inspect Source Context:** Review the `IPAddress`, `Location`, and `UserAgent` against the user's normal sign-in history.
3. **Pivot to OAuth Consents:** Check `AuditLogs` for suspicious application consents or Family of Client IDs (FoCI) token activity immediately following the sign-in.
4. **Check Post-Compromise Access:** Query `OfficeActivity` for anomalous file downloads or mailbox access originating from the same IP address.

---

## False Positives

* Developers or cloud administrators legitimately running `az login --use-device-code` from remote or headless Linux sessions.
* Shared meeting room devices or smart displays enrolling into Microsoft 365.
