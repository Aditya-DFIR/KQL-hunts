# Password Spraying to MFA Challenge Pivot Hunt

* **MITRE ATT&CK:** Credential Access — Password Spraying (`T1110.003`)
* **Data Source:** Microsoft Entra ID (`SigninLogs`)
* **Severity:** Medium–High

---

## Attacker Behavior

Adversaries conduct low-and-slow password spraying attacks across multiple accounts using common passwords, generating invalid username/password errors (`50126`). Once a valid password is guessed, Entra ID triggers a Multi-Factor Authentication prompt (`50076`). Identifying an IP address that transitions from `50126` failures to a `50076` prompt against a user pinpoints both the compromised credential and the attacker's infrastructure.

---

## Hunting Query

```kql
SigninLogs
| where TimeGenerated > ago(30d)
| where ResultType in ("50126", "50076")
| summarize 
    TotalAttempts = count(),
    ErrorCodesObserved = make_set(ResultType),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by UserPrincipalName, IPAddress, Location
| where array_length(ErrorCodesObserved) > 1
| sort by LastSeen desc
```

---

## Triage & Investigation Steps

1. **Confirm Error Sequence:** Filter `SigninLogs` for the flagged `UserPrincipalName` and `IPAddress` ordered chronologically to verify that `50126` attempts preceded the `50076` MFA prompt.
2. **Check for MFA Bypass:** Verify if the attacker later succeeded (`ResultType == 0`) from the same IP or switched to an MFA bypass method such as Device Code phishing.
3. **Evaluate Source Reputation:** Check whether the `IPAddress` belongs to a known VPN, residential proxy, or anomalous geographic location for that user.
4. **Enforce Password Reset:** If a valid password was confirmed via `50076`, immediately force a password reset and revoke active refresh tokens for the affected user.

---

## False Positives

* Legitimate users mistyping their password once or twice from a new network location before entering the correct password and completing MFA. (Filter for higher `TotalAttempts` thresholds in larger environments to reduce noise.)

