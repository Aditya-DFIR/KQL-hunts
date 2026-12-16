# Device Code Phishing Authentication Hunt

* **MITRE ATT&CK:** T1528
* **Data Source:** `SigninLogs`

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
