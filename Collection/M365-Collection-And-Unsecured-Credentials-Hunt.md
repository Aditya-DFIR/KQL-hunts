# M365 Data Collection & Unsecured Credentials in Files Hunt

* **MITRE ATT&CK:** Collection — Email Collection (`T1114.002`), Data from Cloud Storage (`T1530`), & Credential Access — Credentials In Files (`T1552.001`)
* **Data Source:** Microsoft 365 Unified Audit Log (`OfficeActivity`)
* **Severity:** High

---

## Attacker Behavior

After hijacking an M365 session via stolen OAuth tokens, adversaries abuse `Mail.Read` and `Files.Read.All` permissions to rapidly harvest emails (`MailItemsAccessed`) and download sensitive documents (`FileDownloaded`) from SharePoint Online and OneDrive. Attackers specifically search for spreadsheets, scripts, or backup documents containing cleartext service account credentials to pivot from user-level M365 access into privileged cloud infrastructure.

### High-Risk File & Collection Indicators

| Audit Operation / Artifact | Description | Attacker Objective |
| :--- | :--- | :--- |
| **`MailItemsAccessed`** | Programmatic or web-based access to mailbox items | Recon for sensitive communications & password resets |
| **`FileDownloaded`** | Bulk download of SharePoint/OneDrive files | Exfiltration of sensitive data and internal documentation |
| **`.xlsx` / `.csv` / `.txt` Credential Files** | Files containing `password`, `secret`, `backup`, or `svc` keywords | Harvesting service account credentials for lateral movement |

---

## Hunting Query

```kql
OfficeActivity
| where TimeGenerated > ago(30d)
| where Operation in ("FileDownloaded", "MailItemsAccessed")
| extend SourceFileName = tostring(parse_json(AuditData).SourceFileName)
| extend ClientIP = tostring(parse_json(AuditData).ClientIP)
| where SourceFileName has_any ("password", "credential", "backup", "secret", "svc", "admin")
    or Operation == "MailItemsAccessed"
| summarize 
    EventCount = count(),
    FilesAccessed = make_set(SourceFileName, 25)
    by UserId, ClientIP, Operation
| sort by EventCount desc
```

---

## Triage & Investigation Steps

1. **Quantify Collection Volume:** Group `FileDownloaded` and `MailItemsAccessed` events by `ClientIP` and `UserId` to identify abnormal spikes in mailbox and SharePoint access from suspicious IPs.
2. **Identify Exposed Credential Files:** Inspect the `SourceFileName` and `ObjectId` fields of downloaded files for naming patterns indicating stored secrets or service account backups.
3. **Trace Compromised Service Accounts:** Extract any service accounts named in downloaded files and immediately query `SigninLogs` and `AzureActivity` for subsequent logins using those accounts.
4. **Quarantine & Rotate Secrets:** Delete the unsecured credential file from SharePoint/OneDrive and immediately rotate passwords or secrets for every account listed inside it.

---

## False Positives

* Automated enterprise backup solutions, DLP scanners, or eDiscovery exports performing scheduled bulk reads across SharePoint sites and user mailboxes from authorized service IPs.
