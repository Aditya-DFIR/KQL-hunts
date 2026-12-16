# Unauthorized Entra ID Application Modification Hunt

* **MITRE ATT&CK:** Persistence — Account Manipulation: Additional Cloud Credentials (`T1098.001`)
* **Data Source:** Microsoft 365 / Entra ID (`OfficeActivity` / `AuditLogs`)
* **Severity:** High

---

## Attacker Behavior

After gaining privileged access in Entra ID, adversaries modify existing application registrations (`Update application.`) to add rogue client secrets, certificates, or API permissions. This provides durable, non-interactive backdoor access to cloud resources and mailboxes even if compromised user passwords are reset.

---

## Hunting Query

```kql
OfficeActivity
| where TimeGenerated > ago(30d)
| where Operation == "Update application."
| extend ParsedAudit = parse_json(AuditData)
| extend TargetAppID = tostring(parse_json(tostring(ParsedAudit.Target))[3].ID)
| extend CreationTime = tostring(ParsedAudit.CreationTime)
| project 
    TimeGenerated,
    CreationTime,
    UserId,
    ClientIP,
    TargetAppID,
    AuditData
| sort by TimeGenerated desc
```

---

## Triage & Investigation Steps

1. **Identify Modified Properties:** Inspect `AuditData` (or cross-reference `AuditLogs` for `Add service principal credentials` / `Update application`) to determine whether a new secret, certificate, or redirect URI was added.
2. **Verify Change Authorization:** Confirm with the `UserId` (application owner or administrator) whether the modification was part of an approved deployment.
3. **Check App Activity:** Query `OfficeActivity` (`MailItemsAccessed`) and `AADServicePrincipalSignInLogs` using `TargetAppID` to see if the modified application immediately began accessing data from an external IP.
4. **Remove Rogue Credentials:** Delete any unauthorized client secrets or certificates from the App Registration in Entra ID and rotate legitimate keys.

---

## False Positives

* Routine DevOps CI/CD pipelines or cloud administrators rotating expiring client secrets and certificates on internal enterprise applications.
