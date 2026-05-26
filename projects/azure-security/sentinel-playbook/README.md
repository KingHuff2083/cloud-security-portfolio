# 🛡️ Azure Sentinel SIEM Playbook — Automated Incident Response

## Overview
A collection of Microsoft Sentinel (SIEM) playbooks built with Azure Logic Apps that automate detection, triage, and response for common cloud security incidents. Includes KQL detection rules and automated notification workflows.

## Playbooks Included

| Playbook | Trigger | Response Action |
|----------|---------|-----------------|
| Brute Force Detection | 10+ failed logins in 5 min | Block IP, alert SOC, create incident |
| Privileged Role Assignment | New Owner/Contributor added | Alert admin, require approval |
| Suspicious Sign-in | Sign-in from new country | Require MFA, suspend if unconfirmed |
| Malware Detected | Defender alert fired | Isolate VM, snapshot disk, alert team |
| Data Exfiltration Alert | Unusual outbound data | Block storage account, alert, quarantine |

## KQL Detection Rules

### Brute Force Detection
```kql
SecurityEvent
| where EventID == 4625  // Failed logon
| where TimeGenerated > ago(5m)
| summarize FailedAttempts = count(), 
            TargetAccounts = make_set(TargetUserName)
  by IpAddress, bin(TimeGenerated, 5m)
| where FailedAttempts >= 10
| project TimeGenerated, IpAddress, FailedAttempts, TargetAccounts
| extend AlertSeverity = "High"
```

### Suspicious Privileged Role Assignment
```kql
AuditLogs
| where OperationName contains "Add member to role"
| where TargetResources[0].modifiedProperties[0].newValue contains "Owner"
    or TargetResources[0].modifiedProperties[0].newValue contains "Contributor"
| project TimeGenerated, 
          InitiatedBy = InitiatedBy.user.userPrincipalName,
          Target = TargetResources[0].userPrincipalName,
          Role = TargetResources[0].modifiedProperties[0].newValue
| extend AlertSeverity = "High"
```

### Sign-in from New Country
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| summarize Countries = make_set(Location) by UserPrincipalName
| where array_length(Countries) > 1
| join kind=inner (
    SigninLogs
    | where TimeGenerated > ago(1h)
    | project UserPrincipalName, Location, IPAddress, TimeGenerated
) on UserPrincipalName
| where Location !in ("United States")
| project TimeGenerated, UserPrincipalName, Location, IPAddress
```

## Logic App — Automated IP Block Playbook

```json
{
  "definition": {
    "$schema": "https://schema.management.azure.com/schemas/2016-06-01/Microsoft.Logic.json",
    "triggers": {
      "Microsoft_Sentinel_alert": {
        "type": "ApiConnectionWebhook",
        "inputs": {
          "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
          "path": "/subscribe"
        }
      }
    },
    "actions": {
      "Get_alert_entities": {
        "type": "ApiConnection",
        "inputs": {
          "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } },
          "method": "post",
          "path": "/entities/ip"
        }
      },
      "Block_IP_in_NSG": {
        "type": "Http",
        "inputs": {
          "method": "PUT",
          "uri": "https://management.azure.com/subscriptions/@{variables('SubscriptionId')}/resourceGroups/@{variables('ResourceGroup')}/providers/Microsoft.Network/networkSecurityGroups/@{variables('NSGName')}/securityRules/BlockMaliciousIP",
          "body": {
            "properties": {
              "priority": 100,
              "protocol": "*",
              "access": "Deny",
              "direction": "Inbound",
              "sourceAddressPrefix": "@{body('Get_alert_entities')?['IpAddress']}",
              "destinationAddressPrefix": "*",
              "sourcePortRange": "*",
              "destinationPortRange": "*"
            }
          }
        }
      },
      "Send_Teams_Alert": {
        "type": "ApiConnection",
        "inputs": {
          "host": { "connection": { "name": "@parameters('$connections')['teams']['connectionId']" } },
          "method": "post",
          "path": "/v3/beta/teams/@{variables('TeamsChannelId')}/messages",
          "body": {
            "body": {
              "content": "🚨 SECURITY ALERT: Brute force IP @{body('Get_alert_entities')?['IpAddress']} has been automatically blocked."
            }
          }
        }
      }
    }
  }
}
```

## Deployment

```bash
# Deploy via Azure CLI
az deployment group create \
  --resource-group security-rg \
  --template-file sentinel-playbook.json \
  --parameters workspaceName=my-sentinel-workspace

# Import KQL detection rules
az sentinel alert-rule create \
  --resource-group security-rg \
  --workspace-name my-sentinel-workspace \
  --rule-name "BruteForceDetection" \
  --kind Scheduled \
  --query-frequency PT5M \
  --query-period PT5M
```

## Security Framework Alignment
- **NIST 800-61**: Incident Response
- **MITRE ATT&CK**: T1110 (Brute Force), T1078 (Valid Accounts), T1567 (Exfiltration)
- **DoD 8140**: Cyber Defense Analyst (511), Incident Responder (531)
- **Azure Security Benchmark**: IR-1 through IR-8

## Author
**Odis Huff III** | Cloud Security Engineer | Oakland, CA
