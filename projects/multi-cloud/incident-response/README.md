# 🚨 Cloud Security Incident Response Runbook

## Overview
Standardized incident response playbooks for cloud security incidents across AWS, Azure, and GCP. Aligned with NIST 800-61 and DoD 8140 Incident Responder (531) work role.

---

## IR Phases (NIST 800-61)

```
1. PREPARATION → 2. DETECTION & ANALYSIS → 3. CONTAINMENT → 4. ERADICATION → 5. RECOVERY → 6. POST-INCIDENT
```

---

## Playbook 1: Compromised IAM Credentials (All Clouds)

### Detection Signals
- Unusual API calls from new regions/IPs
- Resources created outside normal patterns
- GuardDuty / Sentinel / SCC alert fired

### Immediate Actions (0–15 minutes)
```bash
# AWS — Disable compromised access key immediately
aws iam update-access-key \
  --access-key-id AKIAIOSFODNN7EXAMPLE \
  --status Inactive \
  --user-name compromised-user

# AWS — Attach deny-all policy
aws iam put-user-policy \
  --user-name compromised-user \
  --policy-name EmergencyDeny \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'

# Azure — Disable compromised user
az ad user update --id user@domain.com --account-enabled false

# GCP — Disable service account
gcloud iam service-accounts disable compromised-sa@project.iam.gserviceaccount.com
```

### Investigation (15–60 minutes)
```bash
# AWS — Pull CloudTrail logs for the compromised key
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAIOSFODNN7EXAMPLE \
  --start-time 2027-01-01T00:00:00Z \
  --output json > cloudtrail-investigation.json

# Azure — Query Sentinel for user activity
# KQL:
# AuditLogs | where InitiatedBy contains "compromised-user@domain.com" | last 24h

# GCP — Check audit logs
gcloud logging read \
  'protoPayload.authenticationInfo.principalEmail="compromised-sa@project.iam.gserviceaccount.com"' \
  --freshness=24h \
  --format=json > gcp-audit-investigation.json
```

### Containment Checklist
- [ ] Disable compromised credentials
- [ ] Identify all resources accessed/modified
- [ ] Snapshot affected instances for forensics
- [ ] Rotate all potentially exposed secrets
- [ ] Enable enhanced logging
- [ ] Notify security team and management

---

## Playbook 2: Ransomware / Malware Detected in Cloud VM

### Containment (Immediate)
```bash
# AWS — Isolate EC2 instance
# 1. Apply quarantine security group (deny all inbound/outbound)
aws ec2 create-security-group \
  --group-name QUARANTINE \
  --description "Quarantine — no inbound or outbound traffic"

aws ec2 modify-instance-attribute \
  --instance-id i-1234567890abcdef0 \
  --groups sg-quarantine-id

# 2. Take forensic snapshot before any changes
aws ec2 create-snapshot \
  --volume-id vol-1234567890abcdef0 \
  --description "FORENSIC-$(date +%Y%m%d-%H%M%S)-pre-remediation"

# Azure — Isolate VM
az network nic update \
  --resource-group myRG \
  --name myNIC \
  --network-security-group quarantine-nsg

# GCP — Isolate VM by removing network tags
gcloud compute instances remove-tags compromised-vm \
  --tags=allow-ssh,allow-http \
  --zone=us-central1-a
```

### Eradication
```bash
# Terminate compromised instance (after forensic snapshot)
aws ec2 terminate-instances --instance-ids i-1234567890abcdef0

# Launch clean replacement from golden AMI
aws ec2 run-instances \
  --image-id ami-golden-image-id \
  --instance-type t3.medium \
  --security-group-ids sg-secure-id \
  --subnet-id subnet-id
```

---

## Playbook 3: Data Exfiltration Alert

### Detection
- Large outbound data transfer detected
- Unusual S3/Blob/GCS download patterns
- DLP policy violation alert

### Immediate Response
```bash
# AWS — Block S3 bucket access immediately
aws s3api put-bucket-policy --bucket affected-bucket --policy '{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::affected-bucket/*"
  }]
}'

# Review what was accessed
aws s3api list-objects-v2 \
  --bucket affected-bucket \
  --query 'Contents[?LastModified>=`2027-01-01`]'
```

---

## Incident Severity Matrix

| Severity | Examples | Response Time | Escalation |
|----------|----------|---------------|------------|
| P1 — Critical | Active breach, ransomware, data exfil | 15 min | CISO + Legal immediately |
| P2 — High | Compromised credentials, public data | 1 hour | Security Manager |
| P3 — Medium | Misconfiguration, policy violation | 4 hours | Security Analyst |
| P4 — Low | Informational finding, audit gap | 24 hours | Team queue |

---

## Post-Incident Report Template

```markdown
## Incident Report: [INCIDENT-ID]

**Date:** YYYY-MM-DD
**Severity:** P[1-4]
**Cloud:** AWS / Azure / GCP / Multi-cloud
**Status:** Resolved

### Summary
[Brief description of what happened]

### Timeline
- HH:MM — Detection
- HH:MM — Containment
- HH:MM — Eradication
- HH:MM — Recovery
- HH:MM — Resolved

### Root Cause
[What caused the incident]

### Impact
[What was affected — data, systems, users]

### Remediation
[Steps taken to resolve]

### Lessons Learned
[What to improve]

### Action Items
- [ ] Action 1 — Owner — Due Date
- [ ] Action 2 — Owner — Due Date
```

## Framework Alignment
- **NIST 800-61 Rev 2**: Full IR lifecycle
- **DoD 8140**: Incident Responder (531), Cyber Defense Analyst (511)
- **MITRE ATT&CK**: Detection and response mapping
- **ISO 27035**: Information security incident management

## Author
**Odis Huff III** | Cloud Security Engineer | Oakland, CA
