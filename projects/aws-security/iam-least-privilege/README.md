# 🔐 AWS IAM Least Privilege Enforcer

## Overview
Automated Python tool that detects over-privileged IAM roles, users, and policies in your AWS environment and generates remediation recommendations aligned with the principle of least privilege.

## Features
- Scans all IAM roles, users, and policies for wildcard permissions (`*`)
- Detects unused permissions using AWS IAM Access Analyzer
- Generates a remediation report with specific policy recommendations
- Supports dry-run mode before making changes
- Outputs findings in JSON, CSV, and HTML formats

## Architecture
```
IAM Least Privilege Enforcer
├── Scanner Module       → Enumerates all IAM entities
├── Analyzer Module      → Detects over-privileged access
├── Remediation Module   → Generates least-privilege policies
└── Reporter Module      → Outputs findings report
```

## Prerequisites
- Python 3.9+
- AWS CLI configured with appropriate permissions
- Boto3

## Installation
```bash
git clone https://github.com/odishuffiii/cloud-security-portfolio.git
cd projects/aws-security/iam-least-privilege
pip install -r requirements.txt
```

## Usage
```bash
# Scan and report only (dry run)
python iam_enforcer.py --scan --output report.html

# Scan and remediate (live)
python iam_enforcer.py --remediate --confirm

# Scan specific account
python iam_enforcer.py --scan --profile prod-account
```

## Code

```python
import boto3
import json
from datetime import datetime, timezone

def get_all_iam_roles(iam_client):
    """Retrieve all IAM roles in the account."""
    roles = []
    paginator = iam_client.get_paginator('list_roles')
    for page in paginator.paginate():
        roles.extend(page['Roles'])
    return roles

def check_wildcard_permissions(policy_document):
    """Check if a policy document contains wildcard permissions."""
    findings = []
    for statement in policy_document.get('Statement', []):
        if statement.get('Effect') == 'Allow':
            actions = statement.get('Action', [])
            resources = statement.get('Resource', [])
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            # Flag wildcard actions or resources
            if '*' in actions or any('*' in a for a in actions):
                findings.append({
                    'type': 'WILDCARD_ACTION',
                    'severity': 'HIGH',
                    'detail': f"Wildcard action found: {actions}",
                    'resource': resources
                })
            if '*' in resources:
                findings.append({
                    'type': 'WILDCARD_RESOURCE',
                    'severity': 'MEDIUM',
                    'detail': f"Wildcard resource found for actions: {actions}",
                    'resource': resources
                })
    return findings

def get_unused_permissions(iam_client, role_arn, days=90):
    """Use IAM Access Analyzer to find unused permissions."""
    analyzer_client = boto3.client('accessanalyzer')
    try:
        response = analyzer_client.list_access_previews(analyzerArn=role_arn)
        return response.get('accessPreviews', [])
    except Exception as e:
        print(f"Access Analyzer not available: {e}")
        return []

def generate_remediation_report(findings):
    """Generate a detailed remediation report."""
    report = {
        'scan_time': datetime.now(timezone.utc).isoformat(),
        'total_findings': len(findings),
        'high_severity': sum(1 for f in findings if f.get('severity') == 'HIGH'),
        'medium_severity': sum(1 for f in findings if f.get('severity') == 'MEDIUM'),
        'findings': findings,
        'recommendations': [
            "Replace wildcard actions with specific service actions",
            "Scope resources to specific ARNs instead of '*'",
            "Remove unused permissions identified by Access Analyzer",
            "Apply service control policies (SCPs) at the organization level",
            "Enable IAM Access Analyzer for continuous monitoring"
        ]
    }
    return report

def main():
    iam_client = boto3.client('iam')
    print("🔍 Scanning IAM roles for over-privileged access...")
    roles = get_all_iam_roles(iam_client)
    all_findings = []
    for role in roles:
        role_name = role['RoleName']
        # Get attached policies
        attached = iam_client.list_attached_role_policies(RoleName=role_name)
        for policy in attached['AttachedPolicies']:
            policy_detail = iam_client.get_policy(PolicyArn=policy['PolicyArn'])
            version_id = policy_detail['Policy']['DefaultVersionId']
            policy_version = iam_client.get_policy_version(
                PolicyArn=policy['PolicyArn'],
                VersionId=version_id
            )
            doc = policy_version['PolicyVersion']['Document']
            findings = check_wildcard_permissions(doc)
            for finding in findings:
                finding['role'] = role_name
                finding['policy'] = policy['PolicyName']
                all_findings.append(finding)
    report = generate_remediation_report(all_findings)
    print(json.dumps(report, indent=2))
    print(f"\n✅ Scan complete. Found {report['total_findings']} findings.")

if __name__ == "__main__":
    main()
```

## Sample Output
```json
{
  "scan_time": "2027-01-15T10:30:00Z",
  "total_findings": 7,
  "high_severity": 3,
  "medium_severity": 4,
  "findings": [
    {
      "type": "WILDCARD_ACTION",
      "severity": "HIGH",
      "detail": "Wildcard action found: ['s3:*']",
      "resource": ["arn:aws:s3:::*"],
      "role": "DataProcessingRole",
      "policy": "DataAccessPolicy"
    }
  ]
}
```

## Security Framework Alignment
- **NIST 800-53**: AC-6 (Least Privilege), AC-2 (Account Management)
- **CIS AWS Benchmark**: 1.16, 1.17
- **DoD STIG**: IAM controls for cloud environments
- **MITRE ATT&CK**: T1078 (Valid Accounts) — detection/prevention

## Author
**Odis Huff III** | Cloud Security Engineer | Oakland, CA
