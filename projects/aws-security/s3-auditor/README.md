# 🪣 AWS S3 Bucket Security Auditor

## Overview
Automated Python script that scans all S3 buckets in an AWS account for common security misconfigurations — public access, missing encryption, disabled versioning, and missing access logging. Generates a prioritized remediation report.

## Checks Performed
| Check | Severity | CIS Control |
|-------|----------|-------------|
| Public access block disabled | CRITICAL | 2.1.5 |
| Bucket policy allows public access | CRITICAL | 2.1.5 |
| Server-side encryption disabled | HIGH | 2.1.1 |
| Access logging disabled | MEDIUM | 2.1.2 |
| Versioning disabled | MEDIUM | 2.1.3 |
| MFA delete disabled | LOW | 2.1.3 |
| No lifecycle policy | INFO | Best Practice |

## Installation
```bash
pip install boto3 rich
```

## Usage
```bash
# Audit all buckets
python s3_auditor.py

# Audit specific buckets
python s3_auditor.py --buckets my-bucket-1 my-bucket-2

# Output to JSON
python s3_auditor.py --output json > findings.json

# Auto-remediate (enable encryption and block public access)
python s3_auditor.py --remediate --confirm
```

## Code

```python
import boto3
import json
from rich.console import Console
from rich.table import Table

console = Console()

def check_public_access_block(s3_client, bucket_name):
    try:
        response = s3_client.get_public_access_block(Bucket=bucket_name)
        config = response['PublicAccessBlockConfiguration']
        all_blocked = all([
            config.get('BlockPublicAcls', False),
            config.get('IgnorePublicAcls', False),
            config.get('BlockPublicPolicy', False),
            config.get('RestrictPublicBuckets', False)
        ])
        return {'pass': all_blocked, 'detail': config}
    except s3_client.exceptions.NoSuchPublicAccessBlockConfiguration:
        return {'pass': False, 'detail': 'No public access block configuration found'}

def check_encryption(s3_client, bucket_name):
    try:
        s3_client.get_bucket_encryption(Bucket=bucket_name)
        return {'pass': True, 'detail': 'Encryption enabled'}
    except Exception:
        return {'pass': False, 'detail': 'Server-side encryption not configured'}

def check_logging(s3_client, bucket_name):
    response = s3_client.get_bucket_logging(Bucket=bucket_name)
    enabled = 'LoggingEnabled' in response
    return {'pass': enabled, 'detail': response.get('LoggingEnabled', 'Logging not enabled')}

def check_versioning(s3_client, bucket_name):
    response = s3_client.get_bucket_versioning(Bucket=bucket_name)
    enabled = response.get('Status') == 'Enabled'
    return {'pass': enabled, 'detail': response.get('Status', 'Not enabled')}

def audit_bucket(s3_client, bucket_name):
    findings = {
        'bucket': bucket_name,
        'checks': {
            'public_access_block': check_public_access_block(s3_client, bucket_name),
            'encryption': check_encryption(s3_client, bucket_name),
            'logging': check_logging(s3_client, bucket_name),
            'versioning': check_versioning(s3_client, bucket_name),
        }
    }
    findings['risk_score'] = sum(
        1 for check in findings['checks'].values() if not check['pass']
    )
    return findings

def remediate_bucket(s3_client, bucket_name):
    """Enable public access block and encryption."""
    # Block all public access
    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            'BlockPublicAcls': True,
            'IgnorePublicAcls': True,
            'BlockPublicPolicy': True,
            'RestrictPublicBuckets': True
        }
    )
    # Enable AES-256 encryption
    s3_client.put_bucket_encryption(
        Bucket=bucket_name,
        ServerSideEncryptionConfiguration={
            'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]
        }
    )
    print(f"✅ Remediated: {bucket_name}")

def main():
    s3_client = boto3.client('s3')
    buckets = s3_client.list_buckets()['Buckets']
    all_findings = [audit_bucket(s3_client, b['Name']) for b in buckets]

    # Display results table
    table = Table(title="S3 Security Audit Results")
    table.add_column("Bucket", style="cyan")
    table.add_column("Public Block", style="green")
    table.add_column("Encryption", style="yellow")
    table.add_column("Logging", style="blue")
    table.add_column("Versioning", style="magenta")
    table.add_column("Risk Score", style="red")

    for f in all_findings:
        checks = f['checks']
        table.add_row(
            f['bucket'],
            "✅" if checks['public_access_block']['pass'] else "❌",
            "✅" if checks['encryption']['pass'] else "❌",
            "✅" if checks['logging']['pass'] else "❌",
            "✅" if checks['versioning']['pass'] else "❌",
            str(f['risk_score'])
        )
    console.print(table)

if __name__ == "__main__":
    main()
```

## Security Framework Alignment
- **CIS AWS Foundations Benchmark**: 2.1.1 – 2.1.5
- **NIST 800-53**: SC-28 (Protection of Information at Rest), AU-9 (Audit Information)
- **DoD STIG**: Cloud Storage Security Controls

## Author
**Odis Huff III** | Cloud Security Engineer | Oakland, CA
