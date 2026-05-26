# 🟢 GCP Security Command Center — Auto-Remediation Framework

## Overview
Configures Google Cloud Security Command Center (SCC) with custom notification policies and Cloud Functions that automatically remediate common security findings such as public storage buckets, firewall misconfigurations, and IAM policy violations.

## Architecture
```
GCP Security Command Center
        │
        ▼
Pub/Sub Notification Topic
        │
        ▼
Cloud Function (Auto-Remediation)
   ├── PUBLIC_BUCKET_ACL      → Remove allUsers ACL
   ├── OPEN_FIREWALL          → Restrict firewall rule
   ├── ADMIN_SERVICE_ACCOUNT  → Alert + remove binding
   └── Default                → Create Jira ticket + alert
        │
        ▼
Cloud Logging + Alerting Policy
```

## Auto-Remediation Cloud Function

```python
import base64
import json
import logging
from google.cloud import storage, compute_v1
from google.cloud import securitycenter_v1
import functions_framework

logger = logging.getLogger(__name__)

@functions_framework.cloud_event
def remediate_scc_finding(cloud_event):
    """Triggered by SCC finding published to Pub/Sub."""
    # Decode Pub/Sub message
    pubsub_message = base64.b64decode(cloud_event.data["message"]["data"])
    finding_data = json.loads(pubsub_message)
    
    finding = finding_data.get('finding', {})
    category = finding.get('category', '')
    resource_name = finding.get('resourceName', '')
    
    logger.info(f"Processing SCC finding: {category} on {resource_name}")
    
    # Route to appropriate remediation
    if category == 'PUBLIC_BUCKET_ACL':
        remediate_public_bucket(resource_name)
    elif category == 'OPEN_FIREWALL':
        remediate_open_firewall(finding)
    elif category == 'ADMIN_SERVICE_ACCOUNT':
        alert_admin_service_account(finding)
    else:
        create_incident_ticket(finding)

def remediate_public_bucket(resource_name):
    """Remove allUsers and allAuthenticatedUsers from bucket ACL."""
    bucket_name = resource_name.split('/')[-1]
    storage_client = storage.Client()
    bucket = storage_client.bucket(bucket_name)
    
    # Remove public access
    policy = bucket.get_iam_policy()
    members_to_remove = []
    for binding in policy.bindings:
        for member in binding['members']:
            if member in ['allUsers', 'allAuthenticatedUsers']:
                members_to_remove.append((binding['role'], member))
    
    for role, member in members_to_remove:
        policy.bindings = [
            b for b in policy.bindings
            if not (b['role'] == role and member in b['members'])
        ]
    
    bucket.set_iam_policy(policy)
    
    # Also enable uniform bucket-level access
    bucket.iam_configuration.uniform_bucket_level_access_enabled = True
    bucket.patch()
    
    logger.info(f"✅ Remediated public bucket: {bucket_name}")

def remediate_open_firewall(finding):
    """Restrict overly permissive firewall rules (0.0.0.0/0)."""
    resource = finding.get('resourceName', '')
    project_id = resource.split('/')[4]
    rule_name = resource.split('/')[-1]
    
    compute_client = compute_v1.FirewallsClient()
    firewall = compute_client.get(project=project_id, firewall=rule_name)
    
    # Log the finding — don't auto-delete firewall rules
    # (too risky without human review); create alert instead
    logger.warning(f"⚠️ Open firewall rule detected: {rule_name} in {project_id}")
    logger.warning(f"Manual review required: {firewall.source_ranges}")
    
    # Tag the resource for review
    send_security_alert(
        title=f"Open Firewall Rule: {rule_name}",
        severity="HIGH",
        message=f"Firewall rule {rule_name} allows traffic from {firewall.source_ranges}. Manual remediation required.",
        project=project_id
    )

def send_security_alert(title, severity, message, project):
    """Send alert to security team via Cloud Monitoring."""
    from google.cloud import monitoring_v3
    client = monitoring_v3.AlertPolicyServiceClient()
    logger.info(f"ALERT [{severity}] {title}: {message} (Project: {project})")

def create_incident_ticket(finding):
    """Create an incident ticket for findings requiring manual review."""
    logger.info(f"Creating incident ticket for finding: {finding.get('category')}")
    # In production: integrate with Jira, PagerDuty, or ServiceNow
```

## Terraform Deployment

```hcl
# main.tf — SCC Notification + Pub/Sub setup

resource "google_scc_notification_config" "security_findings" {
  config_id    = "security-auto-remediation"
  organization = var.org_id
  description  = "Auto-remediation notification for critical SCC findings"
  pubsub_topic = google_pubsub_topic.scc_findings.id

  streaming_config {
    filter = "severity = \"CRITICAL\" OR severity = \"HIGH\" AND state = \"ACTIVE\""
  }
}

resource "google_pubsub_topic" "scc_findings" {
  name    = "scc-security-findings"
  project = var.project_id

  message_retention_duration = "86600s"
}

resource "google_cloudfunctions2_function" "remediation" {
  name     = "scc-auto-remediation"
  location = "us-central1"
  project  = var.project_id

  build_config {
    runtime     = "python311"
    entry_point = "remediate_scc_finding"
    source {
      storage_source {
        bucket = google_storage_bucket.function_source.name
        object = google_storage_bucket_object.function_zip.name
      }
    }
  }

  service_config {
    max_instance_count = 10
    available_memory   = "256M"
    timeout_seconds    = 60
    service_account_email = google_service_account.remediation_sa.email
  }

  event_trigger {
    trigger_region = "us-central1"
    event_type     = "google.cloud.pubsub.topic.v1.messagePublished"
    pubsub_topic   = google_pubsub_topic.scc_findings.id
    retry_policy   = "RETRY_POLICY_RETRY"
  }
}
```

## Deployment Steps

```bash
# 1. Set up GCP project
gcloud config set project YOUR_PROJECT_ID

# 2. Enable required APIs
gcloud services enable \
  securitycenter.googleapis.com \
  pubsub.googleapis.com \
  cloudfunctions.googleapis.com \
  cloudlogging.googleapis.com

# 3. Deploy with Terraform
terraform init
terraform plan
terraform apply

# 4. Test the function
gcloud pubsub topics publish scc-security-findings \
  --message='{"finding":{"category":"PUBLIC_BUCKET_ACL","resourceName":"//storage.googleapis.com/projects/test-project/buckets/test-bucket"}}'
```

## Security Framework Alignment
- **CIS GCP Benchmark**: 5.1 (IAM), 5.2 (Storage), 3.6 (Firewall)
- **NIST 800-53**: SI-7 (Software Integrity), CM-7 (Least Functionality)
- **MITRE ATT&CK for Cloud**: T1530 (Data from Cloud Storage)
- **DoD 8140**: Systems Security Analyst (461)

## Author
**Odis Huff III** | Cloud Security Engineer | Oakland, CA
