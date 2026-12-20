"""
Cloud Access Misconfiguration Detection Module
Evaluates multi-cloud (AWS, Azure, GCP) enterprise SaaS deployments
against zero-trust compliance benchmarks and security baselines.
"""

from datetime import datetime

# Simulated Cloud Infrastructure Asset Inventory for Multi-Cloud Enterprise SaaS Deployment
SIMULATED_RESOURCES = [
    # --- AWS Environment (SaaS Core Services) ---
    {
        "id": "aws-s3-prod-customer-backups",
        "cloud_provider": "AWS",
        "service": "Amazon S3",
        "resource_name": "saas-prod-customer-backups-bucket",
        "region": "us-east-1",
        "configuration": {
            "public_access_block": False,
            "acl": "public-read-write",
            "server_side_encryption": False,
            "contains_sensitive_data": True,
            "data_classification": "PII / Financial Records"
        },
        "description": "Enterprise customer tenant automated backups and database dumps."
    },
    {
        "id": "aws-iam-saas-backend-wildcard-role",
        "cloud_provider": "AWS",
        "service": "AWS IAM",
        "resource_name": "SaaSBackendMicroserviceRole",
        "region": "global",
        "configuration": {
            "policy_document": {"Effect": "Allow", "Action": "*", "Resource": "*"},
            "mfa_required": False,
            "trust_relationship": "ec2.amazonaws.com",
            "last_used_days": 2
        },
        "description": "IAM execution role for microservices with wildcard privileges."
    },
    {
        "id": "aws-sg-api-bastion-open-ssh",
        "cloud_provider": "AWS",
        "service": "Amazon EC2",
        "resource_name": "sg-saas-api-bastion-ssh",
        "region": "us-east-1",
        "configuration": {
            "inbound_rules": [
                {"protocol": "tcp", "port": 22, "cidr": "0.0.0.0/0"},
                {"protocol": "tcp", "port": 443, "cidr": "0.0.0.0/0"}
            ]
        },
        "description": "Production API Bastion host security group with SSH open to the internet."
    },
    {
        "id": "aws-cloudtrail-secondary-disabled",
        "cloud_provider": "AWS",
        "service": "AWS CloudTrail",
        "resource_name": "saas-multi-region-trail-eu",
        "region": "eu-central-1",
        "configuration": {
            "multi_region_enabled": False,
            "log_file_validation": False,
            "is_logging": False
        },
        "description": "CloudTrail audit logging in European disaster recovery region."
    },
    {
        "id": "aws-ebs-unencrypted-billing-db",
        "cloud_provider": "AWS",
        "service": "Amazon EBS",
        "resource_name": "vol-0e481b9487c9f-billing-cache",
        "region": "us-east-1",
        "configuration": {
            "encrypted": False,
            "kms_key_id": None,
            "volume_type": "gp3"
        },
        "description": "EBS storage volume attached to billing cache engine without encryption."
    },

    # --- Azure Environment (SaaS Tenant Identity & Storage) ---
    {
        "id": "azure-blob-telemetry-public",
        "cloud_provider": "Azure",
        "service": "Azure Blob Storage",
        "resource_name": "saasdatastore/tenant-telemetry-logs",
        "region": "eastus2",
        "configuration": {
            "allow_blob_public_access": True,
            "public_access_level": "Container",
            "https_traffic_only": True,
            "soft_delete_enabled": False
        },
        "description": "Tenant analytics and customer telemetry blob container."
    },
    {
        "id": "azure-keyvault-no-purge-protect",
        "cloud_provider": "Azure",
        "service": "Azure Key Vault",
        "resource_name": "kv-saas-prod-secrets",
        "region": "eastus2",
        "configuration": {
            "purge_protection_enabled": False,
            "soft_delete_enabled": False,
            "network_acls": "AllowAll"
        },
        "description": "Primary key vault holding enterprise JWT signing certs & API secrets."
    },
    {
        "id": "azure-sql-firewall-open",
        "cloud_provider": "Azure",
        "service": "Azure SQL Database",
        "resource_name": "sql-saas-tenant-catalog",
        "region": "westeurope",
        "configuration": {
            "firewall_rules": [
                {"name": "AllowAllAzureIPs", "start_ip": "0.0.0.0", "end_ip": "255.255.255.255"}
            ],
            "transparent_data_encryption": True
        },
        "description": "Multi-tenant tenant registry database with unrestricted firewall ingress."
    },
    {
        "id": "azure-ad-conditional-access-bypass",
        "cloud_provider": "Azure",
        "service": "Microsoft Entra ID (Azure AD)",
        "resource_name": "Policy-SaaS-Admin-ConditionalAccess",
        "region": "global",
        "configuration": {
            "device_compliance_enforced": False,
            "mfa_for_guests": False,
            "legacy_auth_blocked": False
        },
        "description": "Administrative Conditional Access policy allowing unmanaged personal devices."
    },
    {
        "id": "azure-appservice-http-allowed",
        "cloud_provider": "Azure",
        "service": "Azure App Service",
        "resource_name": "app-saas-billing-webhook",
        "region": "eastus2",
        "configuration": {
            "https_only": False,
            "min_tls_version": "1.0",
            "client_cert_enabled": False
        },
        "description": "SaaS billing integration webhook allowing unencrypted HTTP traffic."
    },

    # --- GCP Environment (SaaS ML / Analytics Pipeline) ---
    {
        "id": "gcp-gcs-allauth-access",
        "cloud_provider": "GCP",
        "service": "Cloud Storage (GCS)",
        "resource_name": "gs://saas-export-data-lake",
        "region": "us-central1",
        "configuration": {
            "uniform_bucket_level_access": False,
            "iam_bindings": [
                {"role": "roles/storage.objectAdmin", "members": ["allAuthenticatedUsers"]}
            ],
            "versioning": False
        },
        "description": "Data lake bucket accessible to any authenticated Google identity."
    },
    {
        "id": "gcp-sa-org-admin-privilege",
        "cloud_provider": "GCP",
        "service": "Cloud IAM",
        "resource_name": "sa-data-pipeline@saas-multi.iam.gserviceaccount.com",
        "region": "global",
        "configuration": {
            "assigned_roles": ["roles/resourcemanager.organizationAdmin", "roles/owner"],
            "key_type": "user_managed_service_account_key",
            "key_age_days": 412
        },
        "description": "Analytics worker service account granted root Organization Admin roles."
    },
    {
        "id": "gcp-gke-legacy-metadata-endpoint",
        "cloud_provider": "GCP",
        "service": "Google Kubernetes Engine (GKE)",
        "resource_name": "gke-saas-prod-cluster-01",
        "region": "us-central1",
        "configuration": {
            "workload_identity_enabled": False,
            "private_cluster_enabled": False,
            "legacy_metadata_api": "ENABLED",
            "network_policy_enabled": False
        },
        "description": "Production Kubernetes cluster exposing legacy metadata endpoint to pods."
    },
    {
        "id": "gcp-logging-sink-disabled",
        "cloud_provider": "GCP",
        "service": "Cloud Logging",
        "resource_name": "sink-saas-security-audit-export",
        "region": "global",
        "configuration": {
            "is_disabled": True,
            "destination": "storage.googleapis.com/audit-vault",
            "filter": "logName:\"logs/cloudaudit.googleapis.com\""
        },
        "description": "Audit logging export sink disabled, creating a visibility blind spot."
    },
    {
        "id": "gcp-kms-rotation-stale",
        "cloud_provider": "GCP",
        "service": "Cloud KMS",
        "resource_name": "projects/saas-multi/locations/global/keyRings/saas-keys/cryptoKeys/app-key",
        "region": "global",
        "configuration": {
            "rotation_period_seconds": 63072000,  # 730 days
            "destroy_scheduled_duration": "86400s",
            "state": "ENABLED"
        },
        "description": "Cloud KMS crypto key rotation interval set to 2 years, violating CIS 90-day benchmark."
    }
]


def detect_misconfigurations():
    """
    Evaluates simulated cloud resources across AWS, Azure, and GCP
    against Zero-Trust & CIS Cloud Security benchmarks.
    Returns structured list of detected misconfigurations.
    """
    detected_issues = []
    
    for item in SIMULATED_RESOURCES:
        c = item["configuration"]
        provider = item["cloud_provider"]
        res_id = item["id"]
        res_name = item["resource_name"]
        service = item["service"]
        
        # --- AWS Detection Rules ---
        if provider == "AWS":
            if service == "Amazon S3":
                if c.get("public_access_block") is False or "public" in c.get("acl", ""):
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "S3 Public Read/Write Exposure on Sensitive Data",
                        "risk_level": "Critical",
                        "zero_trust_pillar": "Data & Access Boundary",
                        "details": f"Public access block disabled on bucket '{res_name}'. ACL grants public read/write to tenant PII.",
                        "recommendation": "Enable AWS S3 Block Public Access immediately and attach strict tenant-isolated bucket policy.",
                        "remediation_cost": 450.0,
                        "potential_loss": 85000.0,
                        "benchmark": "CIS AWS Benchmark 2.1.5 / NIST SP 800-207"
                    })
            elif service == "AWS IAM":
                policy = c.get("policy_document", {})
                if policy.get("Action") == "*" and policy.get("Resource") == "*":
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "IAM Wildcard Administrator Privileges (*:*)",
                        "risk_level": "High",
                        "zero_trust_pillar": "Identity & Least Privilege",
                        "details": f"Role '{res_name}' contains unrestricted wildcard permissions without boundary or MFA condition.",
                        "recommendation": "Enforce Least Privilege IAM policy scoped to specific SaaS microservice ARN actions.",
                        "remediation_cost": 300.0,
                        "potential_loss": 50000.0,
                        "benchmark": "NIST SP 800-207 Zero-Trust Least Privilege"
                    })
            elif service == "Amazon EC2":
                for rule in c.get("inbound_rules", []):
                    if rule.get("port") == 22 and rule.get("cidr") == "0.0.0.0/0":
                        detected_issues.append({
                            "resource_id": res_id,
                            "resource_name": res_name,
                            "cloud_provider": provider,
                            "service": service,
                            "misconfig_name": "Unrestricted Inbound SSH Access (0.0.0.0/0)",
                            "risk_level": "High",
                            "zero_trust_pillar": "Network Posture & Microsegmentation",
                            "details": f"Security group '{res_name}' permits SSH port 22 access from any global IP address.",
                            "recommendation": "Restrict SSH ingress to secure VPN gateway or replace with AWS Systems Manager Session Manager.",
                            "remediation_cost": 250.0,
                            "potential_loss": 40000.0,
                            "benchmark": "CIS AWS Benchmark 5.2"
                        })
            elif service == "AWS CloudTrail":
                if not c.get("is_logging") or not c.get("multi_region_enabled"):
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "CloudTrail Audit Logging Disabled in Active Region",
                        "risk_level": "Medium",
                        "zero_trust_pillar": "Continuous Visibility & Telemetry",
                        "details": f"Audit logging trail in region '{item.get('region')}' is stopped, preventing SIEM forensic capture.",
                        "recommendation": "Enable multi-region CloudTrail logging and forward audit logs to central S3 bucket.",
                        "remediation_cost": 150.0,
                        "potential_loss": 20000.0,
                        "benchmark": "CIS AWS Benchmark 3.1"
                    })
            elif service == "Amazon EBS":
                if not c.get("encrypted"):
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "Unencrypted Storage Volume at Rest",
                        "risk_level": "Low",
                        "zero_trust_pillar": "Data Encryption",
                        "details": f"Storage volume '{res_name}' is not encrypted with AWS KMS customer managed key.",
                        "recommendation": "Take snapshot, copy with KMS CMK encryption enabled, and remount to instance.",
                        "remediation_cost": 100.0,
                        "potential_loss": 8000.0,
                        "benchmark": "CIS AWS Benchmark 2.2.1"
                    })

        # --- Azure Detection Rules ---
        elif provider == "Azure":
            if service == "Azure Blob Storage":
                if c.get("allow_blob_public_access"):
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "Azure Blob Public Anonymous Access Enabled",
                        "risk_level": "High",
                        "zero_trust_pillar": "Data & Access Boundary",
                        "details": f"Container '{res_name}' allows anonymous internet reads for SaaS telemetry and logs.",
                        "recommendation": "Disable 'allowBlobPublicAccess' and utilize Azure Private Endpoints with SAS tokens.",
                        "remediation_cost": 200.0,
                        "potential_loss": 45000.0,
                        "benchmark": "CIS Azure Benchmark 3.1"
                    })
            elif service == "Azure Key Vault":
                if not c.get("purge_protection_enabled") or not c.get("soft_delete_enabled"):
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "Key Vault Purge Protection & Soft Delete Disabled",
                        "risk_level": "Critical",
                        "zero_trust_pillar": "Cryptographic Integrity",
                        "details": f"Key Vault '{res_name}' lacks purge protection; malicious actors can irrevocably destroy keys.",
                        "recommendation": "Enable purge protection and mandatory soft-delete retention window on key vaults.",
                        "remediation_cost": 180.0,
                        "potential_loss": 90000.0,
                        "benchmark": "CIS Azure Benchmark 8.4"
                    })
            elif service == "Azure SQL Database":
                for rule in c.get("firewall_rules", []):
                    if rule.get("start_ip") == "0.0.0.0" and rule.get("end_ip") == "255.255.255.255":
                        detected_issues.append({
                            "resource_id": res_id,
                            "resource_name": res_name,
                            "cloud_provider": provider,
                            "service": service,
                            "misconfig_name": "Azure SQL Firewall Configured with 0.0.0.0/0 Rule",
                            "risk_level": "Critical",
                            "zero_trust_pillar": "Network Posture & Microsegmentation",
                            "details": f"Database '{res_name}' firewall is configured with 0.0.0.0-255.255.255.255 ingress rule.",
                            "recommendation": "Remove 0.0.0.0 firewall rule, enforce Private Link, and require Entra ID authentication.",
                            "remediation_cost": 350.0,
                            "potential_loss": 110000.0,
                            "benchmark": "CIS Azure Benchmark 4.1.1"
                        })
            elif service == "Microsoft Entra ID (Azure AD)":
                if not c.get("device_compliance_enforced"):
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "Conditional Access Non-Compliant Device Bypass",
                        "risk_level": "High",
                        "zero_trust_pillar": "Device Trust & Context",
                        "details": f"Policy '{res_name}' fails to verify endpoint health, Intune compliance, or MDM state.",
                        "recommendation": "Require managed compliant devices and step-up FIDO2 MFA in Conditional Access policies.",
                        "remediation_cost": 280.0,
                        "potential_loss": 65000.0,
                        "benchmark": "NIST SP 800-207 Device Health Assertion"
                    })
            elif service == "Azure App Service":
                if not c.get("https_only"):
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "HTTP Unencrypted Traffic Permitted on Webhook",
                        "risk_level": "Medium",
                        "zero_trust_pillar": "Data Encryption in Transit",
                        "details": f"App service '{res_name}' allows plain unencrypted HTTP requests, risking eavesdropping.",
                        "recommendation": "Enforce 'HTTPS Only' flag and require minimum TLS version 1.3.",
                        "remediation_cost": 80.0,
                        "potential_loss": 15000.0,
                        "benchmark": "CIS Azure Benchmark 9.2"
                    })

        # --- GCP Detection Rules ---
        elif provider == "GCP":
            if service == "Cloud Storage (GCS)":
                for binding in c.get("iam_bindings", []):
                    if "allAuthenticatedUsers" in binding.get("members", []):
                        detected_issues.append({
                            "resource_id": res_id,
                            "resource_name": res_name,
                            "cloud_provider": provider,
                            "service": service,
                            "misconfig_name": "GCS Bucket Open to allAuthenticatedUsers",
                            "risk_level": "Critical",
                            "zero_trust_pillar": "Identity & Access Boundary",
                            "details": f"Bucket '{res_name}' grants permissions to allAuthenticatedUsers (any personal Gmail account).",
                            "recommendation": "Remove public IAM bindings and enforce Uniform Bucket-Level Access.",
                            "remediation_cost": 300.0,
                            "potential_loss": 95000.0,
                            "benchmark": "CIS GCP Benchmark 5.1"
                        })
            elif service == "Cloud IAM":
                roles = c.get("assigned_roles", [])
                if any("organizationAdmin" in r or "owner" in r for r in roles):
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "Service Account with Excessive Organization Admin Roles",
                        "risk_level": "Critical",
                        "zero_trust_pillar": "Identity & Least Privilege",
                        "details": f"Service account '{res_name}' has root roles/owner and stale credentials ({c.get('key_age_days')} days old).",
                        "recommendation": "Downgrade service account to role-scoped Workload Identity and rotate keys every 90 days.",
                        "remediation_cost": 320.0,
                        "potential_loss": 120000.0,
                        "benchmark": "CIS GCP Benchmark 1.4 / NIST SP 800-207"
                    })
            elif service == "Google Kubernetes Engine (GKE)":
                if not c.get("workload_identity_enabled") or c.get("legacy_metadata_api") == "ENABLED":
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "GKE Cluster Legacy Metadata API & Workload Identity Disabled",
                        "risk_level": "High",
                        "zero_trust_pillar": "Workload & Pod Microsegmentation",
                        "details": f"Cluster '{res_name}' permits pod SSRF token theft via legacy metadata endpoint v1beta1.",
                        "recommendation": "Enable GKE Workload Identity and block access to instance metadata endpoints.",
                        "remediation_cost": 290.0,
                        "potential_loss": 75000.0,
                        "benchmark": "CIS GKE Benchmark 6.2"
                    })
            elif service == "Cloud Logging":
                if c.get("is_disabled"):
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "GCP Cloud Audit Log Export Sink Disabled",
                        "risk_level": "Medium",
                        "zero_trust_pillar": "Continuous Visibility & Telemetry",
                        "details": f"Audit sink '{res_name}' is inactive, halting log streaming to ELK / SIEM security monitors.",
                        "recommendation": "Reactivate logging sink and configure automated alerting for sink modification.",
                        "remediation_cost": 120.0,
                        "potential_loss": 18000.0,
                        "benchmark": "CIS GCP Benchmark 2.1"
                    })
            elif service == "Cloud KMS":
                if c.get("rotation_period_seconds", 0) > 7776000:  # > 90 days
                    detected_issues.append({
                        "resource_id": res_id,
                        "resource_name": res_name,
                        "cloud_provider": provider,
                        "service": service,
                        "misconfig_name": "KMS Cryptographic Key Rotation Period Exceeds Baseline",
                        "risk_level": "Low",
                        "zero_trust_pillar": "Cryptographic Integrity",
                        "details": f"Key rotation period is {c.get('rotation_period_seconds') // 86400} days; standard requires <= 90 days.",
                        "recommendation": "Configure automatic 90-day rotation schedule for all Cloud KMS master keys.",
                        "remediation_cost": 90.0,
                        "potential_loss": 6000.0,
                        "benchmark": "CIS GCP Benchmark 1.10"
                    })

    return detected_issues
