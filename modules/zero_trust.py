"""
Zero-Trust Architecture (ZTA) Policy Enforcement Modeling Module
Implements continuous adaptive policy enforcement conforming to NIST SP 800-207.
Evaluates Identity, Role, Device Trust, and Contextual Permissions.
"""

from datetime import datetime

# Sample Multi-Cloud Enterprise SaaS Access Sessions to evaluate
SIMULATED_ACCESS_REQUESTS = [
    {
        "request_id": "REQ-ZT-89101",
        "user_identity": "admin.sarah@enterprisesaas.com",
        "user_role": "Cloud Infrastructure Lead",
        "cloud_provider": "AWS",
        "resource_accessed": "aws-s3-prod-customer-backups",
        "resource_sensitivity": "PII / Financial",
        "action_requested": "s3:GetObject",
        "device_info": {
            "device_id": "DEV-MAC-CORP-482",
            "device_type": "Corporate Laptop (macOS Sonoma)",
            "is_mdm_enrolled": True,
            "disk_encrypted": True,
            "antivirus_active": True,
            "os_patched": True
        },
        "context_info": {
            "source_ip": "198.51.100.45",
            "network_type": "Corporate Zero-Trust VPN",
            "geo_location": "United States (Virginia)",
            "mfa_verified": True,
            "time_of_access": "Business Hours (10:14 AM EST)"
        }
    },
    {
        "request_id": "REQ-ZT-89102",
        "user_identity": "contractor.alex@thirdparty-dev.io",
        "user_role": "External Support Contractor",
        "cloud_provider": "Azure",
        "resource_accessed": "sql-saas-tenant-catalog",
        "resource_sensitivity": "High (Multi-tenant Database)",
        "action_requested": "sql:ExecuteQuery",
        "device_info": {
            "device_id": "DEV-BYOD-WIN-901",
            "device_type": "Unmanaged Personal PC (Windows 10)",
            "is_mdm_enrolled": False,
            "disk_encrypted": False,
            "antivirus_active": False,
            "os_patched": False
        },
        "context_info": {
            "source_ip": "185.220.101.5",
            "network_type": "Public Coffee Shop Wi-Fi",
            "geo_location": "Romania (Anomalous Geo)",
            "mfa_verified": False,
            "time_of_access": "Off-Hours (02:40 AM)"
        }
    },
    {
        "request_id": "REQ-ZT-89103",
        "user_identity": "intern.kevin@enterprisesaas.com",
        "user_role": "Junior Frontend Intern",
        "cloud_provider": "GCP",
        "resource_accessed": "sa-data-pipeline@saas-multi.iam.gserviceaccount.com",
        "resource_sensitivity": "Critical (Root Organization Admin)",
        "action_requested": "iam.serviceAccounts.actAs",
        "device_info": {
            "device_id": "DEV-UBUNTU-CORP-109",
            "device_type": "Corporate Workstation (Ubuntu 24.04)",
            "is_mdm_enrolled": True,
            "disk_encrypted": True,
            "antivirus_active": True,
            "os_patched": True
        },
        "context_info": {
            "source_ip": "198.51.100.82",
            "network_type": "Corporate Zero-Trust VPN",
            "geo_location": "United States (California)",
            "mfa_verified": True,
            "time_of_access": "Business Hours (03:15 PM PST)"
        }
    },
    {
        "request_id": "REQ-ZT-89104",
        "user_identity": "billing-daemon@internal-service.local",
        "user_role": "Automated Billing Microservice",
        "cloud_provider": "Azure",
        "resource_accessed": "saasdatastore/tenant-telemetry-logs",
        "resource_sensitivity": "Confidential Telemetry",
        "action_requested": "blob:ReadTelemetry",
        "device_info": {
            "device_id": "SVC-CONTAINER-AZ-04",
            "device_type": "Azure Managed Identity Pod",
            "is_mdm_enrolled": True,
            "disk_encrypted": True,
            "antivirus_active": True,
            "os_patched": True
        },
        "context_info": {
            "source_ip": "10.240.0.18",
            "network_type": "VNet Private Subnet",
            "geo_location": "Internal VNet",
            "mfa_verified": True,
            "time_of_access": "Scheduled Cron Job"
        }
    },
    {
        "request_id": "REQ-ZT-89105",
        "user_identity": "unknown_actor@anonymized.tor",
        "user_role": "Unauthenticated Visitor",
        "cloud_provider": "GCP",
        "resource_accessed": "gs://saas-export-data-lake",
        "resource_sensitivity": "Critical (Data Lake Export)",
        "action_requested": "storage.objects.list",
        "device_info": {
            "device_id": "DEV-UNKNOWN-ANON",
            "device_type": "Tor Exit Node Proxy",
            "is_mdm_enrolled": False,
            "disk_encrypted": False,
            "antivirus_active": False,
            "os_patched": False
        },
        "context_info": {
            "source_ip": "192.42.116.16",
            "network_type": "Tor Anonymizing Relay",
            "geo_location": "Unknown Relay",
            "mfa_verified": False,
            "time_of_access": "Off-Hours"
        }
    },
    {
        "request_id": "REQ-ZT-89106",
        "user_identity": "auditor.elena@compliance-firm.com",
        "user_role": "External SOC2 Auditor",
        "cloud_provider": "AWS",
        "resource_accessed": "saas-multi-region-trail-eu",
        "resource_sensitivity": "Audit Logs",
        "action_requested": "cloudtrail:LookupEvents",
        "device_info": {
            "device_id": "DEV-THINKPAD-EXT-552",
            "device_type": "Managed Partner Laptop (Windows 11)",
            "is_mdm_enrolled": True,
            "disk_encrypted": True,
            "antivirus_active": True,
            "os_patched": False
        },
        "context_info": {
            "source_ip": "203.0.113.88",
            "network_type": "Residential ISP (Remote Work)",
            "geo_location": "Germany (Frankfurt)",
            "mfa_verified": True,
            "time_of_access": "Business Hours"
        }
    }
]


def evaluate_zero_trust_policy(req):
    """
    Evaluates an access request according to Zero-Trust Architecture Policy
    Enforcement Modeling (Identity, Role, Device Trust, Context).
    
    Returns:
    - identity_score (0-100)
    - role_score (0-100)
    - device_score (0-100)
    - context_score (0-100)
    - composite_trust_score (0-100)
    - decision (ALLOW, CHALLENGE_MFA, QUARANTINE_DEVICE, DENY)
    - reasoning (explanation)
    """
    dev = req.get("device_info", {})
    ctx = req.get("context_info", {})
    role = req.get("user_role", "")
    identity = req.get("user_identity", "")
    action = req.get("action_requested", "")
    sensitivity = req.get("resource_sensitivity", "")

    # 1. Identity Score Calculation (Weights: corporate email, MFA, account legitimacy)
    identity_score = 100
    if "@enterprisesaas.com" in identity or "internal-service" in identity:
        identity_score = 95
    elif "@compliance-firm.com" in identity:
        identity_score = 80
    elif "@thirdparty-dev.io" in identity:
        identity_score = 60
    else:
        identity_score = 10  # Untrusted / anonymous actor

    if not ctx.get("mfa_verified", False):
        identity_score = max(5, identity_score - 45)

    # 2. Device Trust Score Calculation (MDM, BitLocker/FileVault, AV, OS patch)
    device_checks = [
        dev.get("is_mdm_enrolled", False),
        dev.get("disk_encrypted", False),
        dev.get("antivirus_active", False),
        dev.get("os_patched", False)
    ]
    passed_device_checks = sum(1 for c in device_checks if c)
    device_score = int((passed_device_checks / 4.0) * 100)

    # 3. Role & Least Privilege Score Calculation
    role_score = 85
    # Intern attempting critical org admin
    if "Intern" in role and "Critical" in sensitivity:
        role_score = 15
    elif "Contractor" in role and ("Database" in sensitivity or "Financial" in sensitivity):
        role_score = 25
    elif "Auditor" in role and "Audit" in sensitivity:
        role_score = 90
    elif "Infrastructure Lead" in role:
        role_score = 95
    elif "Microservice" in role:
        role_score = 95
    elif "Unauthenticated" in role:
        role_score = 0

    # 4. Context & Network Posture Score Calculation
    context_score = 100
    network = ctx.get("network_type", "")
    if "Tor" in network:
        context_score = 5
    elif "Public Coffee Shop" in network:
        context_score = 30
    elif "Residential" in network:
        context_score = 75
    elif "Zero-Trust VPN" in network or "VNet" in network:
        context_score = 98

    if "Off-Hours" in ctx.get("time_of_access", ""):
        context_score = max(10, context_score - 20)

    # Composite Zero-Trust Architecture Score
    # NIST SP 800-207 multi-attribute calculation
    composite_trust_score = round(
        (0.35 * identity_score) +
        (0.25 * role_score) +
        (0.25 * device_score) +
        (0.15 * context_score),
        1
    )

    # Policy Decision Point (PDP) Logic
    if composite_trust_score >= 80 and device_score >= 75 and ctx.get("mfa_verified", False):
        decision = "ALLOW"
        reasoning = f"Continuous verification passed. Device trust is healthy ({device_score}%), identity confirmed via MFA, least-privilege role verified."
    elif composite_trust_score < 45 or identity_score < 30 or role_score < 25:
        decision = "DENY"
        reasoning = f"Strict zero-trust denial triggered. Low trust score ({composite_trust_score}%). High risk deviation detected in role privilege or untrusted identity."
    elif device_score < 50:
        decision = "QUARANTINE_DEVICE"
        reasoning = f"Device integrity breach. Unmanaged or unencrypted device ({device_score}%). Quarantining session and restricting access to isolation sandbox."
    else:
        decision = "CHALLENGE_MFA"
        reasoning = f"Conditional risk threshold reached ({composite_trust_score}%). Step-up FIDO2 hardware MFA and contextual re-authentication required."

    return {
        "identity_score": identity_score,
        "device_score": device_score,
        "role_score": role_score,
        "context_score": context_score,
        "composite_trust_score": composite_trust_score,
        "decision": decision,
        "reasoning": reasoning
    }


def evaluate_all_access_requests():
    """Evaluates all simulated access requests through the ZTA Policy Engine."""
    results = []
    for req in SIMULATED_ACCESS_REQUESTS:
        eval_result = evaluate_zero_trust_policy(req)
        merged = {**req, **eval_result}
        results.append(merged)
    return results
