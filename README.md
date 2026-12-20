# Cloud Access Misconfiguration Detection via Zero-Trust Architecture Policy Enforcement Modeling
### Applied to Multi-Cloud Enterprise SaaS Deployment (AWS | Microsoft Azure | Google Cloud Platform)
**Enhanced via Cost-Aware Adaptive Security Policy Optimization | Validated on Prometheus/Grafana + ELK Cloud Monitoring Stack**

---

## 📌 Project Overview & Title Information

- **Base Project Title:**  
  *Cloud Access Misconfiguration Detection via Zero-Trust Architecture Policy Enforcement Modeling, Applied to Multi-cloud Enterprise SaaS Deployment.*

- **Extended Title (For Implementation & Publication):**  
  *Cloud Access Misconfiguration Detection via Zero-Trust Architecture Policy Enforcement Modeling, Applied to Multi-cloud Enterprise SaaS Deployment — Enhanced via Cost-aware Adaptive Security Policy Optimization, Validated on Prometheus/Grafana + ELK cloud monitoring stack.*

- **Academic Context:**  
  Enterprise Cybersecurity & Cloud Computing Engineering Capstone Project. Conforms to NIST SP 800-207 Zero-Trust Architecture and CIS Multi-Cloud Security Benchmarks (IEEE / Springer / Elsevier literature 2023–2026).

---

## 🏛️ System Architecture

```text
+-----------------------------------------------------------------------------------------+
|                  MULTI-CLOUD ENTERPRISE SAAS DEPLOYMENT (SIMULATED)                     |
|                                                                                         |
|       [ AWS Cloud ]                    [ Azure Cloud ]                  [ GCP Cloud ]   |
|   - S3 Customer Backups (PII)      - Blob Storage SaaS Logs       - GCS Data Lake Lake  |
|   - IAM Wildcard Backend Role      - Key Vault Secret Store       - IAM Service Account |
|   - EC2 Bastion Security Group     - Azure SQL Tenant Catalog     - GKE Prod Cluster    |
|   - EBS Unencrypted Volumes        - Entra ID Conditional Access  - Cloud KMS Key Rings |
|   - CloudTrail Multi-Region Log    - App Service TLS Endpoints    - Cloud Logging Sink  |
+--------------------------------------------+--------------------------------------------+
                                             |
                                             v
+-----------------------------------------------------------------------------------------+
|                    ZERO-TRUST ARCHITECTURE POLICY DECISION POINT (PDP)                  |
|                                (NIST SP 800-207 ENGINE)                                 |
|                                                                                         |
|  [ 1. Identity Trust ]      [ 2. Role Least-Privilege ]    [ 3. Device Health & MDM ]   |
|  - MFA Verification         - Permission Scope             - BitLocker / FileVault      |
|  - Account Legitimacy       - Resource Sensitivity         - OS Security Patch Level    |
|  - Credential Age           - Task-bounded Actions         - Antivirus / EDR Posture    |
|                                                                                         |
|                         [ 4. Contextual & Environmental Risk ]                          |
|                         - Source IP & Geolocation Posture                               |
|                         - Network Classification (Zero-Trust VPN vs Public Wi-Fi/Tor)   |
|                         - Access Timestamp (Business Hours vs Anomalous Off-Hours)      |
+--------------------------------------------+--------------------------------------------+
                                             |
                                             v
+-----------------------------------------------------------------------------------------+
|             EXTENSION: COST-AWARE ADAPTIVE SECURITY POLICY OPTIMIZATION                 |
|                                                                                         |
|  - Expected Breach Loss (EBL): EBL = Potential Data Loss ($) x Exploit Probability (P)  |
|  - Remediation Cost (RC): Engineering Labor + Downtime + Automation Tooling             |
|  - Net Financial Protection: Net Benefit ($) = EBL - RC                                 |
|  - Return on Investment (ROI): ROI (%) = ((EBL - RC) / RC) x 100                        |
|  - Adaptive Decision: [IMMEDIATE_AUTO_ENFORCE | STEP_UP_MFA | QUARANTINE | SCHEDULE_PATCH] |
+--------------------------------------------+--------------------------------------------+
                                             |
                        +--------------------+--------------------+
                        |                                         |
                        v                                         v
+-----------------------------------------------+ +-----------------------------------------------+
|      PROMETHEUS / GRAFANA MONITORING STACK    | |            ELK SIEM AUDIT STACK               |
|  - Metric Endpoint: /metrics                  | |  - Elastic Common Schema (ECS): /api/elk-logs |
|  - Scrapes: Trust Score, Risk Index, ROI      | |  - SIEM Ingest for Security Forensics         |
+-----------------------------------------------+ +-----------------------------------------------+
                        |                                         |
                        +--------------------+--------------------+
                                             v
+-----------------------------------------------------------------------------------------+
|                CYBERSECURITY DASHBOARD & PDF AUDIT REPORTING SYSTEM                     |
|  - Flask Microframework + SQLite + Chart.js + Pure Python Multi-Page PDF Generator      |
+-----------------------------------------------------------------------------------------+
```

---

## 📂 Project Directory Structure

```text
Cloud_ZeroTrust_Project/
|
|-- app.py                     # Main Flask Application & REST API Routing
|-- database.db                # SQLite Database (Scans, Misconfigurations, ZTA Logs)
|-- requirements.txt           # Python Dependencies
|-- README.md                  # Detailed Documentation & Execution Guide
|
|-- templates/                 # Frontend HTML Templates
|   |-- index.html             # Project Overview & System Scope Landing Page
|   |-- dashboard.html         # Executive Security Dashboard with Chart.js Graphs
|   |-- alerts.html            # Misconfigurations List with Filter & Remediation
|   |-- reports.html           # Historical Audit Trails & Optimization Analysis
|   |-- printable_report.html  # Formal Printable Audit Report with Sign-off
|
|-- static/                    # Frontend Styling & Interactive Scripts
|   |-- style.css              # Cyber Dark-Mode Responsive CSS Stylesheet
|   |-- script.js              # Chart.js Integration, AJAX Scans & Remediation Logic
|
|-- modules/                   # Core Security & Architectural Engines
|   |-- misconfiguration.py    # Multi-Cloud Detection Rules (AWS, Azure, GCP)
|   |-- zero_trust.py          # NIST SP 800-207 Policy Enforcement Engine
|   |-- risk_analysis.py       # Cost-Aware Optimization, Prometheus/ELK Telemetry & PDF Engine
|
|-- reports/                   # Generated Official PDF Security Audit Reports
```

---

## ⚡ Core Features & Capabilities

1. **Multi-Cloud Misconfiguration Detection:**
   - Detects 15 realistic enterprise SaaS misconfigurations across **AWS**, **Microsoft Azure**, and **Google Cloud Platform (GCP)**.
   - Evaluates S3/Blob/GCS bucket public read/write ACLs, wildcard IAM roles (`*:*`), open SSH/SQL firewall rules (`0.0.0.0/0`), missing encryption at rest/transit, disabled audit logging, and unmanaged BYOD conditional access bypass.

2. **Zero-Trust Policy Enforcement (NIST SP 800-207):**
   - Implements a continuous **Policy Decision Point (PDP)** and **Policy Enforcement Point (PEP)**.
   - Computes a weighted Composite Trust Score (0–100%) across:
     - Identity Trust (35%)
     - Role & Least-Privilege (25%)
     - Device Health & Compliance (25%)
     - Environmental Context & Network (15%)
   - Dynamically enforces decisions: `ALLOW`, `CHALLENGE_MFA`, `QUARANTINE_DEVICE`, `DENY`.

3. **Extension: Cost-Aware Adaptive Security Policy Optimization:**
   - Computes Expected Breach Loss ($EBL$) based on vulnerability exploit probability.
   - Weighs potential data breach liability against engineering remediation costs ($RC$).
   - Computes Net Financial Benefit and Return on Investment (ROI %).
   - Dynamically prescribes optimal enforcement strategy to balance operational uptime with security posture.

4. **Real-World Test System Validation:**
   - **Prometheus Metrics Endpoint (`/metrics`):** Emits scrapable OpenMetrics for Grafana dashboards.
   - **ELK Stack Telemetry (`/api/elk-logs`):** Emits structured Elastic Common Schema (ECS) JSON logs for SIEM ingestion.

5. **Cybersecurity Executive Dashboard:**
   - Dark-mode responsive UI with glowing indicators, live pulse dots, and KPI metric cards.
   - Interactive Chart.js visualizations:
     - Severity distribution doughnut chart (Critical, High, Medium, Low)
     - Multi-cloud provider breakdown bar chart (AWS vs Azure vs GCP)
     - Zero-Trust PDP enforcement decision pie chart
     - Cost-benefit optimization comparison chart
   - Instant 1-click remediation with live AJAX status updating.

6. **Downloadable Official PDF Reports:**
   - Generates authentic multi-page PDF audit reports using a pure Python PDF engine (zero external compilation dependencies).
   - Includes Executive Summary, CIS benchmark table, PDP verification logs, cost optimization analysis, and academic examination sign-off attestation.

---

## 🚀 Installation & Execution Instructions

### Prerequisites
- Python 3.8 or higher installed on your computer.

### Step 1: Open Terminal / Command Prompt
Navigate to the project root directory:
```bash
cd Cloud_ZeroTrust_Project
```

### Step 2: Install Required Dependencies
Run the standard package installation:
```bash
pip install -r requirements.txt
```
*(Dependencies: Flask, Werkzeug, Jinja2)*

### Step 3: Run the Application
Start the Flask development server:
```bash
python app.py
```

### Step 4: Access the System in Your Browser
Open your favorite web browser and navigate to:
- **Project Overview & Home:** `http://127.0.0.1:5000/`
- **Security Dashboard:** `http://127.0.0.1:5000/dashboard`
- **Alerts & Misconfigurations:** `http://127.0.0.1:5000/alerts`
- **Audit Reports & Optimization:** `http://127.0.0.1:5000/reports`
- **Prometheus Scrape Endpoint:** `http://127.0.0.1:5000/metrics`
- **ELK Stack JSON Stream:** `http://127.0.0.1:5000/api/elk-logs`

---

## 📊 Simulated Data & Cloud Environments Disclaimer

This system is designed specifically for academic evaluation and cybersecurity research simulation. All cloud infrastructure assets (AWS S3, Azure Blob, GCP GCS, IAM roles, and device endpoints) utilize realistic simulated schemas and mock datasets representing multi-tenant enterprise SaaS topologies. The application does not require active cloud credentials or incur cloud provider billing.

---

## 🎓 Academic Viva & Presentation Q&A Reference

**Q1: Why is perimeter-based security insufficient in multi-cloud SaaS deployments?**  
*Answer:* In multi-cloud SaaS, workloads, microservices, and databases are distributed across AWS, Azure, and GCP. Attackers leveraging compromised credentials, insider threats, or overprivileged IAM roles easily bypass external perimeter firewalls. Zero-Trust Architecture enforces "Never Trust, Always Verify," checking every single request dynamically.

**Q2: What are the four core pillars evaluated by the Zero-Trust PDP?**  
*Answer:* (1) Cryptographic Identity Verification (MFA status, session validity), (2) Role-Based Least Privilege (requested action vs business need), (3) Device Health Posture (MDM enrollment, disk encryption, OS patch status), and (4) Contextual Risk (source IP, geographic anomaly, network classification).

**Q3: How does the Cost-Aware Adaptive Security Policy Optimization extension improve traditional ZTA?**  
*Answer:* Enforcing strict blocking or immediate manual patching on every detected issue can cause operational downtime or excessive engineering costs. Our model calculates Expected Breach Loss ($EBL = Exposure \times Probability$) and compares it with Remediation Cost ($RC$). This allows security leaders to algorithmically choose between immediate automated enforcement, step-up MFA challenge, microsegmentation isolation, or scheduled maintenance patching to maximize financial ROI.

**Q4: How is this system integrated with Prometheus and ELK?**  
*Answer:* At `/metrics`, the system exports standard OpenMetrics format gauges and counters for Prometheus scraping and Grafana visualization. At `/api/elk-logs`, it produces structured Elastic Common Schema (ECS) JSON logs ready for Logstash or Elasticsearch ingestion to support incident response workflows.

---

## 📜 Compliance & Standards References
- **NIST SP 800-207:** Zero Trust Architecture
- **CIS Multi-Cloud Benchmark v3.0:** AWS, Azure, and Google Cloud Platform Foundations
- **Elastic Common Schema (ECS):** Version 1.12.0
- **OpenMetrics Specification:** Prometheus Ingestion Standard
