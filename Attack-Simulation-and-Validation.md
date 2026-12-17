
# Attack Simulation & Detection Validation

## 1. Overview

This document describes the controlled security testing and detection validation performed as part of the AWS Cloud Security Monitoring & Incident Investigation project.

The objective was to validate SOC Analyst L1 capabilities, including security monitoring, alert triage, log analysis, threat identification, incident investigation, and incident documentation.

## 2. Testing Environment

| Component | Purpose |
|---|---|
| AWS IAM | Identity and access management testing |
| AWS EC2 | Cloud workload monitoring |
| AWS CloudTrail | API and authentication activity logging |
| AWS VPC Flow Logs | Network traffic monitoring |
| Amazon S3 | CloudTrail log storage |
| Amazon CloudWatch | Network log collection |
| Splunk Enterprise | Security monitoring and detection |
| Jira | Incident tracking and investigation |
| MITRE ATT&CK | Threat technique mapping |

## 3. Testing Methodology

Two validation approaches were used:

- Controlled security testing within an authorized AWS lab.
- Analysis of observed external network probing activity.

All controlled tests were performed within the authorized lab environment. External network activity was observed through existing VPC Flow Logs rather than generated against third-party systems.

## 4. Detection Validation Summary

| Detection ID | Security Scenario | Validation Method | Severity |
|---|---|---|---|
| DET-001 | AWS Failed Login | Controlled authentication testing | Medium |
| DET-002 | IAM Permission Change | Authorized IAM configuration changes | High |
| DET-003 | Unauthorized API Activity | Controlled permission denial testing | High |
| DET-004 | Security Group Change | Authorized security group modification | Medium |
| DET-005 | Telnet Probing | Observed network traffic | Medium |
| DET-006 | SSH Probing | Observed network traffic | Medium |
| DET-007 | Port Scanning | Historical network log analysis | Medium |

## 5. Security Test Scenarios

### Scenario 1: AWS Failed Login

**Objective:** Detect unsuccessful AWS Console authentication attempts.

**Log Source:** AWS CloudTrail

**Observed Results:**

- Total failed login events: 22
- Root account: 16
- IAM user: 4
- Hidden username: 2
- Scheduled Splunk alert verified.

**MITRE ATT&CK:** T1110 - Brute Force

**Jira Incident:** AWSSEC-1

**Verdict:** Benign True Positive - Authorized security testing.

### Scenario 2: IAM Permission Change

**Objective:** Identify changes to AWS IAM permissions and policies.

**Log Source:** AWS CloudTrail

**Observed Results:**

- AttachUserPolicy: 2 events
- CreatePolicy: 4 events
- CreatePolicyVersion: 1 event
- Total investigated operations: 7
- All seven investigated operations were successful and authorized.

**MITRE ATT&CK:** T1098.003 - Additional Cloud Roles

**Jira Incident:** AWSSEC-2

**Verdict:** Benign True Positive - Authorized IAM configuration.

### Scenario 3: Unauthorized API Activity

**Objective:** Detect API operations attempted without sufficient IAM permissions.

**Log Source:** AWS CloudTrail

**Observed Results:**

- API operation: CreateUser
- AWS service: IAM
- Denied attempts: 3
- Error: AccessDenied
- IAM Policy Simulator confirmed implicit denial.
- No successful unauthorized user creation was identified.

**MITRE ATT&CK:** T1136.003 - Cloud Account

**Jira Incident:** AWSSEC-3

**Verdict:** Benign True Positive - Authorized access control testing.

### Scenario 4: Security Group Change

**Objective:** Detect modifications to AWS network security rules.

**Log Source:** AWS CloudTrail

**Observed Results:**

- API operation: AuthorizeSecurityGroupIngress
- Protocol: TCP
- Destination port: 22
- SSH access restricted to an authorized IP address using a /32 CIDR.
- No unrestricted inbound SSH access was identified.

**MITRE ATT&CK:** T1686.001 - Cloud Firewall

**Jira Incident:** AWSSEC-4

**Verdict:** Benign True Positive - Authorized network configuration.

### Scenario 5: Telnet Probing

**Objective:** Identify repeated rejected connections targeting Telnet.

**Log Source:** AWS VPC Flow Logs

**Observed Results:**

- Destination port: 23
- Rejected flow records: 6,449
- Traffic action: REJECT
- No accepted traffic from the investigated source was found in the available logs.

**MITRE ATT&CK:** T1595 - Active Scanning

**Jira Incident:** AWSSEC-5

**Verdict:** True Positive - Suspected external network probing blocked.

### Scenario 6: SSH Probing

**Objective:** Identify repeated blocked connections targeting SSH.

**Log Source:** AWS VPC Flow Logs

**Observed Results:**

- Destination port: 22
- Multiple external source IP addresses identified.
- Detection threshold: At least five blocked flow records.
- Scheduled Splunk alert verified.

**MITRE ATT&CK:** T1595 - Active Scanning

**Verdict:** Possible external SSH probing.

### Scenario 7: Port Scanning

**Objective:** Detect suspicious activity targeting multiple destination ports.

**Log Source:** AWS VPC Flow Logs

**Detection Logic:**

- Identify blocked network traffic.
- Count unique destination ports by source and destination IP.
- Flag activity targeting five or more unique ports.

**Historical Validation Results:**

- Matching events: 93,516
- Detection result rows: 3,446
- Highest observed unique destination ports: 279
- Blocked flow records for the top result: 280
- Scheduled search execution: Verified
- Historical detection query: Verified

The recent scheduled search returned no matching events. Therefore, a new automatic alert trigger was not demonstrated during this final validation.

**MITRE ATT&CK:** T1595 - Active Scanning

**Verdict:** Possible external port scanning activity.

## 6. SOC Investigation Workflow

1. Collect AWS security logs.
2. Ingest logs into Splunk Enterprise.
3. Execute security detection rules.
4. Review scheduled alerts.
5. Investigate affected identities and resources.
6. Analyze event timelines and network activity.
7. Validate security controls.
8. Map relevant MITRE ATT&CK techniques.
9. Document findings in Jira.
10. Record the investigation verdict and remediation recommendations.

## 7. Validation Results

| Validation Component | Status |
|---|---|
| CloudTrail Log Ingestion | Verified |
| VPC Flow Log Ingestion | Verified |
| Seven Detection Queries | Verified |
| Scheduled Search Configuration | Verified |
| Historical Port Scanning Detection | Verified |
| IAM Access Control | Verified |
| Network Security Control Review | Verified |
| Incident Investigation | Completed |
| MITRE ATT&CK Mapping | Completed |

## 8. Limitations

- This project represents a controlled SOC Analyst L1 lab rather than a production SOC environment.
- Network flow records do not represent individual attackers or confirmed successful intrusions.
- MITRE ATT&CK mappings indicate relevant behavioral patterns, not proof of adversary execution.
- Historical search results depend on the selected time range.
- Advanced adversary emulation frameworks were outside the scope of this project.

## 9. Conclusion

The project demonstrates practical SOC Analyst L1 skills in AWS security monitoring, detection engineering, alert validation, incident triage, IAM security analysis, network traffic investigation, and incident management.

Controlled security testing and historical log analysis were used to validate seven security detection rules and support five documented incident investigations.

## Author

Abdul Shakib

SOC Analyst L1 | Cloud Security Portfolio Project
