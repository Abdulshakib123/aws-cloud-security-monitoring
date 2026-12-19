
# AWS Cloud Security Monitoring & Incident Investigation

![AWS](https://img.shields.io/badge/Cloud-AWS-orange)
![Splunk](https://img.shields.io/badge/SIEM-Splunk-green)
![Jira](https://img.shields.io/badge/Incident_Management-Jira-blue)
![MITRE](https://img.shields.io/badge/Framework-MITRE_ATT%26CK-red)
![SOC](https://img.shields.io/badge/Role-SOC_Analyst_L1-purple)

## Project Overview

A hands-on cloud security operations project designed to simulate SOC Analyst L1 responsibilities in an AWS environment.

The project focuses on cloud security monitoring, log ingestion, detection engineering, automated alerting, incident investigation, MITRE ATT&CK mapping, and incident management.

## Project Objectives

- Monitor AWS infrastructure and security events.
- Collect and analyze CloudTrail and VPC Flow Logs.
- Develop security detection rules using Splunk SPL.
- Configure automated scheduled security alerts.
- Investigate suspicious cloud and network activities.
- Document and manage security incidents using Jira.
- Map detection capabilities to the MITRE ATT&CK framework.
- Validate detections through authorized security testing.

## Tools and Technologies

| Tool | Purpose |
|---|---|
| AWS CloudTrail | API activity and audit logging |
| Amazon S3 | CloudTrail log storage |
| Amazon CloudWatch | Log monitoring |
| VPC Flow Logs | Network traffic monitoring |
| Amazon EC2 | Cloud lab infrastructure |
| AWS IAM | Identity and access management |
| Splunk Enterprise | SIEM and detection engineering |
| Splunk Add-on for AWS | AWS log integration |
| Jira | Incident management |
| MITRE ATT&CK | Threat technique mapping |
| ATT&CK Navigator | Detection coverage visualization |
| GitHub | Project documentation |

## Project Architecture
![AWS Security Architecture](AWS-Security-Architecture.png)

## Detection Engineering

Seven security detection rules were implemented using Splunk Search Processing Language (SPL).

| Detection ID | Detection Rule | Severity |
|---|---|---|
| DET-001 | AWS Failed Login Detection | Medium |
| DET-002 | IAM Permission Change Detection | High |
| DET-003 | Unauthorized API Detection | High |
| DET-004 | Security Group Change Detection | Medium |
| DET-005 | Telnet Probing Detection | Medium |
| DET-006 | SSH Probing Detection | Medium |
| DET-007 | Port Scanning Detection | Medium |

### Automated Alerting

- Scheduled searches using cron expressions.
- Automated evaluation every five minutes.
- Result-based alert triggering.
- Severity-based classification.
- Alert throttling where configured.
- Centralized triggered alert monitoring.

## Security Operations Dashboard

A centralized AWS security dashboard was developed using Splunk to support security event monitoring, threat identification, and incident investigation.

The dashboard provides visibility into cloud identity activity, unauthorized API requests, security group changes, and suspicious network traffic.

## Incident Investigation

Five security incidents were investigated and documented using Jira.

| Incident ID | Jira Ticket | Investigation | Severity |
|---|---|---|---|
| INC-001 | AWSSEC-1 | AWS Failed Login Activity | Medium |
| INC-002 | AWSSEC-2 | IAM Permission Changes | High |
| INC-003 | AWSSEC-3 | Unauthorized API Activity | High |
| INC-004 | AWSSEC-4 | Security Group Changes | Medium |
| INC-005 | AWSSEC-5 | Suspicious Network Activity | Medium |

### Investigation Workflow

1. Alert identification
2. Event triage
3. Log analysis
4. Evidence collection
5. Scope and impact assessment
6. Incident classification
7. Jira ticket documentation
8. Security recommendations
9. Incident resolution

## Key Investigation Findings

- Investigated 22 historical AWS console login failures.
- Analyzed seven successful IAM policy-related operations during incident investigation.
- Verified three unauthorized IAM CreateUser API attempts that were denied by AWS access controls.
- Confirmed that the investigated SSH security group rule was restricted to a specific source IP.
- Investigated 6,449 rejected network flow records associated with suspected Telnet probing.
- Found no accepted traffic from the investigated Telnet source within the available logs.
- Identified historical port scanning patterns targeting up to 279 distinct destination ports from a single source-destination pair.

Authorized lab activities were distinguished from observed external network activity.

## MITRE ATT&CK Mapping

| Detection | Technique ID | Technique |
|---|---|---|
| Failed Login | T1110 | Brute Force |
| IAM Permission Change | T1098.003 | Additional Cloud Roles |
| Unauthorized CreateUser API | T1136.003 | Cloud Account |
| Security Group Change | T1686.001 | Cloud Firewall |
| Telnet Probing | T1595 | Active Scanning |
| SSH Probing | T1595 | Active Scanning |
| Port Scanning | T1595 | Active Scanning |
| Network Service Discovery | T1046 | Network Service Discovery - Context Dependent |

MITRE ATT&CK Navigator was used to visualize partial detection coverage.

Technique mappings represent potential adversary behaviors and do not independently establish malicious activity or successful compromise.
### MITRE ATT&CK Navigator - Detection Coverage

![MITRE ATT&CK Detection Coverage](MITRE-ATTACK-Detection-Coverage.svg)

**Coverage Legend:**

- Yellow: Partial Coverage
- Grey: Not Assessed

**Coverage Resources:**

- [Detailed MITRE ATT&CK Mapping](MITRE-ATTACK-Mapping.md)
- [ATT&CK Navigator JSON Layer](MITRE-ATTACK-Detection-Coverage.json)
- [Full Detection Coverage Matrix](MITRE-ATTACK-Detection-Coverage.svg)
## Attack Simulation and Validation

Controlled security events were generated within an authorized AWS lab environment.

Validation activities included:

- Failed AWS console login attempts.
- Authorized IAM permission modifications.
- Denied IAM API requests.
- Authorized security group modifications.
- Historical analysis of external SSH and Telnet probing.
- Historical port scanning detection validation.

External network probing was observed in existing VPC Flow Logs rather than generated as part of the controlled simulation.

## Project Outcomes

- Integrated AWS security logs with Splunk Enterprise.
- Implemented seven security detection rules.
- Configured automated scheduled alerting.
- Developed a centralized cloud security dashboard.
- Investigated and documented five security incidents.
- Mapped detection rules to MITRE ATT&CK techniques.
- Created an ATT&CK Navigator detection coverage layer.
- Documented security findings and remediation recommendations.

## Skills Demonstrated

- Security Information and Event Management (SIEM)
- Cloud Security Monitoring
- Splunk SPL
- Detection Engineering
- Security Alert Triage
- Incident Investigation
- AWS IAM Security
- Network Traffic Analysis
- Log Analysis
- MITRE ATT&CK
- Incident Management
- Security Documentation

## Project Scope and Limitations

This project was conducted in an authorized AWS learning environment.

Detection coverage is limited to the configured log sources, available historical data, and implemented detection logic.

Historical detection results do not necessarily indicate successful attacks. Full adversary emulation and production-scale security monitoring are outside the scope of this project.

## Author

**Abdul Shakib**

Computer Science and Engineering

Aspiring SOC Analyst | Cloud Security Enthusiast

---

This project is intended for educational purposes and practical cybersecurity skill development.

---

## Project Evidence and Screenshots

The following evidence documents the implementation,
security monitoring, detection validation, incident
investigation, and incident response activities
performed during this AWS cloud security project.

### 1. AWS Security Operations Dashboard

#### Security Monitoring Overview

![AWS Security Dashboard](Evidence/02-Splunk-Dashboard/01-AWS-Security-Dashboard-Overview.png)

#### Network Security Monitoring

![Network Security Monitoring](Evidence/02-Splunk-Dashboard/02-AWS-Network-Security-Monitoring.png)

#### AWS Security Activity Tables

![AWS Security Activity](Evidence/02-Splunk-Dashboard/03-AWS-Security-Activity-Tables.png)

### 2. Evidence Repository

| Evidence Category | Description | Evidence |
|---|---|---|
| AWS Configuration | IAM policies, permissions and security group verification | [View Evidence](Evidence/01-AWS-Configuration/) |
| Splunk Dashboard | Security monitoring and visualization | [View Evidence](Evidence/02-Splunk-Dashboard/) |
| Detection Rules | Security detection validation | [View Evidence](Evidence/03-Detection-Rules/) |
| Incident Investigation | Security event analysis and investigation findings | [View Evidence](Evidence/04-Incident-Investigation/) |
| Jira Incidents | Incident tracking and closure documentation | [View Evidence](Evidence/05-Jira-Incidents/) |

### 3. Security and Privacy

- Sensitive credentials and personal information
  are excluded or redacted from shared evidence.
- Authorized security testing was performed
  in a controlled AWS lab environment.
- External network probing was investigated
  using available VPC Flow Logs.
- Detection alerts do not independently
  establish successful compromise.

---
