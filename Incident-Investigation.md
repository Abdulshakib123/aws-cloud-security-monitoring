# AWS Security Incident Investigation

## 1. Overview

This document presents five security incident investigations performed as part of the AWS Cloud Security Monitoring & Incident Investigation project.

The investigations demonstrate practical SOC Analyst L1 responsibilities, including:

- Security alert triage
- CloudTrail log analysis
- VPC Flow Logs analysis
- Incident severity classification
- Security impact assessment
- Remediation recommendations
- Jira incident management

## 2. Incident Summary

| Incident ID | Incident Name | Jira Ticket | Severity |
|---|---|---|---|
| INC-001 | AWS Failed Login | AWSSEC-1 | Medium |
| INC-002 | IAM Permission Change | AWSSEC-2 | High |
| INC-003 | Unauthorized API Activity | AWSSEC-3 | High |
| INC-004 | Security Group Change | AWSSEC-4 | Medium |
| INC-005 | Suspicious Network Activity | AWSSEC-5 | Medium |

---

## INC-001: AWS Failed Login Investigation

### Detection Source

- AWS CloudTrail
- Splunk Enterprise
- AWS Failed Login Detection Alert

### Investigation Findings

- Total failed login events: 22
- Root account failed attempts: 16
- IAM user failed attempts: 4
- Hidden username events: 2
- MFA activity was observed.
- The failed login attempts were confirmed as authorized security testing.

### MITRE ATT&CK Mapping

- Technique: T1110
- Name: Brute Force
- Tactic: Credential Access

### Security Impact

No account compromise was established during the investigation.

### Recommended Actions

- Enforce MFA.
- Avoid routine use of the root account.
- Monitor repeated authentication failures.
- Investigate unusual login activity.

### Final Verdict

Benign True Positive - Authorized security testing.

### Incident Management

- Jira Ticket: AWSSEC-1
- Severity: Medium

---

## INC-002: IAM Permission Change Investigation

### Detection Source

- AWS CloudTrail
- Splunk Enterprise
- IAM Permission Change Detection Alert

### Investigation Findings

Seven successful IAM operations were identified in the focused investigation.

| IAM Operation | Count |
|---|---:|
| AttachUserPolicy | 2 |
| CreatePolicy | 4 |
| CreatePolicyVersion | 1 |

The investigation included reviewing IAM permissions associated with the Splunk integration account.

The permission changes were confirmed as authorized administrative activities.

### MITRE ATT&CK Mapping

- Technique: T1098.003
- Name: Additional Cloud Roles
- Tactics: Persistence and Privilege Escalation

### Security Impact

No unauthorized privilege escalation was established.

### Recommended Actions

- Follow the principle of least privilege.
- Review IAM policy changes.
- Restrict administrative permissions.
- Monitor sensitive IAM operations.

### Final Verdict

Benign True Positive - Authorized IAM configuration.

### Incident Management

- Jira Ticket: AWSSEC-2
- Severity: High

---

## INC-003: Unauthorized API Activity Investigation

### Detection Source

- AWS CloudTrail
- Splunk Enterprise
- Unauthorized API Detection Alert

### Investigation Findings

- Three unauthorized CreateUser API attempts were identified.
- IAM User: soc-analyst-l1
- Event Source: iam.amazonaws.com
- API Operation: CreateUser
- Result: AccessDenied

AWS IAM Policy Simulator was used to verify the user's permissions.

The CreateUser operation returned an implicit deny, confirming that the required permission was not granted.

The activity was performed as authorized security testing.

### MITRE ATT&CK Mapping

- Technique: T1136.003
- Name: Cloud Account
- Tactic: Persistence

### Security Impact

The unauthorized API operations were blocked. No successful account creation was established.

### Recommended Actions

- Maintain least-privilege IAM permissions.
- Monitor denied API operations.
- Restrict account creation privileges.
- Investigate repeated unauthorized requests.

### Final Verdict

Benign True Positive - Authorized access-control testing.

### Incident Management

- Jira Ticket: AWSSEC-3
- Severity: High

---

## INC-004: Security Group Change Investigation

### Detection Source

- AWS CloudTrail
- Splunk Enterprise
- Security Group Change Detection Alert

### Investigation Findings

- One successful security group modification was identified.
- API Operation: AuthorizeSecurityGroupIngress
- Protocol: TCP
- Destination Port: 22
- Access was restricted to an authorized IP address using a /32 CIDR.
- The inbound SSH rule was not open to the entire internet.

The security group configuration was verified through the AWS EC2 console.

### MITRE ATT&CK Mapping

- Technique: T1686.001
- Name: Cloud Firewall
- Tactic: Defense Impairment

### Security Impact

No unauthorized firewall modification or unrestricted inbound SSH exposure was established.

### Recommended Actions

- Restrict SSH access to trusted IP addresses.
- Avoid unnecessary public inbound rules.
- Monitor security group modifications.
- Review firewall configurations regularly.

### Final Verdict

Benign True Positive - Authorized security group configuration.

### Incident Management

- Jira Ticket: AWSSEC-4
- Severity: Medium

---

## INC-005: Suspicious Network Activity Investigation

### Detection Source

- AWS VPC Flow Logs
- Amazon CloudWatch
- Splunk Enterprise

### Investigation Findings

| Parameter | Result |
|---|---|
| External Source IP | 170.64.140.148 |
| Destination Port | 23 |
| Targeted Service | Telnet |
| Rejected Flow Records | 6,449 |
| Network Action | REJECT |
| Accepted Traffic Found | None in available logs |

The investigation identified repeated rejected network traffic targeting Telnet port 23.

The observed activity was consistent with possible automated external network probing.

An additional Splunk investigation searched for accepted traffic from the identified source IP. No matching accepted traffic was found in the available logs.

This activity was observed in the environment and was not a manually simulated attack.

### MITRE ATT&CK Mapping

- Technique: T1595
- Name: Active Scanning
- Tactic: Reconnaissance

### Security Impact

The observed network traffic was rejected. No successful intrusion was established from the available evidence.

### Recommended Actions

- Keep Telnet port 23 closed.
- Maintain restrictive security group rules.
- Monitor suspicious external IP addresses.
- Investigate unexpected accepted connections.
- Restrict SSH access to authorized sources.

### Final Verdict

True Positive - Suspected external network probing with rejected traffic.

### Incident Management

- Jira Ticket: AWSSEC-5
- Severity: Medium

---

## 3. Incident Response Workflow

1. Security event generation or observation
2. AWS log collection
3. Splunk log ingestion
4. Automated detection and alerting
5. Alert triage
6. Incident investigation
7. Security impact assessment
8. Jira incident documentation
9. Remediation recommendations
10. Incident resolution and closure

## 4. Investigation Outcomes

- Five security incidents investigated.
- Four authorized testing or configuration activities identified.
- One suspected external network probing incident investigated.
- IAM access controls verified.
- Security group configuration reviewed.
- Jira incident management workflow demonstrated.
- Relevant MITRE ATT&CK techniques mapped.

MITRE ATT&CK mappings represent potential adversary behaviors associated with the detections and do not establish that an actual attack occurred.

## 5. Conclusion

This project demonstrates practical SOC Analyst L1 skills in AWS security monitoring, SIEM-based investigation, alert triage, incident classification, threat analysis, and incident management using Splunk Enterprise and Jira.
