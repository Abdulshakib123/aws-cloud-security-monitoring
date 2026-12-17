# MITRE ATT&CK Mapping & Detection Coverage

## 1. Overview

The MITRE ATT&CK framework was used to map AWS security detection rules to relevant adversary tactics and techniques.

This mapping demonstrates how cloud security events can be analyzed using an industry-recognized threat framework.

## 2. Objectives

- Map security detections to MITRE ATT&CK techniques.
- Identify potential adversary behaviors.
- Improve security alert classification.
- Visualize detection coverage using ATT&CK Navigator.
- Support SOC Analyst L1 investigation workflows.

## 3. Detection Mapping Summary

| Detection ID | Detection Rule | Technique ID | Technique | Tactic |
|---|---|---|---|---|
| DET-001 | AWS Failed Login | T1110 | Brute Force | Credential Access |
| DET-002 | IAM Permission Change | T1098.003 | Additional Cloud Roles | Persistence, Privilege Escalation |
| DET-003 | Unauthorized API Activity | T1136.003 | Cloud Account | Persistence |
| DET-004 | Security Group Change | T1686.001 | Cloud Firewall | Defense Impairment |
| DET-005 | Telnet Probing | T1595 | Active Scanning | Reconnaissance |
| DET-006 | SSH Probing | T1595 | Active Scanning | Reconnaissance |
| DET-007 | Port Scanning | T1595 / T1046 | Active Scanning / Network Service Discovery | Reconnaissance / Discovery |

---

## 4. Detailed Technique Mapping

### DET-001: AWS Failed Login Detection

- Technique ID: T1110
- Technique: Brute Force
- Tactic: Credential Access
- Data Source: AWS CloudTrail
- Severity: Medium

#### Mapping Rationale

Repeated authentication failures may indicate attempts to obtain unauthorized access to AWS accounts.

#### Detection Evidence

- Failed ConsoleLogin events
- Source IP address
- IAM username
- Failed authentication count

#### Investigation Outcome

The observed failed login events were confirmed as authorized security testing.

Official Reference:
https://attack.mitre.org/techniques/T1110/

---

### DET-002: IAM Permission Change Detection

- Technique ID: T1098.003
- Technique: Additional Cloud Roles
- Tactics: Persistence and Privilege Escalation
- Data Source: AWS CloudTrail
- Severity: High

#### Mapping Rationale

Unauthorized IAM permission modifications may allow adversaries to obtain additional privileges or maintain access to cloud resources.

#### Detection Evidence

- AttachUserPolicy
- CreatePolicy
- CreatePolicyVersion
- IAM permission modification events

#### Investigation Outcome

The investigated IAM changes were confirmed as authorized administrative activities.

Official Reference:
https://attack.mitre.org/techniques/T1098/003/

---

### DET-003: Unauthorized API Activity Detection

- Technique ID: T1136.003
- Technique: Cloud Account
- Tactic: Persistence
- Data Source: AWS CloudTrail
- Severity: High

#### Mapping Rationale

Unauthorized attempts to create cloud accounts may indicate potential persistence activity.

This mapping applies specifically to the investigated CreateUser operations.

#### Detection Evidence

- CreateUser API operation
- AccessDenied error
- IAM identity
- Source IP address

#### Investigation Outcome

Three unauthorized CreateUser operations were denied during controlled security testing.

IAM Policy Simulator confirmed that the user lacked the required permission.

Official Reference:
https://attack.mitre.org/techniques/T1136/003/

---

### DET-004: Security Group Change Detection

- Technique ID: T1686.001
- Technique: Cloud Firewall
- Tactic: Defense Impairment
- Data Source: AWS CloudTrail
- Severity: Medium or High

#### Mapping Rationale

Unauthorized modifications to cloud firewall rules may weaken network security controls and expose cloud resources.

#### Detection Evidence

- AuthorizeSecurityGroupIngress
- Security group modification events
- Source IP address
- Security group identifier

#### Investigation Outcome

The investigated inbound SSH rule was restricted to an authorized IP address using a /32 CIDR.

No unauthorized firewall modification was established.

Official Reference:
https://attack.mitre.org/techniques/T1686/001/

---

### DET-005: Telnet Probing Detection

- Technique ID: T1595
- Technique: Active Scanning
- Tactic: Reconnaissance
- Data Source: AWS VPC Flow Logs
- Severity: Medium

#### Mapping Rationale

Repeated external network traffic targeting Telnet port 23 may indicate automated reconnaissance or service probing.

#### Detection Evidence

- Destination port 23
- Rejected network traffic
- External source IP address
- Repeated blocked flow records

#### Investigation Outcome

The focused investigation identified 6,449 rejected flow records.

No matching accepted traffic from the investigated source was found in the available logs.

Official Reference:
https://attack.mitre.org/techniques/T1595/

---

### DET-006: SSH Probing Detection

- Technique ID: T1595
- Technique: Active Scanning
- Tactic: Reconnaissance
- Data Source: AWS VPC Flow Logs
- Severity: Medium

#### Mapping Rationale

Repeated external connection attempts targeting SSH port 22 may indicate reconnaissance or service probing.

#### Detection Evidence

- Destination port 22
- Blocked network traffic
- External source IP addresses
- Repeated blocked flow records

#### Security Considerations

- Restrict SSH access to trusted IP addresses.
- Monitor repeated connection attempts.
- Investigate unexpected accepted traffic.

Official Reference:
https://attack.mitre.org/techniques/T1595/

---

### DET-007: Port Scanning Detection

- Primary Technique ID: T1595
- Primary Technique: Active Scanning
- Primary Tactic: Reconnaissance
- Conditional Technique ID: T1046
- Conditional Technique: Network Service Discovery
- Conditional Tactic: Discovery
- Data Source: AWS VPC Flow Logs
- Severity: Medium

#### Mapping Rationale

Network traffic targeting multiple destination ports may indicate attempts to identify exposed network services.

External scanning is associated with T1595.

T1046 may apply when network service discovery occurs within an accessible environment.

#### Detection Evidence

- Multiple unique destination ports
- Source and destination IP addresses
- Blocked flow records
- Detection threshold of five unique destination ports

#### Security Considerations

- Monitor unusual network traffic patterns.
- Investigate suspicious source IP addresses.
- Restrict unnecessary exposed services.

Official References:

https://attack.mitre.org/techniques/T1595/

https://attack.mitre.org/techniques/T1046/

---

## 5. Detection Coverage Summary

| Metric | Coverage |
|---|---:|
| Implemented Detection Rules | 7 |
| Primary Unique Technique IDs | 5 |
| Conditional Technique IDs | 1 |
| Total Mapped Technique IDs | 6 |
| Associated Tactics | 6 |
| Investigated Security Incidents | 5 |

## 6. Covered MITRE ATT&CK Tactics

- Reconnaissance
- Credential Access
- Persistence
- Privilege Escalation
- Defense Impairment
- Discovery (conditional)

## 7. ATT&CK Navigator

MITRE ATT&CK Navigator provides a visual representation of the techniques associated with the implemented security detection rules.

The coverage layer represents selected detection mappings rather than complete detection coverage of the MITRE ATT&CK framework.

Official Navigator:

https://mitre-attack.github.io/attack-navigator/

## 8. Mapping Limitations

- Technique mappings represent potential adversary behaviors.
- A triggered alert does not necessarily indicate a successful attack.
- Authorized testing and administrative activities can generate security alerts.
- Rejected network traffic does not establish successful compromise.
- T1046 is a conditional mapping requiring additional investigation context.
- Mapping a technique does not establish complete detection coverage of that technique.

## 9. Conclusion

This project demonstrates practical application of the MITRE ATT&CK framework to AWS cloud security monitoring, detection engineering, security alert triage, and incident investigation.

The mapping supports SOC Analyst L1 responsibilities by connecting observed security events with relevant adversary tactics and techniques.

## 10. References

- MITRE ATT&CK: https://attack.mitre.org/
- ATT&CK Navigator: https://mitre-attack.github.io/attack-navigator/
- AWS CloudTrail Documentation: https://docs.aws.amazon.com/awscloudtrail/
- Splunk Documentation: https://docs.splunk.com/
