# Detection Engineering & SPL Queries

## Overview

Seven security detection rules were implemented in Splunk Enterprise to monitor AWS identity, API, configuration, and network security events.

## Detection Rules Summary

| ID | Detection Rule | Log Source | Severity |
|---|---|---|---|
| DET-001 | AWS Failed Login | CloudTrail | Medium |
| DET-002 | IAM Permission Change | CloudTrail | High |
| DET-003 | Unauthorized API Activity | CloudTrail | High |
| DET-004 | Security Group Change | CloudTrail | Medium |
| DET-005 | Telnet Probing | VPC Flow Logs | Medium |
| DET-006 | SSH Probing | VPC Flow Logs | Medium |
| DET-007 | Port Scanning | VPC Flow Logs | Medium |

## DET-001: AWS Failed Login Detection

### Objective

Identify failed AWS Console authentication attempts and investigate potential unauthorized access.

### SPL Query

```spl
index=* sourcetype="aws:cloudtrail" eventName="ConsoleLogin" responseElements.ConsoleLogin="Failure"
| spath
| eval sourceIPAddress=coalesce(mvindex(sourceIPAddress,0),"Unknown")
| eval Username=coalesce(mvindex('userIdentity.userName',0),mvindex('userIdentity.type',0),"Unknown")
| stats count as FailedAttempts by sourceIPAddress Username
| eval Severity="Medium"
| eval ThreatType="AWS Console Failed Login"
| sort - FailedAttempts
```

### Detection Configuration

- Severity: Medium
- Alert Type: Scheduled
- Execution Frequency: Every 5 minutes
- MITRE ATT&CK: T1110 - Brute Force (potential technique)

### Validation Results

- Historical failed login events: 22
- Scheduled test detected 2 failed login attempts.
- Automatic alert triggering was verified.
- Investigation confirmed authorized testing.
- No account compromise was established.

### Incident Reference

AWSSEC-1

### Recommended Response

- Review authentication history.
- Verify source IP addresses.
- Confirm MFA configuration.
- Investigate repeated authentication failures.
- Escalate suspicious activity when necessary.
---

## DET-002: IAM Permission Change Detection

### Objective

Detect successful IAM permission and policy changes that may indicate unauthorized privilege escalation or persistence.

### SPL Query

```spl
index=* sourcetype="aws:cloudtrail" eventSource="iam.amazonaws.com"
| search eventName IN ("AttachUserPolicy","DetachUserPolicy","AttachRolePolicy","DetachRolePolicy","AttachGroupPolicy","DetachGroupPolicy","PutUserPolicy","PutRolePolicy","PutGroupPolicy","DeleteUserPolicy","DeleteRolePolicy","DeleteGroupPolicy","CreatePolicy","CreatePolicyVersion","SetDefaultPolicyVersion","AddUserToGroup","RemoveUserFromGroup","UpdateAssumeRolePolicy")
| where isnull(errorCode) OR errorCode="success"
| eval Username=coalesce('userIdentity.userName','userIdentity.type')
| eval Severity="High"
| eval ThreatType="IAM Permission Change"
| table _time Username eventName sourceIPAddress requestParameters.userName requestParameters.policyArn Severity ThreatType
| sort - _time
```

### Detection Configuration

- Log Source: AWS CloudTrail
- Severity: High
- Alert Type: Scheduled
- Execution Frequency: Every 5 minutes
- Cron Expression: */5 * * * *
- Search Time Range: Last 60 minutes
- MITRE ATT&CK: T1098.003 - Additional Cloud Roles (potential technique)

### Validation Results

- IAM permission change events were successfully detected.
- Automatic scheduled alert triggering was verified.
- Seven successful IAM operations were examined during incident investigation.
- All investigated permission changes were confirmed as authorized administrative activities.
- No unauthorized privilege escalation was established.

### Incident Reference

AWSSEC-2

### Investigation Verdict

Benign True Positive - Authorized administrative activity.

### Recommended Response

- Identify the user responsible for permission changes.
- Review attached IAM policies.
- Verify administrative authorization.
- Validate least privilege access.
- Escalate unauthorized permission changes.

---

## DET-003: Unauthorized API Detection

### Objective

Detect unauthorized AWS API write operations that may indicate attempted privilege escalation, unauthorized account creation, or misuse of cloud permissions.

### SPL Query

```spl
index=* sourcetype="aws:cloudtrail"
| search errorCode="*AccessDenied*" OR errorCode="*UnauthorizedOperation*"
| search readOnly=false
| eval Username=coalesce('userIdentity.userName','userIdentity.type')
| eval Severity="High"
| eval ThreatType="Unauthorized API Activity"
| table _time Username sourceIPAddress eventSource eventName errorCode errorMessage Severity ThreatType
| sort - _time
```

### Detection Configuration

- Log Source: AWS CloudTrail
- Severity: High
- Alert Type: Scheduled
- Execution Frequency: Every 5 minutes
- Cron Expression: */5 * * * *
- Search Time Range: Last 60 minutes
- Trigger Condition: Number of Results greater than 0
- MITRE ATT&CK: T1136.003 - Create Account: Cloud Account (specific tested scenario)

### Validation Results

- Three unauthorized IAM CreateUser attempts were detected.
- Automatic scheduled alert triggering was verified.
- The attempts originated from the soc-analyst-l1 IAM user.
- AWS IAM returned AccessDenied errors.
- IAM Policy Simulator confirmed implicit denial of the CreateUser operation.
- All three attempts were part of authorized security testing.
- No unauthorized account creation was established.

### Incident Reference

AWSSEC-3

### Investigation Verdict

Benign True Positive - Authorized security testing with successful access control enforcement.

### Recommended Response

- Identify the IAM identity responsible for the API request.
- Review CloudTrail event details and error messages.
- Verify IAM policies and effective permissions.
- Confirm whether the activity was authorized.
- Escalate unexplained unauthorized API activity.

---

## DET-004: Security Group Change Detection

### Objective

Detect successful AWS Security Group rule modifications and identify potentially unsafe network access configurations.

### SPL Query

```spl
index=* sourcetype="aws:cloudtrail" eventSource="ec2.amazonaws.com"
| search eventName IN ("AuthorizeSecurityGroupIngress","RevokeSecurityGroupIngress","AuthorizeSecurityGroupEgress","RevokeSecurityGroupEgress","ModifySecurityGroupRules")
| where isnull(errorCode) OR errorCode="success"
| spath
| eval Username=coalesce('userIdentity.userName','userIdentity.type')
| eval Severity=if(match(_raw,"0\.0\.0\.0/0|::/0") AND eventName="AuthorizeSecurityGroupIngress","High","Medium")
| eval ThreatType="Security Group Change"
| rename requestParameters.groupId AS SecurityGroupID
| table _time Username sourceIPAddress eventName SecurityGroupID Severity ThreatType
| sort - _time
```

### Detection Configuration

- Log Source: AWS CloudTrail
- Severity: Dynamic (High or Medium)
- Alert Type: Scheduled
- MITRE ATT&CK: T1686.001 - Disable or Modify System Firewall: Cloud Firewall (potential technique)

### Detection Logic

- Monitor successful security group ingress and egress rule changes.
- Assign High severity when an ingress authorization event contains an internet-wide CIDR.
- Assign Medium severity to other matching security group changes.

### Validation Results

- One successful AuthorizeSecurityGroupIngress event was investigated.
- Automatic alert triggering was verified.
- The modified inbound rule allowed SSH on TCP port 22.
- Access was restricted to an authorized source IP using a /32 CIDR.
- The investigated inbound rule was not open to the entire internet.
- The configuration change was confirmed as authorized.

### Incident Reference

AWSSEC-4

### Investigation Verdict

Benign True Positive - Authorized security group configuration change.

### Recommended Response

- Review modified inbound and outbound rules.
- Identify the responsible IAM identity.
- Verify source CIDR ranges and destination ports.
- Restrict administrative access to trusted IP addresses.
- Escalate unauthorized network exposure.

### Detection Limitations

The High severity condition specifically checks AuthorizeSecurityGroupIngress events using a raw event CIDR match. Other modification operations require additional investigation to determine actual network exposure.

## DET-005: Telnet Probing Detection

### Objective

Detect repeated blocked network traffic targeting Telnet port 23 using AWS VPC Flow Logs.

### SPL Query

```spl
index=* sourcetype="aws:cloudwatchlogs:vpcflow" action="blocked" dest_port=23
| stats count as BlockedAttempts by src_ip dest_ip dest_port
| where BlockedAttempts >= 10
| eval Severity="Medium"
| eval ThreatType="Possible Telnet Probing"
| sort - BlockedAttempts
```

### Detection Configuration

- Log Source: AWS VPC Flow Logs
- Destination Port: 23
- Action: Blocked
- Threshold: 10 or more blocked flow records
- Severity: Medium
- Alert Type: Scheduled
- Time Range: Last 4 hours

### MITRE ATT&CK Mapping

- Technique: T1595 - Active Scanning
- Tactic: Reconnaissance

### Investigation Outcome

Repeated blocked traffic targeting Telnet port 23 was observed. The activity indicated possible external network probing. No successful intrusion was established.

### Recommended Response

- Keep Telnet port 23 closed.
- Review AWS Security Group configurations.
- Monitor suspicious source IP addresses.
- Investigate any associated accepted traffic.

## DET-006: SSH Probing Detection

### Objective

Detect repeated blocked network traffic targeting SSH port 22 using AWS VPC Flow Logs.

### SPL Query

```spl
index=* sourcetype="aws:cloudwatchlogs:vpcflow" action="blocked" dest_port=22
| search src_ip!="REDACTED_IP"
| stats count as BlockedAttempts by src_ip dest_ip dest_port
| where BlockedAttempts >= 5
| eval Severity="Medium"
| eval ThreatType="Possible SSH Probing"
| sort - BlockedAttempts
```

### Detection Configuration

- Log Source: AWS VPC Flow Logs
- Destination Port: 22
- Action: Blocked
- Threshold: 5 or more blocked flow records
- Severity: Medium
- Alert Type: Scheduled
- Time Range: Last 4 hours
- Source IP Exclusion: Configured

Note: The excluded IP address has been redacted for security and privacy. Replace the placeholder with the appropriate IP address when deploying this query.

### MITRE ATT&CK Mapping

- Technique: T1595 - Active Scanning
- Tactic: Reconnaissance

### Investigation Outcome

Repeated blocked SSH traffic was observed, indicating possible external network probing. Blocked traffic alone does not establish successful unauthorized access.

### Recommended Response

- Restrict SSH access to authorized IP addresses.
- Review AWS Security Group configurations.
- Monitor repeated connection attempts.
- Investigate suspicious accepted traffic.
## DET-007: Port Scanning Detection

### Objective

Detect possible port scanning activity targeting multiple destination ports using AWS VPC Flow Logs.

### SPL Query

```spl
index=* sourcetype="aws:cloudwatchlogs:vpcflow" action="blocked"
| stats dc(dest_port) as UniquePorts count as BlockedAttempts values(dest_port) as TargetedPorts by src_ip dest_ip
| where UniquePorts >= 5
| eval Severity="Medium"
| eval ThreatType="Possible Port Scanning"
| sort - UniquePorts
```

### Detection Configuration

- Log Source: AWS VPC Flow Logs
- Action: Blocked
- Threshold: 5 or more unique destination ports
- Severity: Medium
- Alert Type: Scheduled
- Time Range: Last 4 hours

### MITRE ATT&CK Mapping

- Technique: T1595 - Active Scanning
- Tactic: Reconnaissance
- Related Technique: T1046 - Network Service Discovery
- Related Tactic: Discovery

T1046 applies when the activity represents network service discovery within an environment.

### Detection Outcome

The detection identifies source IP addresses targeting multiple destination ports through blocked network traffic.

This behavior may indicate network reconnaissance or port scanning. Additional investigation is required to confirm malicious activity.

### Recommended Response

- Investigate suspicious source IP addresses.
- Review targeted destination ports.
- Review AWS Security Group configurations.
- Monitor associated accepted network traffic.
- Restrict unnecessary network access.
