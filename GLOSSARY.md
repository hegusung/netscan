# NetScan

NetScan is an authorized network-scanning context that records findings and command activity within an engagement.

## Engagement and targets

**Session**:
The engagement boundary for scan results, command records, and exported analysis. Data from different sessions must remain separate.
_Avoid_: run, job, scan

**Hostname target**:
The user-supplied network name selected for scanning, such as a DNS name. It remains the logical identity even when scanning uses one or more resolved addresses.
_Avoid_: IP target

**Resolved address**:
An IP address obtained for a **Hostname target** and used as a concrete network destination. A hostname may have multiple resolved addresses.
_Avoid_: hostname

## Analysis and audit

**BloodHound export**:
A relationship-graph export of Active Directory data belonging to one **Session**.
_Avoid_: global export

**Skipped record**:
A malformed or incomplete source record excluded from a **BloodHound export** while valid records continue exporting and the exclusion is reported.
_Avoid_: fatal export error

**Traceability record**:
An Elasticsearch record of an MCP command invocation, including the command identity and arguments after applicable redaction.
_Avoid_: execution result
