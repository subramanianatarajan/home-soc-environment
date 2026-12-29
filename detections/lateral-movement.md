# Lateral movement across hosts

**ATT&CK:** T1021 Remote Services (lateral movement)
**Events:** 4624 with logon type 3 (network) or 10 (RDP)

**Logic:** one account logs on to 3 or more different hosts from one source IP within 15 minutes. Computer accounts and anonymous logons are excluded.

## False positives
- Administrators and management tools
- Backup, monitoring and software deployment accounts
- Users opening file shares on several servers

Record known admin sources before adding exclusions, and exclude the account and source together rather than either one alone.

## Triage
1. Is this account expected to reach these hosts from this source?
2. Look for a brute force alert on the same account or source.
3. Check the target hosts for new services (7045), scheduled tasks (4698) and new processes (4688, if enabled).
4. If suspicious, disable the account and isolate the source.

## Blind spots
- Attackers who move slowly or reach fewer than 3 hosts
- Hosts that do not send logs to Splunk

## Lab test
With a test account, open a file share on 3 lab machines from one workstation within 15 minutes.
