# Member added to privileged group

**ATT&CK:** T1098.007 Additional Local or Domain Groups (persistence, privilege escalation)
**Events:** 4728 (global group), 4732 (local group), 4756 (universal group)

**Logic:** alert on any member added to Domain Admins, Schema Admins, Enterprise Admins, Administrators, Account Operators or Backup Operators.

**Why match SIDs?** Group names change with the Windows language: a German domain uses "Domänen-Admins". The SID endings (512, 518, 519, 544, 548, 551) do not change.

## False positives
- Planned admin changes
- New server or domain setup

## Triage
1. Who made the change (`SubjectUserName`), and was it planned?
2. Who was added (`MemberName`, `MemberSid`)?
3. Check recent logons for both accounts.
4. If unapproved, remove the member and investigate the account that made the change.

## Blind spots
- Custom groups with admin rights
- Privilege escalation that does not change a group, such as an exploit or token theft
- Requires "Audit Security Group Management" to be enabled

## Lab test
Add a test account to Domain Admins in your lab, confirm the result, then remove it.
