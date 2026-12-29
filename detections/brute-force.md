# Brute force followed by success

**ATT&CK:** T1110 Brute Force (credential access)
**Events:** 4625 failed logon, 4624 successful logon

**Logic:** 8 or more failed logons from one source IP within 10 minutes, followed by a successful logon from the same IP. Failures are counted per source rather than per account, so password spraying is covered too.

**Why wait for the success?** Failed logons alone are noisy. A success after many failures suggests a password was guessed.

## False positives
- A service or mapped drive using an old password
- Many users behind one IP, such as a jump host
- Vulnerability scanners

## Triage
1. Check which accounts failed, and whether the successful account was one of them.
2. Identify the source IP. Is it a known machine?
3. Review what the account did after the logon, especially logons to other hosts.
4. If suspicious, disable the account, reset its password and isolate the source.

## Blind spots
- Slow attacks that stay under 8 failures in 10 minutes
- Kerberos password failures, which domain controllers log as 4771 instead of 4625
- Events without a source IP

## Lab test
In your own lab, enter a wrong password for a test account 8 times from another machine, then log on correctly. Save a screenshot of the result.
