"""Run the three detection rules on a CSV of Windows Security events.

This mirrors the Splunk logic in Python so the rules can be tested without
Splunk. It does not execute the SPL itself.

Usage: python3 scripts/detect.py sample_data/windows_security.csv
"""
import csv
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

FAILED_LOGONS = 8
BRUTE_FORCE_WINDOW = timedelta(minutes=10)
HOST_COUNT = 3
LATERAL_WINDOW = timedelta(minutes=15)
PRIVILEGED_SID = re.compile(r"^S-1-5-(21-.+-(512|518|519)|32-(544|548|551))$")
LOCAL_SOURCES = {"", "-", "127.0.0.1", "::1"}


def load(path):
    with open(path, newline="", encoding="utf-8") as f:
        events = list(csv.DictReader(f))
    for e in events:
        e["time"] = datetime.fromisoformat(e["timestamp"])
    return sorted(events, key=lambda e: e["time"])


def brute_force(events):
    """Failed logons from one source, then a success from that source."""
    failures = defaultdict(list)
    alerts = set()
    for e in events:
        source = e["IpAddress"]
        if source in LOCAL_SOURCES:
            continue
        if e["EventCode"] == "4625":
            failures[source].append(e["time"])
        elif e["EventCode"] == "4624":
            recent = [t for t in failures[source] if e["time"] - t < BRUTE_FORCE_WINDOW]
            if len(recent) >= FAILED_LOGONS:
                alerts.add((source, e["TargetUserName"]))
    return alerts


def lateral_movement(events):
    """One account and source reaching several hosts in a short time."""
    logons = defaultdict(list)
    alerts = set()
    for e in events:
        user = e["TargetUserName"]
        if (e["EventCode"] != "4624" or e["LogonType"] not in {"3", "10"}
                or e["IpAddress"] in LOCAL_SOURCES
                or user.endswith("$") or user.upper() == "ANONYMOUS LOGON"):
            continue
        key = (user, e["IpAddress"])
        logons[key].append((e["time"], e["Computer"]))
        hosts = {h for t, h in logons[key] if e["time"] - t < LATERAL_WINDOW}
        if len(hosts) >= HOST_COUNT:
            alerts.add(key)
    return alerts


def privileged_group_change(events):
    """Member added to a built-in privileged group, identified by SID."""
    return {(e["MemberSid"], e["TargetUserName"]) for e in events
            if e["EventCode"] in {"4728", "4732", "4756"}
            and PRIVILEGED_SID.match(e["TargetSid"])}


RULES = {
    "Brute force followed by success": brute_force,
    "Lateral movement across hosts": lateral_movement,
    "Member added to privileged group": privileged_group_change,
}

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    data = load(sys.argv[1])
    for name, rule in RULES.items():
        for alert in sorted(rule(data)):
            print(f"ALERT  {name}: {' | '.join(alert)}")
