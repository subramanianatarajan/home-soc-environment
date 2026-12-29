# Home SOC Environment

Splunk detections for a pfSense and Active Directory home lab.

## Detections

| Detection | Windows events | ATT&CK | Tested on sample data | Validated in lab |
|---|---|---|---|---|
| [Brute force followed by success](detections/brute-force.md) | 4624, 4625 | T1110 | Yes | Not yet |
| [Lateral movement across hosts](detections/lateral-movement.md) | 4624 | T1021 | Yes | Not yet |
| [Member added to privileged group](detections/privilege-escalation.md) | 4728, 4732, 4756 | T1098.007 | Yes | Not yet |

"Tested on sample data" means a Python version of each rule passes against synthetic events. The Splunk searches themselves still need to be run in the lab.

Each page covers the logic, false positives, triage steps and blind spots.

## Lab design

```mermaid
flowchart LR
    FW[pfSense firewall] --- NET[Lab network]
    NET --- DC[Active Directory<br>domain controller]
    NET --- WS[Windows machines]
    DC -- Security logs --> SPL[Splunk]
    WS -- Security logs --> SPL
```

The current detections use Windows Security logs. pfSense log detections are not included yet.

## Run the tests

Needs Python 3.11 or later, with no extra packages.

```
python3 -m unittest discover -s tests
python3 scripts/detect.py sample_data/windows_security.csv
```

The [sample data](sample_data/windows_security.csv) is synthetic. It contains one attack, plus normal activity that should not alert.

## Install in Splunk

1. Collect Windows Security logs in XML format and install the Splunk Add-on for Microsoft Windows, which extracts the fields.
2. Copy `splunk/home_soc_detections` to `$SPLUNK_HOME/etc/apps/`.
3. Set your index in `default/macros.conf`, then restart Splunk.
4. Run each search by hand. Once it works, turn on its schedule.

## Next steps

- [ ] Validate each search in the lab and add screenshots
- [ ] Tune thresholds against normal lab activity
- [ ] Add a pfSense detection
