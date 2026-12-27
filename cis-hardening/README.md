# CIS hardening

14 scripts that compare a computer with CIS benchmark settings and can fix what is different. [Read the case study](https://krishpatel-soc.vercel.app/work/cis-hardening).

> **Not run on any system yet.** The scripts have been read through only. Use a test machine with a snapshot. Some settings can lock you out or stop a service.

| Folder | Systems | Scripts |
| --- | --- | --- |
| `linux/` | Debian 12, RHEL 9, SLES 15, Ubuntu 24.04 | An audit script and a remediation script for each |
| `macos/` | macOS 14, 15 and 26 | An audit script and a remediation script |
| `windows/` | Windows client and server | A low-risk set and a set that needs review, for each |

## Run

Linux and macOS, as root:

```bash
sudo ./cis_ubuntu-24.04_audit.sh                                    # checks only
sudo ./cis_ubuntu-24.04_remediate.sh                                # prints what it would run
sudo ./cis_ubuntu-24.04_remediate.sh --apply --id LNX-UBU-FSK-001   # changes one control
```

Windows, in an elevated PowerShell window:

```powershell
.\CIS_Windows_Server_Baseline_LowRisk.ps1                         # checks only
.\CIS_Windows_Server_Baseline_LowRisk.ps1 -Apply -Id WIN-ACC-001  # changes one control
.\CIS_Windows_Server_Baseline_LowRisk.ps1 -Rollback               # restores the saved values
```

## How risk is handled

- Without the apply switch, nothing is changed.
- On Linux and macOS, `--apply` runs the safe and low-risk controls. Moderate ones need `--include-moderate`. High-risk controls and those that need approval run only one at a time, with `--id`.
- After a change, the same check runs again.
- Linux scripts save a copy of `/etc` before the first change, and `--rollback` prints the commands to undo a control. Windows scripts save the old values and restore them with `-Rollback`. **The macOS script has no undo.**

## Limits

- Group Policy, Intune or another management tool can overwrite local changes.
- The Windows scripts expect an English-language system.
- This is not a CIS product, and CIS has not reviewed it. For the full benchmarks, go to the CIS website.

## Credit

The check and fix commands in the macOS scripts come from the [macOS Security Compliance Project](https://github.com/usnistgov/macos_security) of NIST, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes: they were put into scripts with a dry run, risk levels and a log.
