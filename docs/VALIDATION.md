# Local validation record

Verified on Windows on December 10, 2026 using Windows PowerShell 5.1.

## Logic and reporting checks

Command: `powershell -NoProfile -File ./tests/Test-Auditor.ps1`

**Result: 12 checks passed.** Checks cover endpoint additions, removals, IPv6, PID churn, unknown collection status, loopback versus wildcard classification, approved-port filtering, disabled profiles, collection failure findings, HTML escaping, JSON round-trip, and empty reports. Some assertions cover more than one closely related behavior.

## Live integration demo

Command: `powershell -NoProfile -File ./Invoke-Demo.ps1`

**Result: PASS.** A temporary OS-assigned loopback TCP endpoint was detected in a current-versus-baseline comparison. It was closed, then verified as removed. No firewall configuration was changed. Full local reports remain under the ignored `reports/` directory.

## Full audit and baseline persistence

The audit entry point was run against live Windows networking APIs, saved a JSON baseline, and generated HTML/JSON reports. Firewall profile collection returned enabled for Domain, Private, and Public. These are profile-setting observations, not proof of network reachability or rule enforcement.

## Permission behavior

Restricted sandbox execution could not read Windows networking and firewall APIs. Those failures were reported as unavailable/Unknown. Live integration verification used an authorized session outside that sandbox. This does not establish that every non-administrator Windows account can collect all data.

## CI

The repository includes a Windows GitHub Actions workflow. Remote status must be checked in Actions; the local results above do not imply remote CI success.
