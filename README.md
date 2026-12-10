# Windows Network Exposure & Firewall Auditor

A Windows-native, read-only PowerShell project for network troubleshooting and host exposure review. Inventories TCP listeners and owning processes, active adapter addresses, DNS servers and gateways, and effective Windows Firewall profile settings. Compares TCP endpoints against a saved baseline and an explicit approved-port policy, then writes HTML and JSON reports.

**A listening port is not proof of remote reachability or a vulnerability.** This tool provides local evidence for investigation. It does not implement network segmentation or test firewall enforcement.

## Quick start

Windows 10/11 or Windows Server with Windows PowerShell 5.1 or PowerShell 7 and the NetTCPIP/NetSecurity modules. No Python, Linux, WSL, Docker, paid services, or third-party PowerShell packages are required. Collection permissions vary; use an authorized administrator PowerShell session if collection returns Unknown. Nothing changes firewall configuration.

```powershell
git clone https://github.com/jayvpatel75/windows-network-exposure-auditor.git
cd windows-network-exposure-auditor
./tests/Test-Auditor.ps1
./Invoke-Audit.ps1 -SaveBaselinePath ./baselines/before.json
./Invoke-Audit.ps1 -BaselinePath ./baselines/before.json
Invoke-Item ./reports/latest/audit.html
```

If local execution policy prevents running a downloaded script, review the source and follow your organization's approved script execution process. This project does not change execution policy.

## A reproducible interview demo

```powershell
./Invoke-Demo.ps1
Invoke-Item ./reports/demo/audit.html
```

1. Capture the current listeners.
2. Open a temporary TCP listener on **127.0.0.1**, using an OS-assigned free port.
3. Verify that the endpoint appears in a fresh snapshot and in baseline changes.
4. Generate the report while the service exists.
5. Close the listener in a `finally` block.
6. Capture again and verify endpoint removal. Write `demo-summary.json` only if all checks pass.

The temporary listener accepts no application payload and is loopback-bound. The demo does not create firewall exceptions, modify rules, or contact external hosts. Other concurrent system activity can produce additional changes, so assertions target only the unique demo endpoint.

## Approved-port policy

Edit `config/policy.json` with the TCP ports approved for your own host. The default empty list requests review of every listener. It does **not** mean all listeners are malicious. Approval is port-based across addresses/processes and should be reviewed for your environment; it is not a security allow rule.

```json
{ "ApprovedTcpPorts": [443] }
```

## Architecture

```text
Get-NetTCPConnection + Get-Process    .NET NetworkInterface    Get-NetFirewallProfile
                 \                         |                       /
                  +------------ normalized snapshot -------------+
                                      |
                     approved ports + optional saved baseline
                                      |
                      findings + endpoint additions/removals
                                      |
                           HTML report + JSON evidence
```

## How to interpret the findings

| Finding | Meaning |
|---|---|
| Info / UnapprovedListener | Loopback endpoint outside the approved list; local scope |
| Review / UnapprovedListener | Non-loopback endpoint outside the approved list; investigate purpose and actual reachability |
| Review / Firewall | A profile is disabled; verify whether it applies to an active connection |
| Unknown / Collection | Permissions or APIs prevented collection; no secure-state conclusion |

The report lists all firewall profiles, including inactive profiles. It queries ActiveStore but does not resolve `NotConfigured` defaults or inspect individual rules. No assertion is made about inbound enforcement. Address `0.0.0.0` means all IPv4 interfaces; `::` means all IPv6 interfaces. Neither implies internet accessibility.

Baseline identity is **address + TCP port**. Process IDs are evidence, not keys, so process restarts do not create false endpoint additions. A failed inventory cannot become a false mass-removal result.

## Tests and evidence

`tests/Test-Auditor.ps1` exercises IPv4/IPv6 scope, approved-port filtering, additions/removals, PID churn, unavailable inventory, disabled profiles, JSON round-trip, empty reports, and HTML escaping. `Invoke-Demo.ps1` checks live listener addition and cleanup. A Windows GitHub Actions workflow runs both; see Actions for the actual remote run status.

`examples/` contains **synthetic** documentation data and a generated sample HTML report. `docs/VALIDATION.md` records actual local verification. Real reports, baselines, and test output are gitignored because IP addresses, process names, and network configuration may be private. Review before sharing.

## Limits

- Point-in-time host audit; processes/listeners can change during collection.
- TCP listening endpoints only; no UDP, packet capture, remote scanning, CVE detection, or traffic inspection.
- No full firewall-rule evaluation, VLAN implementation, routing lab, or internet reachability verification.
- Process names can be unavailable for protected or exited processes.
- Baselines must come from the same host; cross-host comparison is not meaningful.
- An approved port may still be unsafe; an unapproved port may be legitimate.
- Assistant-assisted implementation; study the source and reproduce the demo before presenting technical ownership in an interview.

## Documentation

- [Interview walkthrough](docs/INTERVIEW.md)
- [Validation record](docs/VALIDATION.md)
- [Microsoft: Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection)
- [Microsoft: Get-NetFirewallProfile](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile)

MIT license.
