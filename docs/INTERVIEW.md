# Interview walkthrough

## 30-second explanation

This is a Windows PowerShell host-auditing project. It collects listening TCP endpoints and process owners, network adapter configuration, and firewall profile settings. It flags listeners outside an approved-port list and compares endpoints with a baseline. HTML gives a readable view; JSON preserves structured evidence. The demo opens a loopback listener, verifies detection, closes it, and verifies removal.

This was built with AI assistance. Explain the design and demonstrate it yourself rather than implying independent development of code you have not reviewed.

## Questions to understand

**Is a listener a vulnerability?** No. A listener means a process is waiting for TCP connections. Risk depends on binding address, firewall rules, routing/NAT, service behavior, authentication, and patching.

**127.0.0.1 versus 0.0.0.0?** Loopback is local to the machine. The IPv4 wildcard binds across IPv4 interfaces. IPv6 uses ::1 for loopback and :: for a wildcard address. The tool does not infer public reachability.

**Why address plus port for baseline identity?** A PID changes on restart. Keying on PID would report noise. A process change on the same endpoint is therefore not an endpoint drift finding in this version.

**What does the firewall check prove?** It reports effective profile settings returned by Windows. It does not prove which rule permits a flow or whether a remote connection will succeed.

**Why Unknown?** Failure to read a security setting must not produce an all-clear. Missing listener data also must not imply every baseline listener disappeared.

**Why HTML-encode fields?** Process names and other collected strings are data. Encoding prevents them from becoming active markup in reports.

**What would you improve next?** Add UDP inventory, process-aware policy, firewall-rule correlation, and an authorized second-machine reachability test. These are future improvements, not completed features.

## Demo commands

```powershell
./tests/Test-Auditor.ps1
./Invoke-Demo.ps1
Invoke-Item ./reports/demo/audit.html
```

Explain the temporary listener's lifecycle, the added/removed endpoint assertions, loopback scope, and the distinction between configuration evidence and enforcement testing.
