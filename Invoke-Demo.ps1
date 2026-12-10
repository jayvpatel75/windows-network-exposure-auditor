#requires -Version 5.1
[CmdletBinding()]
param([string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'reports/demo' }
Import-Module (Join-Path $PSScriptRoot 'src/NetworkAuditor.psm1') -Force
$before = Get-NetworkSnapshot
if ($before.Collection.Listeners -ne 'Available') { throw 'Live listener inventory unavailable. Run in an authorized elevated PowerShell session.' }
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
try {
    $listener.Start()
    $demoPort = $listener.LocalEndpoint.Port
    $during = Get-NetworkSnapshot
    $added = Compare-NetworkSnapshot -Current $during -Baseline $before
    if ($added.Status -ne 'Compared' -or @($added.Added | Where-Object { $_.Port -eq $demoPort -and $_.Address -eq '127.0.0.1' }).Count -ne 1) { throw 'Demo failed: temporary endpoint was not detected.' }
    $findings = @(Get-AuditFindings -Snapshot $during)
    $null = Write-AuditReport -Snapshot $during -Findings $findings -Comparison $added -OutputDirectory $OutputDirectory
} finally { $listener.Stop() }
$after = Get-NetworkSnapshot
$removed = Compare-NetworkSnapshot -Current $after -Baseline $during
if ($removed.Status -ne 'Compared' -or @($removed.Removed | Where-Object { $_.Port -eq $demoPort -and $_.Address -eq '127.0.0.1' }).Count -ne 1) { throw 'Demo failed: endpoint removal was not detected.' }
$summary = [pscustomobject]@{ Result = 'PASS'; TemporaryListenerDetected = $true; ListenerRemovalDetected = $true; BindAddress = '127.0.0.1'; Port = $demoPort; FirewallModified = $false }
$summary | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'demo-summary.json') -Encoding UTF8
$summary
