#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../src/NetworkAuditor.psm1') -Force
$script:checks = 0
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    $script:checks++
    Write-Host "PASS: $Message"
}
function New-Snapshot($Listeners = @(), $Profiles = @(), $Issues = @()) {
    [pscustomobject]@{ SchemaVersion = 1; CapturedAtUtc = '2026-12-10T00:00:00Z'; Source = 'SyntheticTest'; Collection = [pscustomobject]@{ Listeners = 'Available'; Adapters = 'Available'; Firewall = 'Available' }; Adapters = @(); Listeners = @($Listeners); FirewallProfiles = @($Profiles); CollectionIssues = @($Issues) }
}
$loopback = [pscustomobject]@{ Address = '127.0.0.1'; Port = 8080; ProcessId = 123; ProcessName = '<script>alert(1)</script>' }
$wildcard = [pscustomobject]@{ Address = '0.0.0.0'; Port = 9090; ProcessId = 124; ProcessName = 'ExampleService' }
$ipv6 = [pscustomobject]@{ Address = '::1'; Port = 8181; ProcessId = 125; ProcessName = 'ExampleIPv6' }
$empty = New-Snapshot
$current = New-Snapshot @($loopback, $wildcard, $ipv6)
$comparison = Compare-NetworkSnapshot -Current $current -Baseline $empty
Assert-True (@($comparison.Added).Count -eq 3) 'New endpoints are detected, including IPv6'
$removal = Compare-NetworkSnapshot -Current $empty -Baseline $current
Assert-True (@($removal.Removed).Count -eq 3) 'Removed endpoints are detected'
$sameEndpoint = New-Snapshot @([pscustomobject]@{ Address = '127.0.0.1'; Port = 8080; ProcessId = 999; ProcessName = 'Restarted' })
$pidChange = Compare-NetworkSnapshot -Current $sameEndpoint -Baseline (New-Snapshot @($loopback))
Assert-True (@($pidChange.Added).Count -eq 0 -and @($pidChange.Removed).Count -eq 0) 'PID churn does not create endpoint drift'
$unavailable = New-Snapshot
$unavailable.Collection.Listeners = 'Unavailable'
$unknownDiff = Compare-NetworkSnapshot -Current $unavailable -Baseline $current
Assert-True ($unknownDiff.Status -eq 'Unavailable' -and @($unknownDiff.Removed).Count -eq 0) 'Unavailable collection is not interpreted as removed listeners'
$findings = @(Get-AuditFindings -Snapshot $current)
Assert-True (@($findings | Where-Object { $_.Level -eq 'Info' }).Count -eq 2) 'IPv4 and IPv6 loopback listeners receive informational findings'
Assert-True (@($findings | Where-Object { $_.Level -eq 'Review' }).Count -eq 1) 'Wildcard listener requests review'
$approved = @(Get-AuditFindings -Snapshot $current -ApprovedTcpPorts @(8080,9090,8181))
Assert-True ($approved.Count -eq 0) 'Approved ports suppress port-policy findings'
$disabled = New-Snapshot @() @([pscustomobject]@{ Name = 'Public'; Enabled = 'False'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow' })
Assert-True (@(Get-AuditFindings -Snapshot $disabled).Count -eq 1) 'Disabled firewall profile is reported'
$unknown = New-Snapshot @() @() @('Collection denied')
Assert-True (@(Get-AuditFindings -Snapshot $unknown)[0].Level -eq 'Unknown') 'Collection failure remains unknown'
$testDir = Join-Path $PSScriptRoot '../test-results/unit'
$paths = Write-AuditReport -Snapshot $current -Findings $findings -Comparison $comparison -OutputDirectory $testDir
$html = Get-Content -LiteralPath $paths.Html -Raw
Assert-True ($html.Contains('&lt;script&gt;') -and -not $html.Contains('<script>')) 'HTML report escapes untrusted process text'
$roundtrip = Get-Content -LiteralPath $paths.Json -Raw | ConvertFrom-Json
Assert-True (@($roundtrip.Snapshot.Listeners).Count -eq 3) 'JSON evidence round-trips without losing endpoints'
$null = Write-AuditReport -Snapshot $empty -OutputDirectory (Join-Path $PSScriptRoot '../test-results/empty')
Assert-True (Test-Path -LiteralPath (Join-Path $PSScriptRoot '../test-results/empty/audit.html')) 'Empty inventory renders successfully'
Write-Host "$script:checks checks passed."
