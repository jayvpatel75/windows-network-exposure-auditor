#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$PolicyPath,
    [string]$BaselinePath,
    [string]$SaveBaselinePath,
    [string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
if (-not $PolicyPath) { $PolicyPath = Join-Path $PSScriptRoot 'config/policy.json' }
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $PSScriptRoot 'reports/latest' }
Import-Module (Join-Path $PSScriptRoot 'src/NetworkAuditor.psm1') -Force
$policy = Get-Content -LiteralPath $PolicyPath -Raw | ConvertFrom-Json
foreach ($port in $policy.ApprovedTcpPorts) {
    if ($port -isnot [int] -or $port -lt 1 -or $port -gt 65535) { throw 'ApprovedTcpPorts must contain integers from 1 to 65535.' }
}
$snapshot = Get-NetworkSnapshot
$comparison = $null
if ($BaselinePath) {
    $baseline = Get-Content -LiteralPath $BaselinePath -Raw | ConvertFrom-Json
    if ($baseline.SchemaVersion -ne 1) { throw 'Unsupported baseline schema.' }
    $comparison = Compare-NetworkSnapshot -Current $snapshot -Baseline $baseline
}
if ($SaveBaselinePath) {
    if ($snapshot.Collection.Listeners -ne 'Available') { throw 'Cannot save a baseline with unavailable listener data.' }
    $parent = Split-Path -Parent ([System.IO.Path]::GetFullPath($SaveBaselinePath))
    $null = New-Item -ItemType Directory -Path $parent -Force
    $snapshot | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $SaveBaselinePath -Encoding UTF8
}
$findings = @(Get-AuditFindings -Snapshot $snapshot -ApprovedTcpPorts @($policy.ApprovedTcpPorts))
Write-AuditReport -Snapshot $snapshot -Findings $findings -Comparison $comparison -OutputDirectory $OutputDirectory
if ($snapshot.CollectionIssues.Count -gt 0) { Write-Warning 'Partial collection. Review Unknown findings in the report.' }
