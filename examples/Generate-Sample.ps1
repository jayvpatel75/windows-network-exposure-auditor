$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../src/NetworkAuditor.psm1') -Force
$snapshot = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'snapshot.synthetic.json') -Raw | ConvertFrom-Json
$findings = @(Get-AuditFindings -Snapshot $snapshot)
Write-AuditReport -Snapshot $snapshot -Findings $findings -OutputDirectory (Join-Path $PSScriptRoot 'sample-report')
