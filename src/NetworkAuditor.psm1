Set-StrictMode -Version Latest

function Get-ListenerKey {
    param([Parameter(Mandatory)]$Listener)
    '{0}|{1}' -f $Listener.Address, $Listener.Port
}

function Get-NetworkSnapshot {
    [CmdletBinding()]
    param()
    $issues = [System.Collections.Generic.List[string]]::new()
    $listeners = @()
    $adapters = @()
    $profiles = @()
    $listenerStatus = 'Available'
    $adapterStatus = 'Available'
    $firewallStatus = 'Available'
    try {
        $rows = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        $listeners = @($rows | ForEach-Object {
            $processName = 'Unavailable'
            try { $processName = (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch {}
            [pscustomobject]@{ Address = [string]$_.LocalAddress; Port = [int]$_.LocalPort; ProcessId = [int]$_.OwningProcess; ProcessName = $processName }
        } | Sort-Object Address, Port -Unique)
    } catch {
        $listenerStatus = 'Unavailable'
        $issues.Add('TCP listener inventory unavailable. Retry in an authorized elevated PowerShell session.')
    }
    try {
        $adapters = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.OperationalStatus -eq 'Up' } | ForEach-Object {
            $properties = $_.GetIPProperties()
            [pscustomobject]@{
                Name = $_.Name
                Type = [string]$_.NetworkInterfaceType
                Addresses = @($properties.UnicastAddresses | ForEach-Object { [string]$_.Address })
                Gateways = @($properties.GatewayAddresses | ForEach-Object { [string]$_.Address })
                DnsServers = @($properties.DnsAddresses | ForEach-Object { [string]$_ })
            }
        })
    } catch {
        $adapterStatus = 'Unavailable'
        $issues.Add('Adapter inventory unavailable. No network configuration conclusion can be drawn.')
    }
    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled; DefaultInboundAction = [string]$_.DefaultInboundAction; DefaultOutboundAction = [string]$_.DefaultOutboundAction }
        })
    } catch {
        $firewallStatus = 'Unavailable'
        $issues.Add('Effective firewall profile settings unavailable. Retry with appropriate permissions; firewall state is unknown.')
    }
    [pscustomobject]@{
        SchemaVersion = 1
        CapturedAtUtc = [DateTime]::UtcNow.ToString('o')
        Source = 'LiveWindows'
        Collection = [pscustomobject]@{ Listeners = $listenerStatus; Adapters = $adapterStatus; Firewall = $firewallStatus }
        Adapters = @($adapters)
        Listeners = @($listeners)
        FirewallProfiles = @($profiles)
        CollectionIssues = @($issues)
    }
}

function Compare-NetworkSnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Current, [Parameter(Mandatory)]$Baseline)
    if ($Current.Collection.Listeners -ne 'Available' -or $Baseline.Collection.Listeners -ne 'Available') {
        return [pscustomobject]@{ Status = 'Unavailable'; Added = @(); Removed = @() }
    }
    $oldKeys = @($Baseline.Listeners | ForEach-Object { Get-ListenerKey $_ })
    $newKeys = @($Current.Listeners | ForEach-Object { Get-ListenerKey $_ })
    [pscustomobject]@{
        Status = 'Compared'
        Added = @($Current.Listeners | Where-Object { (Get-ListenerKey $_) -notin $oldKeys })
        Removed = @($Baseline.Listeners | Where-Object { (Get-ListenerKey $_) -notin $newKeys })
    }
}

function Get-AuditFindings {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Snapshot, [int[]]$ApprovedTcpPorts = @())
    foreach ($issue in $Snapshot.CollectionIssues) {
        [pscustomobject]@{ Level = 'Unknown'; Category = 'Collection'; Detail = [string]$issue }
    }
    foreach ($listener in $Snapshot.Listeners) {
        if ([int]$listener.Port -notin $ApprovedTcpPorts) {
            $ip = $null
            $isLoopback = [System.Net.IPAddress]::TryParse([string]$listener.Address, [ref]$ip) -and [System.Net.IPAddress]::IsLoopback($ip)
            $scope = if ($isLoopback) { 'Loopback only' } elseif ($listener.Address -in @('0.0.0.0', '::')) { 'All interfaces in this address family' } else { 'Specific interface address' }
            [pscustomobject]@{ Level = $(if ($isLoopback) { 'Info' } else { 'Review' }); Category = 'UnapprovedListener'; Detail = ('{0}:{1} ({2}); {3}. Not on the approved TCP port list. Reachability is not established.' -f $listener.Address, $listener.Port, $listener.ProcessName, $scope) }
        }
    }
    foreach ($profile in $Snapshot.FirewallProfiles) {
        if ([string]$profile.Enabled -eq 'False') {
            [pscustomobject]@{ Level = 'Review'; Category = 'Firewall'; Detail = ('{0} firewall profile is disabled. Check whether that profile applies to an active connection.' -f $profile.Name) }
        } elseif ([string]$profile.Enabled -ne 'True') {
            [pscustomobject]@{ Level = 'Unknown'; Category = 'Firewall'; Detail = ('{0} firewall profile enabled state could not be resolved: {1}.' -f $profile.Name, $profile.Enabled) }
        }
    }
}

function Write-AuditReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Snapshot, [object[]]$Findings = @(), $Comparison = $null, [Parameter(Mandatory)][string]$OutputDirectory)
    $null = New-Item -ItemType Directory -Path $OutputDirectory -Force
    $result = [pscustomobject]@{ Snapshot = $Snapshot; Findings = @($Findings); Comparison = $Comparison }
    $jsonPath = Join-Path $OutputDirectory 'audit.json'
    $htmlPath = Join-Path $OutputDirectory 'audit.html'
    $result | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    function Encode($value) { [System.Net.WebUtility]::HtmlEncode([string]$value) }
    $findingRows = @($Findings | ForEach-Object { '<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (Encode $_.Level), (Encode $_.Category), (Encode $_.Detail) }) -join "`n"
    $listenerRows = @($Snapshot.Listeners | ForEach-Object { '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f (Encode $_.Address), (Encode $_.Port), (Encode $_.ProcessId), (Encode $_.ProcessName) }) -join "`n"
    $adapterRows = @($Snapshot.Adapters | ForEach-Object { '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f (Encode $_.Name), (Encode ($_.Addresses -join ', ')), (Encode ($_.Gateways -join ', ')), (Encode ($_.DnsServers -join ', ')) }) -join "`n"
    $firewallRows = @($Snapshot.FirewallProfiles | ForEach-Object { '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td></tr>' -f (Encode $_.Name), (Encode $_.Enabled), (Encode $_.DefaultInboundAction), (Encode $_.DefaultOutboundAction) }) -join "`n"
    $changeText = 'No baseline supplied.'
    if ($null -ne $Comparison) {
        $changeText = if ($Comparison.Status -eq 'Compared') { 'Added: {0}; removed: {1}. See JSON for endpoint details.' -f @($Comparison.Added).Count, @($Comparison.Removed).Count } else { 'Comparison unavailable because a listener inventory could not be collected.' }
    }
    $html = @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Windows Network Exposure Audit</title>
<style>body{font:15px/1.5 Segoe UI,Arial,sans-serif;background:#f1f5f9;color:#142437;margin:0}main{max-width:1100px;margin:32px auto;padding:30px;background:white;border-radius:12px}h1{color:#123b61}h2{margin-top:30px}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:10px;border-bottom:1px solid #d7e0e8;overflow-wrap:anywhere}th{background:#e8f0f7}.notice{background:#e8f0f7;padding:14px;border-left:4px solid #246796}.meta{color:#526477}@media print{main{margin:0;padding:0}body{background:white}}</style></head><body><main>
<h1>Windows Network Exposure &amp; Firewall Auditor</h1>
<p class="meta">Source: $(Encode $Snapshot.Source) | Captured: $(Encode $Snapshot.CapturedAtUtc)</p>
<p class="notice">Read-only configuration assessment. A listener does not prove remote or internet reachability. A port outside the approved list is a review item, not proof of compromise. Missing collection data means unknown, not secure.</p>
<p>Collection: listeners $(Encode $Snapshot.Collection.Listeners); adapters $(Encode $Snapshot.Collection.Adapters); firewall $(Encode $Snapshot.Collection.Firewall).</p>
<h2>Findings ($(@($Findings).Count))</h2><table><tr><th>Level</th><th>Category</th><th>Evidence</th></tr>$findingRows</table>
<h2>Baseline changes</h2><p>$(Encode $changeText)</p>
<h2>Listening TCP endpoints ($(@($Snapshot.Listeners).Count))</h2><table><tr><th>Address</th><th>Port</th><th>PID</th><th>Process</th></tr>$listenerRows</table>
<h2>Active adapters</h2><table><tr><th>Adapter</th><th>Addresses</th><th>Gateways</th><th>DNS servers</th></tr>$adapterRows</table>
<h2>Effective firewall profile settings</h2><table><tr><th>Profile</th><th>Enabled</th><th>Inbound default</th><th>Outbound default</th></tr>$firewallRows</table>
<p>NotConfigured defaults are unresolved here. Profiles are listed whether active or inactive. This tool does not evaluate individual firewall rules, UDP, NAT, router ACLs, or remote reachability.</p>
</main></body></html>
"@
    $html | Set-Content -LiteralPath $htmlPath -Encoding UTF8
    [pscustomobject]@{ Json = [System.IO.Path]::GetFullPath($jsonPath); Html = [System.IO.Path]::GetFullPath($htmlPath) }
}

Export-ModuleMember -Function Get-NetworkSnapshot, Compare-NetworkSnapshot, Get-AuditFindings, Write-AuditReport
