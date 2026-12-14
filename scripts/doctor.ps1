# Windows PowerShell 5.1+. Local inspection by default. No settings are modified.
[CmdletBinding()]
param(
    [switch]$Json,
    [switch]$Online,
    [ValidateRange(1,3)][int]$TimeoutSeconds = 3
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = [Console]::OutputEncoding
$errorsFound = New-Object System.Collections.Generic.List[string]

function Read-Indicator([string]$Name, [scriptblock]$Reader) {
    try { @(& $Reader) } catch { $errorsFound.Add("$Name unavailable"); @() }
}

# No hostname resolution, external-controller delay tests, or network writes here.
$adapters = @(Read-Indicator 'adapters' {
    Get-NetAdapter | ForEach-Object {
        [ordered]@{name=$_.Name; index=$_.ifIndex; status=[string]$_.Status; description=$_.InterfaceDescription}
    }
})
$interfaces = @(Read-Indicator 'interface metrics' {
    Get-NetIPInterface | ForEach-Object {
        [ordered]@{index=$_.InterfaceIndex; family=[string]$_.AddressFamily; metric=$_.InterfaceMetric; state=[string]$_.ConnectionState}
    }
})
$addresses = @(Read-Indicator 'IP addresses' {
    Get-NetIPAddress | ForEach-Object {
        [ordered]@{interface=$_.InterfaceAlias; index=$_.InterfaceIndex; family=[string]$_.AddressFamily;
                   address=$_.IPAddress; prefix_length=$_.PrefixLength; state=[string]$_.AddressState}
    }
})
$routes = @(Read-Indicator 'routes' {
    Get-NetRoute -PolicyStore ActiveStore | ForEach-Object {
        $route = $_
        $metric = @($interfaces | Where-Object { $_.index -eq $route.InterfaceIndex -and $_.family -eq [string]$route.AddressFamily })
        [ordered]@{interface=$route.InterfaceAlias; index=$route.InterfaceIndex; destination=$route.DestinationPrefix;
                   next_hop=$route.NextHop; route_metric=$route.RouteMetric;
                   interface_metric=if($metric.Count){$metric[0].metric}else{$null}}
    }
})
$dns = @(Read-Indicator 'DNS settings' {
    Get-DnsClientServerAddress | ForEach-Object {
        [ordered]@{interface=$_.InterfaceAlias; index=$_.InterfaceIndex; family=if($_.AddressFamily -eq 2){'IPv4'}else{'IPv6'}; servers=@($_.ServerAddresses)}
    }
})
$proxy = @(Read-Indicator 'Windows proxy settings' {
    $settings = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    # Raw URLs can contain credentials or subscription tokens. Report presence only.
    [ordered]@{enabled=[bool]$settings.ProxyEnable; server_configured=[bool]$settings.ProxyServer;
               pac_configured=[bool]$settings.AutoConfigURL; details='Raw URLs and credentials omitted'}
})
$listeners = @(Read-Indicator 'TCP listener owners' {
    Get-NetTCPConnection -State Listen | ForEach-Object {
        [ordered]@{address=$_.LocalAddress; port=$_.LocalPort; pid=$_.OwningProcess}
    }
})
$browserProcesses = @(Read-Indicator 'browser profile inventory' {
    Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='msedge.exe' OR Name='chromium.exe' OR Name='brave.exe' OR Name='comet.exe'" | ForEach-Object {
        # Command lines can contain private URLs. Return only the explicit profile
        # directory, never raw arguments, URLs, environment or other processes.
        $profilePath = $null
        $knownArguments = [bool]$_.CommandLine
        # Windows may quote the entire --flag=value argument when a path has spaces.
        if ($_.CommandLine -match '(?:^|\s)(?:"--user-data-dir(?:=|\s+)([^"]+)"|--user-data-dir(?:=|\s+)(?:"([^"]+)"|([^\s"]+)))') {
            $profilePath = if($Matches[1]){$Matches[1]}elseif($Matches[2]){$Matches[2]}else{$Matches[3]}
        } elseif ($_.CommandLine -match '--user-data-dir') {
            $knownArguments = $false
        }
        if ([regex]::Matches([string]$_.CommandLine, '--user-data-dir').Count -gt 1) { $knownArguments = $false }
        [ordered]@{pid=$_.ProcessId; name=$_.Name; profile=$profilePath; command_line_available=$knownArguments}
    }
})
$probes = @()
if ($Online) {
    foreach ($item in @(@{family=4; url='https://api.ipify.org/'}, @{family=6; url='https://api6.ipify.org/'})) {
        $entry = [ordered]@{purpose="External IPv$($item.family)"; endpoint=$item.url; expected_action='SYSTEM';
                           transport='OS route (no application proxy)'; actual_outbound='unknown'; status='unknown'}
        $client = $null
        $handler = $null
        try {
            Add-Type -AssemblyName System.Net.Http
            $handler = New-Object System.Net.Http.HttpClientHandler
            $handler.UseProxy = $false
            $handler.AllowAutoRedirect = $false
            $client = New-Object System.Net.Http.HttpClient($handler)
            $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
            $task = $client.GetAsync($item.url)
            if (-not $task.Wait([TimeSpan]::FromSeconds($TimeoutSeconds))) { throw 'Probe deadline exceeded' }
            $response = $task.GetAwaiter().GetResult()
            $entry.http_status = [int]$response.StatusCode
            if ([int]$response.StatusCode -eq 200) {
                $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult().Trim()
                $ip = [System.Net.IPAddress]::Parse($text)
                $expectedFamily = if($item.family -eq 4){[System.Net.Sockets.AddressFamily]::InterNetwork}else{[System.Net.Sockets.AddressFamily]::InterNetworkV6}
                if ($ip.AddressFamily -ne $expectedFamily) { throw 'Unexpected address family' }
                $entry.external_ip = [string]$ip
                $entry.status = 'ok'
            } else { $entry.status = 'warning'; $entry.detail = 'Non-200 response; redirects are not followed' }
        } catch { $entry.status='warning'; $entry.detail='Probe failed or timed out; no route conclusion' }
        finally { if($client){$client.Dispose()}; if($handler){$handler.Dispose()} }
        $probes += $entry
    }
} else {
    $probes = @(@{purpose='External IPv4/IPv6 and provider reachability'; status='not_checked'; detail='Requires -Online; provider policy checks require the Python CLI'})
}
$report = [ordered]@{adapters=$adapters; interfaces=$interfaces; addresses=$addresses; routes=$routes;
                     dns=$dns; windows_proxy=$proxy; tcp_listeners=$listeners; browser_processes=$browserProcesses;
                     probes=$probes; errors=@($errorsFound.ToArray());
                     limitations='Observable host indicators only; does not establish per-application network routing.'}
if($Json){ $report | ConvertTo-Json -Depth 8 } else {
    Write-Output 'AegisRoute Windows doctor: read-only observable indicators'
    $adapters | ForEach-Object { Write-Output ("Interface: {0} [{1}]" -f $_.name,$_.status) }
    $routes | Where-Object {$_.destination -in @('0.0.0.0/0','::/0')} | ForEach-Object {
        Write-Output ("Default candidate: {0} via {1}; route metric={2}; interface metric={3}" -f $_.destination,$_.interface,$_.route_metric,$_.interface_metric)
    }
    $dns | Where-Object {$_.servers.Count} | ForEach-Object { Write-Output ("Configured DNS: {0}: {1}" -f $_.interface,($_.servers -join ', ')) }
    $probes | ForEach-Object { Write-Output ($_ | ConvertTo-Json -Compress) }
    $errorsFound | ForEach-Object { Write-Output "unknown: $_" }
    Write-Output $report.limitations
}
if($errorsFound.Count -or @($probes | Where-Object {$_.status -in @('warning','unknown')}).Count){exit 1}

