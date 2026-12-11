$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$adapter = 'StrictRouteQA'
$peerAdapter = 'StrictRoutePeerQA'
$controller = 'http://127.0.0.1:17890'
$socketTimeout = 1800
$echoPort = 41416
$echoPayload = [Text.Encoding]::ASCII.GetBytes('strict-route-probe')
# One IN A question for strict-route.test.
[byte[]]$dnsQuery = 0x43,0x51,1,0,0,1,0,0,0,0,0,0,12,115,116,114,105,99,116,45,114,111,117,116,101,4,116,101,115,116,0,0,1,0,1

function Test-SameBytes([byte[]]$expected, [byte[]]$actual) {
    [Convert]::ToBase64String($expected) -ceq [Convert]::ToBase64String($actual)
}

function Read-Bytes($stream, [int]$length) {
    $bytes = [byte[]]::new($length)
    $offset = 0
    while ($offset -lt $length) {
        $count = $stream.Read($bytes, $offset, $length - $offset)
        if (!$count) { throw 'unexpected EOF' }
        $offset += $count
    }
    return ,$bytes
}

function Connect-Tcp($client, $ip) {
    $result = $client.BeginConnect($ip, 53, $null, $null)
    try {
        if (!$result.AsyncWaitHandle.WaitOne($socketTimeout)) {
            throw [TimeoutException]::new('TCP connect timed out')
        }
        $client.EndConnect($result)
    } finally {
        $result.AsyncWaitHandle.Dispose()
    }
}

function Test-LoopbackDns([string]$address, [string]$transport) {
    $ip = [Net.IPAddress]::Parse($address)
    if ($transport -eq 'udp') {
        $listener = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($ip, 53))
        try {
            $listener.Client.ReceiveTimeout = $socketTimeout
            $client = [Net.Sockets.UdpClient]::new($ip.AddressFamily)
            try {
                [void]$client.Send($dnsQuery, $dnsQuery.Length, [Net.IPEndPoint]::new($ip, 53))
                $sender = [Net.IPEndPoint]::new($ip, 0)
                if (!(Test-SameBytes $dnsQuery ($listener.Receive([ref]$sender)))) { throw 'wrong UDP payload' }
            } finally { $client.Dispose() }
        } finally { $listener.Dispose() }
    } else {
        $listener = [Net.Sockets.TcpListener]::new($ip, 53)
        $listener.Start()
        try {
            $client = [Net.Sockets.TcpClient]::new($ip.AddressFamily)
            try {
                Connect-Tcp $client $ip
                $accept = $listener.AcceptTcpClientAsync()
                if (!$accept.Wait($socketTimeout)) { throw "TCP listener at $address did not accept" }
                $accepted = $accept.Result
                try {
                    $accepted.ReceiveTimeout = $socketTimeout
                    $client.GetStream().Write($dnsQuery, 0, $dnsQuery.Length)
                    if (!(Test-SameBytes $dnsQuery (Read-Bytes ($accepted.GetStream()) $dnsQuery.Length))) {
                        throw 'wrong TCP payload'
                    }
                } finally { $accepted.Dispose() }
            } finally { $client.Dispose() }
        } finally { $listener.Stop() }
    }
    return 'received'
}

function Get-LoopbackResults {
    @{
        udp4 = Test-LoopbackDns '127.0.0.1' udp
        tcp4 = Test-LoopbackDns '127.0.0.1' tcp
        udp6 = Test-LoopbackDns '::1' udp
        tcp6 = Test-LoopbackDns '::1' tcp
    }
}

function Read-TunDns([string]$address, [string]$transport) {
    $ip = [Net.IPAddress]::Parse($address)
    if ($transport -eq 'udp') {
        $client = [Net.Sockets.UdpClient]::new($ip.AddressFamily)
        try {
            $client.Client.ReceiveTimeout = $socketTimeout
            $client.Connect($ip, 53)
            [void]$client.Send($dnsQuery, $dnsQuery.Length)
            $sender = [Net.IPEndPoint]::new($ip, 0)
            $answer = $client.Receive([ref]$sender)
        } finally { $client.Dispose() }
    } else {
        $client = [Net.Sockets.TcpClient]::new($ip.AddressFamily)
        try {
            $client.ReceiveTimeout = $socketTimeout
            Connect-Tcp $client $ip
            $stream = $client.GetStream()
            $request = [byte[]](@(0, $dnsQuery.Length) + $dnsQuery)
            $stream.Write($request, 0, $request.Length)
            $length = Read-Bytes $stream 2
            $answer = Read-Bytes $stream (256 * $length[0] + $length[1])
        } finally { $client.Dispose() }
    }
    if ($answer.Length -lt ($dnsQuery.Length + 16) -or $answer[0] -ne $dnsQuery[0] -or
        $answer[1] -ne $dnsQuery[1] -or ($answer[2] -band 128) -eq 0 -or
        ($answer[3] -band 15) -ne 0 -or $answer[6] -ne 0 -or $answer[7] -ne 1) {
        throw "unexpected $transport DNS answer from $address"
    }
    $answer[-4..-1] -join '.'
}

function Send-PeerProbe([string]$address, [int]$port) {
    $ip = [Net.IPAddress]::Parse($address)
    $client = [Net.Sockets.UdpClient]::new($ip.AddressFamily)
    try {
        $client.Client.ReceiveTimeout = $socketTimeout
        $client.Connect($ip, $port)
        [void]$client.Send($echoPayload, $echoPayload.Length)
        $sender = [Net.IPEndPoint]::new($ip, 0)
        if (!(Test-SameBytes $echoPayload ($client.Receive([ref]$sender)))) {
            throw "wrong peer UDP payload from $address port $port"
        }
        return 'echo'
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [Net.Sockets.SocketException] -and
            $cause.SocketErrorCode -in 'AccessDenied', 'TimedOut') {
            return $cause.SocketErrorCode.ToString()
        }
        throw
    } finally { $client.Dispose() }
}

function Get-Policy {
    & netsh.exe wfp show state file=wfp.xml | Out-Null
    if ($LASTEXITCODE) { throw "netsh wfp show state exited with $LASTEXITCODE" }
    $state = [Xml.XmlDocument]::new()
    $state.Load((Join-Path $PSScriptRoot 'wfp.xml'))
    foreach ($filter in $state.SelectNodes("//*[local-name()='filters']/*[displayData/name='ClashRS strict TUN routing']")) {
        $conditions = @{}
        foreach ($condition in $filter.SelectNodes('filterCondition/item')) {
            $kind = $condition.conditionValue.type
            $field = [string]$condition.fieldKey
            if ($condition.matchType -ne 'FWP_MATCH_EQUAL') { continue }
            if ($kind -in 'FWP_UINT8', 'FWP_UINT16') {
                $property = $kind.ToLowerInvariant().Substring(4)
                $conditions[$field] = [int]$condition.conditionValue.$property
            } elseif ($kind -eq 'FWP_V6_ADDR_MASK') {
                $mask = $condition.conditionValue.v6AddrMask
                $address = [Net.IPAddress]::Parse($mask.addr)
                $conditions[$field] = "$address/$($mask.prefixLength)"
            }
        }
        @{
            id = [string]$filter.filterId
            layer = [string]$filter.layerKey
            action = [string]$filter.action.type
            conditions = $conditions
        }
    }
}

function Get-TunState {
    @{
        addresses = @(Get-NetIPAddress -PolicyStore ActiveStore | Where-Object InterfaceAlias -eq $adapter |
            ForEach-Object IPAddress | Sort-Object)
        routes = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object InterfaceAlias -eq $adapter |
            ForEach-Object DestinationPrefix | Sort-Object)
    }
}

function New-Config([string]$mode, [bool]$ipv6, [bool]$strict, [bool]$enable = $true) {
    $routes = "'192.0.2.53/32'"
    $gateway6 = ''
    if ($ipv6) {
        $routes += ", '2001:db8:7553::53/128'"
        $gateway6 = '  gateway-v6: fdfe:dcba:9876::1/126'
    }
@"
external-controller: 127.0.0.1:17890
ipv6: $($ipv6.ToString().ToLowerInvariant())
log-level: info
mode: direct
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.42.0/24
  nameserver: ['127.0.0.1']
tun:
  enable: $($enable.ToString().ToLowerInvariant())
  device: $adapter
  gateway: 198.19.67.1/30
$gateway6
  auto-route: true
  strict-route: $($strict.ToString().ToLowerInvariant())
  dns-mode: $mode
  dns-hijack: ['any:53']
  route-address: [$routes]
  route-exclude-address: ['2001:db8:7551::/64']
"@
}

function Set-ClashConfig([string]$yaml) {
    $body = @{payload = $yaml} | ConvertTo-Json -Compress
    $reply = Invoke-WebRequest -UseBasicParsing -Uri "$controller/configs" -Method Put -Body $body -ContentType 'application/json' -TimeoutSec 35
    if ($reply.StatusCode -ne 204) { throw "reload returned HTTP $($reply.StatusCode)" }
}

function Set-Phase([string]$phase) {
    Set-Content -LiteralPath phase.txt -Value $phase -Encoding Ascii
}

function Start-TestProcess([string]$file, [string]$arguments) {
    # Start through WMI so a long-lived process cannot inherit the QGA output handles.
    $started = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
        CommandLine = '"{0}" {1}' -f (Join-Path $PSScriptRoot $file), $arguments
        CurrentDirectory = $PSScriptRoot
    }
    if ($started.ReturnValue -ne 0) { throw "starting $file returned $($started.ReturnValue)" }
    Get-Process -Id $started.ProcessId
}

function Wait-Ready($process, [scriptblock]$ready) {
    $deadline = (Get-Date).AddSeconds(25)
    do {
        if ($process.HasExited) { throw "process exited with code $($process.ExitCode)" }
        if (& $ready) { return }
        Start-Sleep -Milliseconds 250
    } until ((Get-Date) -ge $deadline)
    throw "process $($process.Id) did not become ready"
}

function Stop-TestProcess($process) {
    if ($process -and !$process.HasExited) {
        $process.Kill()
        if (!$process.WaitForExit(5000)) { throw "process $($process.Id) did not exit" }
    }
}

$probe = $null
$clash = $null
$report = @{
    hashes = @{}
    cases = [Collections.Generic.List[object]]::new()
}
try {
    Set-Phase 'verifying artifacts'
    foreach ($file in 'clash-rs.exe', 'probe.exe') {
        $report.hashes[$file] = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    Set-Phase 'querying initial network state'
    $report.before = @{filters = @(Get-Policy); tun = Get-TunState}
    Set-Phase 'starting peer'
    $probe = Start-TestProcess 'probe.exe' 'strict-route-peer'
    Wait-Ready $probe {
        $addresses = @(Get-NetIPAddress -InterfaceAlias $peerAdapter -ErrorAction SilentlyContinue |
            Where-Object AddressState -eq Preferred)
        $addresses.Count -ge 5
    }
    $peerIndex = (Get-NetAdapter -Name $peerAdapter).ifIndex
    $peerTargets = @{
        ipv4 = '10.77.31.2'
        ula = 'fd77:31::2'
        link_local = "fe80::7550%$peerIndex"
        global = '2001:db8:7550::2'
        excluded = '2001:db8:7551::2'
    }

    New-Config hijack $false $false $false | Set-Content -LiteralPath config.yaml -Encoding Ascii
    Set-Phase 'starting ClashRS controller'
    $clash = Start-TestProcess 'clash-rs.exe' '-c config.yaml -l clash.log'
    Wait-Ready $clash {
        try {
            $reply = Invoke-WebRequest -UseBasicParsing -Uri "$controller/version" -TimeoutSec 1
            $reply.StatusCode -eq 200
        } catch { $false }
    }
    foreach ($case in @(
        @{mode = 'hijack'; v6 = $false; strict = $false},
        @{mode = 'hijack'; v6 = $false; strict = $true},
        @{mode = 'hijack'; v6 = $true;  strict = $true},
        @{mode = 'native'; v6 = $false; strict = $true},
        @{mode = 'native'; v6 = $true;  strict = $true}
    )) {
        $scenario = "$($case.mode), ipv6=$($case.v6), strict=$($case.strict)"
        Set-Phase "$scenario - reloading configuration"
        Set-ClashConfig (New-Config $case.mode $case.v6 $case.strict)
        $report.cases.Add($case)
        Set-Phase "$scenario - reading WFP filters and testing loopback"
        $case.filters = @(Get-Policy)
        $case.loopback = Get-LoopbackResults
        Set-Phase "$scenario - querying TUN DNS"
        $case.tun_dns = @{
            udp4 = Read-TunDns '192.0.2.53' udp
            tcp4 = Read-TunDns '192.0.2.53' tcp
        }
        Set-Phase "$scenario - testing peer traffic"
        if ($case.v6) {
            $case.tun_dns.udp6 = Read-TunDns '2001:db8:7553::53' udp
            $case.tun_dns.tcp6 = Read-TunDns '2001:db8:7553::53' tcp
        }
        $case.peer_routes = @{}
        $case.peer_udp = @{}
        foreach ($name in $peerTargets.Keys) {
            $address = $peerTargets[$name]
            $route = if ($name -eq 'link_local') {
                Find-NetRoute -RemoteIPAddress ($address.Split('%')[0]) -InterfaceIndex $peerIndex
            } else { Find-NetRoute -RemoteIPAddress $address }
            $case.peer_routes[$name] = @($route |
                ForEach-Object InterfaceAlias | Sort-Object -Unique)
            $case.peer_udp[$name] = Send-PeerProbe $address $echoPort
        }
        $case.peer_udp.dns4 = Send-PeerProbe $peerTargets.ipv4 53
        $case.peer_udp.dns6 = Send-PeerProbe $peerTargets.ula 53
    }
    Set-Phase 'disabling TUN'
    Set-ClashConfig (New-Config native $true $false $false)
    $report.after_disable = @{filters = @(Get-Policy); tun = Get-TunState}
    Set-ClashConfig (New-Config hijack $false $true)
    $report.before_kill = @(Get-Policy)
    Set-Phase 'killing ClashRS'
    Stop-TestProcess $clash
    Set-Phase 'checking WFP removal after kill'
    $report.after_kill = @{filters = @(Get-Policy)}
    Set-Phase 'checking routes after kill'
    $report.after_kill.tun = Get-TunState
    Set-Phase 'checking DNS loopback after kill'
    $report.after_kill.loopback = Get-LoopbackResults
    Set-Phase 'checking egress after kill'
    $report.after_kill.dns4 = Send-PeerProbe $peerTargets.ipv4 53
    $report.after_kill.dns6 = Send-PeerProbe $peerTargets.ula 53
    $report.after_kill.ipv6 = Send-PeerProbe $peerTargets.global $echoPort
} catch {
    $report.error = $_.ToString()
    $report.phase = Get-Content -LiteralPath phase.txt
    throw
} finally {
    Set-Phase 'recording test evidence'
    $report | ConvertTo-Json -Depth 6 -Compress | Set-Content -LiteralPath result.json -Encoding UTF8
    try {
        Set-Phase 'closing ClashRS'
        Stop-TestProcess $clash
    } finally {
        Set-Phase 'closing peer'
        Stop-TestProcess $probe
    }
    Set-Phase 'finished'
}
