param(
    [string]$ConfigPath = "dist\client\client.yaml",
    [string]$Exe = "dist\vibe-vpn.exe",
    [int]$PingCount = 100,
    [int]$Cycles = 3,
    [int]$DownloadBytes = 3000000,
    [int]$UploadBytes = 2000000,
    [int]$Concurrency = 4,
    [int]$ConcurrentBytes = 1000000,
    [double]$MinDownMBps = 1.0,
    [double]$MinUpMBps = 0.3,
    [double]$MaxLossPercent = 2.0,
    [double]$MaxAvgRttMs = 250.0,
    [string]$ReportPath = ""
)

# Wintun stress test: real Windows client + TUN adapter against a live server.
# Measures ICMP loss/latency through the tunnel, sequential HTTPS download and
# upload throughput, and a concurrent download burst, then exits non-zero if
# any threshold or HTTP check fails. Requires the client service to be running.
$ErrorActionPreference = "Stop"
$failures = New-Object System.Collections.Generic.List[string]
function Fail([string]$msg) { Write-Host "FAIL: $msg"; $script:failures.Add($msg) }
function Pass([string]$msg) { Write-Host "PASS: $msg" }

$exePath = (Resolve-Path -LiteralPath $Exe).Path
$cfgPath = (Resolve-Path -LiteralPath $ConfigPath).Path
$status = (& $exePath status --config $cfgPath 2>&1 | Out-String).Trim()
Write-Host "client status: $status"
if ($LASTEXITCODE -ne 0 -or $status -notmatch 'role=client') {
    Write-Error "vibe-vpn client is not running for $cfgPath"
    exit 2
}

# The active default route must be the tunnel gateway (lowest metric 0.0.0.0/0).
$defaultRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Sort-Object @{ Expression = { $_.RouteMetric + $_.InterfaceMetric } }, RouteMetric | Select-Object -First 1
if (-not $defaultRoute) {
    Write-Error "no IPv4 default route found"
    exit 2
}
$gateway = $defaultRoute.NextHop
$iface = $defaultRoute.InterfaceAlias
Write-Host "default route: $iface via $gateway"
if ($iface -notmatch '^vibe' -and $gateway -notmatch '^10\.' ) {
    Fail "default route is not the tunnel ($iface via $gateway)"
}

# 1. ICMP through the Wintun adapter: loss and RTT.
$ping = New-Object System.Net.NetworkInformation.Ping
$sent = 0; $recv = 0
$rtts = New-Object System.Collections.Generic.List[double]
for ($i = 0; $i -lt $PingCount; $i++) {
    $sent++
    try {
        $reply = $ping.Send($gateway, 1200)
        if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
            $recv++
            $rtts.Add($reply.RoundtripTime)
        }
    } catch { }
    Start-Sleep -Milliseconds 20
}
$loss = if ($sent -gt 0) { (($sent - $recv) * 100.0) / $sent } else { 100.0 }
$avgRtt = if ($rtts.Count -gt 0) { ($rtts | Measure-Object -Average).Average } else { 0 }
$minRtt = if ($rtts.Count -gt 0) { ($rtts | Measure-Object -Minimum).Minimum } else { 0 }
$maxRtt = if ($rtts.Count -gt 0) { ($rtts | Measure-Object -Maximum).Maximum } else { 0 }
Write-Host ("ping {0}: sent={1} recv={2} loss={3:N2}% rtt avg={4:N1}ms min={5:N1}ms max={6:N1}ms" -f $gateway, $sent, $recv, $loss, $avgRtt, $minRtt, $maxRtt)
if ($loss -gt $MaxLossPercent) { Fail "ICMP loss $([math]::Round($loss,2))% > $MaxLossPercent%" }
else { Pass "ICMP loss $([math]::Round($loss,2))% <= $MaxLossPercent%" }
if ($avgRtt -gt $MaxAvgRttMs) { Fail "ICMP avg RTT $([math]::Round($avgRtt,1))ms > $MaxAvgRttMs ms" }
else { Pass "ICMP avg RTT $([math]::Round($avgRtt,1))ms <= $MaxAvgRttMs ms" }

function Invoke-Curl([string[]]$curlArgs) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "curl.exe"
    $psi.Arguments = ($curlArgs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEnd()
    $err = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    return @{ code = $p.ExitCode; out = $out.Trim(); err = $err.Trim() }
}

# 2. Sequential HTTPS download throughput through the tunnel.
$downSpeeds = New-Object System.Collections.Generic.List[double]
for ($c = 1; $c -le $Cycles; $c++) {
    $url = "https://speed.cloudflare.com/__down?bytes=$DownloadBytes"
    $r = Invoke-Curl @("-sS", "-m", "45", "--noproxy", "*", "-o", "NUL", "-w", "%{http_code} %{speed_download} %{time_total}", $url)
    $parts = $r.out -split '\s+'
    if ($r.code -ne 0 -or $parts.Count -lt 3 -or $parts[0] -ne "200") {
        Fail "download cycle $c failed: exit=$($r.code) out=$($r.out) err=$($r.err)"
        continue
    }
    $speed = [double]$parts[1]
    $downSpeeds.Add($speed)
    Write-Host ("download cycle {0}: http=200 speed={1:N2} MB/s time={2}s" -f $c, ($speed / 1MB), $parts[2])
}
if ($downSpeeds.Count -gt 0) {
    $avgDown = ($downSpeeds | Measure-Object -Average).Average
    if (($avgDown / 1MB) -lt $MinDownMBps) { Fail ("download avg {0:N2} MB/s < {1} MB/s" -f ($avgDown / 1MB), $MinDownMBps) }
    else { Pass ("download avg {0:N2} MB/s >= {1} MB/s" -f ($avgDown / 1MB), $MinDownMBps) }
} else { $avgDown = 0 }

# 3. Upload throughput through the tunnel.
$tmpFile = [System.IO.Path]::GetTempFileName()
try {
    $fs = [System.IO.File]::Create($tmpFile)
    $fs.SetLength($UploadBytes)
    $fs.Close()
    $upSpeeds = New-Object System.Collections.Generic.List[double]
    for ($c = 1; $c -le $Cycles; $c++) {
        $r = Invoke-Curl @("-sS", "-m", "45", "--noproxy", "*", "-X", "POST", "--data-binary", "@$tmpFile", "-o", "NUL", "-w", "%{http_code} %{speed_upload} %{time_total}", "https://speed.cloudflare.com/__up")
        $parts = $r.out -split '\s+'
        if ($r.code -ne 0 -or $parts.Count -lt 3 -or $parts[0] -ne "200") {
            Fail "upload cycle $c failed: exit=$($r.code) out=$($r.out) err=$($r.err)"
            continue
        }
        $speed = [double]$parts[1]
        $upSpeeds.Add($speed)
        Write-Host ("upload cycle {0}: http=200 speed={1:N2} MB/s time={2}s" -f $c, ($speed / 1MB), $parts[2])
    }
    if ($upSpeeds.Count -gt 0) {
        $avgUp = ($upSpeeds | Measure-Object -Average).Average
        if (($avgUp / 1MB) -lt $MinUpMBps) { Fail ("upload avg {0:N2} MB/s < {1} MB/s" -f ($avgUp / 1MB), $MinUpMBps) }
        else { Pass ("upload avg {0:N2} MB/s >= {1} MB/s" -f ($avgUp / 1MB), $MinUpMBps) }
    } else { $avgUp = 0 }
} finally {
    Remove-Item -LiteralPath $tmpFile -ErrorAction SilentlyContinue
}

# 4. Concurrent downloads (parallel TCP flows through the same Wintun adapter).
$jobs = @()
$files = @()
for ($i = 0; $i -lt $Concurrency; $i++) {
    $tag = [guid]::NewGuid().ToString("N")
    $outFile = Join-Path ([System.IO.Path]::GetTempPath()) "vibe-wintun-$tag.out"
    $files += $outFile
    $args = "-sS -m 45 --noproxy * -o NUL -w `"%{http_code} %{speed_download}`" `"https://speed.cloudflare.com/__down?bytes=$ConcurrentBytes`""
    $p = Start-Process -FilePath "curl.exe" -ArgumentList $args -PassThru -WindowStyle Hidden -RedirectStandardOutput $outFile
    $jobs += $p
}
$totalSpeed = 0.0; $okCount = 0
for ($i = 0; $i -lt $jobs.Count; $i++) {
    $jobs[$i].WaitForExit()
    $jobs[$i].Refresh()
    $text = if (Test-Path $files[$i]) { (Get-Content -Raw $files[$i]).Trim() } else { "" }
    $parts = $text -split '\s+'
    $exitCode = $jobs[$i].ExitCode
    if ($parts.Count -ge 2 -and $parts[0] -eq "200" -and ($null -eq $exitCode -or $exitCode -eq 0)) {
        $okCount++
        $totalSpeed += [double]$parts[1]
    } else {
        Fail "concurrent flow $($i+1) failed: exit=$exitCode out=$text"
    }
    Remove-Item -LiteralPath $files[$i] -ErrorAction SilentlyContinue
}
Write-Host ("concurrent {0}: ok={1}/{0} aggregate={2:N2} MB/s" -f $Concurrency, $okCount, ($totalSpeed / 1MB))
if ($okCount -lt $Concurrency) { Fail "concurrent downloads $okCount/$Concurrency succeeded" }
else { Pass "concurrent downloads $Concurrency/$Concurrency succeeded" }

$summary = [ordered]@{
    timestamp = (Get-Date).ToUniversalTime().ToString("o")
    interface = $iface
    gateway = $gateway
    ping = [ordered]@{ sent = $sent; recv = $recv; loss_percent = [math]::Round($loss, 2); avg_rtt_ms = [math]::Round($avgRtt, 1); min_rtt_ms = [math]::Round($minRtt, 1); max_rtt_ms = [math]::Round($maxRtt, 1) }
    download_mbps = [math]::Round(($avgDown / 1MB), 2)
    upload_mbps = [math]::Round(($avgUp / 1MB), 2)
    concurrent_ok = $okCount
    concurrent = $Concurrency
    concurrent_aggregate_mbps = [math]::Round(($totalSpeed / 1MB), 2)
    failures = @($failures)
    passed = ($failures.Count -eq 0)
}
$json = $summary | ConvertTo-Json -Depth 5
Write-Host "--- summary ---"
Write-Host $json
if ($ReportPath -ne "") {
    Set-Content -Path $ReportPath -Value $json -Encoding UTF8
    Write-Host "report: $ReportPath"
}
if ($failures.Count -gt 0) { exit 1 } else { exit 0 }
