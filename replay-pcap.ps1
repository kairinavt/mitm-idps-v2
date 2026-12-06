param(
    [Parameter(Position = 0)]
    [string]$File,
    [string]$Url = "http://127.0.0.1:8000",
    [string]$Username = "admin",
    [string]$Password = "admin123",
    [string]$Token = $env:IDPS_TOKEN,
    [int]$PaceMs = 0,
    [int]$MaxPackets = 0,
    [switch]$PreserveTimestamps,
    [switch]$Help
)

function Show-Usage {
    Write-Host @"
MitM IDPS - Offline PCAP Replay CLI (Windows PowerShell)
=======================================================
Su dung:
  .\replay-pcap.ps1 <duong_dan_file.pcap> [-PaceMs 250] [-Url http://127.0.0.1:8000]

Vi du:
  .\replay-pcap.ps1 .\captures\demo.pcap
  .\replay-pcap.ps1 .\captures\demo.pcap -PaceMs 300 -Username analyst -Password analyst123

Lenh Docker CLI tuong duong trong mitm_idps:
  docker exec mitm_idps python3 /app/replay_pcap.py /app/pcaps/demo.pcap --pace-ms 250

Tao luu luong sach DNS/TLS tu mitm_victim khi demo:
  docker exec -it mitm_victim python3 /victim/traffic.py --interval 2
"@
}

if ($Help -or [string]::IsNullOrWhiteSpace($File)) {
    Show-Usage
    exit 0
}

$resolved = Resolve-Path -LiteralPath $File -ErrorAction SilentlyContinue
if (-not $resolved) {
    Write-Error "Khong tim thay file PCAP: $File"
    exit 2
}

$filePath = $resolved.Path
$fileInfo = Get-Item -LiteralPath $filePath
if ($fileInfo.Length -gt 209715200) {
    Write-Error "File vuot qua gioi han 200 MB ($($fileInfo.Length) bytes)."
    exit 2
}

$baseUrl = $Url.TrimEnd("/")

if ([string]::IsNullOrWhiteSpace($Token)) {
    $loginBody = @{ username = $Username; password = $Password } | ConvertTo-Json -Compress
    try {
        $loginResp = Invoke-RestMethod -Uri "$baseUrl/api/auth/login" -Method Post -ContentType "application/json" -Body $loginBody
        $Token = $loginResp.token
    } catch {
        Write-Error "Dang nhap that bai tai $baseUrl/api/auth/login : $($_.Exception.Message)"
        exit 1
    }
}

$encodedName = [System.Uri]::EscapeDataString($fileInfo.Name)
$preserveFlag = if ($PreserveTimestamps) { "true" } else { "false" }
$uploadUri = "$baseUrl/api/pcap/replay/upload?filename=$encodedName&pace_ms=$PaceMs&max_packets=$MaxPackets&preserve_timestamps=$preserveFlag"
$headers = @{ Authorization = "Bearer $Token" }

try {
    $job = Invoke-RestMethod -Uri $uploadUri -Method Post -Headers $headers -ContentType "application/octet-stream" -InFile $filePath -TimeoutSec 120
    $jobId = $job.job_id
    while ($jobId -and ($job.status -in @("queued", "running"))) {
        Write-Progress -Activity "PCAP Replay: $($fileInfo.Name)" -Status "Status: $($job.status) | Packets: $($job.packets_processed) | Alerts: $($job.alerts_triggered)"
        Start-Sleep -Milliseconds 500
        $job = Invoke-RestMethod -Uri "$baseUrl/api/pcap/replay/jobs/$jobId" -Method Get -Headers $headers -TimeoutSec 30
    }
    Write-Progress -Activity "PCAP Replay: $($fileInfo.Name)" -Completed
    if ($job.status -eq "failed") {
        throw "Background replay job failed: $($job.error)"
    }
    $result = $job
} catch {
    $errMsg = $_.Exception.Message
    if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
        $errMsg = $_.ErrorDetails.Message
    }
    Write-Error "Replay that bai: $errMsg"
    exit 1
}

$totalDisplay = if ($null -ne $result.packets_total) { $result.packets_total } else { "$($result.packets_processed)+" }
$netStatus = if ($result.status_snapshot) { $result.status_snapshot.network_status } else { $result.status.network_status }
$netMode = if ($result.status_snapshot) { $result.status_snapshot.mode } else { $result.status.mode }

Write-Host ""
Write-Host ("=== PCAP Replay: {0} ({1}) ===" -f $result.filename, $result.status) -ForegroundColor Cyan
Write-Host ("Packets: {0}/{1} | Alerts triggered: {2} | Network: {3} ({4})" -f `
    $result.packets_processed, $totalDisplay, $result.alerts_triggered, `
    $netStatus, $netMode)

if ($result.alerts -and $result.alerts.Count -gt 0) {
    $result.alerts | Select-Object severity, type, risk_score, source_mac, affected_ip, action_taken, detail | Format-Table -Wrap -AutoSize
} else {
    Write-Host "Khong co canh bao nao duoc kich hoat." -ForegroundColor Green
}
