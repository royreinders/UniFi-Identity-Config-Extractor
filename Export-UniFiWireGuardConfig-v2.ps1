# Export-UniFiWireGuardConfig-v2.ps1
# Requires: admin PowerShell. If VPN is up, UAPI path returns everything instantly.
# If down, decrypt .dat files via SYSTEM context (IdentityService's DPAPI owner).

$ErrorActionPreference = 'Continue'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

function ConvertTo-Base64FromHex([string]$hex) {
    $bytes = for ($i = 0; $i -lt $hex.Length; $i += 2) {
        [Convert]::ToByte($hex.Substring($i, 2), 16)
    }
    [Convert]::ToBase64String([byte[]]$bytes)
}

# -------- Diagnostics --------
Write-Host "=== Diagnostics ===" -ForegroundColor Cyan
Write-Host "[*] IdentityService account:"
Get-CimInstance Win32_Service -Filter "Name='IdentityService' OR Name LIKE '%UniFi%' OR Name LIKE '%Identity%'" |
    Select-Object Name, State, StartName | Format-Table -AutoSize

Write-Host "[*] Network adapters that look like WireGuard:"
Get-NetAdapter | Where-Object {
    $_.InterfaceDescription -like '*WireGuard*' -or
    $_.InterfaceDescription -like '*Wintun*' -or
    $_.Name -like 'UID-VPN*' -or
    $_.Name -like '*wg*'
} | Format-Table Name, InterfaceDescription, Status, MacAddress -AutoSize

Write-Host "[*] All named pipes containing 'WireGuard' or 'UID':"
try {
    [System.IO.Directory]::GetFiles('\\.\pipe\') |
        Where-Object { $_ -match 'WireGuard|UID' } |
        ForEach-Object { Write-Host "    $_" }
} catch { Write-Host "    (pipe enum failed: $_)" -ForegroundColor Yellow }

# -------- Path 1: UAPI --------
Write-Host "`n=== Path 1: UAPI pipe ===" -ForegroundColor Cyan
$pipeNames = @()
try {
    $pipeNames = [System.IO.Directory]::GetFiles('\\.\pipe\') |
        ForEach-Object { if ($_ -match 'WireGuard\\(UID-VPN-\d+)') { $Matches[1] } } |
        Select-Object -Unique
} catch {}

if (-not $pipeNames) {
    Write-Host "[!] No active WireGuard tunnel pipe found." -ForegroundColor Yellow
    Write-Host "    -> Open UniFi Identity, CONNECT the VPN, then rerun this script."
    Write-Host "       (UAPI path gives the cleanest result: direct dump of the live tunnel.)"
} else {
    foreach ($t in $pipeNames) {
        Write-Host "[*] Querying pipe: ProtectedPrefix\Administrators\WireGuard\$t"
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', "ProtectedPrefix\Administrators\WireGuard\$t", 'InOut')
        try { $pipe.Connect(3000) } catch { Write-Host "    connect failed: $_" -ForegroundColor Red; continue }
        $sw = New-Object System.IO.StreamWriter($pipe); $sw.NewLine = "`n"; $sw.AutoFlush = $true
        $sw.WriteLine("get=1"); $sw.WriteLine("")
        $sr = New-Object System.IO.StreamReader($pipe)
        $lines = @(); while (($l = $sr.ReadLine()) -ne $null) { if ($l -eq '') { break }; $lines += $l }
        $pipe.Dispose()

        $raw = Join-Path $scriptDir "$t.uapi.txt"
        $lines | Set-Content $raw
        Write-Host "    raw UAPI -> $raw"

        # Build .conf
        $iface = [ordered]@{}; $peers = @(); $cur = $null
        foreach ($l in $lines) {
            if ($l -notmatch '^([^=]+)=(.*)$') { continue }
            $k = $Matches[1]; $v = $Matches[2]
            if ($k -eq 'public_key') { $cur = [ordered]@{ public_key=$v; allowed_ip=@() }; $peers += ,$cur }
            elseif ($cur) { if ($k -eq 'allowed_ip') { $cur.allowed_ip += $v } else { $cur[$k] = $v } }
            else { $iface[$k] = $v }
        }
        $addr = (Get-NetIPAddress -InterfaceAlias $t -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                 Select -First 1 | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
        $dns  = (Get-DnsClientServerAddress -InterfaceAlias $t -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ', '

        $conf = "[Interface]`n"
        if ($iface.private_key) { $conf += "PrivateKey = $(ConvertTo-Base64FromHex $iface.private_key)`n" }
        if ($addr) { $conf += "Address = $addr`n" }
        if ($dns)  { $conf += "DNS = $dns`n" }
        $conf += "`n"
        foreach ($p in $peers) {
            $conf += "[Peer]`n"
            $conf += "PublicKey = $(ConvertTo-Base64FromHex $p.public_key)`n"
            if ($p.preshared_key -and $p.preshared_key -notmatch '^0+$') {
                $conf += "PresharedKey = $(ConvertTo-Base64FromHex $p.preshared_key)`n"
            }
            if ($p.endpoint) { $conf += "Endpoint = $($p.endpoint)`n" }
            if ($p.allowed_ip.Count) { $conf += "AllowedIPs = $($p.allowed_ip -join ', ')`n" }
            if ($p.persistent_keepalive_interval -and $p.persistent_keepalive_interval -ne '0') {
                $conf += "PersistentKeepalive = $($p.persistent_keepalive_interval)`n"
            }
            $conf += "`n"
        }
        $out = Join-Path $scriptDir "$t.conf"
        [IO.File]::WriteAllText($out, $conf)
        Write-Host "[+] Wrote $out" -ForegroundColor Green
        Write-Host $conf
        exit 0
    }
}

# -------- Path 2: DPAPI LocalMachine scope --------
Write-Host "`n=== Path 2: DPAPI (LocalMachine scope) ===" -ForegroundColor Cyan
Add-Type -AssemblyName System.Security
$base = "$env:LOCALAPPDATA\UniFi\UniFi Identity Standard\data"
$anyWorked = $false
foreach ($name in @('credential.dat','uid1.dat','normal.dat')) {
    $p = Join-Path $base $name
    if (-not (Test-Path $p)) { continue }
    $enc = [IO.File]::ReadAllBytes($p)
    foreach ($scope in @('LocalMachine','CurrentUser')) {
        try {
            $dec = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $null, $scope)
            $outBin = Join-Path $scriptDir "$name.$scope.bin"
            [IO.File]::WriteAllBytes($outBin, $dec)
            Write-Host "[+] $name decrypted with scope=$scope -> $outBin ($($dec.Length) B)" -ForegroundColor Green
            # UTF-8 preview
            try {
                $txt = [Text.Encoding]::UTF8.GetString($dec)
                $outTxt = Join-Path $scriptDir "$name.$scope.txt"
                [IO.File]::WriteAllText($outTxt, $txt)
                Write-Host "    text preview -> $outTxt"
            } catch {}
            $anyWorked = $true
            break
        } catch {
            Write-Host "[!] $name scope=$scope failed: $($_.Exception.Message.Split([Environment]::NewLine)[0])" -ForegroundColor Yellow
        }
    }
}

# -------- Path 3: SYSTEM DPAPI (run decrypt as NT AUTHORITY\SYSTEM via scheduled task) --------
if (-not $anyWorked) {
    Write-Host "`n=== Path 3: SYSTEM DPAPI via scheduled task ===" -ForegroundColor Cyan
    $svcAcct = (Get-CimInstance Win32_Service -Filter "Name='IdentityService'").StartName
    Write-Host "[*] IdentityService runs as: $svcAcct"

    $workerPath = Join-Path $scriptDir "_dpapi_worker.ps1"
    # Resolve the invoking user's LocalAppData here, in the admin shell.
    # SYSTEM's $env:LOCALAPPDATA points at its own profile, not the user's.
    $userDataDir = Join-Path $env:LOCALAPPDATA 'UniFi\UniFi Identity Standard\data'
    $workerBody = @"
Add-Type -AssemblyName System.Security
`$base = '$userDataDir'
`$out  = '$scriptDir'
foreach (`$name in @('credential.dat','uid1.dat','normal.dat')) {
    `$p = Join-Path `$base `$name
    if (-not (Test-Path `$p)) { continue }
    `$enc = [IO.File]::ReadAllBytes(`$p)
    foreach (`$scope in @('CurrentUser','LocalMachine')) {
        try {
            `$dec = [System.Security.Cryptography.ProtectedData]::Unprotect(`$enc, `$null, `$scope)
            [IO.File]::WriteAllBytes((Join-Path `$out "`$name.SYSTEM.`$scope.bin"), `$dec)
            try {
                `$txt = [Text.Encoding]::UTF8.GetString(`$dec)
                [IO.File]::WriteAllText((Join-Path `$out "`$name.SYSTEM.`$scope.txt"), `$txt)
            } catch {}
            break
        } catch {}
    }
}
"@
    $workerBody | Set-Content -Path $workerPath -Encoding UTF8
    Write-Host "[*] Worker script: $workerPath"

    $taskName = "UID_DPAPI_Extract_$(Get-Random)"
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-ExecutionPolicy Bypass -NoProfile -File `"$workerPath`""
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddYears(1)
    Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Trigger $trigger -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName
    Start-Sleep -Seconds 4
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false

    $created = Get-ChildItem $scriptDir -Filter '*.SYSTEM.*' -ErrorAction SilentlyContinue
    if ($created) {
        Write-Host "[+] SYSTEM-context decrypt wrote:" -ForegroundColor Green
        $created | ForEach-Object { Write-Host "    $($_.FullName) ($($_.Length) B)" }
    } else {
        Write-Host "[!] SYSTEM decrypt produced nothing. The IdentityService likely uses extra entropy." -ForegroundColor Yellow
        Write-Host "    Easiest path left: connect the VPN, rerun this script to use UAPI."
    }
}
