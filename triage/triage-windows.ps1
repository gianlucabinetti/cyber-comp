# =============================================================================
# triage-windows.ps1 — Windows Server 2022 triage & baseline capture
# =============================================================================
# Run once at START of competition for a clean baseline. Re-run during/after
# Red Team activity and use -Compare to diff against the baseline.
#
# WHAT IT CAPTURES:
#   1.  System info             — OS, build, hostname, domain
#   2.  Local users & groups    — enabled, disabled, group memberships
#   3.  AD users & groups       — enabled accounts, AdminCount, privileged
#   4.  Scheduled tasks         — all tasks with actions
#   5.  Services                — all services and their state/path
#   6.  Network state           — listening ports, connections, routes
#   7.  Registry run keys       — HKLM/HKCU run/runonce persistence
#   8.  Recent security events  — logon, account changes, policy changes
#   9.  Shares                  — all SMB shares and permissions
#  10.  Startup items           — startup folders, WMI subscriptions
#  11.  Checksums               — sha256 of critical Windows files
#
# USAGE:
#   .\triage-windows.ps1                    # full capture
#   .\triage-windows.ps1 -Quick             # skip heavy AD enumeration
#   .\triage-windows.ps1 -Compare           # diff vs most recent prior run
#   .\triage-windows.ps1 -EventHours 48     # look back 48h in event log
#
# OUTPUT: $env:USERPROFILE\.rrintel\triage\<ts>\
# =============================================================================

[CmdletBinding()]
param(
    [switch] $Quick,
    [switch] $Compare,
    [int]    $EventHours = 24
)

$ErrorActionPreference = 'SilentlyContinue'

$WorkDir  = Join-Path $env:USERPROFILE '.rrintel'
$ts       = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmssZ')
$TriDir   = Join-Path $WorkDir "triage\$ts"
New-Item -ItemType Directory -Path $TriDir -Force | Out-Null

function H([string]$title) { Write-Host "`n[$title]" -ForegroundColor Cyan }
function Out([string]$name) { Join-Path $TriDir $name }
function WF([string]$file, [string]$text) { Add-Content -Path (Out $file) -Value $text }

Write-Host ('=' * 72)
Write-Host "  eCitadel Windows Triage — $(Get-Date -Format u)"
Write-Host "  host: $env:COMPUTERNAME | user: $env:USERNAME"
Write-Host "  output: $TriDir"
Write-Host ('=' * 72)

# =============================================================================
# 1. System info
# =============================================================================
H "SYSTEM INFO"
@(
    "=== OS Info ===",
    (Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime | Format-List | Out-String),
    "=== Computer Info ===",
    (Get-CimInstance Win32_ComputerSystem | Select-Object Name,Domain,DomainRole,TotalPhysicalMemory | Format-List | Out-String),
    "=== Hotfixes (last 20) ===",
    (Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 | Format-Table | Out-String),
    "=== Disk Usage ===",
    (Get-PSDrive -PSProvider FileSystem | Format-Table | Out-String)
) | Out-File (Out "01-sysinfo.txt") -Encoding utf8

# =============================================================================
# 2. Local users & groups
# =============================================================================
H "LOCAL USERS & GROUPS"
{
    "=== Local Users ==="
    Get-LocalUser | Select-Object Name,Enabled,LastLogon,PasswordExpires,PasswordLastSet,SID | Format-Table | Out-String

    "=== Users with no password expiry ==="
    Get-LocalUser | Where-Object { $_.Enabled -and $null -eq $_.PasswordExpires } |
        Select-Object Name,SID | Format-Table | Out-String

    "=== Local Groups ==="
    Get-LocalGroup | Format-Table | Out-String

    "=== Administrators group members ==="
    Get-LocalGroupMember -Group 'Administrators' | Format-Table | Out-String

    "=== Remote Desktop Users group ==="
    Get-LocalGroupMember -Group 'Remote Desktop Users' -ErrorAction SilentlyContinue | Format-Table | Out-String

    "=== All group memberships ==="
    Get-LocalGroup | ForEach-Object {
        $g = $_; "--- $($g.Name) ---"
        Get-LocalGroupMember -Group $g.Name -ErrorAction SilentlyContinue | Format-Table | Out-String
    }
} | Out-File (Out "02-local-users.txt") -Encoding utf8

# =============================================================================
# 3. AD users & groups (DC only)
# =============================================================================
H "AD USERS & GROUPS"
if (-not $Quick -and (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) {
    {
        "=== All enabled AD users ==="
        Get-ADUser -Filter { Enabled -eq $true } -Properties LastLogonDate,PasswordLastSet,PasswordNeverExpires,AdminCount |
            Select-Object SamAccountName,Enabled,AdminCount,PasswordNeverExpires,PasswordLastSet,LastLogonDate |
            Sort-Object AdminCount -Descending | Format-Table | Out-String

        "=== Accounts with AdminCount=1 (privileged) ==="
        Get-ADUser -Filter { AdminCount -eq 1 } -Properties AdminCount |
            Select-Object SamAccountName,DistinguishedName | Format-Table | Out-String

        "=== Domain Admins group ==="
        Get-ADGroupMember -Identity 'Domain Admins' -Recursive | Format-Table | Out-String

        "=== Enterprise Admins group ==="
        Get-ADGroupMember -Identity 'Enterprise Admins' -Recursive -ErrorAction SilentlyContinue | Format-Table | Out-String

        "=== Schema Admins group ==="
        Get-ADGroupMember -Identity 'Schema Admins' -Recursive -ErrorAction SilentlyContinue | Format-Table | Out-String

        "=== Disabled AD accounts ==="
        Get-ADUser -Filter { Enabled -eq $false } | Select-Object SamAccountName | Format-Table | Out-String

        "=== Password policy ==="
        Get-ADDefaultDomainPasswordPolicy | Format-List | Out-String

    } | Out-File (Out "03-ad-users.txt") -Encoding utf8
} else {
    "AD enumeration skipped (not a DC or -Quick specified)" | Out-File (Out "03-ad-users.txt")
}

# =============================================================================
# 4. Scheduled tasks
# =============================================================================
H "SCHEDULED TASKS"
{
    "=== All scheduled tasks ==="
    Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } |
        Select-Object TaskName,TaskPath,State,@{N='Action';E={$_.Actions.Execute -join ' '}} |
        Format-Table -AutoSize | Out-String

    "=== Tasks NOT by Microsoft ==="
    Get-ScheduledTask | Where-Object {
        $_.TaskPath -notmatch '\\Microsoft\\' -and $_.State -ne 'Disabled'
    } | Select-Object TaskName,TaskPath,@{N='Action';E={$_.Actions.Execute -join ' '}} |
        Format-Table -AutoSize | Out-String

    "=== Task details (non-Microsoft) ==="
    Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch '\\Microsoft\\' } | ForEach-Object {
        "--- $($_.TaskPath)$($_.TaskName) ---"
        $_ | Select-Object * | Format-List | Out-String
    }
} | Out-File (Out "04-tasks.txt") -Encoding utf8

# =============================================================================
# 5. Services
# =============================================================================
H "SERVICES"
{
    "=== All running services ==="
    Get-Service | Where-Object { $_.Status -eq 'Running' } |
        Select-Object Name,DisplayName,Status,StartType | Sort-Object Name | Format-Table | Out-String

    "=== Services with non-Microsoft executables ==="
    Get-CimInstance Win32_Service | Where-Object {
        $_.PathName -and $_.PathName -notmatch 'System32|SysWOW64|Microsoft'
    } | Select-Object Name,State,PathName | Format-Table -AutoSize | Out-String

    "=== Services set to Auto-start ==="
    Get-Service | Where-Object { $_.StartType -eq 'Automatic' } |
        Select-Object Name,Status,DisplayName | Sort-Object Status | Format-Table | Out-String

    "=== All services with their executable paths ==="
    Get-CimInstance Win32_Service |
        Select-Object Name,State,StartMode,PathName |
        Sort-Object State | Format-Table -AutoSize | Out-String
} | Out-File (Out "05-services.txt") -Encoding utf8

# =============================================================================
# 6. Network state
# =============================================================================
H "NETWORK STATE"
{
    "=== IP configuration ==="
    Get-NetIPAddress | Format-Table | Out-String

    "=== Listening ports (TCP) ==="
    Get-NetTCPConnection -State Listen |
        Select-Object LocalAddress,LocalPort,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}} |
        Sort-Object LocalPort | Format-Table | Out-String

    "=== Listening ports (UDP) ==="
    Get-NetUDPEndpoint |
        Select-Object LocalAddress,LocalPort,OwningProcess,@{N='Process';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}} |
        Sort-Object LocalPort | Format-Table | Out-String

    "=== Established connections ==="
    Get-NetTCPConnection -State Established |
        Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,
            @{N='Process';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}} |
        Format-Table | Out-String

    "=== Routes ==="
    Get-NetRoute | Format-Table | Out-String

    "=== Hosts file ==="
    Get-Content C:\Windows\System32\drivers\etc\hosts | Where-Object { $_ -notmatch '^#' -and $_.Trim() }
} | Out-File (Out "06-network.txt") -Encoding utf8

# =============================================================================
# 7. Registry persistence (run keys)
# =============================================================================
H "REGISTRY RUN KEYS"
{
    $runKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\System\CurrentControlSet\Services'
    )
    foreach ($key in $runKeys) {
        "=== $key ==="
        if (Test-Path $key) {
            Get-ItemProperty -Path $key -ErrorAction SilentlyContinue | Format-List | Out-String
        } else { "  (not present)" }
    }

    "=== WMI event subscriptions (persistence) ==="
    Get-WMIObject -Namespace root\subscription -Class __EventFilter |
        Select-Object Name,Query | Format-Table | Out-String
    Get-WMIObject -Namespace root\subscription -Class CommandLineEventConsumer |
        Select-Object Name,CommandLineTemplate | Format-Table | Out-String
    Get-WMIObject -Namespace root\subscription -Class __FilterToConsumerBinding |
        Select-Object Filter,Consumer | Format-Table | Out-String
} | Out-File (Out "07-registry-run.txt") -Encoding utf8

# =============================================================================
# 8. Recent security events
# =============================================================================
H "SECURITY EVENTS"
$since = (Get-Date).AddHours(-$EventHours)
{
    $eventIds = @{
        4624 = 'Successful logon';     4625 = 'Failed logon'
        4648 = 'Explicit cred logon';  4634 = 'Logoff'
        4720 = 'User account created'; 4722 = 'Account enabled'
        4723 = 'Password change';      4724 = 'Password reset'
        4728 = 'Member added to global group'
        4732 = 'Member added to local group'
        4756 = 'Member added to universal group'
        4670 = 'Permission change';    4719 = 'Audit policy change'
        4698 = 'Scheduled task created'; 4702 = 'Scheduled task modified'
        4697 = 'Service installed'
        7045 = 'New service installed'
    }
    foreach ($id in ($eventIds.Keys | Sort-Object)) {
        "=== Event $id — $($eventIds[$id]) ==="
        Get-WinEvent -FilterHashtable @{LogName='Security';Id=$id;StartTime=$since} -MaxEvents 30 -ErrorAction SilentlyContinue |
            Select-Object TimeCreated,Id,Message | Format-List | Out-String
    }
} | Out-File (Out "08-events.txt") -Encoding utf8

# =============================================================================
# 9. Shares
# =============================================================================
H "SMB SHARES"
{
    "=== All shares ==="
    Get-SmbShare | Format-Table -AutoSize | Out-String

    "=== Share permissions ==="
    Get-SmbShare | ForEach-Object {
        "--- $($_.Name) ---"
        Get-SmbShareAccess -Name $_.Name | Format-Table | Out-String
    }

    "=== NTFS permissions on share paths ==="
    Get-SmbShare | ForEach-Object {
        if (Test-Path $_.Path -ErrorAction SilentlyContinue) {
            "--- $($_.Name) ($($_.Path)) ---"
            Get-Acl -Path $_.Path | Format-List | Out-String
        }
    }
} | Out-File (Out "09-shares.txt") -Encoding utf8

# =============================================================================
# 10. Startup items
# =============================================================================
H "STARTUP ITEMS"
{
    "=== Startup folders ==="
    $startupPaths = @(
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    foreach ($p in $startupPaths) {
        "--- $p ---"
        Get-ChildItem $p -ErrorAction SilentlyContinue | Format-Table | Out-String
    }

    "=== HKLM Run (already in registry section, repeated for quick scan) ==="
    Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue | Format-List | Out-String
} | Out-File (Out "10-startup.txt") -Encoding utf8

# =============================================================================
# 11. Key file checksums
# =============================================================================
H "CHECKSUMS"
$keyFiles = @(
    'C:\Windows\System32\drivers\etc\hosts',
    'C:\Windows\System32\drivers\etc\services',
    'C:\Windows\System32\GroupPolicy\Machine\Scripts\startup\*',
    'C:\Windows\System32\GroupPolicy\User\Scripts\logon\*'
)
{
    foreach ($pattern in $keyFiles) {
        $files = Get-Item $pattern -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            $hash = Get-FileHash $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue
            if ($hash) { "$($hash.Hash)  $($f.FullName)" }
        }
    }
} | Out-File (Out "11-checksums.txt") -Encoding utf8

# =============================================================================
# Compare mode
# =============================================================================
if ($Compare) {
    $runs = Get-ChildItem (Join-Path $WorkDir 'triage') -Directory |
        Where-Object { $_.Name -ne $ts } | Sort-Object Name -Descending
    if ($runs) {
        $prev = $runs[0].FullName
        Write-Host "`n=== DIFF vs $prev ===" -ForegroundColor Yellow
        $compareFiles = @('02-local-users.txt','04-tasks.txt','05-services.txt','07-registry-run.txt')
        foreach ($fname in $compareFiles) {
            $cur_f  = Join-Path $TriDir $fname
            $prev_f = Join-Path $prev $fname
            if ((Test-Path $cur_f) -and (Test-Path $prev_f)) {
                $d = Compare-Object (Get-Content $prev_f) (Get-Content $cur_f)
                if ($d) {
                    Write-Host "`n--- $fname ---" -ForegroundColor Yellow
                    $d | ForEach-Object {
                        $sym = if ($_.SideIndicator -eq '=>') { '+' } else { '-' }
                        Write-Host "$sym $($_.InputObject)"
                    }
                } else { Write-Host "  $fname — no changes" }
            }
        }
    } else { Write-Host "No previous triage run found" }
}

# =============================================================================
# Summary
# =============================================================================
Write-Host ("`n" + '=' * 72)
Write-Host "Triage complete: $TriDir"
Get-ChildItem $TriDir | ForEach-Object {
    Write-Host ("  {0,-30} ({1} lines)" -f $_.Name, (Get-Content $_.FullName).Count)
}
Write-Host "`nNext: run watchdog-windows.ps1 in background to monitor for changes"
