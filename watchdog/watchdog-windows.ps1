# =============================================================================
# watchdog-windows.ps1 — continuous monitoring for Windows Server 2022
# =============================================================================
# Runs in background. Polls every $Interval seconds for:
#   - New local or AD user accounts
#   - New members added to privileged groups (Administrators, Domain Admins)
#   - New or changed services
#   - New scheduled tasks
#   - New listening ports
#   - Critical security event IDs in the Security log
#   - Registry run-key changes
#   - WMI subscription persistence
#
# USAGE (elevated PowerShell):
#   Start-Job { & .\watchdog-windows.ps1 }          # background job
#   .\watchdog-windows.ps1 -Once                    # single check + exit
#   .\watchdog-windows.ps1 -Interval 15             # check every 15s
#
# OUTPUT:
#   $env:USERPROFILE\.rrintel\watchdog-windows-<host>.log
#   $env:USERPROFILE\.rrintel\ALERTS.log
#
# STOP:   Get-Job | Stop-Job ; Remove-Job *
# =============================================================================

[CmdletBinding()]
param(
    [int]    $Interval    = 30,
    [int]    $EventLookback = 5,    # minutes to look back for security events
    [switch] $Once
)

$ErrorActionPreference = 'SilentlyContinue'

$WorkDir   = Join-Path $env:USERPROFILE '.rrintel'
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
$StateDir  = Join-Path $WorkDir 'watchdog-state'
New-Item -ItemType Directory -Path $StateDir -Force | Out-Null

$host_      = $env:COMPUTERNAME
$LogFile    = Join-Path $WorkDir "watchdog-windows-${host_}.log"
$AlertFile  = Join-Path $WorkDir 'ALERTS.log'

function TS { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Log([string]$msg)   { $line = "[$(TS)] $msg"; Write-Host $line; Add-Content $LogFile $line }
function Alert([string]$msg) {
    $line = "[$(TS)] ALERT: $msg"
    Write-Host $line -ForegroundColor Red
    Add-Content $LogFile $line
    Add-Content $AlertFile $line
}

# ---------------------------------------------------------------------------
# State helpers
# ---------------------------------------------------------------------------
function Get-StateFile([string]$name) { Join-Path $StateDir "$name.json" }

function Save-State([string]$name, $data) {
    $data | ConvertTo-Json -Depth 5 | Set-Content (Get-StateFile $name)
}
function Load-State([string]$name) {
    $f = Get-StateFile $name
    if (Test-Path $f) { Get-Content $f | ConvertFrom-Json } else { $null }
}

# ---------------------------------------------------------------------------
# Baseline capture
# ---------------------------------------------------------------------------
function Initialize-Baseline {
    Log "WATCHDOG START — interval=${Interval}s, host=$host_"

    # Local users
    $users = Get-LocalUser | Select-Object Name,Enabled,SID | ConvertTo-Json -Compress
    Set-Content (Get-StateFile 'local-users') $users

    # Administrators group
    $admins = Get-LocalGroupMember -Group 'Administrators' | Select-Object Name,SID | ConvertTo-Json -Compress
    Set-Content (Get-StateFile 'local-admins') $admins

    # Services
    $svcs = Get-Service | Select-Object Name,Status,StartType | ConvertTo-Json -Compress
    Set-Content (Get-StateFile 'services') $svcs

    # Scheduled tasks
    $tasks = Get-ScheduledTask | Select-Object TaskName,TaskPath,State | ConvertTo-Json -Compress
    Set-Content (Get-StateFile 'tasks') $tasks

    # Listening ports
    $ports = Get-NetTCPConnection -State Listen | Select-Object LocalPort,LocalAddress | Sort-Object LocalPort | ConvertTo-Json -Compress
    Set-Content (Get-StateFile 'ports') $ports

    # Registry run keys
    $runKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    )
    $regState = @{}
    foreach ($k in $runKeys) {
        if (Test-Path $k) {
            $vals = Get-ItemProperty $k -ErrorAction SilentlyContinue
            $regState[$k] = ($vals | Get-Member -MemberType NoteProperty | Where-Object {$_.Name -notmatch '^PS'} |
                ForEach-Object { "$($_.Name)=$($vals.$($_.Name))" }) -join ';'
        }
    }
    $regState | ConvertTo-Json | Set-Content (Get-StateFile 'registry-run')

    # AD users (if DC)
    if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
        $adUsers = Get-ADUser -Filter { Enabled -eq $true } -Properties SamAccountName |
            Select-Object SamAccountName,SID | ConvertTo-Json -Compress
        Set-Content (Get-StateFile 'ad-users') $adUsers
        $daMembers = Get-ADGroupMember 'Domain Admins' -Recursive |
            Select-Object SamAccountName | ConvertTo-Json -Compress
        Set-Content (Get-StateFile 'domain-admins') $daMembers
    }

    Log "Baseline captured."
}

# ---------------------------------------------------------------------------
# Check: local users
# ---------------------------------------------------------------------------
function Check-Users {
    $prev = Load-State 'local-users'
    $cur  = Get-LocalUser | Select-Object Name,Enabled,SID

    if ($prev) {
        $prevNames = @($prev | ForEach-Object { $_.Name })
        foreach ($u in $cur) {
            if ($u.Name -notin $prevNames) {
                Alert "NEW LOCAL USER: $($u.Name) (enabled=$($u.Enabled))"
            }
        }
        # Check for accounts that went from disabled to enabled
        foreach ($old in $prev) {
            $match = $cur | Where-Object { $_.Name -eq $old.Name }
            if ($match -and (-not $old.Enabled) -and $match.Enabled) {
                Alert "ACCOUNT ENABLED: $($old.Name)"
            }
        }
    }
    Save-State 'local-users' $cur
}

# ---------------------------------------------------------------------------
# Check: Administrators group membership
# ---------------------------------------------------------------------------
function Check-Admins {
    $prev = Load-State 'local-admins'
    $cur  = Get-LocalGroupMember -Group 'Administrators' | Select-Object Name,SID

    if ($prev) {
        $prevNames = @($prev | ForEach-Object { $_.Name })
        foreach ($m in $cur) {
            if ($m.Name -notin $prevNames) {
                Alert "NEW ADMINISTRATOR: $($m.Name) added to local Administrators group"
            }
        }
    }
    Save-State 'local-admins' $cur
}

# ---------------------------------------------------------------------------
# Check: AD users + Domain Admins (DC only)
# ---------------------------------------------------------------------------
function Check-ADUsers {
    if (-not (Get-Command Get-ADUser -ErrorAction SilentlyContinue)) { return }

    $prev = Load-State 'ad-users'
    $cur  = Get-ADUser -Filter { Enabled -eq $true } -Properties SamAccountName |
                Select-Object SamAccountName,SID
    if ($prev) {
        $prevNames = @($prev | ForEach-Object { $_.SamAccountName })
        foreach ($u in $cur) {
            if ($u.SamAccountName -notin $prevNames) {
                Alert "NEW AD USER: $($u.SamAccountName)"
            }
        }
    }
    Save-State 'ad-users' $cur

    # Domain Admins check
    $prevDA = Load-State 'domain-admins'
    $curDA  = Get-ADGroupMember 'Domain Admins' -Recursive | Select-Object SamAccountName
    if ($prevDA) {
        $prevDANames = @($prevDA | ForEach-Object { $_.SamAccountName })
        foreach ($u in $curDA) {
            if ($u.SamAccountName -notin $prevDANames) {
                Alert "DOMAIN ADMINS CHANGE: $($u.SamAccountName) added to Domain Admins"
            }
        }
    }
    Save-State 'domain-admins' $curDA
}

# ---------------------------------------------------------------------------
# Check: new or changed services
# ---------------------------------------------------------------------------
function Check-Services {
    $prev = Load-State 'services'
    $cur  = Get-Service | Select-Object Name,Status,StartType

    if ($prev) {
        $prevNames = @($prev | ForEach-Object { $_.Name })
        foreach ($s in $cur) {
            if ($s.Name -notin $prevNames) {
                Alert "NEW SERVICE: $($s.Name) (status=$($s.Status) start=$($s.StartType))"
            }
        }
    }
    Save-State 'services' $cur
}

# ---------------------------------------------------------------------------
# Check: new scheduled tasks
# ---------------------------------------------------------------------------
function Check-Tasks {
    $prev = Load-State 'tasks'
    $cur  = Get-ScheduledTask | Select-Object TaskName,TaskPath,State

    if ($prev) {
        $prevKeys = @($prev | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" })
        foreach ($t in $cur) {
            $key = "$($t.TaskPath)$($t.TaskName)"
            if ($key -notin $prevKeys) {
                Alert "NEW SCHEDULED TASK: $key (state=$($t.State))"
            }
        }
    }
    Save-State 'tasks' $cur
}

# ---------------------------------------------------------------------------
# Check: new listening ports
# ---------------------------------------------------------------------------
function Check-Ports {
    $prev = Load-State 'ports'
    $cur  = Get-NetTCPConnection -State Listen | Select-Object LocalPort,LocalAddress | Sort-Object LocalPort

    if ($prev) {
        $prevPorts = @($prev | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" })
        foreach ($p in $cur) {
            $key = "$($p.LocalAddress):$($p.LocalPort)"
            if ($key -notin $prevPorts) {
                $proc = (Get-NetTCPConnection -LocalPort $p.LocalPort -State Listen -ErrorAction SilentlyContinue |
                    ForEach-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name } |
                    Select-Object -First 1)
                Alert "NEW LISTENING PORT: $key (process: $proc)"
            }
        }
    }
    Save-State 'ports' $cur
}

# ---------------------------------------------------------------------------
# Check: registry run keys
# ---------------------------------------------------------------------------
function Check-Registry {
    $prev = Load-State 'registry-run'
    $runKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    )
    $cur = @{}
    foreach ($k in $runKeys) {
        if (Test-Path $k) {
            $vals = Get-ItemProperty $k -ErrorAction SilentlyContinue
            $cur[$k] = ($vals | Get-Member -MemberType NoteProperty | Where-Object {$_.Name -notmatch '^PS'} |
                ForEach-Object { "$($_.Name)=$($vals.$($_.Name))" }) -join ';'
        }
    }
    if ($prev) {
        foreach ($k in $runKeys) {
            $prevVal = $prev.$k
            $curVal  = $cur[$k]
            if ($prevVal -ne $curVal) {
                Alert "REGISTRY RUN KEY CHANGED: $k"
                Alert "  prev: $prevVal"
                Alert "  cur:  $curVal"
            }
        }
    }
    $cur | ConvertTo-Json | Set-Content (Get-StateFile 'registry-run')
}

# ---------------------------------------------------------------------------
# Check: security event log for high-priority events
# ---------------------------------------------------------------------------
function Check-SecurityEvents {
    $since = (Get-Date).AddMinutes(-$EventLookback)

    # Event IDs that warrant an immediate alert
    $alertIds = @{
        4720 = 'User account created'
        4722 = 'User account enabled'
        4728 = 'Member added to global group'
        4732 = 'Member added to local group'
        4756 = 'Member added to universal group'
        4698 = 'Scheduled task created'
        4702 = 'Scheduled task modified'
        4697 = 'Service installed'
        7045 = 'New service installed (System log)'
        4719 = 'Audit policy changed'
        4964 = 'Special group assigned to logon'
        1102 = 'Audit log cleared'
        4616 = 'System time changed'
    }

    foreach ($id in $alertIds.Keys) {
        $log_ = if ($id -eq 7045) { 'System' } else { 'Security' }
        $evts = Get-WinEvent -FilterHashtable @{LogName=$log_;Id=$id;StartTime=$since} -MaxEvents 5 -ErrorAction SilentlyContinue
        foreach ($e in $evts) {
            Alert "SECURITY EVENT $id ($($alertIds[$id])): $($e.Message.Split([char]10)[0].Trim())"
        }
    }

    # Logon failure spike
    $fails = (Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=$since} -ErrorAction SilentlyContinue).Count
    if ($fails -gt 20) {
        Alert "AUTH SPIKE: $fails failed logon events in last ${EventLookback}min (event 4625)"
    }
}

# ---------------------------------------------------------------------------
# Check: WMI persistence subscriptions
# ---------------------------------------------------------------------------
function Check-WMI {
    $filters = Get-WMIObject -Namespace root\subscription -Class __EventFilter -ErrorAction SilentlyContinue
    $consumers = Get-WMIObject -Namespace root\subscription -Class CommandLineEventConsumer -ErrorAction SilentlyContinue
    if ($filters) {
        foreach ($f in $filters) {
            $key = "WMI-FILTER-$($f.Name)"
            $stateFile = Join-Path $StateDir "$key.txt"
            if (-not (Test-Path $stateFile)) {
                Alert "NEW WMI EVENT FILTER: $($f.Name) query=$($f.Query)"
                $f.Name | Set-Content $stateFile
            }
        }
    }
    if ($consumers) {
        foreach ($c in $consumers) {
            $key = "WMI-CONSUMER-$($c.Name)"
            $stateFile = Join-Path $StateDir "$key.txt"
            if (-not (Test-Path $stateFile)) {
                Alert "NEW WMI COMMAND CONSUMER: $($c.Name) cmd=$($c.CommandLineTemplate)"
                $c.Name | Set-Content $stateFile
            }
        }
    }
}

# ===========================================================================
# MAIN LOOP
# ===========================================================================
Initialize-Baseline

do {
    Check-Users
    Check-Admins
    Check-ADUsers
    Check-Services
    Check-Tasks
    Check-Ports
    Check-Registry
    Check-SecurityEvents
    Check-WMI

    if (-not $Once) { Start-Sleep -Seconds $Interval }
} while (-not $Once)

Log "WATCHDOG stopped."
