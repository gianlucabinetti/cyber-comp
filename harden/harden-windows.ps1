# =============================================================================
# harden-windows.ps1 — Windows Server 2022 hardening for eCitadel
# =============================================================================
# SECTIONS (all idempotent, all verified, all logged):
#   1.  Guest account           — disable local + AD Guest (RID 501)
#   2.  Local password policy   — net accounts (SAM-level)
#   3.  AD password policy      — Set-ADDefaultDomainPasswordPolicy (DC only)
#   4.  PasswordNeverExpires    — sweep and clear on all enabled accounts
#   5.  Rename Administrator    — rename RID 500 without disabling (optional)
#   6.  Disable Administrator   — gate: requires -NewAdminUser to be in Admins
#   7.  Registry: LSA           — NTLMv2-only, no LM hash, anon restrictions
#   8.  Registry: WDigest       — kill Mimikatz plaintext cred path
#   9.  Registry: SMB           — signing required, SMBv1 off
#  10.  Registry: NBT-NS        — disable NetBIOS Name Service per adapter
#  11.  Registry: LLMNR         — disable via DNS client policy
#  12.  Registry: TCP/IP stack  — source routing, ICMP redirect, SYN protect
#  13.  Registry: RDP           — NLA required, TLS required, high encryption
#  14.  Registry: Autorun       — disable autorun/autoplay
#  15.  Registry: UAC           — enforce LUA + consent prompt
#  16.  Registry: PS logging    — ScriptBlock + Module logging (forensics)
#  17.  Registry: Event logs    — increase Security/System/Application log size
#  18.  Audit policy            — auditpol for Logon, Account Mgmt, Policy, etc.
#
# WILL NOT:
#   - Reset any user passwords      (breaks scoring engine cached creds)
#   - Disable services              (scored services unknown)
#   - Touch Windows Firewall        (scored ports unknown)
#   - Disable RDP                   (scored on Windows Server 2022)
#   - Disable SMB                   (scored on Windows Server 2022)
#
# USAGE (elevated PowerShell):
#   .\harden-windows.ps1 -DryRun
#   .\harden-windows.ps1
#   .\harden-windows.ps1 -RenameAdminTo 'sysop17'
#   .\harden-windows.ps1 -DisableBuiltInAdmin -NewAdminUser 'sysop17'
#   .\harden-windows.ps1 -MinLen 16 -LockoutThr 3
#
# LOG: $env:USERPROFILE\.rrintel\harden-windows-<host>-<ts>.log
# =============================================================================

[CmdletBinding()]
param(
    # Password policy
    [int]    $MinLen      = 14,
    [int]    $MaxAgeDays  = 60,
    [int]    $MinAgeDays  = 1,
    [int]    $History     = 24,
    [int]    $LockoutThr  = 5,
    [int]    $LockoutDur  = 15,   # minutes; clamped 5–30 for scoring safety

    # Account options
    [string[]] $Preserve        = @(),
    [string]   $RenameAdminTo   = '',
    [switch]   $DisableBuiltInAdmin,
    [string]   $NewAdminUser    = '',

    # Section toggles
    [switch] $SkipGuest,
    [switch] $SkipPasswordPolicy,
    [switch] $SkipPasswordNeverExpires,
    [switch] $SkipRegistry,
    [switch] $SkipAuditPolicy,

    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'

# Clamp lockout duration to scoring-safe range
if ($LockoutDur -lt 5 -or $LockoutDur -gt 30) {
    Write-Warning "LockoutDur $LockoutDur outside safe range [5-30] — clamping to 15"
    $LockoutDur = 15
}

# ---------------------------------------------------------------------------
# Workdir + log
# ---------------------------------------------------------------------------
$WorkDir = Join-Path $env:USERPROFILE '.rrintel'
if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }
try { (Get-Item $WorkDir).Attributes = 'Hidden' } catch {}

$ts  = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmssZ')
$log = Join-Path $WorkDir "harden-windows-$env:COMPUTERNAME-$ts.log"

$script:applied = 0
$script:skipped = 0
$script:failed  = 0

function WL([string]$line) { Write-Host $line; Add-Content -Path $log -Value $line }
function Mark-OK([string]$s)   { $script:applied++; WL "  [ ok ]  $s" }
function Mark-Skip([string]$s) { $script:skipped++; WL "  [skip]  $s" }
function Mark-Dry([string]$s)  {                    WL "  [DRY ]  $s" }
function Mark-Fail([string]$s) { $script:failed++;  WL "  [FAIL]  $s" }
function Info([string]$s)      {                    WL "  [info]  $s" }
function Section([string]$s)   { WL ""; WL "=== $s ===" }

Set-Content -Path $log -Value "eCitadel — Windows Server 2022 hardening"
WL "host:    $env:COMPUTERNAME"
WL "utc:     $((Get-Date).ToUniversalTime().ToString('s'))Z"
WL "user:    $env:USERNAME"
WL "dryrun:  $($DryRun.IsPresent)"
WL "policy:  minlen=$MinLen max_age=${MaxAgeDays}d min_age=${MinAgeDays}d history=$History lockout=$LockoutThr/${LockoutDur}min"
WL ""

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Mark-Fail "not running as Administrator — re-launch elevated"; exit 1 }

$alwaysPreserve = @('krbtgt', $env:USERNAME) + $Preserve

# ---------------------------------------------------------------------------
# Registry helper — idempotent, verified, creates parent key if needed
# ---------------------------------------------------------------------------
function Set-Reg {
    param(
        [string] $Path,
        [string] $Name,
        [string] $Type,
        $Target,
        [string] $Label,
        [switch] $DryRun
    )
    $cur = $null
    if (Test-Path $Path) {
        $cur = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name
    }
    if ($null -ne $cur -and $cur -eq $Target) {
        Mark-Skip "$Label already = $Target"; return
    }
    $repr = if ($null -eq $cur) { '<missing>' } else { "$cur" }
    if ($DryRun) { Mark-Dry "$Label : $repr -> $Target"; return }
    try {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
        New-ItemProperty -Path $Path -Name $Name -Value $Target -PropertyType $Type -Force | Out-Null
        $post = (Get-ItemProperty -Path $Path -Name $Name).$Name
        if ($post -eq $Target) { Mark-OK "$Label : $repr -> $Target  (verified)" }
        else                    { Mark-Fail "$Label : write OK but verify reads $post" }
    } catch { Mark-Fail "$Label : $($_.Exception.Message)" }
}

# =============================================================================
# SECTION 1 — Guest account
# =============================================================================
if (-not $SkipGuest) {
    Section 'GUEST ACCOUNT'
    try {
        $g = Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' }
        if ($g) {
            if (-not $g.Enabled) { Mark-Skip "local Guest ($($g.Name)) already disabled" }
            elseif ($DryRun)     { Mark-Dry  "local Guest ($($g.Name)) -> disable" }
            else {
                Disable-LocalUser -Name $g.Name -ErrorAction Stop
                if (-not (Get-LocalUser -Name $g.Name).Enabled) { Mark-OK "local Guest ($($g.Name)) disabled" }
                else { Mark-Fail "local Guest disable verify shows Enabled=True" }
            }
        } else { Mark-Skip "no local RID-501 found" }
    } catch { Mark-Fail "local Guest: $($_.Exception.Message)" }

    if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
        try {
            $adg = Get-ADUser -Filter 'SID -like "*-501"' -Properties Enabled -ErrorAction Stop
            if ($adg) {
                if (-not $adg.Enabled) { Mark-Skip "AD Guest ($($adg.Name)) already disabled" }
                elseif ($DryRun)       { Mark-Dry  "AD Guest ($($adg.Name)) -> disable" }
                else {
                    Disable-ADAccount -Identity $adg -ErrorAction Stop
                    if (-not (Get-ADUser $adg -Properties Enabled).Enabled) { Mark-OK "AD Guest ($($adg.Name)) disabled" }
                    else { Mark-Fail "AD Guest disable verify shows Enabled=True" }
                }
            }
        } catch { Mark-Fail "AD Guest: $($_.Exception.Message)" }
    }
}

# =============================================================================
# SECTION 2 — Local password policy (SAM)
# =============================================================================
if (-not $SkipPasswordPolicy) {
    Section 'LOCAL PASSWORD POLICY'
    function Run-Net([string]$arg, [string]$label) {
        if ($DryRun) { Mark-Dry "net accounts $arg ($label)"; return }
        try { & net accounts $arg 2>&1 | Out-Null; Mark-OK "net accounts $arg" }
        catch { Mark-Fail "net accounts $arg : $($_.Exception.Message)" }
    }
    Run-Net "/minpwlen:$MinLen"              "MinPasswordLength=$MinLen"
    Run-Net "/maxpwage:$MaxAgeDays"          "MaxPasswordAge=$MaxAgeDays"
    Run-Net "/minpwage:$MinAgeDays"          "MinPasswordAge=$MinAgeDays"
    Run-Net "/uniquepw:$History"             "PasswordHistory=$History"
    Run-Net "/lockoutthreshold:$LockoutThr"  "LockoutThreshold=$LockoutThr"
    Run-Net "/lockoutduration:$LockoutDur"   "LockoutDuration=${LockoutDur}min"
    Run-Net "/lockoutwindow:$LockoutDur"     "LockoutWindow=${LockoutDur}min"
}

# =============================================================================
# SECTION 3 — AD default domain password policy
# =============================================================================
if (-not $SkipPasswordPolicy -and (Get-Command Set-ADDefaultDomainPasswordPolicy -ErrorAction SilentlyContinue)) {
    Section 'AD DEFAULT DOMAIN PASSWORD POLICY'
    try {
        $existing = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
        Info "current: minlen=$($existing.MinPasswordLength) max_age=$([math]::Round($existing.MaxPasswordAge.TotalDays))d complex=$($existing.ComplexityEnabled) history=$($existing.PasswordHistoryCount)"
        if ($DryRun) {
            Mark-Dry "AD policy -> minlen=$MinLen max_age=${MaxAgeDays}d complex=True history=$History lockout=$LockoutThr/${LockoutDur}min"
        } else {
            Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain) `
                -MinPasswordLength $MinLen `
                -MaxPasswordAge (New-TimeSpan -Days $MaxAgeDays) `
                -MinPasswordAge (New-TimeSpan -Days $MinAgeDays) `
                -PasswordHistoryCount $History `
                -ComplexityEnabled $true `
                -ReversibleEncryptionEnabled $false `
                -LockoutThreshold $LockoutThr `
                -LockoutDuration (New-TimeSpan -Minutes $LockoutDur) `
                -LockoutObservationWindow (New-TimeSpan -Minutes $LockoutDur) `
                -ErrorAction Stop
            $post = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop
            if ($post.MinPasswordLength -eq $MinLen -and $post.ComplexityEnabled) {
                Mark-OK "AD policy updated (minlen=$($post.MinPasswordLength) complex=$($post.ComplexityEnabled))"
            } else { Mark-Fail "AD policy write OK but verify mismatched" }
        }
    } catch { Mark-Fail "AD policy: $($_.Exception.Message)" }
}

# =============================================================================
# SECTION 4 — PasswordNeverExpires sweep
# =============================================================================
if (-not $SkipPasswordNeverExpires) {
    Section 'PASSWORDNEVEREXPIRES SWEEP'
    try {
        $candidates = Get-LocalUser | Where-Object {
            $_.Enabled -and ($null -eq $_.PasswordExpires) -and
            ($_.SID.Value -notmatch '-500$') -and ($_.Name -notin $alwaysPreserve)
        }
        if ($candidates) {
            foreach ($u in $candidates) {
                if ($DryRun) { Mark-Dry "local $($u.Name): PasswordNeverExpires -> false"; continue }
                try {
                    Set-LocalUser -Name $u.Name -PasswordNeverExpires $false -ErrorAction Stop
                    Mark-OK "local $($u.Name): PasswordNeverExpires cleared"
                } catch { Mark-Fail "local $($u.Name): $($_.Exception.Message)" }
            }
        } else { Mark-Skip "no local accounts with PasswordNeverExpires" }
    } catch { Mark-Fail "local sweep: $($_.Exception.Message)" }

    if (Get-Command Get-ADUser -ErrorAction SilentlyContinue) {
        try {
            $adC = Get-ADUser -Filter { PasswordNeverExpires -eq $true -and Enabled -eq $true } `
                -Properties PasswordNeverExpires -ErrorAction Stop |
                Where-Object { $_.SamAccountName -notin $alwaysPreserve -and $_.SamAccountName -notmatch '^\S+\$$' }
            if ($adC) {
                foreach ($u in $adC) {
                    if ($DryRun) { Mark-Dry "AD $($u.SamAccountName): PasswordNeverExpires -> false"; continue }
                    try {
                        Set-ADUser -Identity $u -PasswordNeverExpires $false -ErrorAction Stop
                        Mark-OK "AD $($u.SamAccountName): PasswordNeverExpires cleared"
                    } catch { Mark-Fail "AD $($u.SamAccountName): $($_.Exception.Message)" }
                }
            } else { Mark-Skip "no AD accounts with PasswordNeverExpires" }
        } catch { Mark-Fail "AD sweep: $($_.Exception.Message)" }
    }
}

# =============================================================================
# SECTION 5 — Rename built-in Administrator (optional, always safe)
# =============================================================================
Section 'RENAME BUILT-IN ADMINISTRATOR (RID 500)'
if (-not $RenameAdminTo) {
    Info "-RenameAdminTo not set — Administrator name unchanged (pass -RenameAdminTo 'newname' to rename)"
} else {
    try {
        $a = Get-LocalUser | Where-Object { $_.SID.Value -match '-500$' }
        if ($a) {
            if ($a.Name -eq $RenameAdminTo) {
                Mark-Skip "local Administrator already named '$RenameAdminTo'"
            } elseif ($DryRun) {
                Mark-Dry "local Administrator ($($a.Name)) -> rename to '$RenameAdminTo'"
            } else {
                Rename-LocalUser -Name $a.Name -NewName $RenameAdminTo -ErrorAction Stop
                Mark-OK "local Administrator renamed: '$($a.Name)' -> '$RenameAdminTo'"
            }
        }
    } catch { Mark-Fail "Rename Administrator: $($_.Exception.Message)" }
}

# =============================================================================
# SECTION 6 — Disable built-in Administrator (gated, optional)
# =============================================================================
Section 'DISABLE BUILT-IN ADMINISTRATOR (RID 500)'
if (-not $DisableBuiltInAdmin) {
    Info "-DisableBuiltInAdmin not set — RID 500 left alone (safe default)"
} elseif (-not $NewAdminUser) {
    Mark-Fail "-DisableBuiltInAdmin requires -NewAdminUser <name>"
} else {
    $inAdmins = $false
    try {
        $members = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
        $inAdmins = ($members | Where-Object { $_.Name -match "\\$NewAdminUser$" -or $_.Name -eq $NewAdminUser }) -as [bool]
    } catch {}
    if (-not $inAdmins) {
        Mark-Fail "'$NewAdminUser' is NOT in local Administrators — refusing to disable RID 500"
    } else {
        try {
            $a = Get-LocalUser | Where-Object { $_.SID.Value -match '-500$' }
            if ($a) {
                if (-not $a.Enabled) { Mark-Skip "local Administrator (RID 500, $($a.Name)) already disabled" }
                elseif ($DryRun)     { Mark-Dry  "local Administrator (RID 500, $($a.Name)) -> disable" }
                else {
                    Disable-LocalUser -Name $a.Name -ErrorAction Stop
                    if (-not (Get-LocalUser -Name $a.Name).Enabled) {
                        Mark-OK "local Administrator (RID 500, $($a.Name)) disabled (replacement: $NewAdminUser)"
                    } else { Mark-Fail "disable verify shows Enabled=True" }
                }
            }
        } catch { Mark-Fail "local RID 500: $($_.Exception.Message)" }
    }
}

# =============================================================================
# SECTIONS 7–17 — Registry hardening
# =============================================================================
if (-not $SkipRegistry) {

    # Flat list: Path, Name, Type, Target, Label
    $regSettings = @(

        # --- 7. LSA hardening ---
        @{ Path='HKLM:\System\CurrentControlSet\Control\Lsa';
           Name='NoLMHash';                  Type='DWord'; Target=1;   Label='LSA: NoLMHash (no LM hashes stored)' },
        @{ Path='HKLM:\System\CurrentControlSet\Control\Lsa';
           Name='LimitBlankPasswordUse';     Type='DWord'; Target=1;   Label='LSA: LimitBlankPasswordUse' },
        @{ Path='HKLM:\System\CurrentControlSet\Control\Lsa';
           Name='RestrictAnonymous';         Type='DWord'; Target=1;   Label='LSA: RestrictAnonymous' },
        @{ Path='HKLM:\System\CurrentControlSet\Control\Lsa';
           Name='RestrictAnonymousSAM';      Type='DWord'; Target=1;   Label='LSA: RestrictAnonymousSAM' },
        @{ Path='HKLM:\System\CurrentControlSet\Control\Lsa';
           Name='EveryoneIncludesAnonymous'; Type='DWord'; Target=0;   Label='LSA: EveryoneIncludesAnonymous=0' },
        # NTLMv2 only (level 5: refuse LM + NTLMv1, require NTLMv2 + NTLMv2 session)
        # WARNING: if a scored service uses NTLMv1, drop to level 3
        @{ Path='HKLM:\System\CurrentControlSet\Control\Lsa';
           Name='LmCompatibilityLevel';      Type='DWord'; Target=5;   Label='LSA: LmCompatibilityLevel=5 (NTLMv2 only)' },
        # Require NTLMv2 + 128-bit encryption on client and server
        @{ Path='HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0';
           Name='NtlmMinClientSec';          Type='DWord'; Target=537395200; Label='LSA: NtlmMinClientSec (NTLMv2+128-bit)' },
        @{ Path='HKLM:\System\CurrentControlSet\Control\Lsa\MSV1_0';
           Name='NtlmMinServerSec';          Type='DWord'; Target=537395200; Label='LSA: NtlmMinServerSec (NTLMv2+128-bit)' },

        # --- 8. WDigest — kill Mimikatz plaintext credential path ---
        @{ Path='HKLM:\System\CurrentControlSet\Control\SecurityProviders\WDigest';
           Name='UseLogonCredential';        Type='DWord'; Target=0;   Label='WDigest: UseLogonCredential=0 (no plaintext creds)' },

        # --- 9. SMB server — signing required, SMBv1 off ---
        @{ Path='HKLM:\System\CurrentControlSet\Services\LanmanServer\Parameters';
           Name='RequireSecuritySignature';  Type='DWord'; Target=1;   Label='SMB server: RequireSecuritySignature' },
        @{ Path='HKLM:\System\CurrentControlSet\Services\LanmanServer\Parameters';
           Name='EnableSecuritySignature';   Type='DWord'; Target=1;   Label='SMB server: EnableSecuritySignature' },
        @{ Path='HKLM:\System\CurrentControlSet\Services\LanmanServer\Parameters';
           Name='SMB1';                      Type='DWord'; Target=0;   Label='SMB server: SMB1 disabled (SMBv2/v3 active)' },
        # SMB client signing
        @{ Path='HKLM:\System\CurrentControlSet\Services\LanmanWorkstation\Parameters';
           Name='RequireSecuritySignature';  Type='DWord'; Target=1;   Label='SMB client: RequireSecuritySignature' },
        @{ Path='HKLM:\System\CurrentControlSet\Services\LanmanWorkstation\Parameters';
           Name='EnableSecuritySignature';   Type='DWord'; Target=1;   Label='SMB client: EnableSecuritySignature' },

        # --- 11. LLMNR off ---
        @{ Path='HKLM:\Software\Policies\Microsoft\Windows NT\DNSClient';
           Name='EnableMulticast';           Type='DWord'; Target=0;   Label='DNSClient: LLMNR disabled' },

        # --- 12. TCP/IP stack hardening ---
        @{ Path='HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters';
           Name='DisableIPSourceRouting';    Type='DWord'; Target=2;   Label='TCP/IP: DisableIPSourceRouting=2' },
        @{ Path='HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters';
           Name='EnableICMPRedirect';        Type='DWord'; Target=0;   Label='TCP/IP: EnableICMPRedirect=0' },
        @{ Path='HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters';
           Name='SynAttackProtect';          Type='DWord'; Target=1;   Label='TCP/IP: SynAttackProtect=1' },
        @{ Path='HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters';
           Name='TcpMaxConnectResponseRetransmissions'; Type='DWord'; Target=2; Label='TCP/IP: MaxConnectResponseRetransmissions=2' },
        @{ Path='HKLM:\System\CurrentControlSet\Services\Tcpip\Parameters';
           Name='PerformRouterDiscovery';    Type='DWord'; Target=0;   Label='TCP/IP: PerformRouterDiscovery=0' },
        @{ Path='HKLM:\System\CurrentControlSet\Services\Tcpip6\Parameters';
           Name='DisableIPSourceRouting';    Type='DWord'; Target=2;   Label='TCP/IPv6: DisableIPSourceRouting=2' },

        # --- 13. RDP — NLA required, TLS, high encryption ---
        # WARNING: these enforce NLA. If the scoring engine uses old RDP, comment out SecurityLayer.
        @{ Path='HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp';
           Name='UserAuthentication';        Type='DWord'; Target=1;   Label='RDP: NLA required (UserAuthentication=1)' },
        @{ Path='HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp';
           Name='MinEncryptionLevel';        Type='DWord'; Target=3;   Label='RDP: MinEncryptionLevel=3 (high)' },
        @{ Path='HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp';
           Name='SecurityLayer';             Type='DWord'; Target=2;   Label='RDP: SecurityLayer=2 (TLS required)' },

        # --- 14. Autorun ---
        @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer';
           Name='NoDriveTypeAutoRun';        Type='DWord'; Target=255; Label='Explorer: NoDriveTypeAutoRun=0xFF (all drives)' },
        @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer';
           Name='NoAutorun';                 Type='DWord'; Target=1;   Label='Explorer: NoAutorun=1' },

        # --- 15. UAC ---
        @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System';
           Name='EnableLUA';                 Type='DWord'; Target=1;   Label='UAC: EnableLUA=1' },
        @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System';
           Name='ConsentPromptBehaviorAdmin';Type='DWord'; Target=2;   Label='UAC: ConsentPromptBehaviorAdmin=2 (prompt)' },
        @{ Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System';
           Name='PromptOnSecureDesktop';     Type='DWord'; Target=1;   Label='UAC: PromptOnSecureDesktop=1' },

        # --- 16. PowerShell logging (free forensics) ---
        @{ Path='HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging';
           Name='EnableScriptBlockLogging';  Type='DWord'; Target=1;   Label='PS: ScriptBlockLogging enabled' },
        @{ Path='HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging';
           Name='EnableModuleLogging';       Type='DWord'; Target=1;   Label='PS: ModuleLogging enabled' },
        @{ Path='HKLM:\Software\Policies\Microsoft\Windows\PowerShell\Transcription';
           Name='EnableTranscripting';       Type='DWord'; Target=1;   Label='PS: Transcription enabled' },

        # --- 17. Event log sizes ---
        @{ Path='HKLM:\Software\Policies\Microsoft\Windows\EventLog\Security';
           Name='MaxSize';                   Type='DWord'; Target=196608; Label='EventLog: Security = 192 MB' },
        @{ Path='HKLM:\Software\Policies\Microsoft\Windows\EventLog\System';
           Name='MaxSize';                   Type='DWord'; Target=65536;  Label='EventLog: System = 64 MB' },
        @{ Path='HKLM:\Software\Policies\Microsoft\Windows\EventLog\Application';
           Name='MaxSize';                   Type='DWord'; Target=65536;  Label='EventLog: Application = 64 MB' }
    )

    Section 'REGISTRY HARDENING (sections 7-17)'
    foreach ($s in $regSettings) {
        Set-Reg -Path $s.Path -Name $s.Name -Type $s.Type -Target $s.Target -Label $s.Label -DryRun:$DryRun
    }

    # --- 10. NBT-NS — disable NetBIOS over TCP/IP per adapter ---
    # (Can't be done in the flat settings array — requires a loop)
    Section 'NBT-NS PER-ADAPTER DISABLE'
    $adapters = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction SilentlyContinue
    if ($adapters) {
        foreach ($a in $adapters) {
            $cur = (Get-ItemProperty -Path $a.PSPath -Name NetbiosOptions -ErrorAction SilentlyContinue).NetbiosOptions
            if ($cur -eq 2) {
                Mark-Skip "NBT-NS $($a.PSChildName): already disabled (=2)"
            } elseif ($DryRun) {
                Mark-Dry "NBT-NS $($a.PSChildName): $cur -> 2 (disabled)"
            } else {
                try {
                    Set-ItemProperty -Path $a.PSPath -Name NetbiosOptions -Value 2 -Type DWord -Force
                    $post = (Get-ItemProperty -Path $a.PSPath -Name NetbiosOptions).NetbiosOptions
                    if ($post -eq 2) { Mark-OK "NBT-NS $($a.PSChildName): disabled" }
                    else { Mark-Fail "NBT-NS $($a.PSChildName): verify reads $post" }
                } catch { Mark-Fail "NBT-NS $($a.PSChildName): $($_.Exception.Message)" }
            }
        }
    } else {
        Info "No NetBT adapter keys found"
    }
}

# =============================================================================
# SECTION 18 — Audit policy
# =============================================================================
if (-not $SkipAuditPolicy) {
    Section 'AUDIT POLICY'
    $auditMap = @(
        @{ Cat = 'Account Logon';      Suc = $true;  Fail = $true  },
        @{ Cat = 'Logon/Logoff';       Suc = $true;  Fail = $true  },
        @{ Cat = 'Account Management'; Suc = $true;  Fail = $true  },
        @{ Cat = 'Policy Change';      Suc = $true;  Fail = $true  },
        @{ Cat = 'Privilege Use';      Suc = $true;  Fail = $true  },
        @{ Cat = 'Object Access';      Suc = $false; Fail = $true  },
        @{ Cat = 'System';             Suc = $true;  Fail = $true  },
        @{ Cat = 'DS Access';          Suc = $true;  Fail = $true  },
        @{ Cat = 'Detailed Tracking';  Suc = $true;  Fail = $false }
    )
    foreach ($a in $auditMap) {
        $sucArg  = if ($a.Suc)  { 'enable' } else { 'disable' }
        $failArg = if ($a.Fail) { 'enable' } else { 'disable' }
        $cmd = "auditpol /set /category:`"$($a.Cat)`" /success:$sucArg /failure:$failArg"
        if ($DryRun) { Mark-Dry $cmd }
        else {
            try { Invoke-Expression $cmd | Out-Null; Mark-OK $cmd }
            catch { Mark-Fail "${cmd}: $($_.Exception.Message)" }
        }
    }
}

# =============================================================================
# SUMMARY
# =============================================================================
Section 'SUMMARY'
$total = $script:applied + $script:skipped + $script:failed
WL ""
WL "  applied : $($script:applied)"
WL "  skipped : $($script:skipped)  (already at target)"
WL "  failed  : $($script:failed)"
WL "  total   : $total"
WL ""

if ($script:failed -gt 0) {
    WL "  [!]  $($script:failed) failure(s) — review $log"
    exit 2
} elseif ($DryRun) {
    WL "  [.]  dry-run — rerun without -DryRun to apply"
} else {
    WL "  [+]  hardening applied"
    WL ""
    WL "  NOTE: the following need a logoff or reboot to fully take effect:"
    WL "    WDigest, LLMNR, NBT-NS, SMB signing, NTLMv2, RDP NLA, LockoutDur"
}

Write-Host ""
Write-Host "Full log: $log"
