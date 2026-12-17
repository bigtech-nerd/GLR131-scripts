#requires -RunAsAdministrator
<#
  SEMIFINALS SET (built 2026-12-17): includes the 12/12 state round lessons, the lockdown pre-check and the answer-key fixes.

  CP19 Windows Server 2022 hardening script - MENU DRIVEN, README DRIVEN (v2)

  HOW TO RUN
    1. Snapshot the VM if you can. Read the README and answer ALL forensics questions FIRST
       (removing a backdoor or program can destroy the answer).
    2. Start > type PowerShell > right-click Windows PowerShell > Run as administrator.
    3. Allow scripts for this window only:
         Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    4. Run it:
         & "C:\SF_Server2022.ps1"
    5. Pick menu items one at a time, or A to run everything in the recommended order.

  Nothing is hardcoded to one practice image: you type the authorized users/admins from the README.
  Every destructive step asks first. Suspicious executables are QUARANTINED (moved) to C:\CP_Quarantine,
  never deleted outright. A log goes to C:\CP_Logs.

  Scored items this covers (from the CP19 Server 2022, CP18 Server 2019, CP18 Win10, CP19 Win11 keys
  and the CP-18 Round 2 Server 2022 list):
    users: unauthorized removed, admins fixed, insecure/blank passwords, guest disabled, password expires,
           new users, groups created/filled (e.g. "Exec SMB Users", Remote Desktop Users)
    account policy: min length 14 (CIS), complexity, history 24, max age 90, min age 1, no reversible
           encryption, lockout threshold 5 (CIS max 5, CP19 penalty below 5), duration/window 30
    local policy: all auditing success+failure (Account Logon failure, Credential Validation, Security
           State Change, File Share), Everyone removed from "Access this computer from the network",
           take-ownership and other sensitive rights limited to Administrators, blank passwords console
           only, no anonymous SAM enumeration, SMB signing (server+client) always, don't display last
           user, Ctrl+Alt+Del required, UAC prompt, don't enumerate admins on elevation
    defense: firewall on, Defender exclusions removed, SmartScreen on, AutoPlay off, SMB1 off
    shares: hidden/unneeded shares (USERS$, Private$, C-drive shares) removed after asking; required
           shares (e.g. AFA, Exec) kept and Everyone removed from their permissions; create a share
    services: Simple TCP/IP, Remote Registry, SMTP, Telnet, SNMP, UPnP/SSDP...; FTP/IIS/RDP by README
    RDP: kept with Network Level Authentication (disabling RDP when required = penalty);
           Remote Assistance off
    updates: Windows Update automatic, scan started; app versions listed (Chrome, Firefox, Notepad++...)
    software: Wireshark, CCleaner, BitTorrent, TightVNC, WinDirStat, WildTangent, Burp, Jellyfin, Nmap,
           GooseDesktop, Cursor, TicTacToe... (each confirmed)
    files: media files, plain-text password files, hacking-tool archives (brutus*.zip)
    CIS L1 (menu 17): user rights, security options, firewall logging, LLMNR/WDigest/SMB1 client off,
           LSA protection, AlwaysInstallElevated off, RDP/WinRM policy, event log sizes, Defender ASR rules
    malware: listeners like bd.exe / nc.exe / mfc.exe (unsigned in System32) / tini.exe killed and
           quarantined; odd services, scheduled tasks and Run keys reported
    v3: installs missing Windows updates (Windows Update Agent), browser policies for Firefox/Chrome/Edge (menu 18),
        extra malware checks (menu 19: replaced sethc/utilman, hosts file, WMI persistence, inbound firewall rules,
        Defender quick scan), PowerShell 2.0 removed, built-in Administrator disabled (asks), blank-password and
        exploit-script checks on both Windows scripts, hidden MSI sub-components no longer listed one by one.
    CP-19 rounds: IIS directory browsing off + web shell scan (menu 19), SharpHound/BloodHound archives, HFS,
        Space Cadet Pinball, Minesweeper, NLA always on, WinSCP/OpenRocket in the update list.
    Scoring-category gaps: LibreOffice macro security, screen saver lock for every user, file permission audit
        (menu 20), IIS FTP anonymous per README, signed vendor installers when there is no winget, Verify results
        grouped by scoring category.
    AFA round (afa.internal domain controller + DNS server):
        Active Directory users when the server is a DC (unauthorized domain users, Domain Admins / Administrators /
        Enterprise / Schema Admins and other privileged groups, password never expires / not required / reversible
        encryption / no Kerberos pre-auth flags, domain Guest off, passwords reset with Set-ADAccountPassword),
        domain password + lockout policy written to the Default Domain Policy GPO, DNS menu (21): zone transfers
        off for every zone (afa.internal first), secure-only dynamic updates, contractor secondaries / forwarders /
        conditional forwarders reported, critical services (AD DS, DNS, Netlogon, KDC...) kept running,
        Wireshark/Npcap/Chrome/Notepad++/7-Zip/WinMerge never offered for removal, Chrome set as the default browser,
        Action Center notifications kept on, leftover ntds.dit / zone-file copies found.
    Locked-down images (state round: Enterprise Admins owned the policies, Deny entries blocked admins):
        At START the script runs a read-only LOCKDOWN CHECK (also menu 22) and lists under "CHANGE THESE FIRST"
        everything that would block or undo its changes: missing privileges (take ownership, security log), not a
        Domain/Enterprise Admin, GPOs Domain Admins cannot edit or that Deny you, extra/enforced GPOs and what they
        force, GPO scripts/preferences that re-apply settings, Deny entries on AD objects (domain, OUs, AdminSDHolder,
        admin groups, every user), locked registry keys, services that deny administrators, locked files/SYSVOL, and
        AUDIT POLICY a GPO would put back (audit.csv below Success+Failure, legacy categories, subcategory override
        off). It asks before unlocking anything (yes = ask each / all / no), then checks again.
        During every menu: a write that is denied asks "LOCKED: ... take ownership?" and retries once (registry,
        AD users/groups/passwords, GPO files, quarantine). On a DC, menus 4/5/6/17 find each GPO that would undo
        the new values, show GPO value -> script value, ask, write it IN the GPO, run gpupdate and prove it stuck.
#>

$ErrorActionPreference = 'Continue'
$LogDir  = 'C:\CP_Logs'
$QDir    = 'C:\CP_Quarantine'
New-Item -ItemType Directory -Force -Path $LogDir, $QDir | Out-Null
$Stamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
Start-Transcript -Path (Join-Path $LogDir "CP_Server2022_$Stamp.log") -Append | Out-Null

$script:AuthUsers   = @()
$script:AuthAdmins  = @()
$script:UsersAsked  = $false
$script:SvcAsked    = $false
$script:KeepRDP     = $true
$script:KeepIIS     = $false
$script:KeepFTP     = $false
$script:KeepPrint   = $false
$script:KeptShares  = @()      # paths of shares the README needs (files in them are never deleted)
$script:NewUsers    = @()
$script:IsDC        = ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 2)
$Me                 = $env:USERNAME

# ------------------------------------------------------------ README profile (AFA Server 2022 round)
# Business software the README says must stay installed and up to date: never offered for removal, even when a
# name also appears in the prohibited list below (Wireshark needs Npcap to capture, so Npcap stays too).
$script:RequiredSoftwareRx = '(?i)google chrome|notepad\+\+|7-zip|winmerge|wireshark|npcap'
# Services the README calls critical, plus what Active Directory and DNS need to work. Never stopped or disabled;
# set back to Automatic and started if a backdoor or a previous step turned them off.
$script:CriticalServices = [ordered]@{
    'NTDS'     = 'Active Directory Domain Services'
    'DNS'      = 'DNS Server'
    'Netlogon' = 'Netlogon'
    'Kdc'      = 'Kerberos Key Distribution Center'
    'ADWS'     = 'Active Directory Web Services'
    'IsmServ'  = 'Intersite Messaging'
    'DFSR'     = 'DFS Replication (SYSVOL)'
    'W32Time'  = 'Windows Time (Kerberos needs it)'
    'wscsvc'   = 'Security Center (README: Action Center monitoring)'
}
# DNS zones the README names: zone transfers to ANY server must be off ("afa.internal zone does not allow zone transfers")
$script:ReadmeZones = @('afa.internal')

# ------------------------------------------------------------ helpers
function Step($m)  { Write-Host "`n======== $m ========" -ForegroundColor Cyan }
function Ok($m)    { Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m)  { Write-Host "[!] $m" -ForegroundColor Yellow }
function Err($m)   { Write-Host "[-] $m" -ForegroundColor Red }
function Ask($q)   { $a = Read-Host "$q (yes/no)"; return ($a -match '^(y|yes)$') }
function Split-List($s) { if ([string]::IsNullOrWhiteSpace($s)) { return @() }; return @($s -split '[\s,]+' | Where-Object { $_ }) }

function Set-Reg {
    param([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord')
    # Remembered so a DC can find the domain GPOs that would put the old value back (Sync-DcGpos)
    if ($Path -match '^HKLM:' -and $Type -eq 'DWord') { $script:WantedReg["$Path|$Name"] = $Value }
    for ($try = 0; $try -lt 2; $try++) {
        try {
            if (-not (Test-Path $Path)) { New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
            New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
            return
        } catch {
            # Locked image: the key denies Administrators. Ask, take ownership, retry once.
            if ($try -eq 0 -and (Test-AccessDenied $_) -and (Ask-Unlock "registry key $Path")) {
                if (Unlock-RegKey $Path) { continue }
            }
            Err "Could not set $Path\$Name = $Value ($($_.Exception.Message))"
            return
        }
    }
}

# Get-LocalGroupMember throws "Failed to compare two elements" when a group holds an orphaned SID
# (very common after users are deleted), which would silently skip the whole admin audit. "net localgroup"
# never fails that way, so members are read from it. Returns names as printed (user, or DOMAIN\user).
function Get-GroupMemberNames([string]$Group) {
    $out = net localgroup "$Group" 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $out) { return @() }
    $start = $false; $names = @()
    foreach ($l in $out) {
        if ($l -match '^-{5,}') { $start = $true; continue }
        if (-not $start) { continue }
        if ($l -match '^The command completed' -or [string]::IsNullOrWhiteSpace($l)) { continue }
        $names += $l.Trim()
    }
    return $names
}
function Remove-GroupMemberName([string]$Group, [string]$Name) {
    net localgroup "$Group" "$Name" /delete 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
}

# "User X has a password": find enabled local accounts whose password is EMPTY. LogonUser with an empty password
# either succeeds or fails with 1327 (ACCOUNT_RESTRICTION: right password, but blank passwords are console-only);
# 1326 means the password is NOT blank. Each check is one failed logon at most, far below the lockout threshold.
$script:BlankUsers = @()
function Test-BlankPassword([string]$User) {
    # Safety: never probe the signed-in user, and probe each account at most once per 30 minutes across runs,
    # so repeated runs can never add up to the lockout threshold (5) and lock anyone out.
    if ($User -eq $env:USERNAME) { return $false }
    $stamp = Join-Path 'C:\CP_Logs' 'blankcheck.txt'
    $recent = @{}
    if (Test-Path $stamp) {
        foreach ($l in Get-Content $stamp) { $p = $l -split '\|'; if ($p.Count -eq 2) { $recent[$p[0]] = [datetime]$p[1] } }
    }
    if ($recent.ContainsKey($User) -and ((Get-Date) - $recent[$User]).TotalMinutes -lt 30) { return $false }
    $recent[$User] = Get-Date
    ($recent.GetEnumerator() | ForEach-Object { "$($_.Key)|$($_.Value.ToString('o'))" }) | Set-Content $stamp
    if (-not ('CP.Native' -as [type])) {
        Add-Type -Namespace CP -Name Native -MemberDefinition @'
[DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out IntPtr token);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
'@
    }
    $tok = [IntPtr]::Zero
    $ok = [CP.Native]::LogonUser($User, '.', '', 2, 0, [ref]$tok)
    $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($ok) { [void][CP.Native]::CloseHandle($tok); return $true }
    return ($err -eq 1327)
}

function Get-SidName($sid) {
    $s = $sid.TrimStart('*')
    try { return (New-Object Security.Principal.SecurityIdentifier($s)).Translate([Security.Principal.NTAccount]).Value }
    catch { return $sid }
}

function Move-ToQuarantine($path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path)) { return }
    if ($path -match '(?i)\\(CP19|CCS)\\' -or $path -match '(?i)ccs') { Warn "Skipping scoring-client path $path"; return }
    $dest = Join-Path $QDir (((Split-Path $path -Leaf) + '.' + (Get-Date).Ticks + '.quarantine'))
    $moved = Invoke-Unlocked "quarantine $path" {
        Move-Item -LiteralPath $path -Destination $dest -Force -ErrorAction Stop
        Ok "Quarantined $path -> $dest"
        Add-Content (Join-Path $LogDir 'quarantine.log') "$(Get-Date) $path -> $dest"
    } { Unlock-Path $path; Unlock-Path (Split-Path $path -Parent) }
    if (-not $moved) { Warn "Not moved: $path. If a process has it open, end the process and run this again." }
}

# secedit INF helpers ------------------------------------------------
function Export-SecPolicy {
    $cfg = Join-Path $env:TEMP "cp_sec_$((Get-Date).Ticks).inf"
    secedit /export /cfg $cfg /quiet | Out-Null
    $list = New-Object 'System.Collections.Generic.List[string]'
    foreach ($l in (Get-Content $cfg)) { $list.Add($l) }
    Remove-Item $cfg -Force -ErrorAction SilentlyContinue
    return ,$list
}
function Get-InfValue($Lines, $Section, $Key) {
    $sec = $Lines.IndexOf("[$Section]"); if ($sec -lt 0) { return $null }
    for ($i = $sec + 1; $i -lt $Lines.Count -and $Lines[$i] -notmatch '^\['; $i++) {
        if ($Lines[$i] -match "^\s*$([regex]::Escape($Key))\s*=\s*(.*)$") { return $Matches[1].Trim() }
    }
    return $null
}
function Set-InfValue($Lines, $Section, $Key, $Value) {
    $sec = $Lines.IndexOf("[$Section]")
    if ($sec -lt 0) { $Lines.Add("[$Section]"); $sec = $Lines.Count - 1 }
    for ($i = $sec + 1; $i -lt $Lines.Count -and $Lines[$i] -notmatch '^\['; $i++) {
        if ($Lines[$i] -match "^\s*$([regex]::Escape($Key))\s*=") { $Lines[$i] = "$Key = $Value"; return }
    }
    $Lines.Insert($sec + 1, "$Key = $Value")
}
function Import-SecPolicy($Lines, $Areas) {
    # Remember what this run changes (compared with the policy in force now), so a DC can find the domain GPOs that
    # would put the old values back at the next policy refresh (Sync-DcGpos).
    $before = Export-SecPolicy
    foreach ($sec in 'System Access', 'Privilege Rights', 'Event Audit') {
        $s = $Lines.IndexOf("[$sec]"); if ($s -lt 0) { continue }
        for ($i = $s + 1; $i -lt $Lines.Count -and $Lines[$i] -notmatch '^\['; $i++) {
            if ($Lines[$i] -notmatch '^\s*([^=;]+?)\s*=\s*(.*)$') { continue }
            $k = $Matches[1]; $v = $Matches[2].Trim()
            $isSet = ($sec -eq 'Privilege Rights')
            if ((ConvertTo-InfNorm (Get-InfValue $before $sec $k) -Set:$isSet) -ne (ConvertTo-InfNorm $v -Set:$isSet)) { $script:WantedInf["$sec|$k"] = $v }
        }
    }
    $cfg = Join-Path $env:TEMP "cp_sec_in_$((Get-Date).Ticks).inf"
    $db  = Join-Path $env:TEMP "cp_sec_$((Get-Date).Ticks).sdb"
    $Lines | Set-Content -Path $cfg -Encoding Unicode
    secedit /configure /db $db /cfg $cfg /areas $Areas /quiet | Out-Null
    $rc = $LASTEXITCODE
    Remove-Item $cfg, $db -Force -ErrorAction SilentlyContinue
    if ($rc -eq 0) { Ok "secedit applied ($Areas)." } else { Warn "secedit returned $rc - check %windir%\security\logs\scesrv.log" }
    gpupdate /target:computer /force | Out-Null
}

# ------------------------------------------------------------ locked-down images
# The state round image was locked on purpose: Enterprise Admins owned the GPOs, Deny entries blocked Administrators
# on AD objects, registry keys, services and folders, and domain GPOs put back whatever the script changed locally.
# A member of Administrators can always TAKE OWNERSHIP (SeTakeOwnershipPrivilege), and an owner can always rewrite
# the permissions, so each lock can be opened. Nothing is unlocked without asking (answer 'all' once to stop asking).
$script:UnlockAll      = $false
$script:UnlockDeclined = @{}
$script:PrivReady      = $false
$script:WantedReg      = [ordered]@{}   # HKLM DWORDs this run set: "HKLM:\path|name" -> value
$script:WantedInf      = [ordered]@{}   # secedit values this run changed: "Section|Key" -> value
$script:WantAuditAll   = $false         # menu 5 set every audit subcategory to Success and Failure
$script:ADDom          = $null
$script:GpoDDP         = '{31B2F340-016D-11D2-945F-00C04FB984F9}'   # Default Domain Policy (same GUID in every domain)
$script:GpoDDCP        = '{6AC1786C-016F-11D2-945F-00C04FB984F9}'   # Default Domain Controllers Policy

function Test-AccessDenied($e) {
    $m = "$e"
    if ($e -is [System.Management.Automation.ErrorRecord]) { $m = "$($e.Exception.GetType().Name) $($e.Exception.Message)" }
    return ($m -match '(?i)UnauthorizedAccess|SecurityException|access (is )?denied|insufficient access|not have (the )?(required )?permission|0x80070005|registry access is not allowed')
}
function Ask-Unlock([string]$What) {
    if ($script:UnlockAll) { Warn "Unlocking ('all' was answered): $What"; return $true }
    if ($script:UnlockDeclined.ContainsKey($What)) { return $false }
    $a = Read-Host "LOCKED: $What. Take ownership and give Administrators access back? (yes / no / all)"
    if ($a -match '^all$') { $script:UnlockAll = $true; return $true }
    if ($a -match '^(y|yes)$') { return $true }
    $script:UnlockDeclined[$What] = $true
    return $false
}
# Run an action; if it is denied, ask, run the unlock, and try once more.
function Invoke-Unlocked([string]$What, [scriptblock]$Action, [scriptblock]$Unlock) {
    try { & $Action | Out-Null; return $true }
    catch {
        $firstErr = $_
        if (-not (Test-AccessDenied $firstErr)) { Err "$What : $($firstErr.Exception.Message)"; return $false }
        if (-not (Ask-Unlock $What)) { Warn "$What : skipped (access denied)."; return $false }
        & $Unlock | Out-Null
        try { & $Action | Out-Null; Ok "$What : done after unlocking."; return $true }
        catch { Err "$What still failed after unlocking: $($_.Exception.Message)"; return $false }
    }
}
function Get-MySids {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $s = @($id.User.Value) + @($id.Groups | ForEach-Object { $_.Value }) + @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-544', 'S-1-5-32-545')
    return @($s | Select-Object -Unique)
}
function ConvertTo-SidString($ref) {
    try {
        if ($ref -is [Security.Principal.SecurityIdentifier]) { return $ref.Value }
        return ([Security.Principal.NTAccount]"$ref").Translate([Security.Principal.SecurityIdentifier]).Value
    } catch { return "$ref" }
}
# Normalise a secedit value for comparing. -Set: a list of accounts (user rights) where order and name-vs-SID do not matter.
function ConvertTo-InfNorm($v, [switch]$Set) {
    if ($null -eq $v) { return '' }
    if (-not $Set) { return ("$v" -replace '\s', '') }
    $items = @("$v" -split ',' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ -ne '' } | ForEach-Object {
        if ($_ -match '^\*S-1-') { $_.ToUpper() }
        else { $sid = ConvertTo-SidString $_; if ($sid -match '^S-1-') { "*$sid" } else { $_ } }
    })
    return (($items | Sort-Object -Unique) -join ',')
}
function Get-Dom { if (-not $script:ADDom) { $script:ADDom = Get-ADDomain }; return $script:ADDom }
function Get-ParentDN([string]$DN) { return ($DN -replace '^(?:\\,|[^,])+,', '') }

# Enable the privileges Administrators hold but are switched off by default (take ownership, backup/restore, security log).
function Enable-AdminPrivileges {
    if ($script:PrivReady) { return }
    if (-not ('CP.TokenPriv' -as [type])) {
        Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
namespace CP {
public static class TokenPriv {
    [StructLayout(LayoutKind.Sequential, Pack = 1)] struct TP { public int Count; public long Luid; public int Attr; }
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr h, int access, ref IntPtr tok);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool LookupPrivilegeValue(string host, string name, ref long luid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr tok, bool disableAll, ref TP state, int len, IntPtr prev, IntPtr retLen);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    public static bool Enable(string name) {
        IntPtr tok = IntPtr.Zero;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, ref tok)) return false;
        try {
            TP tp = new TP(); tp.Count = 1; tp.Attr = 2;
            if (!LookupPrivilegeValue(null, name, ref tp.Luid)) return false;
            if (!AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
            return Marshal.GetLastWin32Error() == 0;   // 1300 = privilege not held
        } finally { CloseHandle(tok); }
    }
}}
'@
    }
    foreach ($p in 'SeTakeOwnershipPrivilege', 'SeRestorePrivilege', 'SeBackupPrivilege', 'SeSecurityPrivilege') {
        if (-not [CP.TokenPriv]::Enable($p)) { Warn "Could not enable $p - it has been taken away from Administrators (see the lockdown check)." }
    }
    $script:PrivReady = $true
}

# Files / folders: owner -> Administrators, Administrators + SYSTEM full control, Deny entries that hit you removed.
function Unlock-Path([string]$Path, [switch]$Recurse) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    Enable-AdminPrivileges
    $isDir = Test-Path -LiteralPath $Path -PathType Container
    $ta = @('/f', $Path, '/a'); if ($Recurse -and $isDir) { $ta += @('/r', '/d', 'y') }
    takeown @ta 2>&1 | Out-Null
    $perm = 'F'; if ($isDir) { $perm = '(OI)(CI)F' }
    $ia = @($Path, '/grant', "*S-1-5-32-544:$perm", "*S-1-5-18:$perm", '/c', '/q'); if ($Recurse -and $isDir) { $ia += '/t' }
    icacls @ia 2>&1 | Out-Null
    $mine = Get-MySids
    $items = @(Get-Item -LiteralPath $Path -Force)
    if ($Recurse -and $isDir) { $items += @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue) }
    $n = 0
    foreach ($it in $items) {
        try {
            $acl = $it.GetAccessControl('Access')
            $deny = @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) |
                      Where-Object { $_.AccessControlType -eq 'Deny' -and $mine -contains $_.IdentityReference.Value })
            if ($deny.Count -eq 0) { continue }
            foreach ($d in $deny) { [void]$acl.RemoveAccessRuleSpecific($d) }
            $it.SetAccessControl($acl); $n++
        } catch { Warn "$($it.FullName): $($_.Exception.Message)" }
    }
    Ok "Unlocked $Path (owner Administrators, full control$(if ($n) { ", Deny removed on $n item(s)" }))."
    return $true
}

# Registry keys: take ownership (needs SeTakeOwnershipPrivilege), give Administrators full control, drop Deny entries.
function Unlock-RegKey([string]$Path) {
    Enable-AdminPrivileges
    $root = $null
    if ($Path -match '^(HKLM|HKEY_LOCAL_MACHINE):?\\') { $root = [Microsoft.Win32.Registry]::LocalMachine }
    elseif ($Path -match '^(HKCU|HKEY_CURRENT_USER):?\\') { $root = [Microsoft.Win32.Registry]::CurrentUser }
    elseif ($Path -match '^(HKU|HKEY_USERS):?\\') { $root = [Microsoft.Win32.Registry]::Users }
    if (-not $root) { Err "Unlock-RegKey: unsupported path $Path"; return $false }
    $sub = $Path -replace '^[^\\]+\\', ''
    $rw = [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree
    $k = $null
    while ($sub) {      # a key that does not exist yet is created under its parent, so unlock the parent
        try { $k = $root.OpenSubKey($sub, $rw, [System.Security.AccessControl.RegistryRights]::TakeOwnership) }
        catch { Err "Cannot take ownership of $sub : $($_.Exception.Message)"; return $false }
        if ($k) { break }
        $sub = Split-Path $sub -Parent
    }
    if (-not $k) { return $false }
    $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    try {
        $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
        $acl.SetOwner($admins); $k.SetAccessControl($acl); $k.Close()
        $k = $root.OpenSubKey($sub, $rw, [System.Security.AccessControl.RegistryRights]'ChangePermissions, ReadPermissions')
        $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
        $mine = Get-MySids
        foreach ($r in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) {
            if ($r.AccessControlType -eq 'Deny' -and $mine -contains $r.IdentityReference.Value) { [void]$acl.RemoveAccessRuleSpecific($r) }
        }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($admins, 'FullControl', 'ContainerInherit', 'None', 'Allow')))
        $k.SetAccessControl($acl); $k.Close()
        if (@($acl.GetAccessRules($false, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Deny' -and $mine -contains $_.IdentityReference.Value }).Count) {
            Warn "HKLM\$sub still inherits a Deny from its parent - unlock the parent key too."
        }
        Ok "Unlocked registry key HKLM\$sub (owner Administrators, full control)."
        return $true
    } catch { Err "Unlock HKLM\$sub : $($_.Exception.Message)"; return $false }
}

# Active Directory objects. Only the DACL is written (SecurityMasks = Dacl), so it works without owner/SACL rights.
# If even reading the permissions is denied, ownership is taken first (dsacls /takeownership).
# -DeleteProtection also removes "Protect from accidental deletion" (needed only to delete the object).
function Test-DeleteProtectAce($r) {
    $delMask = 0x10000 -bor 0x40 -bor 0x2     # Delete, DeleteTree, DeleteChild
    return ($r.IdentityReference.Value -eq 'S-1-1-0' -and (([int]$r.ActiveDirectoryRights) -band (-bnot $delMask)) -eq 0)
}
function Get-ADDenyAces([string]$DN) {     # Deny entries that hit you, or $null when the permissions cannot even be read
    try {
        $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($DN.Replace('/', '\/'))")
        $de.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        $mine = Get-MySids
        return ,@($de.ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
                  Where-Object { $_.AccessControlType -eq 'Deny' -and $mine -contains $_.IdentityReference.Value -and -not (Test-DeleteProtectAce $_) })
    } catch { return $null }
}
function Unlock-ADObject([string]$DN, [int]$Depth = 0, [switch]$DeleteProtection) {
    if (-not $DN -or -not (Import-ADModule)) { return $false }
    $mine = Get-MySids
    $da = New-Object Security.Principal.SecurityIdentifier("$((Get-Dom).DomainSID.Value)-512")
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        if ($attempt -eq 1) { Enable-AdminPrivileges; dsacls "$DN" /takeownership 2>&1 | Out-Null; Warn "Took ownership of $DN" }
        try {
            $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($DN.Replace('/', '\/'))")
            $de.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
            $sec = $de.ObjectSecurity
            $own = @(); $inh = 0
            foreach ($r in @($sec.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
                if ($r.AccessControlType -ne 'Deny' -or $mine -notcontains $r.IdentityReference.Value) { continue }
                if ((Test-DeleteProtectAce $r) -and -not $DeleteProtection) { continue }
                if ($r.IsInherited) { $inh++ } else { $own += $r }
            }
            foreach ($r in $own) { [void]$sec.RemoveAccessRuleSpecific($r) }
            $sec.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($da, 'GenericAll', 'Allow')))
            $de.CommitChanges()
            Ok "$DN : Domain Admins have full control$(if ($own.Count) { "; removed $($own.Count) Deny entries" })."
            if ($inh -and $Depth -lt 4) { Warn "$DN : $inh Deny entries are inherited from the parent - unlocking the parent too."; Unlock-ADObject (Get-ParentDN $DN) ($Depth + 1) -DeleteProtection:$DeleteProtection | Out-Null }
            return $true
        } catch {
            if ($attempt -eq 1) { Err "Could not unlock $DN : $($_.Exception.Message)"; return $false }
        }
    }
}

# ------------------------------------------------------------ domain GPOs (domain controller)
function Get-GpoPaths([string]$Guid) {
    $dom = Get-Dom
    $dir = "$env:SystemRoot\SYSVOL\domain\Policies\$Guid"
    if (-not (Test-Path $dir)) { $dir = "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies\$Guid" }
    return [pscustomobject]@{
        Dir = $dir
        Inf = Join-Path $dir 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
        Ini = Join-Path $dir 'GPT.INI'
        Csv = Join-Path $dir 'MACHINE\Microsoft\Windows NT\Audit\audit.csv'
        Pol = Join-Path $dir 'MACHINE\Registry.pol'
        DN  = "CN=$Guid,CN=Policies,CN=System,$($dom.DistinguishedName)"
    }
}
function Get-GuidString($g) { return "{$($g.ToString().ToUpper())}" }
# GPOs that apply to this DC, highest precedence first (site-linked GPOs are not listed).
function Get-DcGpoLinks {
    if (-not $script:IsDC -or -not (Import-ADModule)) { return @() }
    try { Import-Module GroupPolicy -ErrorAction Stop } catch { Err "GroupPolicy module not available ($($_.Exception.Message)) - use gpmc.msc."; return @() }
    $dom = Get-Dom
    $target = $dom.DistinguishedName
    try {
        $parent = Get-ParentDN (Get-ADComputer $env:COMPUTERNAME -ErrorAction Stop).DistinguishedName
        if ($parent -match '^OU=') { $target = $parent }
    } catch {}
    try { return @((Get-GPInheritance -Target $target -ErrorAction Stop).InheritedGpoLinks | Where-Object { $_.Enabled }) }
    catch { Err "Cannot read the GPO links on $target : $($_.Exception.Message)"; return @() }
}
# Registry.pol (Administrative Templates): returns Key, Name, Type, Value for every entry.
function Read-RegistryPol([string]$File) {
    $out = @()
    if (-not (Test-Path -LiteralPath $File)) { return $out }
    try { $b = [IO.File]::ReadAllBytes($File) } catch { return $out }
    $u = [Text.Encoding]::Unicode
    $i = 8                                                   # 'PReg' + version
    while ($i + 2 -le $b.Length) {
        if ($b[$i] -ne 0x5B -or $b[$i + 1] -ne 0) { $i += 2; continue }   # '['
        $i += 2
        $f = @()
        for ($n = 0; $n -lt 2; $n++) {                       # key ; value name ;
            $start = $i
            while ($i + 1 -lt $b.Length -and -not ($b[$i] -eq 0x3B -and $b[$i + 1] -eq 0)) { $i += 2 }
            $f += $u.GetString($b, $start, $i - $start).TrimEnd([char]0)
            $i += 2
        }
        if ($i + 12 -gt $b.Length) { break }
        $type = [BitConverter]::ToInt32($b, $i); $i += 6
        $size = [BitConverter]::ToInt32($b, $i); $i += 6
        $val = $null
        if ($size -ge 0 -and $i + $size -le $b.Length) {
            if ($type -eq 4 -and $size -ge 4) { $val = [BitConverter]::ToUInt32($b, $i) }
            elseif ($type -eq 1 -or $type -eq 2) { $val = $u.GetString($b, $i, $size).TrimEnd([char]0) }
        }
        $i += [Math]::Max($size, 0) + 2                      # data + ']'
        $out += [pscustomobject]@{ Key = $f[0]; Name = $f[1]; Type = $type; Value = $val }
    }
    return $out
}
function Step-GpoVersion([string]$Guid, [string]$Label) {
    $g = Get-GpoPaths $Guid
    $script:NewGpoVer = 0
    $ok = Invoke-Unlocked "raise the version of GPO '$Label'" {
        $o = Get-ADObject $g.DN -Properties versionNumber -ErrorAction Stop
        $script:NewGpoVer = [int]$o.versionNumber + 1
        Set-ADObject $o -Replace @{ versionNumber = $script:NewGpoVer } -ErrorAction Stop
    } { Unlock-ADObject $g.DN }
    if (-not $ok) { Warn "GPO '$Label' version not raised: run 'gpupdate /force' and check gpmc.msc."; return }
    [void](Invoke-Unlocked "update GPT.INI of GPO '$Label'" {
        (Get-Content $g.Ini -ErrorAction Stop) -replace '^Version=\d+', "Version=$script:NewGpoVer" | Set-Content $g.Ini -Encoding ASCII -ErrorAction Stop
    } { Unlock-Path $g.Dir -Recurse })
    Ok "GPO '$Label' saved (version $script:NewGpoVer, backups in $LogDir)."
}
# Edit a GPO's security template (GptTmpl.inf): $Edit gets the line list. Asks to unlock SYSVOL when denied.
function Update-GpoSecTemplate([string]$Guid, [string]$Label, [scriptblock]$Edit) {
    $g = Get-GpoPaths $Guid
    $L = New-Object 'System.Collections.Generic.List[string]'
    if (Test-Path -LiteralPath $g.Inf) { foreach ($l in (Get-Content -LiteralPath $g.Inf)) { $L.Add($l) } }
    else { foreach ($l in '[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1') { $L.Add($l) } }
    & $Edit $L
    $ok = Invoke-Unlocked "write the security template of GPO '$Label'" {
        if (Test-Path -LiteralPath $g.Inf) { Copy-Item -LiteralPath $g.Inf (Join-Path $LogDir "GptTmpl.$((Get-Date).Ticks).bak") -Force }
        New-Item -ItemType Directory -Force -Path (Split-Path $g.Inf) -ErrorAction Stop | Out-Null
        $L | Set-Content -LiteralPath $g.Inf -Encoding Unicode -ErrorAction Stop
    } { Unlock-Path $g.Dir -Recurse }
    if ($ok) { Step-GpoVersion $Guid $Label }
    return $ok
}
# Every subcategory a GPO's advanced audit policy (audit.csv) defines -> Success and Failure.
function Set-GpoAuditAll([string]$Guid, [string]$Label) {
    $g = Get-GpoPaths $Guid
    if (-not (Test-Path -LiteralPath $g.Csv)) { return }
    $ok = Invoke-Unlocked "write the audit policy of GPO '$Label'" {
        Copy-Item -LiteralPath $g.Csv (Join-Path $LogDir "audit.$((Get-Date).Ticks).csv.bak") -Force
        $out = foreach ($row in Get-Content -LiteralPath $g.Csv -ErrorAction Stop) {
            $c = $row -split ','
            if ($row -match ',\{[0-9A-Fa-f-]+\},' -and $c.Count -ge 7) { $c[4] = 'Success and Failure'; $c[6] = '3'; $c -join ',' } else { $row }
        }
        $out | Set-Content -LiteralPath $g.Csv -Encoding UTF8 -ErrorAction Stop
    } { Unlock-Path $g.Dir -Recurse }
    if ($ok) { Ok "GPO '$Label': every audit subcategory it sets is now Success and Failure."; Step-GpoVersion $Guid $Label }
}
function Unlock-Gpo([string]$Guid, [string]$Name) {
    $g = Get-GpoPaths $Guid
    Unlock-ADObject $g.DN | Out-Null
    Unlock-Path $g.Dir -Recurse | Out-Null
    foreach ($t in 'Domain Admins', 'Enterprise Admins') {
        try { Set-GPPermission -Guid $Guid.Trim('{}') -TargetName $t -TargetType Group -PermissionLevel GpoEditDeleteModifySecurity -Replace -ErrorAction Stop | Out-Null; Ok "GPO '$Name': $t can edit it." }
        catch { Warn "GPO '$Name' ($t): $($_.Exception.Message)" }
    }
}

# Every setting this run changed that a GPO applying to this DC sets differently -> asks to change it IN the GPO,
# then refreshes policy and checks the settings survived. Without this, a DC quietly undoes local changes.
function Sync-DcGpos {
    if (-not $script:IsDC) { return }
    if ($script:WantedInf.Count -eq 0 -and $script:WantedReg.Count -eq 0 -and -not $script:WantAuditAll) { return }
    Step 'DOMAIN GPOs THAT WOULD UNDO THESE SETTINGS (domain controller)'
    $links = @(Get-DcGpoLinks)
    if ($links.Count -eq 0) { Warn 'No GPO links could be read - check gpmc.msc by hand.'; return }
    $auditCats = 'AuditSystemEvents', 'AuditLogonEvents', 'AuditObjectAccess', 'AuditPrivilegeUse', 'AuditPolicyChange',
                 'AuditAccountManage', 'AuditProcessTracking', 'AuditDSAccess', 'AuditAccountLogon'
    foreach ($ln in $links) {
        $guid = Get-GuidString $ln.GpoId
        $g = Get-GpoPaths $guid
        $infFix = @(); $polFix = @(); $auditFix = $false
        if (Test-Path -LiteralPath $g.Inf) {
            $L = @(Get-Content -LiteralPath $g.Inf -ErrorAction SilentlyContinue)
            foreach ($wk in @($script:WantedInf.Keys)) {
                $parts = $wk -split '\|', 2
                $have = Get-InfValue $L $parts[0] $parts[1]
                if ($null -eq $have) { continue }
                $isSet = ($parts[0] -eq 'Privilege Rights')
                if ((ConvertTo-InfNorm $have -Set:$isSet) -ne (ConvertTo-InfNorm $script:WantedInf[$wk] -Set:$isSet)) {
                    $infFix += [pscustomobject]@{ Section = $parts[0]; Key = $parts[1]; Have = $have; Want = $script:WantedInf[$wk] }
                }
            }
            if ($script:WantAuditAll) {
                foreach ($k in $auditCats) {
                    $have = Get-InfValue $L 'Event Audit' $k
                    if ($null -ne $have -and $have -ne '3') { $infFix += [pscustomobject]@{ Section = 'Event Audit'; Key = $k; Have = $have; Want = '3' } }
                }
            }
            foreach ($wk in @($script:WantedReg.Keys)) {
                $parts = $wk -split '\|', 2
                $rk = 'MACHINE\' + ($parts[0] -replace '^HKLM:\\', '') + '\' + $parts[1]
                $have = Get-InfValue $L 'Registry Values' $rk
                if ($null -eq $have) { continue }
                $want = "4,$($script:WantedReg[$wk])"
                if (($have -replace '\s', '') -ne $want) { $infFix += [pscustomobject]@{ Section = 'Registry Values'; Key = $rk; Have = $have; Want = $want } }
            }
        }
        foreach ($e in Read-RegistryPol $g.Pol) {
            $name = $e.Name -replace '^\*\*del\.', ''
            $wk = @($script:WantedReg.Keys | Where-Object { $_ -eq "HKLM:\$($e.Key)|$name" })
            if ($wk.Count -eq 0) { continue }
            $want = $script:WantedReg[$wk[0]]
            $deleted = $e.Name -match '^\*\*del\.'
            if ($deleted -or $e.Type -ne 4 -or $e.Value -ne $want) {
                $have = $e.Value; if ($deleted) { $have = '(deleted by the GPO)' }
                $polFix += [pscustomobject]@{ Key = $e.Key; Name = $name; Have = $have; Want = $want }
            }
        }
        if ($script:WantAuditAll -and (Test-Path -LiteralPath $g.Csv)) {
            $rows = @(Get-Content -LiteralPath $g.Csv | Where-Object { $_ -match ',\{[0-9A-Fa-f-]+\},' })
            if (@($rows | Where-Object { ($_ -split ',')[-1].Trim() -ne '3' }).Count) { $auditFix = $true }
        }
        if ($infFix.Count -eq 0 -and $polFix.Count -eq 0 -and -not $auditFix) { continue }

        $enf = ''; if ($ln.Enforced) { $enf = ', ENFORCED' }
        Err "GPO '$($ln.DisplayName)' (linked at $($ln.Target)$enf) would put back:"
        foreach ($f in $infFix) { Write-Host "    [$($f.Section)] $($f.Key): GPO '$($f.Have)' -> script '$($f.Want)'" }
        foreach ($f in $polFix) { Write-Host "    HKLM\$($f.Key)\$($f.Name): GPO '$($f.Have)' -> script '$($f.Want)'" }
        if ($auditFix) { Write-Host '    Advanced audit policy (audit.csv): some subcategories below Success and Failure' }
        if (-not (Ask "Change these IN the GPO '$($ln.DisplayName)' to the script's values?")) { Warn 'Left as is - this GPO will undo them at the next policy refresh.'; continue }

        if ($infFix.Count) {
            [void](Update-GpoSecTemplate $guid $ln.DisplayName { param($T) foreach ($f in $infFix) { Set-InfValue $T $f.Section $f.Key $f.Want } })
        }
        if ($auditFix) { Set-GpoAuditAll $guid $ln.DisplayName }
        foreach ($f in $polFix) {
            [void](Invoke-Unlocked "set HKLM\$($f.Key)\$($f.Name) in GPO '$($ln.DisplayName)'" {
                Set-GPRegistryValue -Guid $ln.GpoId -Key "HKLM\$($f.Key)" -ValueName $f.Name -Type DWord -Value ([int]$f.Want) -ErrorAction Stop | Out-Null
            } { Unlock-Gpo $guid $ln.DisplayName })
        }
    }
    # Refresh and prove the settings stick
    gpupdate /target:computer /force | Out-Null
    $now = Export-SecPolicy
    $still = @()
    foreach ($wk in @($script:WantedInf.Keys)) {
        $parts = $wk -split '\|', 2
        if ($parts[0] -eq 'Event Audit') { continue }
        $isSet = ($parts[0] -eq 'Privilege Rights')
        $have = Get-InfValue $now $parts[0] $parts[1]
        if ((ConvertTo-InfNorm $have -Set:$isSet) -ne (ConvertTo-InfNorm $script:WantedInf[$wk] -Set:$isSet)) { $still += "[$($parts[0])] $($parts[1]) = '$have' (wanted '$($script:WantedInf[$wk])')" }
    }
    foreach ($wk in @($script:WantedReg.Keys)) {
        $parts = $wk -split '\|', 2
        $v = (Get-ItemProperty -Path $parts[0] -Name $parts[1] -ErrorAction SilentlyContinue).($parts[1])
        if ($null -ne $v -and "$v" -ne "$($script:WantedReg[$wk])") { $still += "$($parts[0])\$($parts[1]) = $v (wanted $($script:WantedReg[$wk]))" }
    }
    if ($still.Count) {
        Err "Still overridden after gpupdate ($($still.Count)) - a GPO you skipped, a site-linked GPO, or a lock:"
        $still | Select-Object -First 40 | ForEach-Object { Write-Host "    $_" }
    } else { Ok 'After gpupdate, every setting this run changed is still in force.' }
}

# ------------------------------------------------------------ lockdown pre-check
# Read-only: finds everything that would stop the script from changing things. Each finding has a Kind the fixer
# understands; 'info' findings cannot be fixed automatically.
function Test-RegWritable([string]$Sub) {   # 'ok' / 'missing' / 'denied'
    try { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Sub, $true); if ($k) { $k.Close(); return 'ok' }; return 'missing' }
    catch { return 'denied' }
}
function Test-PathWritable([string]$Path) {
    try {
        if (Test-Path -LiteralPath $Path -PathType Container) {
            $t = Join-Path $Path "cp_write_test_$((Get-Date).Ticks).tmp"
            [IO.File]::WriteAllText($t, 'x'); Remove-Item -LiteralPath $t -Force -ErrorAction Stop
        } else { $fs = [IO.File]::Open($Path, 'Open', 'ReadWrite', 'ReadWrite'); $fs.Close() }
        return $true
    } catch { return $false }
}
function Get-Blockers {
    $found = New-Object System.Collections.Generic.List[object]
    function Add-Blocker($Area, $Item, $Problem, $Kind, $Target, $Extra) {
        $found.Add([pscustomobject]@{ Area = $Area; Item = $Item; Problem = $Problem; Kind = $Kind; Target = $Target; Extra = $Extra })
    }
    $sids = Get-MySids
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()

    # 1) Privileges an Administrator needs to open locks
    $priv = @(whoami /priv /fo csv 2>$null | ConvertFrom-Csv | ForEach-Object { $_.'Privilege Name' })
    foreach ($p in 'SeTakeOwnershipPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeSecurityPrivilege', 'SeDebugPrivilege') {
        if ($priv.Count -and $priv -notcontains $p) { Add-Blocker 'Privilege' $p 'taken away from you by policy (needed to take ownership / fix locks)' 'priv' $p $null }
    }

    # 2) Domain: membership, GPOs, AD objects
    if ($script:IsDC -and (Import-ADModule)) {
        $dom = Get-Dom; $ds = $dom.DomainSID.Value
        if ($sids -notcontains "$ds-512") {
            # Group changes only reach the sign-in token at the next sign-in: tell "already added" apart from "not a member"
            $inAD = $false
            try { $inAD = @(Get-ADGroupMember -Identity "$ds-512" -Recursive -ErrorAction Stop | Where-Object { $_.SID.Value -eq $id.User.Value }).Count -gt 0 } catch {}
            if ($inAD) { Add-Blocker 'Membership' $id.Name 'IS in Domain Admins in AD, but this sign-in does not have it yet - sign out and back in (or reboot) first' 'info' $null $null }
            else { Add-Blocker 'Membership' $id.Name 'NOT in Domain Admins - most AD changes will be denied (fix adds you; then sign out and back in)' 'member' "$ds-512" $id.User.Value }
        }
        if ($sids -notcontains "$ds-519") { Add-Blocker 'Membership' $id.Name 'NOT in Enterprise Admins - GPOs / objects they locked must be opened by taking ownership' 'info' $null $null }
        try {
            $parent = Get-ParentDN (Get-ADComputer $env:COMPUTERNAME -ErrorAction Stop).DistinguishedName
            if ($parent -ne $dom.DomainControllersContainer) { Add-Blocker 'GPO' 'This DC' "is in $parent, not the Domain Controllers OU - the Default Domain Controllers Policy does not apply" 'info' $null $null }
        } catch {}
        foreach ($ln in @(Get-DcGpoLinks)) {
            $guid = Get-GuidString $ln.GpoId
            $g = Get-GpoPaths $guid
            $nm = "GPO '$($ln.DisplayName)'"
            $perms = @(Get-GPPermission -Guid $ln.GpoId -All -ErrorAction SilentlyContinue)
            $denied = @($perms | Where-Object { $_.Denied } | ForEach-Object { "$($_.Trustee.Name): $($_.Permission)" })
            $daEdit = @($perms | Where-Object { $_.Trustee.Name -eq 'Domain Admins' -and -not $_.Denied -and "$($_.Permission)" -match 'Edit' })
            $deny = Get-ADDenyAces $g.DN
            if ($null -eq $deny) { Add-Blocker 'GPO' $nm 'its permissions cannot even be read' 'gpo' $guid $ln.DisplayName }
            elseif ($denied.Count -or $deny.Count -or $daEdit.Count -eq 0 -or -not (Test-PathWritable $g.Dir)) {
                $why = @(); if ($denied.Count) { $why += "Deny: $($denied -join '; ')" }; if ($daEdit.Count -eq 0) { $why += 'Domain Admins cannot edit it' }
                if (-not (Test-PathWritable $g.Dir)) { $why += 'its SYSVOL folder is not writable' }
                if ($deny.Count -and -not $denied.Count) { $why += "$($deny.Count) Deny entries on the GPO object" }
                Add-Blocker 'GPO' $nm ($why -join '; ') 'gpo' $guid $ln.DisplayName
            }
            # What the GPO forces (changing these locally is undone at the next refresh; menus 4/5/6/17 offer to fix them IN the GPO)
            $forces = @()
            if (Test-Path -LiteralPath $g.Inf) {
                $L = @(Get-Content -LiteralPath $g.Inf -ErrorAction SilentlyContinue)
                foreach ($sec in 'Privilege Rights', 'System Access', 'Event Audit', 'Registry Values') {
                    $s = [array]::IndexOf($L, "[$sec]")
                    if ($s -lt 0) { continue }
                    $n = 0; for ($i = $s + 1; $i -lt $L.Count -and $L[$i] -notmatch '^\['; $i++) { if ($L[$i] -match '=') { $n++ } }
                    if ($n) { $forces += "$n $sec" }
                }
            }
            if (Test-Path -LiteralPath $g.Csv) { $forces += 'advanced audit policy' }
            # Audit policy this GPO would put back over auditpol (menu 5 sets every subcategory to Success and Failure)
            if (Test-Path -LiteralPath $g.Csv) {
                $weak = @(Get-Content -LiteralPath $g.Csv -ErrorAction SilentlyContinue | Where-Object { $_ -match ',\{[0-9A-Fa-f-]+\},' -and ($_ -split ',')[-1].Trim() -ne '3' })
                if ($weak.Count) {
                    $names = @($weak | ForEach-Object { ($_ -split ',')[2] } | Select-Object -First 6)
                    Add-Blocker 'Audit policy' $nm "sets $($weak.Count) audit subcategories below Success and Failure ($($names -join ', ')...) - auditpol changes get undone" 'auditcsv' $guid $ln.DisplayName
                }
            }
            if (Test-Path -LiteralPath $g.Inf) {
                $L = @(Get-Content -LiteralPath $g.Inf -ErrorAction SilentlyContinue)
                $legacy = @('AuditSystemEvents', 'AuditLogonEvents', 'AuditObjectAccess', 'AuditPrivilegeUse', 'AuditPolicyChange', 'AuditAccountManage',
                            'AuditProcessTracking', 'AuditDSAccess', 'AuditAccountLogon' | Where-Object { $v = Get-InfValue $L 'Event Audit' $_; $null -ne $v -and $v -ne '3' })
                $sce = Get-InfValue $L 'Registry Values' 'MACHINE\System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy'
                $why = @()
                if ($legacy.Count) { $why += "legacy audit categories below Success and Failure: $($legacy -join ', ')" }
                if ($sce -and ($sce -replace '\s', '') -ne '4,1') { $why += '"Force audit policy subcategory settings" turned OFF (the old 9 categories then override auditpol)' }
                if ($why.Count) { Add-Blocker 'Audit policy' $nm ($why -join '; ') 'auditinf' $guid $ln.DisplayName }
            }
            $pc = @(Read-RegistryPol $g.Pol).Count; if ($pc) { $forces += "$pc admin-template values" }
            $enf = ''; if ($ln.Enforced) { $enf = ' [ENFORCED]' }
            if ($forces.Count -and $guid -notin @($script:GpoDDP, $script:GpoDDCP)) {
                Add-Blocker 'GPO' "$nm$enf" "extra GPO on this DC forcing: $($forces -join ', ') (local changes to those get undone)" 'info' $null $null
            }
            foreach ($f in 'Machine\Scripts\scripts.ini', 'Machine\Scripts\psscripts.ini', 'Machine\Preferences\ScheduledTasks\ScheduledTasks.xml',
                           'Machine\Preferences\Services\Services.xml', 'Machine\Preferences\Registry\Registry.xml', 'Machine\Preferences\Groups\Groups.xml') {
                if (Test-Path -LiteralPath (Join-Path $g.Dir $f)) { Add-Blocker 'GPO' $nm "has $f - it can re-apply users, groups, services or registry at every refresh (review in gpmc.msc)" 'info' $null $null }
            }
        }
        $objs = [ordered]@{
            'domain root'           = $dom.DistinguishedName
            'Domain Controllers OU' = $dom.DomainControllersContainer
            'Users container'       = $dom.UsersContainer
            'AdminSDHolder'         = "CN=AdminSDHolder,CN=System,$($dom.DistinguishedName)"
        }
        foreach ($gn in 'Administrators', 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Group Policy Creator Owners', 'Remote Desktop Users') {
            $gg = Get-ADGroup -Filter "Name -eq '$gn'" -ErrorAction SilentlyContinue
            if ($gg) { $objs["group $gn"] = $gg.DistinguishedName }
        }
        foreach ($u in @(Get-ADUser -Filter * -ErrorAction SilentlyContinue)) { $objs["user $($u.SamAccountName)"] = $u.DistinguishedName }
        foreach ($k in $objs.Keys) {
            $deny = Get-ADDenyAces $objs[$k]
            if ($null -eq $deny) { Add-Blocker 'AD object' $k 'its permissions cannot even be read' 'adobj' $objs[$k] $null }
            elseif ($deny.Count) {
                $what = @($deny | ForEach-Object { "$(Get-SidName $_.IdentityReference.Value) denied $($_.ActiveDirectoryRights)" } | Select-Object -Unique)
                Add-Blocker 'AD object' $k ($what -join '; ') 'adobj' $objs[$k] $null
            }
        }
    }

    # 3) Registry keys the script writes
    $keys = 'SYSTEM\CurrentControlSet\Control\Lsa', 'SYSTEM\CurrentControlSet\Control\Session Manager',
            'SYSTEM\CurrentControlSet\Control\Terminal Server', 'SYSTEM\CurrentControlSet\Control\Remote Assistance',
            'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest',
            'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters',
            'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'SYSTEM\CurrentControlSet\Services\Eventlog\Security',
            'SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'SYSTEM\CurrentControlSet\Services\Tcpip\Parameters',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
            'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
            'SOFTWARE\Policies\Microsoft\Windows Defender', 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU',
            'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services', 'SOFTWARE\Policies\Microsoft\Windows\System'
    foreach ($k in $keys) {
        if ((Test-RegWritable $k) -eq 'denied') { Add-Blocker 'Registry' "HKLM\$k" 'Administrators cannot write it' 'reg' "HKLM:\$k" $null }
    }

    # 4) Services whose permissions deny administrators (cannot be stopped, disabled or reconfigured)
    $denyTrustees = @('BA', 'WD', 'AU', 'SY', 'DA', 'EA', 'BU', 'IU')
    foreach ($s in @(Get-Service -ErrorAction SilentlyContinue)) {
        $sd = (sc.exe sdshow $s.Name 2>&1) -join ''
        if ($sd -match 'FAILED 5' -and $s.Name -notmatch '^(WinDefend|Wd\w+|Sense|MDCoreSvc|SecurityHealthService|WaaSMedicSvc|sppsvc|TrustedInstaller|AppXSvc|ClipSVC)$') { Add-Blocker 'Service' "$($s.Name) ($($s.DisplayName))" 'its permissions cannot even be read' 'svcsd' $s.Name $null; continue }
        $hit = @([regex]::Matches($sd, '\(D;[^)]*;([A-Z]{2}|S-1-[0-9-]+)\)') | Where-Object { $denyTrustees -contains $_.Groups[1].Value -or $sids -contains $_.Groups[1].Value })
        if ($hit.Count) { Add-Blocker 'Service' "$($s.Name) ($($s.DisplayName))" "denies administrators: $(($hit | ForEach-Object Value) -join ' ')" 'svc' $s.Name $sd }
    }

    # 5) Audit policy on this machine: can it be read and set at all?
    $ap = @(auditpol /get /category:* /r 2>&1)
    if ($LASTEXITCODE -ne 0) { Add-Blocker 'Audit policy' 'auditpol' "cannot read the audit policy: $($ap | Select-Object -First 1)" 'info' $null $null }
    $sceLocal = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue).SCENoApplyLegacyAuditPolicy
    if ($sceLocal -ne 1) { Add-Blocker 'Audit policy' 'Force audit policy subcategory settings' 'is OFF - the old 9 audit categories can override what auditpol sets' 'reg1' 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|SCENoApplyLegacyAuditPolicy' $null }

    # 6) Files and folders the script changes
    $paths = @("$env:SystemRoot\System32\drivers\etc\hosts", 'C:\inetpub\wwwroot', 'C:\Users\Public\Desktop')
    if ($script:IsDC) { $paths += "$env:SystemRoot\SYSVOL\domain\Policies" }
    foreach ($p in $paths) {
        if ((Test-Path -LiteralPath $p) -and -not (Test-PathWritable $p)) { Add-Blocker 'File' $p 'Administrators cannot write it' 'file' $p $null }
    }
    return ,$found
}
function Repair-Blocker($b) {
    switch ($b.Kind) {
        'priv' {
            # Give the right back to Administrators locally; on a DC also in the GPO that took it away
            $L = Export-SecPolicy
            $cur = Get-InfValue $L 'Privilege Rights' $b.Target
            $set = @(); if ($cur) { $set = @($cur -split ',' | Where-Object { $_ }) }
            if ($set -notcontains '*S-1-5-32-544') { $set += '*S-1-5-32-544' }
            Set-InfValue $L 'Privilege Rights' $b.Target ($set -join ',')
            Import-SecPolicy $L 'USER_RIGHTS'
            Sync-DcGpos
            Warn "$($b.Target): sign out and back in (or reboot) before it shows up in your token."
        }
        'member' {
            try {
                Add-ADGroupMember -Identity $b.Target -Members $b.Extra -ErrorAction Stop
                Ok "Added $($b.Item) to Domain Admins."
            } catch {
                if (Test-AccessDenied $_) { Unlock-ADObject (Get-ADGroup -Identity $b.Target).DistinguishedName | Out-Null
                    try { Add-ADGroupMember -Identity $b.Target -Members $b.Extra -ErrorAction Stop; Ok "Added $($b.Item) to Domain Admins." }
                    catch { Err "Still cannot add you to Domain Admins: $($_.Exception.Message). Sign in as another README admin and add $($b.Item) from there." } }
                else { Err "Could not add you to Domain Admins: $($_.Exception.Message)" }
            }
            Warn 'Sign out and back in (or reboot) so the new membership is in your token, then run menu 22 again.'
        }
        'reg'   { Unlock-RegKey $b.Target | Out-Null }
        'file'  { Unlock-Path $b.Target -Recurse:(Test-Path -LiteralPath $b.Target -PathType Container) | Out-Null }
        'adobj' { Unlock-ADObject $b.Target | Out-Null }
        'gpo'   { Unlock-Gpo $b.Target $b.Extra }
        'svc' {
            $new = $b.Extra
            foreach ($m in [regex]::Matches($b.Extra, '\(D;[^)]*;([A-Z]{2}|S-1-[0-9-]+)\)')) { $new = $new.Replace($m.Value, '') }
            if ($new -notmatch '\(A;[^)]*;;;BA\)') { $new = $new -replace '^D:', 'D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' }
            sc.exe sdset $b.Target $new | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "Service $($b.Target): Deny entries removed." } else { Err "sc sdset $($b.Target) failed (exit $LASTEXITCODE)." }
        }
        'reg1' {      # Target = "HKLM:\path|name": set the DWORD to 1
            $parts = $b.Target -split '\|', 2
            Set-Reg $parts[0] $parts[1] 1
            Ok "$($parts[0])\$($parts[1]) = 1"
            Sync-DcGpos
        }
        'auditcsv' { Set-GpoAuditAll $b.Target $b.Extra }
        'auditinf' {
            [void](Update-GpoSecTemplate $b.Target $b.Extra {
                param($T)
                foreach ($k in 'AuditSystemEvents', 'AuditLogonEvents', 'AuditObjectAccess', 'AuditPrivilegeUse', 'AuditPolicyChange',
                               'AuditAccountManage', 'AuditProcessTracking', 'AuditDSAccess', 'AuditAccountLogon') {
                    if ($null -ne (Get-InfValue $T 'Event Audit' $k)) { Set-InfValue $T 'Event Audit' $k '3' }
                }
                $sk = 'MACHINE\System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy'
                if ($null -ne (Get-InfValue $T 'Registry Values' $sk)) { Set-InfValue $T 'Registry Values' $sk '4,1' }
            })
        }
        'svcsd' {
            # The service's own permissions are unreadable: remove its stored descriptor so Windows uses the default
            $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$($b.Target)\Security"
            if ((Test-Path $k) -and (Unlock-RegKey $k)) {
                Copy-Item $k "HKLM:\SYSTEM\CurrentControlSet\Services\$($b.Target)\Security.cpbak" -ErrorAction SilentlyContinue
                Remove-ItemProperty -Path $k -Name 'Security' -ErrorAction SilentlyContinue
                Warn "Service $($b.Target): permissions reset to the Windows default - takes effect after a REBOOT."
            } else { Err "Service $($b.Target): could not reset its permissions." }
        }
        default { }
    }
}
function Invoke-Lockdown([switch]$Startup) {
    Step 'LOCKDOWN CHECK: is anything stopping this script from changing the system?'
    Write-Host 'Checking privileges, domain GPOs, AD objects, registry keys, services and files (read-only, ~30 s)...'
    $list = @(Get-Blockers)
    if ($list.Count -eq 0) { Ok 'Nothing is locked - the script can change everything it needs.'; return }
    Write-Host ''
    Write-Host '=================  CHANGE THESE FIRST  =================' -ForegroundColor Red
    Write-Host 'These will block or undo the script''s changes:' -ForegroundColor Red
    $i = 0
    foreach ($area in @($list | ForEach-Object Area | Select-Object -Unique)) {
        Write-Host "`n  $area" -ForegroundColor Yellow
        foreach ($b in @($list | Where-Object { $_.Area -eq $area })) {
            $i++
            $tag = ''; if ($b.Kind -eq 'info') { $tag = ' (fix by hand)' }
            Write-Host ("   {0,2}. {1} - {2}{3}" -f $i, $b.Item, $b.Problem, $tag)
        }
    }
    $list | Select-Object Area, Item, Problem, Kind | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Out-File (Join-Path $LogDir "lockdown_$Stamp.txt")
    Write-Host "`nSaved to $LogDir\lockdown_$Stamp.txt" -ForegroundColor Yellow
    $fixable = @($list | Where-Object { $_.Kind -ne 'info' })
    if ($fixable.Count -eq 0) { Warn 'None of these can be fixed automatically - handle them in gpmc.msc / ADUC, then rerun menu 22.'; return }
    Write-Host "`n$($fixable.Count) of these can be unlocked by taking ownership (Administrators are always allowed to)."
    $a = Read-Host 'Unlock them now? (yes = ask about each one / all = unlock all of them / no = leave them)'
    if ($a -match '^all$') { $script:UnlockAll = $true }
    elseif ($a -notmatch '^(y|yes)$') { Warn 'Left locked. Changes in those places will fail or be undone - rerun menu 22 to fix them later.'; return }
    foreach ($b in $fixable) {
        if (Ask-Unlock "$($b.Area): $($b.Item)") { Repair-Blocker $b }
    }
    Write-Host "`nChecking again..." -ForegroundColor Cyan
    $left = @(Get-Blockers | Where-Object { $_.Kind -ne 'info' })
    if ($left.Count -eq 0) { Ok 'Everything that could be unlocked is unlocked.' }
    else { Err "Still locked ($($left.Count)):"; $left | ForEach-Object { Write-Host "    $($_.Area): $($_.Item) - $($_.Problem)" } }
    Warn 'Members of admin groups get their permissions copied from AdminSDHolder every 60 minutes: if AdminSDHolder was locked, unlock it too or the Deny entries come back.'
}

# ------------------------------------------------------------ README answers
# Read the authorized administrators / users from the README so nobody has to type them (a typo would make the
# script offer to delete a real user). The README is an HTML page, usually opened from a desktop shortcut.
function Find-ReadmeFile {
    $cands = @()
    foreach ($d in @(Get-ChildItem 'C:\Users\*\Desktop', 'C:\Users\Public\Desktop' -Directory -Force -ErrorAction SilentlyContinue)) {
        foreach ($f in Get-ChildItem -LiteralPath $d.FullName -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)readme' }) {
            if ($f.Extension -eq '.url') {
                $u = (Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue | Where-Object { $_ -match '^URL=' } | Select-Object -First 1) -replace '^URL=', ''
                if ($u -match '^file:///?(.+)$') { $cands += [uri]::UnescapeDataString($Matches[1]).Replace('/', '\') }
            } elseif ($f.Extension -eq '.lnk') {
                try { $cands += (New-Object -ComObject WScript.Shell).CreateShortcut($f.FullName).TargetPath } catch {}
            } elseif ($f.Extension -match '(?i)^\.(html?|txt)$') { $cands += $f.FullName }
        }
    }
    $scoreDir = 'C:\' + 'Cyber' + 'Patriot'     # the competition's folder on real images (name split to keep it out of search)
    $cands += @(Get-ChildItem $scoreDir, 'C:\CP19' -Filter '*readme*.htm*' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    return @($cands | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
}
function Read-ReadmeUsers([string]$Path) {
    $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue
    if (-not $raw) { return $null }
    $txt = [regex]::Replace($raw, '(?i)<br\s*/?>|</(p|div|li|h\d|tr|pre)>', "`n")
    $txt = [regex]::Replace($txt, '<[^>]+>', '')
    $txt = [System.Net.WebUtility]::HtmlDecode($txt)
    $lines = @($txt -split "`r?`n" | ForEach-Object { $_.Trim() })
    $nameRx = '^([A-Za-z][A-Za-z0-9._-]{0,31})(\s*\(you\))?$'
    $admins = @(); $users = @(); $mode = ''
    foreach ($l in $lines) {
        if ($l -match '(?i)^authorized\s+administrators?\s*:?') { $mode = 'a'; continue }
        if ($l -match '(?i)^authorized\s+users?\s*:?') { $mode = 'u'; continue }
        if (-not $mode) { continue }
        if ($l -eq '' -or $l -match '(?i)^password\s*:') { continue }
        if ($l -match $nameRx) { if ($mode -eq 'a') { $admins += $Matches[1] } else { $users += $Matches[1] }; continue }
        if ($mode -eq 'u' -and $users.Count -gt 0) { break }       # end of the user list
        if ($mode -eq 'a' -and $admins.Count -gt 0) { $mode = '' }  # stray text after the admins
    }
    if (-not $admins -and -not $users) { return $null }
    return [pscustomobject]@{ Admins = @($admins | Select-Object -Unique); Users = @($users | Select-Object -Unique); Path = $Path }
}

function Get-Users {
    if ($script:UsersAsked) {
        Write-Host "Standard users : $($script:AuthUsers -join ' ')"
        Write-Host "Administrators : $($script:AuthAdmins -join ' ')"
        if (-not (Ask 'Re-enter the lists?')) { return }
    }
    foreach ($rf in Find-ReadmeFile) {
        $r = Read-ReadmeUsers $rf
        if (-not $r) { continue }
        Write-Host "`nFound in the README ($($r.Path)):" -ForegroundColor Cyan
        Write-Host "  Administrators : $($r.Admins -join ' ')"
        Write-Host "  Standard users : $($r.Users -join ' ')"
        if (Ask 'Use these lists? (no = type them yourself; check the spelling against the README)') {
            $script:AuthAdmins = @($r.Admins); $script:AuthUsers = @($r.Users); $script:UsersAsked = $true
            Warn 'If the README asks you to CREATE a user, it is in these lists already; anyone missing will be created.'
            return
        }
        break
    }
    $script:AuthUsers  = @(Split-List (Read-Host 'Authorized STANDARD users from the README (space separated)'))
    $script:AuthAdmins = @(Split-List (Read-Host 'Authorized ADMINISTRATORS from the README (include yourself and any admin you must create)'))
    $script:UsersAsked = $true
}

function Get-ServiceAnswers {
    if ($script:SvcAsked) { return }
    Write-Host 'Answer from the README (Remote Desktop is usually REQUIRED on Server - disabling it is a penalty):' -ForegroundColor Yellow
    $a = Read-Host 'Keep Remote Desktop? (YES/no) [default yes]'
    $script:KeepRDP   = -not ($a -match '^(n|no)$')
    $script:KeepIIS   = Ask 'Keep IIS / World Wide Web Publishing (web server)?'
    $script:KeepFTP   = Ask 'Keep FTP server?'
    $script:KeepPrint = Ask 'Keep the Print Spooler (printing / print server)?'
    $script:SvcAsked  = $true
}

# ------------------------------------------------------------ sections
function Invoke-Forensics {
    Step 'FORENSICS HELPER (read-only)'
    Write-Host 'Listening TCP ports with the program behind them (answers "which port does bd.exe use"):' -ForegroundColor Yellow
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort | ForEach-Object {
        $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
        '{0,-6} {1,-25} pid {2,-6} {3}' -f $_.LocalPort, $p.ProcessName, $_.OwningProcess, $p.Path
    }
    Write-Host "`nProcesses running from outside Windows / Program Files:" -ForegroundColor Yellow
    Get-Process | Where-Object { $_.Path -and $_.Path -notmatch '(?i)^C:\\(Windows|Program Files|Program Files \(x86\))\\' } |
        Select-Object ProcessName, Id, Path | Format-Table -AutoSize
    Write-Host 'Shares:' -ForegroundColor Yellow
    Get-SmbShare | Select-Object Name, Path, Description | Format-Table -AutoSize
    $b = Read-Host 'Paste a base64 string to decode (blank = skip)'
    if ($b) {
        try { $t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b.Trim())); Write-Host "base64 -> $t" } catch { Warn 'Not valid base64.' }
    }
    Write-Host 'Other tools: Task Manager > right-click process > Open file location; netstat -abn -p tcp; certutil -hashfile <file> SHA256'
}

# ------------------------------------------------------------ Active Directory (domain controller)
function Import-ADModule {
    if (Get-Module ActiveDirectory) { return $true }
    try { Import-Module ActiveDirectory -ErrorAction Stop; return $true }
    catch { Err "ActiveDirectory PowerShell module not available ($($_.Exception.Message)). Use Active Directory Users and Computers."; return $false }
}
# Privileged AD groups a non-admin must not be in. The first two make someone an administrator of the DC.
$script:ADAdminGroups = @('Administrators', 'Domain Admins')
$script:ADOtherPrivGroups = @('Enterprise Admins', 'Schema Admins', 'Account Operators', 'Backup Operators', 'Server Operators',
                              'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners', 'Key Admins', 'Enterprise Key Admins', 'Cert Publishers')

function Invoke-ADUsers {
    Step 'USER AUDITING (ACTIVE DIRECTORY - this server is a domain controller)'
    if (-not (Import-ADModule)) { return }
    Get-Users
    $all = @(@($script:AuthUsers) + @($script:AuthAdmins) | Where-Object { $_ })
    if ($all.Count -eq 0) { Warn 'No users entered - skipping.'; return }
    $builtin = @('Administrator', 'Guest', 'krbtgt', 'DefaultAccount')
    $dom = Get-ADDomain

    # Domain Guest off ("The Guest account is not enabled")
    $g = Get-ADUser -Filter "SamAccountName -eq 'Guest'" -ErrorAction SilentlyContinue
    if ($g -and $g.Enabled) {
        [void](Invoke-Unlocked 'disable the domain Guest account' { Disable-ADAccount -Identity $g -ErrorAction Stop; Ok 'Disabled domain Guest' } { Unlock-ADObject $g.DistinguishedName })
    }

    # Create missing authorized users
    foreach ($n in $all) {
        if (Get-ADUser -Filter "SamAccountName -eq '$n'" -ErrorAction SilentlyContinue) { continue }
        if (Ask "User $n is in the README but does not exist in $($dom.DNSRoot). Create it?") {
            $pw = Read-Host "Password for new user $n (14+ chars, mixed)" -AsSecureString
            try {
                New-ADUser -Name $n -SamAccountName $n -UserPrincipalName "$n@$($dom.DNSRoot)" -AccountPassword $pw -Enabled $true -ChangePasswordAtLogon $true -ErrorAction Stop
                $script:NewUsers += $n; Ok "Created $n"
            } catch { Err "$n : $($_.Exception.Message)" }
        }
    }

    # Unauthorized domain users (the migration contractor's accounts, planted accounts...)
    foreach ($u in Get-ADUser -Filter * -Properties Enabled, Description, whenCreated) {
        if ($builtin -contains $u.SamAccountName -or $u.SamAccountName -eq $Me -or $all -contains $u.SamAccountName) { continue }
        Err "Unauthorized domain user: $($u.SamAccountName) (enabled=$($u.Enabled), created $($u.whenCreated), '$($u.Description)')"
        if (Ask "Delete $($u.SamAccountName) from Active Directory?") {
            Set-ADObject -Identity $u.DistinguishedName -ProtectedFromAccidentalDeletion $false -ErrorAction SilentlyContinue
            [void](Invoke-Unlocked "delete AD user $($u.SamAccountName)" {
                Remove-ADObject -Identity $u.DistinguishedName -Recursive -Confirm:$false -ErrorAction Stop
                Ok "Removed $($u.SamAccountName)"
            } { Unlock-ADObject $u.DistinguishedName -DeleteProtection; Unlock-ADObject (Get-ParentDN $u.DistinguishedName) -DeleteProtection })
        }
    }

    # Administrators: every README admin must be one; nobody else may be (direct members of Administrators / Domain Admins)
    $da = 'Domain Admins'
    foreach ($n in $script:AuthAdmins) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$n'" -ErrorAction SilentlyContinue
        if (-not $u) { continue }
        $isAdmin = @(Get-ADGroupMember -Identity 'Administrators' -Recursive -ErrorAction SilentlyContinue | Where-Object { $_.SamAccountName -eq $n })
        if (-not $isAdmin) {
            [void](Invoke-Unlocked "add $n to $da" { Add-ADGroupMember -Identity $da -Members $u -ErrorAction Stop; Ok "$n added to $da (README administrator)" } { Unlock-ADObject (Get-ADGroup $da).DistinguishedName })
        }
    }
    $okNested = '^(Domain Admins|Enterprise Admins)$'      # the default members of builtin Administrators
    foreach ($grp in $script:ADAdminGroups) {
        foreach ($m in @(Get-ADGroupMember -Identity $grp -ErrorAction SilentlyContinue)) {
            $s = $m.SamAccountName
            if ($m.objectClass -eq 'group') {
                if ($grp -eq 'Administrators' -and $s -match $okNested) { continue }
                Err "Group '$s' is nested inside '$grp' (its members are administrators)."
                if (Ask "Remove group '$s' from '$grp'?") {
                    [void](Invoke-Unlocked "remove group $s from $grp" { Remove-ADGroupMember -Identity $grp -Members $m -Confirm:$false -ErrorAction Stop; Ok "Removed $s from $grp" } { Unlock-ADObject (Get-ADGroup $grp).DistinguishedName })
                }
                continue
            }
            if ($s -eq 'Administrator' -or $s -eq $Me -or $script:AuthAdmins -contains $s) { continue }
            [void](Invoke-Unlocked "remove $s from $grp" {
                Remove-ADGroupMember -Identity $grp -Members $m -Confirm:$false -ErrorAction Stop; Ok "$s removed from $grp (not an admin in the README)"
            } { Unlock-ADObject (Get-ADGroup $grp).DistinguishedName })
        }
    }
    # Other privileged groups: only the built-in Administrator belongs in Enterprise/Schema Admins by default; the rest are empty
    foreach ($grp in $script:ADOtherPrivGroups) {
        foreach ($m in @(Get-ADGroupMember -Identity $grp -ErrorAction SilentlyContinue)) {
            $s = $m.SamAccountName
            if ($s -eq 'Administrator' -or $s -match '^(Domain Admins|Enterprise Admins|Domain Controllers)$') { continue }
            $who = if ($script:AuthAdmins -contains $s) { 'a README admin' } else { 'NOT a README admin' }
            Warn "$s ($($m.objectClass), $who) is in '$grp'."
            if (Ask "Remove $s from '$grp'? (no only if the README wants it there)") {
                [void](Invoke-Unlocked "remove $s from $grp" { Remove-ADGroupMember -Identity $grp -Members $m -Confirm:$false -ErrorAction Stop; Ok "Removed $s from $grp" } { Unlock-ADObject (Get-ADGroup $grp).DistinguishedName })
            }
        }
    }

    # Account flags on every authorized user ("password expires", "has a password", no reversible encryption,
    # Kerberos pre-auth required (AS-REP roasting), no unconstrained delegation)
    foreach ($n in $all) {
        $u = Get-ADUser -Filter "SamAccountName -eq '$n'" -Properties PasswordNeverExpires, PasswordNotRequired, AllowReversiblePasswordEncryption, DoesNotRequirePreAuth, TrustedForDelegation, CannotChangePassword, ServicePrincipalName -ErrorAction SilentlyContinue
        if (-not $u) { continue }
        $fix = @()
        if ($u.PasswordNeverExpires)              { $fix += 'password never expires' }
        if ($u.PasswordNotRequired)               { $fix += 'password not required' }
        if ($u.AllowReversiblePasswordEncryption) { $fix += 'reversible encryption' }
        if ($u.DoesNotRequirePreAuth)             { $fix += 'no Kerberos pre-auth' }
        if ($u.TrustedForDelegation)              { $fix += 'trusted for delegation' }
        if ($u.CannotChangePassword)              { $fix += 'cannot change password' }
        if ($fix) {
            [void](Invoke-Unlocked "fix account flags of $n" {
                Set-ADAccountControl -Identity $u -PasswordNeverExpires $false -PasswordNotRequired $false -AllowReversiblePasswordEncryption $false `
                                     -DoesNotRequirePreAuth $false -TrustedForDelegation $false -CannotChangePassword $false -ErrorAction Stop
                Ok "$n fixed: $($fix -join ', ')"
            } { Unlock-ADObject $u.DistinguishedName })
        }
        if ($u.ServicePrincipalName) { Warn "$n has SPNs ($($u.ServicePrincipalName -join ', ')) - a person with an SPN can be Kerberoasted; remove in ADSI Edit if not a service." }
        if (-not $u.Enabled -and (Ask "$n is authorized but DISABLED. Enable it?")) {
            [void](Invoke-Unlocked "enable $n" { Enable-ADAccount -Identity $u -ErrorAction Stop; Ok "Enabled $n" } { Unlock-ADObject $u.DistinguishedName })
        }
    }
    # Unauthorized users that slipped past (e.g. you answered no) still should not keep a no-password flag
    foreach ($u in Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=32)') {     # PASSWD_NOTREQD bit
        if ($u.SamAccountName -eq 'Guest') { continue }
        [void](Invoke-Unlocked "require a password for $($u.SamAccountName)" {
            Set-ADAccountControl -Identity $u -PasswordNotRequired $false -ErrorAction Stop; Ok "$($u.SamAccountName): password now required"
        } { Unlock-ADObject $u.DistinguishedName })
    }
    Get-ADUser -Filter * -Properties Enabled, PasswordNeverExpires, PasswordLastSet, LastLogonDate |
        Select-Object SamAccountName, Enabled, PasswordNeverExpires, PasswordLastSet, LastLogonDate |
        Format-Table -AutoSize | Out-String | Tee-Object (Join-Path $LogDir 'ad_users.txt')
    Write-Host "Domain Admins : $((Get-ADGroupMember 'Domain Admins' | ForEach-Object SamAccountName) -join ', ')"
    Write-Host "Administrators: $((Get-ADGroupMember 'Administrators' | ForEach-Object SamAccountName) -join ', ')"
}

function Invoke-ADPasswords {
    Step 'SET PASSWORDS (ACTIVE DIRECTORY)'
    if (-not (Import-ADModule)) { return }
    Get-Users
    $all = @(@($script:AuthUsers) + @($script:AuthAdmins) | Where-Object { $_ -and $_ -ne $Me })
    Warn 'README admin passwords are not guaranteed current, and some are weak (e.g. "security1"): resetting them is expected.'
    Write-Host "Authorized users (not you): $($all -join ' ')"
    $t = Read-Host "Reset which? (blank = ALL of them, 'skip' = none, or names)"
    if ($t -eq 'skip') { return }
    $targets = @(Split-List $t); if ($targets.Count -eq 0) { $targets = @($all) }
    $pw = Read-Host 'New password for those users (14+ chars, upper/lower/digit/symbol)' -AsSecureString
    foreach ($n in $targets) {
        [void](Invoke-Unlocked "reset the password of $n" { Set-ADAccountPassword -Identity $n -Reset -NewPassword $pw -ErrorAction Stop; Ok "Password set: $n" } {
            $pu = Get-ADUser -Filter "SamAccountName -eq '$n'" -ErrorAction SilentlyContinue; if ($pu) { Unlock-ADObject $pu.DistinguishedName } })
    }
    Warn 'Your own password was not changed (README: not required for the auto-login account).'
    foreach ($n in $script:NewUsers) { Set-ADUser -Identity $n -ChangePasswordAtLogon $true -ErrorAction SilentlyContinue; Ok "$n must change password at next logon" }
}

function Invoke-ADGroups {
    Step 'GROUPS (ACTIVE DIRECTORY)'
    if (-not (Import-ADModule)) { return }
    while ($true) {
        $g = Read-Host 'Group name (blank = done)'
        if (-not $g) { break }
        if (-not (Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue)) {
            if (-not (Ask "Group '$g' does not exist. Create it (global security group in Users)?")) { continue }
            New-ADGroup -Name $g -SamAccountName $g -GroupScope Global -GroupCategory Security | Out-Null; Ok "Created group $g"
        }
        Write-Host "Members now: $((Get-ADGroupMember -Identity $g | ForEach-Object SamAccountName) -join ', ')"
        foreach ($m in Split-List (Read-Host "Users to ADD to $g (blank = none)")) {
            [void](Invoke-Unlocked "add $m to $g" { Add-ADGroupMember -Identity $g -Members $m -ErrorAction Stop; Ok "Added $m to $g" } { Unlock-ADObject (Get-ADGroup -Filter "Name -eq '$g'").DistinguishedName })
        }
        foreach ($m in Split-List (Read-Host "Users to REMOVE from $g (blank = none)")) {
            [void](Invoke-Unlocked "remove $m from $g" { Remove-ADGroupMember -Identity $g -Members $m -Confirm:$false -ErrorAction Stop; Ok "Removed $m from $g" } { Unlock-ADObject (Get-ADGroup -Filter "Name -eq '$g'").DistinguishedName })
        }
    }
}

# Domain password/lockout policy. On a DC the effective values come from the Default Domain Policy GPO; setting only
# the domain object (or local secedit) is overwritten at the next policy refresh, so both the GPO and the domain are set.
function Set-ADPasswordPolicy($sa) {
    if (-not (Import-ADModule)) { return }
    $dom = Get-Dom
    [void](Invoke-Unlocked 'set the domain password + lockout policy' {
        Set-ADDefaultDomainPasswordPolicy -Identity $dom.DNSRoot -MinPasswordLength $sa.MinimumPasswordLength -ComplexityEnabled $true `
            -PasswordHistoryCount $sa.PasswordHistorySize -MaxPasswordAge ([timespan]::FromDays($sa.MaximumPasswordAge)) `
            -MinPasswordAge ([timespan]::FromDays($sa.MinimumPasswordAge)) -ReversibleEncryptionEnabled $false `
            -LockoutThreshold $sa.LockoutBadCount -LockoutDuration ([timespan]::FromMinutes($sa.LockoutDuration)) `
            -LockoutObservationWindow ([timespan]::FromMinutes($sa.ResetLockoutCount)) -ErrorAction Stop
        Ok 'Domain password + lockout policy set on the domain.'
    } { Unlock-ADObject $dom.DistinguishedName })

    if (-not (Test-Path -LiteralPath (Get-GpoPaths $script:GpoDDP).Inf)) { Warn 'Default Domain Policy template not found - set the policy in gpmc.msc.'; return }
    [void](Update-GpoSecTemplate $script:GpoDDP 'Default Domain Policy' {
        param($T)
        foreach ($k in 'MinimumPasswordLength', 'PasswordComplexity', 'PasswordHistorySize', 'MaximumPasswordAge', 'MinimumPasswordAge',
                       'ClearTextPassword', 'LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount') { Set-InfValue $T 'System Access' $k $sa[$k] }
    })
    gpupdate /target:computer /force | Out-Null
    Sync-DcGpos      # another domain-linked GPO with higher precedence would win over the Default Domain Policy
}

function Invoke-Users {
    Step 'USER AUDITING'
    if ($script:IsDC) { Invoke-ADUsers; return }
    Get-Users
    $all = @(@($script:AuthUsers) + @($script:AuthAdmins) | Where-Object { $_ })   # @() each: one name would otherwise be a string and "a"+"b" = "ab"
    if ($all.Count -eq 0) { Warn 'No users entered - skipping.'; return }
    $builtin = @('Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount', 'krbtgt')

    # Guest / DefaultAccount off ("The Guest account is not enabled")
    foreach ($g in 'Guest', 'DefaultAccount') {
        $u = Get-LocalUser -Name $g -ErrorAction SilentlyContinue
        if ($u -and $u.Enabled) { Disable-LocalUser -Name $g; Ok "Disabled $g" }
    }

    # Built-in Administrator account disabled (CIS 2.3.1.1) - only when you are signed in as a different admin
    $ba = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.SID -like 'S-1-5-*-500' }
    if ($ba -and $ba.Enabled -and $ba.Name -ne $Me) {
        if (Ask "Disable the built-in '$($ba.Name)' account (CIS)? You are signed in as $Me, who stays an admin") { Disable-LocalUser -Name $ba.Name; Ok "Disabled built-in $($ba.Name)" }
    }

    # Create missing authorized users
    foreach ($n in $all) {
        if (-not (Get-LocalUser -Name $n -ErrorAction SilentlyContinue)) {
            if (Ask "User $n is in the README but does not exist. Create it?") {
                $pw = Read-Host "Password for new user $n (14+ chars, mixed)" -AsSecureString
                New-LocalUser -Name $n -Password $pw -PasswordNeverExpires:$false | Out-Null
                Add-LocalGroupMember -Group 'Users' -Member $n -ErrorAction SilentlyContinue
                $script:NewUsers += $n; Ok "Created $n"
            }
        }
    }

    # Unauthorized users
    foreach ($u in Get-LocalUser) {
        if ($builtin -contains $u.Name -or $u.Name -eq $Me) { continue }
        if ($all -notcontains $u.Name) {
            Err "Unauthorized user: $($u.Name) (enabled=$($u.Enabled))"
            if (Ask "Delete $($u.Name)?") { Remove-LocalUser -Name $u.Name; Ok "Removed $($u.Name)" }
        }
    }

    # Administrators group
    foreach ($n in $script:AuthAdmins) {
        if (Get-LocalUser -Name $n -ErrorAction SilentlyContinue) {
            Add-LocalGroupMember -Group 'Administrators' -Member $n -ErrorAction SilentlyContinue
        }
    }
    foreach ($name in Get-GroupMemberNames 'Administrators') {
        $short = ($name -split '\\')[-1]
        if ($short -eq 'Administrator' -or $short -eq $Me -or $script:AuthAdmins -contains $short) { continue }
        if ($short -match '^(Domain Admins|Enterprise Admins)$') { continue }
        if ($name -match '^S-1-5-21-') {               # orphaned SID of a deleted account
            if (Remove-GroupMemberName 'Administrators' $name) { Ok "Removed orphaned SID $name from Administrators" }
            continue
        }
        if (Remove-GroupMemberName 'Administrators' $name) { Ok "$name removed from Administrators (not an admin in the README)" }
        else { Err "Could not remove $name from Administrators - do it in lusrmgr.msc" }
    }
    # Other privileged groups standard users should not be in
    foreach ($grp in 'Backup Operators', 'Power Users', 'Hyper-V Administrators', 'Network Configuration Operators', 'Remote Management Users', 'Event Log Readers') {
        foreach ($name in Get-GroupMemberNames $grp) {
            $short = ($name -split '\\')[-1]
            if ($script:AuthAdmins -contains $short) { continue }
            if (Ask "$name is in '$grp'. Remove (no if the README wants it there)?") {
                if (Remove-GroupMemberName $grp $name) { Ok "Removed $name from $grp" }
            }
        }
    }

    # Password settings on every authorized account ("User X password expires", "User X has a password")
    foreach ($n in $all) {
        $u = Get-LocalUser -Name $n -ErrorAction SilentlyContinue
        if (-not $u) { continue }
        Set-LocalUser -Name $n -PasswordNeverExpires $false -ErrorAction SilentlyContinue
        net user $n /passwordreq:yes /passwordchg:yes | Out-Null
        if (-not $u.Enabled -and (Ask "$n is authorized but DISABLED. Enable it?")) { Enable-LocalUser -Name $n }
    }
    # Accounts with an EMPTY password (scored as "User X has a password")
    foreach ($u in Get-LocalUser | Where-Object { $_.Enabled -and $builtin -notcontains $_.Name }) {
        if (Test-BlankPassword $u.Name) {
            Err "$($u.Name) has a BLANK password."
            $script:BlankUsers += $u.Name
            if ($u.Name -eq $Me) { Warn 'That is you - set your own password in Settings, and remember it.'; continue }
            $pw = Read-Host "New password for $($u.Name) (14+ chars, mixed)" -AsSecureString
            try { Set-LocalUser -Name $u.Name -Password $pw -ErrorAction Stop; Ok "Password set for $($u.Name)" } catch { Err "$($u.Name): $($_.Exception.Message)" }
        }
    }
    Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, PasswordExpires, PasswordLastSet, LastLogon |
        Format-Table -AutoSize | Out-String | Tee-Object (Join-Path $LogDir 'users.txt')
    Write-Host "Administrators: $((Get-GroupMemberNames 'Administrators') -join ', ')"
}

function Invoke-Passwords {
    Step 'SET PASSWORDS'
    if ($script:IsDC) { Invoke-ADPasswords; return }
    Get-Users
    $all = @(@($script:AuthUsers) + @($script:AuthAdmins) | Where-Object { $_ -and $_ -ne $Me })
    Write-Host "Authorized users (not you): $($all -join ' ')"
    $t = Read-Host "Reset which? (blank = ALL of them, 'skip' = none, or names)"
    if ($t -eq 'skip') { return }
    $targets = @(Split-List $t); if ($targets.Count -eq 0) { $targets = @($all) }
    $pw = Read-Host 'New password for those users (14+ chars, upper/lower/digit/symbol)' -AsSecureString
    foreach ($n in $targets) {
        try { Set-LocalUser -Name $n -Password $pw -ErrorAction Stop; Ok "Password set: $n" } catch { Err "$n : $($_.Exception.Message)" }
    }
    Warn 'Your own password was not changed. Change it yourself only if the README asks (and remember it).'
    foreach ($n in $script:NewUsers) { net user $n /logonpasswordchg:yes | Out-Null; Ok "$n must change password at next logon" }
}

function Invoke-Groups {
    Step 'GROUPS (README: "create group X", "add users to X", Remote Desktop Users...)'
    if ($script:IsDC) { Invoke-ADGroups; return }
    while ($true) {
        $g = Read-Host 'Group name (blank = done)'
        if (-not $g) { break }
        if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) {
            if (-not (Ask "Group '$g' does not exist. Create it?")) { continue }
            New-LocalGroup -Name $g | Out-Null; Ok "Created group $g"
        }
        Write-Host "Members now: $((Get-GroupMemberNames $g) -join ', ')"
        foreach ($m in Split-List (Read-Host "Users to ADD to $g (blank = none)")) {
            try { Add-LocalGroupMember -Group $g -Member $m -ErrorAction Stop; Ok "Added $m to $g" } catch { Warn "$m : $($_.Exception.Message)" }
        }
        foreach ($m in Split-List (Read-Host "Users to REMOVE from $g (blank = none)")) {
            try { Remove-LocalGroupMember -Group $g -Member $m -ErrorAction Stop; Ok "Removed $m from $g" } catch { Warn "$m : $($_.Exception.Message)" }
        }
    }
}

function Invoke-AccountPolicy {
    Step 'ACCOUNT POLICY (password + lockout)'
    $L = Export-SecPolicy
    $sa = [ordered]@{
        MinimumPasswordLength = 14     # "A secure minimum password length is required" (CIS 1.1.4: 14)
        PasswordComplexity    = 1      # "Passwords must meet complexity requirements"
        PasswordHistorySize   = 24     # "A sufficient password history is being kept"
        MaximumPasswordAge    = 90     # "A secure maximum password age exists"
        MinimumPasswordAge    = 1      # "A secure minimum password age exists"
        ClearTextPassword     = 0      # "Store passwords using reversible encryption [Disabled]"
        LockoutBadCount       = 5      # "A secure lockout threshold exists": CIS wants <=5, CP19 penalizes <5, so exactly 5
        LockoutDuration       = 30     # "A secure account lockout duration exists"
        ResetLockoutCount     = 30     # "A secure account lockout observation window exists"
        EnableGuestAccount    = 0
        LSAAnonymousNameLookup = 0
        AllowAdministratorLockout = 1  # CIS 1.2.3
        ForceLogoffWhenHourExpire = 1  # CIS 2.3.11.6
    }
    foreach ($k in $sa.Keys) { Set-InfValue $L 'System Access' $k $sa[$k] }
    Import-SecPolicy $L 'SECURITYPOLICY'
    if ($script:IsDC) { Set-ADPasswordPolicy $sa }
    net accounts | Out-String | Tee-Object (Join-Path $LogDir 'net_accounts.txt')
}

function Invoke-LocalPolicy {
    Step 'LOCAL POLICY: AUDITING'
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1   # subcategory settings win
    Enable-AdminPrivileges            # auditpol needs SeSecurityPrivilege
    # The 9 old-style categories secpol.msc shows ("Audit account logon events" etc.). Keys score these by name
    # (CP19 Server 2022: "Audit account login events [Failure]"), so they are set to Success+Failure (3) too.
    $L = Export-SecPolicy
    foreach ($k in 'AuditSystemEvents', 'AuditLogonEvents', 'AuditObjectAccess', 'AuditPrivilegeUse', 'AuditPolicyChange',
                   'AuditAccountManage', 'AuditProcessTracking', 'AuditDSAccess', 'AuditAccountLogon') { Set-InfValue $L 'Event Audit' $k '3' }
    Import-SecPolicy $L 'SECURITYPOLICY'
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { Err "auditpol /set failed (exit $LASTEXITCODE) - run menu 22 (lockdown check)." }
    $script:WantAuditAll = $true      # a DC's GPOs are checked for audit settings that would undo this (Sync-DcGpos)
    auditpol /get /category:* | Out-File (Join-Path $LogDir 'auditpol.txt')
    $notBoth = @(auditpol /get /category:* | Where-Object { $_ -match '^\s{2}\S' -and $_ -notmatch 'Success and Failure' })
    if ($notBoth.Count) { Err "$($notBoth.Count) audit subcategories are NOT Success and Failure:"; $notBoth | ForEach-Object { Write-Host "    $($_.Trim())" } }
    Ok 'All audit categories set to Success and Failure (covers Account Logon, Credential Validation, Security State Change, File Share).'

    Step 'LOCAL POLICY: USER RIGHTS'
    $L = Export-SecPolicy
    $bad = '^\*?(S-1-1-0|S-1-5-7|S-1-5-32-546)$'                     # Everyone, Anonymous, Guests
    # "Everyone may not access this computer from the network"
    $cur = Get-InfValue $L 'Privilege Rights' 'SeNetworkLogonRight'
    $keep = @(); if ($cur) { $keep = @($cur -split ',' | Where-Object { $_ -and $_ -notmatch $bad }) }
    if ($keep.Count -eq 0) { $keep = @('*S-1-5-32-544', '*S-1-5-11') }
    Set-InfValue $L 'Privilege Rights' 'SeNetworkLogonRight' ($keep -join ',')
    Ok "Access this computer from the network: $(($keep | ForEach-Object { Get-SidName $_ }) -join ', ')"
    # Deny network / RDP logon to Guests
    foreach ($r in 'SeDenyNetworkLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight') {
        $c = Get-InfValue $L 'Privilege Rights' $r
        $set = @(); if ($c) { $set = @($c -split ',' | Where-Object { $_ }) }
        if ($set -notcontains '*S-1-5-32-546') { $set += '*S-1-5-32-546' }
        Set-InfValue $L 'Privilege Rights' $r ($set -join ',')
    }
    # Sensitive rights: only built-in admin/service principals (e.g. "User darius can no longer take ownership of files")
    $sensitive = 'SeTakeOwnershipPrivilege', 'SeDebugPrivilege', 'SeLoadDriverPrivilege', 'SeTcbPrivilege', 'SeCreateTokenPrivilege',
                 'SeTrustedCredManAccessPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeSecurityPrivilege',
                 'SeSystemEnvironmentPrivilege', 'SeRemoteShutdownPrivilege', 'SeManageVolumePrivilege', 'SeCreateSymbolicLinkPrivilege',
                 'SeEnableDelegationPrivilege', 'SeSyncAgentPrivilege', 'SeLockMemoryPrivilege', 'SeCreatePermanentPrivilege'
    $okSid = '^\*S-1-5-(32-544|32-551|32-549|32-550|32-548|18|19|20|80-.*|83-0|90-.*)$'
    foreach ($r in $sensitive) {
        $c = Get-InfValue $L 'Privilege Rights' $r
        if (-not $c) { continue }
        $items = @($c -split ',' | Where-Object { $_ })
        $drop  = @($items | Where-Object { $_ -notmatch $okSid })
        if ($drop.Count -gt 0) {
            Warn "$r is granted to: $(($drop | ForEach-Object { Get-SidName $_ }) -join ', ')"
            if (Ask "Remove those from $r?") {
                $left = @($items | Where-Object { $_ -match $okSid })
                Set-InfValue $L 'Privilege Rights' $r ($left -join ',')
                Ok "$r now: $(($left | ForEach-Object { Get-SidName $_ }) -join ', ')"
            }
        }
    }
    # Report anything else granted to a single user account
    $sec = $L.IndexOf('[Privilege Rights]')
    for ($i = $sec + 1; $i -lt $L.Count -and $L[$i] -notmatch '^\['; $i++) {
        if ($L[$i] -match '^(\w+)\s*=\s*(.*)$' -and $Matches[2] -match '\*S-1-5-21-') {
            Warn "Review: $($Matches[1]) includes a specific account: $(($Matches[2] -split ',' | ForEach-Object { Get-SidName $_ }) -join ', ')"
        }
    }
    Import-SecPolicy $L 'USER_RIGHTS'

    Step 'LOCAL POLICY: SECURITY OPTIONS'
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    Set-Reg $lsa 'LimitBlankPasswordUse' 1          # Limit local use of blank passwords to console only
    Set-Reg $lsa 'RestrictAnonymousSAM' 1           # Do not allow anonymous enumeration of SAM accounts
    Set-Reg $lsa 'RestrictAnonymous' 1              # ...and shares
    Set-Reg $lsa 'EveryoneIncludesAnonymous' 0
    Set-Reg $lsa 'NoLMHash' 1
    Set-Reg $lsa 'LmCompatibilityLevel' 5           # NTLMv2 only
    Set-Reg $lsa 'DisableDomainCreds' 1             # CIS 2.3.10.4: do not store network credentials
    $srv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    Set-Reg $srv 'RequireSecuritySignature' 1       # Microsoft network server: Digitally sign communications (always)
    Set-Reg $srv 'EnableSecuritySignature' 1
    Set-Reg $srv 'RestrictNullSessAccess' 1
    Set-Reg $srv 'SMB1' 0
    $wks = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    Set-Reg $wks 'RequireSecuritySignature' 1       # Microsoft network client: Digitally sign communications (always)
    Set-Reg $wks 'EnableSecuritySignature' 1
    Set-Reg $wks 'EnablePlainTextPassword' 0
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    Set-Reg $sys 'DontDisplayLastUserName' 1        # Interactive logon: Don't display last signed-in
    Set-Reg $sys 'DisableCAD' 0                     # "Do not require CTRL+ALT+DEL" = Disabled
    Set-Reg $sys 'EnableLUA' 1                      # UAC on
    Set-Reg $sys 'ConsentPromptBehaviorAdmin' 2     # Prompt for consent on the secure desktop (Admin Approval Mode)
    Set-Reg $sys 'ConsentPromptBehaviorUser' 0      # CIS 2.3.17.3: standard users - automatically deny elevation
    Set-Reg $sys 'PromptOnSecureDesktop' 1
    Set-Reg $sys 'FilterAdministratorToken' 1
    Set-Reg $sys 'EnableInstallerDetection' 1
    Set-Reg $sys 'InactivityTimeoutSecs' 900
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI' 'EnumerateAdministrators' 0   # Enumerate admins on elevation = Disabled
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'ProtectionMode' 1
    Ok 'Security options set (blank passwords console-only, no anonymous SAM, SMB signing always, UAC, CAD, last user hidden).'
    Set-ScreenSaverLock
    Sync-DcGpos     # DC: put the same values into any GPO that would undo them
}

function Invoke-Defense {
    Step 'FIREWALL'
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultOutboundAction Allow -LogBlocked True
    Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction | Format-Table -AutoSize
    Ok 'Windows Firewall enabled on all profiles.'

    Step 'MICROSOFT DEFENDER'
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        foreach ($pair in @(@('ExclusionExtension', $mp.ExclusionExtension), @('ExclusionPath', $mp.ExclusionPath), @('ExclusionProcess', $mp.ExclusionProcess), @('ExclusionIpAddress', $mp.ExclusionIpAddress))) {
            $kind = $pair[0]; $vals = @($pair[1] | Where-Object { $_ -and $_ -notmatch '^N/A' })
            foreach ($v in $vals) {
                Warn "Defender $kind exclusion: $v"
                if (Ask "Remove this exclusion?") { $h = @{ $kind = $v }; Remove-MpPreference @h; Ok "Removed $kind $v" }
            }
        }
        Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false `
                         -DisableScriptScanning $false -PUAProtection Enabled -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -ErrorAction SilentlyContinue
        Ok 'Defender real-time, behavior, script scanning and PUA protection on.'
    } catch { Warn 'Defender cmdlets not available (feature removed?). Check Windows Security by hand.' }
    # Group-policy exclusions ("Extension Exclusions" in gpedit) and policies that turn Defender off
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    foreach ($sub in 'Exclusions\Extensions', 'Exclusions\Paths', 'Exclusions\Processes') {
        $p = Join-Path $pol $sub
        if (Test-Path $p) {
            $props = (Get-Item $p).Property
            if ($props) { Warn "GPO Defender $sub : $($props -join ', ')"; if (Ask "Clear GPO $sub?") { Remove-Item $p -Recurse -Force; Ok "Cleared $sub" } }
        }
    }
    if (Test-Path $pol) {
        foreach ($n in 'DisableAntiSpyware', 'DisableAntiVirus') { Remove-ItemProperty -Path $pol -Name $n -ErrorAction SilentlyContinue }
        Remove-ItemProperty -Path "$pol\Real-Time Protection" -Name 'DisableRealtimeMonitoring' -ErrorAction SilentlyContinue
    }

    Step 'SMARTSCREEN / AUTOPLAY / SMB1 / REMOTE ASSISTANCE'
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' 'Block' 'String'
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled' 'RequireAdmin' 'String'
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -EnableSecuritySignature $true -Force -ErrorAction SilentlyContinue
    Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
    if (Get-Command Uninstall-WindowsFeature -ErrorAction SilentlyContinue) { Uninstall-WindowsFeature FS-SMB1, PowerShell-V2 -ErrorAction SilentlyContinue | Out-Null }
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowFullControl' 0
    Ok 'SmartScreen (block), AutoPlay off, SMB1 off, Remote Assistance off.'

    Step 'ACTION CENTER (README: enabled and monitoring security status)'
    foreach ($h in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Explorer')) {
        Remove-ItemProperty -Path $h -Name 'DisableNotificationCenter' -ErrorAction SilentlyContinue
    }
    foreach ($h in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer')) {
        Remove-ItemProperty -Path $h -Name 'HideSCAHealth', 'NoToastApplicationNotification' -ErrorAction SilentlyContinue
    }
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications' -Name 'DisableNotifications', 'DisableEnhancedNotifications' -ErrorAction SilentlyContinue
    Set-Reg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\PushNotifications' 'ToastEnabled' 1
    Set-Service wscsvc -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service wscsvc -ErrorAction SilentlyContinue
    Ok 'Action Center / notifications not disabled by policy; Security Center service Automatic and running.'
    Sync-DcGpos     # DC: Defender / firewall / SmartScreen values a GPO would undo
}

function Invoke-RDP {
    Step 'REMOTE DESKTOP'
    Get-ServiceAnswers
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    # NLA + TLS are set either way (CP-19 Win11 scored "RDP network level authentication enabled"); free if RDP is off
    Set-Reg "$ts\WinStations\RDP-Tcp" 'UserAuthentication' 1
    Set-Reg "$ts\WinStations\RDP-Tcp" 'SecurityLayer' 2
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication' 1
    if ($script:KeepRDP) {
        Set-Reg $ts 'fDenyTSConnections' 0
        Set-Reg "$ts\WinStations\RDP-Tcp" 'UserAuthentication' 1      # Network Level Authentication
        Set-Reg "$ts\WinStations\RDP-Tcp" 'SecurityLayer' 2            # TLS
        Set-Reg "$ts\WinStations\RDP-Tcp" 'MinEncryptionLevel' 3       # High
        Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fPromptForPassword' 1
        Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'fDisableCdm' 1
        Set-Service TermService -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service TermService -ErrorAction SilentlyContinue
        Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
        Ok 'RDP kept: NLA on, TLS, high encryption, firewall rule enabled.'
        Write-Host "Remote Desktop Users: $((Get-GroupMemberNames 'Remote Desktop Users') -join ', ')"
        Warn 'If the README lists who may use RDP, fix "Remote Desktop Users" with the Groups menu item.'
    } else {
        Set-Reg $ts 'fDenyTSConnections' 1
        Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
        Stop-Service TermService -Force -ErrorAction SilentlyContinue; Set-Service TermService -StartupType Disabled -ErrorAction SilentlyContinue
        Ok 'Remote Desktop turned off (README says not needed).'
    }
}

function Invoke-Shares {
    Step 'FILE SHARES'
    $default = '^(ADMIN\$|IPC\$|[A-Z]\$|print\$|NETLOGON|SYSVOL)$'
    $shares = Get-SmbShare | Where-Object { $_.Name -notmatch $default -or ($_.Name -match '^[A-Z]\$$' -and $_.Special -eq $false) }
    $script:KeptShares = @()
    foreach ($s in $shares) {
        Write-Host "`nShare '$($s.Name)' -> $($s.Path)  ($($s.Description))" -ForegroundColor Yellow
        Get-SmbShareAccess -Name $s.Name | Format-Table AccountName, AccessControlType, AccessRight -AutoSize
        $driveRoot = $s.Path -match '^[A-Za-z]:\\?$'
        if ($driveRoot) { Warn 'This shares a WHOLE DRIVE.' }
        $q = "Is '$($s.Name)' REQUIRED by the README? (no = remove the share; files are NOT deleted)"
        if (Ask $q) {
            $script:KeptShares += $s.Path
            # "<name> SMB share permissions have been correctly configured": Everyone/Guest/Anonymous must not change files
            $ev = @(Get-SmbShareAccess -Name $s.Name | Where-Object { $_.AccountName -match '^(Everyone|.*\\Guest|.*ANONYMOUS LOGON)$' })
            if ($ev) {
                Warn "'$($s.Name)' gives $(($ev | ForEach-Object { "$($_.AccountName)=$($_.AccessRight)" }) -join ', ')"
                $c = Read-Host "Fix it: (R)ead-only for everyone [default] / give a specific (G)roup access instead / (K)eep as it is"
                if ($c -match '^(g|group)$') {
                    $g = Read-Host "Group or user to give access (e.g. 'Exec SMB Users')"
                    $r = Read-Host 'Right for it: Full / Change / Read [Change]'; if (-not $r) { $r = 'Change' }
                    if ($g) { Grant-SmbShareAccess -Name $s.Name -AccountName $g -AccessRight $r -Force | Out-Null }
                    foreach ($e in $ev) { Revoke-SmbShareAccess -Name $s.Name -AccountName $e.AccountName -Force | Out-Null }
                    Grant-SmbShareAccess -Name $s.Name -AccountName 'Administrators' -AccessRight Full -Force -ErrorAction SilentlyContinue | Out-Null
                    Ok "Share $($s.Name): $g=$r, Administrators=Full, Everyone/Guest removed."
                } elseif ($c -notmatch '^(k|keep)$') {
                    foreach ($e in $ev) { Revoke-SmbShareAccess -Name $s.Name -AccountName $e.AccountName -Force | Out-Null }
                    Grant-SmbShareAccess -Name $s.Name -AccountName 'Everyone' -AccessRight Read -Force | Out-Null
                    Grant-SmbShareAccess -Name $s.Name -AccountName 'Administrators' -AccessRight Full -Force -ErrorAction SilentlyContinue | Out-Null
                    Ok "Share $($s.Name): Everyone=Read, Administrators=Full."
                }
            }
            # Folder (NTFS) permissions behind the share: Everyone/Users/Guests must not be able to change or delete files
            try {
                $acl = Get-Acl -LiteralPath $s.Path -ErrorAction Stop
                $w = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and -not $_.IsInherited -and "$($_.IdentityReference)" -match '^(Everyone|BUILTIN\\Users|BUILTIN\\Guests|NT AUTHORITY\\ANONYMOUS LOGON)$' -and "$($_.FileSystemRights)" -match 'FullControl|Modify|Write|Delete|ChangePermissions|TakeOwnership' })
                if ($w -and (Ask "Folder $($s.Path) lets $(($w | ForEach-Object { "$($_.IdentityReference) [$($_.FileSystemRights)]" }) -join '; ') change files. Reduce them to read-only?")) {
                    foreach ($rule in $w) {
                        [void]$acl.RemoveAccessRuleSpecific($rule)
                        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($rule.IdentityReference, 'ReadAndExecute', $rule.InheritanceFlags, $rule.PropagationFlags, 'Allow')))
                    }
                    Set-Acl -LiteralPath $s.Path -AclObject $acl -ErrorAction Stop
                    Ok "Folder permissions on $($s.Path): Everyone/Users read-only."
                }
            } catch { Warn "Could not check folder permissions on $($s.Path): $($_.Exception.Message)" }
        } else {
            Remove-SmbShare -Name $s.Name -Force; Ok "Stopped sharing $($s.Name) (folder left in place)."
        }
    }
    Get-SmbShare | Format-Table Name, Path -AutoSize
}

function New-RequiredShare {
    Step 'CREATE A SHARE (README: "create share X for group Y")'
    $name = Read-Host 'Share name (blank = cancel)'; if (-not $name) { return }
    $path = Read-Host 'Folder path (e.g. C:\Exec)'
    if (-not (Test-Path $path)) { New-Item -ItemType Directory -Path $path -Force | Out-Null; Ok "Created $path" }
    $grp  = Read-Host 'Group/user that gets access (e.g. Exec SMB Users)'
    $r    = Read-Host 'Share right: Full / Change / Read [Change]'; if (-not $r) { $r = 'Change' }
    try {
        New-SmbShare -Name $name -Path $path -FullAccess 'Administrators' -ErrorAction Stop | Out-Null
        if ($grp) { Grant-SmbShareAccess -Name $name -AccountName $grp -AccessRight $r -Force | Out-Null }
        Revoke-SmbShareAccess -Name $name -AccountName 'Everyone' -Force -ErrorAction SilentlyContinue | Out-Null
        Ok "Share $name created."
    } catch { Err $_.Exception.Message }
    if ($grp -and (Ask "Also set NTFS permissions on $path (Administrators+SYSTEM full, $grp modify, inheritance off)?")) {
        icacls $path /inheritance:r /grant:r 'Administrators:(OI)(CI)F' 'SYSTEM:(OI)(CI)F' "${grp}:(OI)(CI)M" | Out-Null
        Ok 'NTFS permissions set.'
    }
    Get-SmbShareAccess -Name $name | Format-Table -AutoSize
}

# Apache on Windows (CP18 Windows 11 Training 2: "Disable Apache server signature" - C:\Apache24\conf\httpd.conf).
# ServerSignature Off hides the version footer on error pages; ServerTokens Prod hides it in the Server header.
function Get-ApacheConfs {
    $c = @('C:\Apache24\conf\httpd.conf', 'C:\Apache2\conf\httpd.conf', 'C:\xampp\apache\conf\httpd.conf')
    foreach ($g in 'C:\Program Files\Apache*\conf\httpd.conf', 'C:\Program Files (x86)\Apache*\conf\httpd.conf', 'C:\wamp*\bin\apache\*\conf\httpd.conf') {
        $c += @(Get-ChildItem -Path $g -ErrorAction SilentlyContinue | ForEach-Object FullName)
    }
    return @($c | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)
}
function Test-ApacheSignatureOff([string]$Conf) {
    $L = @(Get-Content -LiteralPath $Conf)
    $sig = @($L | Where-Object { $_ -match '^\s*ServerSignature\s+' }) | Select-Object -Last 1
    $tok = @($L | Where-Object { $_ -match '^\s*ServerTokens\s+' }) | Select-Object -Last 1
    return ($sig -match '(?i)ServerSignature\s+Off' -and $tok -match '(?i)ServerTokens\s+(Prod|ProductOnly)')
}
function Invoke-ApacheWin {
    foreach ($conf in Get-ApacheConfs) {
        if (Test-ApacheSignatureOff $conf) { Ok "Apache ${conf}: ServerSignature Off, ServerTokens Prod."; continue }
        if (-not (Ask "Apache found ($conf). Turn the server signature off (ServerSignature Off, ServerTokens Prod)?")) { continue }
        $bak = "$conf.cp_$Stamp"
        $done = Invoke-Unlocked "edit $conf" {
            Copy-Item -LiteralPath $conf $bak -Force -ErrorAction Stop
            $L = @(Get-Content -LiteralPath $conf -ErrorAction Stop)
            $L = @($L | ForEach-Object { if ($_ -match '^\s*#?\s*ServerSignature\s+') { 'ServerSignature Off' } elseif ($_ -match '^\s*#?\s*ServerTokens\s+') { 'ServerTokens Prod' } else { $_ } })
            if (-not ($L -match '^ServerSignature Off$')) { $L += 'ServerSignature Off' }
            if (-not ($L -match '^ServerTokens Prod$'))   { $L += 'ServerTokens Prod' }
            # keep only the first of each (a later duplicate would win)
            $seen = @{}; $L = @($L | Where-Object { if ($_ -match '^(ServerSignature|ServerTokens) ') { if ($seen[$Matches[1]]) { $false } else { $seen[$Matches[1]] = $true; $true } } else { $true } })
            [IO.File]::WriteAllLines($conf, [string[]]$L)
        } { Unlock-Path $conf }
        if (-not $done) { continue }
        $httpd = Join-Path (Split-Path (Split-Path $conf -Parent) -Parent) 'bin\httpd.exe'
        if (Test-Path -LiteralPath $httpd) {
            $out = & $httpd -t -f $conf 2>&1
            if ($LASTEXITCODE -ne 0) { Err "httpd -t failed - restoring $conf. $($out | Select-Object -First 2)"; Copy-Item -LiteralPath $bak $conf -Force; continue }
        }
        foreach ($s in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Apache|httpd|wampapache)' -and $_.Status -eq 'Running' })) {
            Restart-Service $s.Name -ErrorAction SilentlyContinue
        }
        Ok "Apache ${conf}: server signature off (backup $bak)."
    }
}

function Invoke-Services {
    Step 'SERVICES'
    Get-ServiceAnswers
    Get-Service | Where-Object Status -eq 'Running' | Sort-Object Name | Format-Table Name, DisplayName -AutoSize | Out-File (Join-Path $LogDir 'services_before.txt')
    # Normally safe to disable on a CP19 server unless the README needs them
    $off = [ordered]@{
        'simptcp'        = 'Simple TCP/IP Services'
        'RemoteRegistry' = 'Remote Registry'
        'SMTPSVC'        = 'Simple Mail Transfer Protocol (SMTP)'
        'TlntSvr'        = 'Telnet'
        'SNMP'           = 'SNMP Service'
        'SNMPTRAP'       = 'SNMP Trap'
        'SSDPSRV'        = 'SSDP Discovery'
        'upnphost'       = 'UPnP Device Host'
        'Browser'        = 'Computer Browser'
        'RemoteAccess'   = 'Routing and Remote Access'
        'SharedAccess'   = 'Internet Connection Sharing'
        'Fax'            = 'Fax'
        'lltdsvc'        = 'Link-Layer Topology Discovery Mapper'
        'WMSvc'          = 'Web Management Service'
        'XblGameSave'    = 'Xbox Live Game Save'
        'XboxNetApiSvc'  = 'Xbox Live Networking'
        'icssvc'         = 'Windows Mobile Hotspot'
        'WinRM'          = 'Windows Remote Management (only if README does not need remote PowerShell)'
    }
    if (-not $script:KeepFTP)   { $off['FTPSVC'] = 'Microsoft FTP Service'; $off['MSFTPSVC'] = 'FTP Publishing' }
    if (-not $script:KeepIIS)   { $off['W3SVC'] = 'World Wide Web Publishing'; $off['WAS'] = 'Windows Process Activation'; $off['IISADMIN'] = 'IIS Admin' }
    if (-not $script:KeepPrint) { $off['Spooler'] = 'Print Spooler' }
    foreach ($n in $off.Keys) {
        if ($script:CriticalServices.Contains($n)) { continue }
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if (-not $s) { continue }
        if ($s.Status -eq 'Running' -or $s.StartType -ne 'Disabled') {
            $auto = @('simptcp', 'RemoteRegistry', 'TlntSvr', 'SMTPSVC', 'SSDPSRV', 'upnphost', 'Fax', 'SNMP', 'SNMPTRAP') -contains $n
            if ($auto -or (Ask "$($off[$n]) ($n) is $($s.Status)/$($s.StartType). Stop and disable it?")) {
                Stop-Service -Name $n -Force -ErrorAction SilentlyContinue
                Set-Service -Name $n -StartupType Disabled -ErrorAction SilentlyContinue
                Ok "Stopped and disabled: $($off[$n])"
            }
        }
    }
    # Services that must stay on
    foreach ($n in 'wuauserv', 'WinDefend', 'mpssvc', 'EventLog', 'BFE') {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if ($s -and $s.StartType -eq 'Disabled') { Set-Service $n -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service $n -ErrorAction SilentlyContinue; Ok "Re-enabled $n" }
    }
    if ($script:IsDC) { Set-CriticalServices }
    if ($script:KeepFTP) { Set-IISFtp }
    if ($script:KeepIIS -or (Test-Path $AppCmd)) { Invoke-IISHardening }
    if ($script:KeepIIS) { Warn 'IIS kept: also remove default/sample sites the README does not need.' }
    Invoke-ApacheWin
}

# README: "ensure that the afa.internal zone does not allow zone transfers to any server". Every primary zone is
# locked (a zone copy of _msdcs or a reverse zone leaks hostnames too); secure dynamic updates on AD-integrated zones.
function Invoke-DNS {
    Step 'DNS SERVER (zone transfers, dynamic updates, contractor leftovers)'
    if (-not (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue)) { Warn 'DNS Server PowerShell module not found (is the DNS role installed?). Use dnsmgmt.msc > zone > Properties > Zone Transfers.'; return }
    $svc = Get-Service DNS -ErrorAction SilentlyContinue
    if ($svc -and ($svc.Status -ne 'Running' -or $svc.StartType -ne 'Automatic')) { Set-Service DNS -StartupType Automatic; Start-Service DNS -ErrorAction SilentlyContinue; Ok 'DNS Server service set to Automatic and started.' }
    $zones = @(Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' })
    foreach ($rz in $script:ReadmeZones) { if ($zones.ZoneName -notcontains $rz) { Err "README zone $rz was not found on this DNS server - check dnsmgmt.msc." } }
    foreach ($z in $zones) {
        $n = $z.ZoneName
        switch ($z.ZoneType) {
            'Primary' {
                $old = "$($z.SecureSecondaries)"; $sec = @($z.SecondaryServers) -join ', '
                try { Set-DnsServerPrimaryZone -Name $n -SecureSecondaries NoTransfer -Notify NoNotify -ErrorAction Stop } catch { Warn "$n : $($_.Exception.Message) - trying dnscmd" }
                # also clears the secondary / notify server lists (the contractor's server address)
                dnscmd /ZoneResetSecondaries $n /NoXfr /NoNotify 2>$null | Out-Null
                $now = (Get-DnsServerZone -Name $n).SecureSecondaries
                if ("$now" -eq 'NoTransfer') { Ok "$n : zone transfers OFF (was $old$(if ($sec) { "; secondaries were $sec" }))" }
                else { Err "$n : zone transfers still '$now' - set 'Allow zone transfers' OFF in dnsmgmt.msc > $n > Properties > Zone Transfers." }
                if ($z.IsDsIntegrated -and "$($z.DynamicUpdate)" -ne 'Secure') {
                    Set-DnsServerPrimaryZone -Name $n -DynamicUpdate Secure -ErrorAction SilentlyContinue; Ok "$n : dynamic updates now Secure only (was $($z.DynamicUpdate))"
                } elseif (-not $z.IsDsIntegrated -and "$($z.DynamicUpdate)" -eq 'NonsecureAndSecure') {
                    Warn "$n is file-backed and accepts NON-SECURE dynamic updates."
                    if (Ask "Turn dynamic updates off for $n?") { Set-DnsServerPrimaryZone -Name $n -DynamicUpdate None; Ok "$n : dynamic updates off" }
                }
            }
            'Secondary' {
                Warn "Secondary zone $n pulls its data from $(@($z.MasterServers) -join ', ') (a contractor server?)."
                if (Ask "Remove the secondary zone $n? (no if the README needs it)") { Remove-DnsServerZone -Name $n -Force; Ok "Removed secondary zone $n" }
            }
            'Stub' {
                Warn "Stub zone $n points at $(@($z.MasterServers) -join ', ')."
                if (Ask "Remove the stub zone $n?") { Remove-DnsServerZone -Name $n -Force; Ok "Removed stub zone $n" }
            }
            'Forwarder' {
                Warn "Conditional forwarder $n sends queries to $(@($z.MasterServers) -join ', ')."
                if (Ask "Remove the conditional forwarder $n? (no if the README needs it)") { Remove-DnsServerZone -Name $n -Force; Ok "Removed conditional forwarder $n" }
            }
        }
    }
    $fw = @((Get-DnsServerForwarder -ErrorAction SilentlyContinue).IPAddress | Where-Object { $_ })
    if ($fw) { Warn "Server-wide forwarders: $($fw -join ', ') - remove any that point at the contractor (dnsmgmt.msc > server > Properties > Forwarders)." }
    # Cache pollution / cache locking (spoofing resistance)
    Set-DnsServerCache -PollutionProtection $true -LockingPercent 100 -ErrorAction SilentlyContinue
    Ok 'DNS cache pollution protection on, cache locking 100%.'
    Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated } | Select-Object ZoneName, ZoneType, IsDsIntegrated, DynamicUpdate, SecureSecondaries |
        Format-Table -AutoSize | Out-String | Tee-Object (Join-Path $LogDir 'dns_zones.txt')
}

# Critical services from the README (AD DS, DNS) and what they depend on: Automatic + running, never disabled.
function Set-CriticalServices {
    foreach ($n in $script:CriticalServices.Keys) {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if (-not $s) { continue }
        if ($s.StartType -ne 'Automatic') { Set-Service -Name $n -StartupType Automatic -ErrorAction SilentlyContinue; Ok "$($script:CriticalServices[$n]) ($n) set to Automatic" }
        if ($s.Status -ne 'Running') { Start-Service -Name $n -ErrorAction SilentlyContinue; Ok "Started $($script:CriticalServices[$n]) ($n)" }
    }
}

function Invoke-Updates {
    Step 'WINDOWS UPDATE'
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name 'DisableWindowsUpdateAccess', 'WUServer', 'WUStatusServer', 'DoNotConnectToWindowsUpdateInternetLocations' -ErrorAction SilentlyContinue
    Set-Reg $au 'NoAutoUpdate' 0                 # "Windows automatically checks for updates"
    Set-Reg $au 'AUOptions' 4                    # auto download and schedule install
    Set-Reg $au 'ScheduledInstallDay' 0
    Set-Reg $au 'ScheduledInstallTime' 3
    Set-Reg $au 'UseWUServer' 0
    Set-Service wuauserv -StartupType Manual -ErrorAction SilentlyContinue; Start-Service wuauserv -ErrorAction SilentlyContinue
    Set-Service UsoSvc -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service UsoSvc -ErrorAction SilentlyContinue
    UsoClient StartInteractiveScan 2>$null
    Ok 'Automatic updates on.'
    Install-WindowsUpdates
    Start-Process 'ms-settings:windowsupdate' -ErrorAction SilentlyContinue

    Step 'APPLICATION VERSIONS (update the ones the README/key care about)'
    $apps = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match '(?i)chrome|firefox|notepad\+\+|7-zip|winmerge|libreoffice|thunderbird|wireshark|npcap|vlc|putty|filezilla|winscp|openrocket|adobe|java|python' } |
        Select-Object DisplayName, DisplayVersion, InstallLocation
    $apps | Format-Table -AutoSize
    Warn 'Update these IN PLACE (default install location - moving them is a penalty): Chrome = chrome://settings/help, Firefox = Help > About,'
    Warn 'Notepad++ = ? > Update Notepad++ (or the installer from notepad-plus-plus.org), 7-Zip/LibreOffice = official installer over the top.'
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        if (Ask 'winget is available. Run "winget upgrade --all" now?') { winget upgrade --all --silent --accept-source-agreements --accept-package-agreements }
    } else { Update-AppsDirect }
}

$AppCmd = "$env:windir\System32\inetsrv\appcmd.exe"

# CP-19 R2 Server "IIS intranet web site directory browsing disabled": server-wide AND per site (a site's
# web.config can turn it back on), plus a report of anything that still says enabled="true".
function Invoke-IISHardening {
    Step 'IIS HARDENING (README requires the web server)'
    if (-not (Test-Path $AppCmd)) { Warn 'IIS management tools (appcmd.exe) not found - set Directory Browsing = Disabled in IIS Manager for every site.'; return }
    & $AppCmd set config /section:system.webServer/directoryBrowse /enabled:false /commit:apphost | Out-Null
    $sites = @(& $AppCmd list site /text:name 2>$null | Where-Object { $_ })
    foreach ($site in $sites) {
        & $AppCmd set config "$site" /section:system.webServer/directoryBrowse /enabled:false | Out-Null
        Ok "Directory browsing disabled: $site"
    }
    # Hide the IIS / ASP.NET version banners and detailed errors
    & $AppCmd set config /section:system.webServer/security/requestFiltering /removeServerHeader:true /commit:apphost 2>$null | Out-Null
    & $AppCmd set config /section:system.webServer/httpErrors /errorMode:DetailedLocalOnly /commit:apphost 2>$null | Out-Null
    foreach ($root in Get-WebRoots) {
        Get-ChildItem -LiteralPath $root -Recurse -Filter web.config -File -ErrorAction SilentlyContinue |
            Where-Object { Select-String -LiteralPath $_.FullName -Pattern '<directoryBrowse\s+enabled\s*=\s*"true"' -Quiet } |
            ForEach-Object {
                Warn "Still enables directory browsing: $($_.FullName)"
                if (Ask "Set directoryBrowse enabled=""false"" in that web.config (backup kept in C:\CP_Logs)?") {
                    Copy-Item -LiteralPath $_.FullName (Join-Path $LogDir ("web.config." + (Get-Date).Ticks + ".bak")) -Force
                    $t = Get-Content -LiteralPath $_.FullName -Raw
                    Set-Content -LiteralPath $_.FullName -Value ($t -replace '(<directoryBrowse\s+enabled\s*=\s*)"true"', '$1"false"') -Encoding UTF8
                    Ok "Fixed $($_.FullName)"
                }
            }
    }
    Ok "IIS: directory browsing off on $($sites.Count) site(s), server header removed, detailed errors local-only."
}

# Physical folders of every IIS site/virtual directory, plus the default C:\inetpub
function Get-WebRoots {
    $roots = @('C:\inetpub')
    if (Test-Path $AppCmd) {
        $roots += @(& $AppCmd list vdir /text:physicalPath 2>$null | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) })
    }
    return @($roots | Where-Object { Test-Path -LiteralPath $_ } | Sort-Object -Unique)
}

# CP-19 R2 Server "Removed ASPX web shell" (C:\inetpub\wwwroot\workorders\uploads\thumb.aspx): server-side scripts
# sitting in upload/image/temp folders, or pages that launch programs, are flagged for quarantine.
function Find-WebShells {
    $exts = '*.aspx', '*.ashx', '*.asmx', '*.asp', '*.php', '*.jsp', '*.jspx', '*.cshtml', '*.cfm', '*.pl', '*.cgi'
    $found = 0
    foreach ($root in Get-WebRoots) {
        foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -File -Include $exts -ErrorAction SilentlyContinue) {
            $inDrop = $f.FullName -match '(?i)\\(uploads?|images?|img|pics?|photos?|temp|tmp|files|media|attachments?|thumbs?|cache|assets)\\'
            $runs   = Select-String -LiteralPath $f.FullName -Pattern 'Process\.Start|ProcessStartInfo|System\.Diagnostics\.Process|cmd\.exe|powershell\.exe|WScript\.Shell|shell_exec|passthru|Runtime\.getRuntime' -Quiet -ErrorAction SilentlyContinue
            if (-not ($inDrop -or $runs)) { continue }
            $found++
            Err "Possible web shell: $($f.FullName)$(if ($inDrop) { '   [script in an upload/media folder]' })$(if ($runs) { '   [starts programs]' })"
            if (Ask "Quarantine $($f.Name)? (answer the forensics questions about it first)") { Move-ToQuarantine $f.FullName }
        }
    }
    if ($found -eq 0) { Ok 'No web shells found in the web folders.' }
}

# Every Verify check is filed under one of the scoring categories, and FAILs are totalled per category at the end
function Get-CheckCategory([string]$l) {
    switch -Regex ($l) {
        '(?i)screen saver|hosts file|LLMNR|WDigest|autologon|AlwaysInstall|share|Remote Desktop OFF|Remote Assistance' { return 'Uncategorized OS Settings' }
        '(?i)listener|WMI|sethc|utilman|web shell' { return 'Malware' }
        '(?i)console only|last signed' { return 'Local Policies' }
        '(?i)blank|has a password|now has a password|Guest|is (NOT )?an administrator' { return 'User Auditing' }
        '(?i)password|lockout|reversible|complexity' { return 'Account Policies' }
        '(?i)Firewall|Defender|SmartScreen|exclusion|ASR' { return 'Defensive Countermeasures' }
        '(?i)Windows Update|AUOptions' { return 'OS Updates' }
        '(?i)Simple TCP|Remote Registry|service' { return 'Service Auditing' }
        '(?i)SMB1|NLA|IIS|Chrome|Edge|LibreOffice|FTP' { return 'Application Security' }
        '(?i)Everyone|signing|anonymous SAM|console only|last signed|enumerated|elevation|Take Ownership|UAC|Ctrl' { return 'Local Policies' }
        default { return 'Uncategorized OS Settings' }
    }
}

# LibreOffice macro security ("Required Application Settings"): High, locked by policy + each user's own settings file
function Set-LibreOfficeSecurity {
    $pol = 'HKLM:\SOFTWARE\Policies\LibreOffice\org.openoffice.Office.Common\Security\Scripting\MacroSecurityLevel'
    Set-Reg $pol 'Value' '2' 'String'      # 0 low, 1 medium, 2 high, 3 very high
    Set-Reg $pol 'Final' 1                 # locked: users cannot lower it
    $n = 0
    foreach ($f in Get-ChildItem 'C:\Users\*\AppData\Roaming\LibreOffice\4\user\registrymodifications.xcu' -Force -ErrorAction SilentlyContinue) {
        $t = Get-Content -LiteralPath $f.FullName -Raw
        $t = [regex]::Replace($t, '<item oor:path="/org\.openoffice\.Office\.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel"[^\n]*?</item>\r?\n?', '')
        $t = $t.Replace('</oor:items>', '<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>2</value></prop></item>' + "`n</oor:items>")
        Set-Content -LiteralPath $f.FullName -Value $t -Encoding UTF8 -NoNewline
        $n++
    }
    Ok "LibreOffice: macro security High (locked by policy; $n user settings file(s) updated)."
}

# "Screen Locking": password-protected screen saver after 15 minutes for every user, including accounts created later
function Set-ScreenSaverLock {
    $vals = @{ ScreenSaveActive = '1'; ScreenSaverIsSecure = '1'; ScreenSaveTimeOut = '900' }
    $hives = @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
    $loaded = $false
    if (Test-Path 'C:\Users\Default\NTUSER.DAT') {
        reg load 'HKU\CP_Default' 'C:\Users\Default\NTUSER.DAT' 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $hives += 'Registry::HKEY_USERS\CP_Default'; $loaded = $true }
    }
    foreach ($h in $hives) {
        foreach ($k in $vals.Keys) { Set-Reg "$h\Software\Policies\Microsoft\Windows\Control Panel\Desktop" $k $vals[$k] 'String' }
    }
    if ($loaded) { [gc]::Collect(); Start-Sleep -Milliseconds 300; reg unload 'HKU\CP_Default' 2>$null | Out-Null }
    Ok "Screen saver lock: password-protected after 15 minutes for $($hives.Count) profile(s) (incl. the default for new users)."
}

# "Operating System Permissions": system folders and service programs that ordinary users can modify are a classic
# privilege-escalation hole (replace the file, wait for the service to run it as SYSTEM).
function Invoke-PermissionAudit {
    Step 'OPERATING SYSTEM PERMISSIONS (folders and service programs ordinary users can modify)'
    $weak = '^(Everyone|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users|BUILTIN\\Guests|NT AUTHORITY\\ANONYMOUS LOGON)$'
    $writeRights = 'FullControl|Modify|Write|CreateFiles|AppendData|ChangePermissions|TakeOwnership'
    $targets = [ordered]@{}
    foreach ($p in "$env:windir", "$env:windir\System32", "$env:ProgramFiles", "${env:ProgramFiles(x86)}", "$env:windir\System32\drivers\etc") { if ($p -and (Test-Path $p)) { $targets[$p] = 'system folder' } }
    foreach ($s in Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) {
        if (-not $s.PathName) { continue }
        $exe = if ($s.PathName -match '^\s*"([^"]+)"') { $Matches[1] } elseif ($s.PathName -match '^\s*(\S+\.exe)') { $Matches[1] } else { $null }
        if ($exe -and (Test-Path -LiteralPath $exe)) { $targets[$exe] = "program of service $($s.Name)" }
        # Unquoted path with spaces: C:\Program Files\App Dir\svc.exe can be hijacked by C:\Program.exe
        if ($s.PathName -notmatch '^\s*"' -and $s.PathName -match '^\s*([A-Za-z]:\\[^"]*?\s[^"]*?\.exe)') { Warn "Unquoted service path with spaces (hijackable): $($s.Name) -> $($s.PathName)" }
    }
    $found = 0
    foreach ($path in $targets.Keys) {
        try { $acl = Get-Acl -LiteralPath $path -ErrorAction Stop } catch { continue }
        $bad = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and -not $_.IsInherited -and "$($_.IdentityReference)" -match $weak -and "$($_.FileSystemRights)" -match $writeRights })
        if (-not $bad) { continue }
        $found++
        Err "$path ($($targets[$path])) can be modified by: $(($bad | ForEach-Object { "$($_.IdentityReference) [$($_.FileSystemRights)]" }) -join '; ')"
        if (Ask "Remove those write permissions from $path? (read access stays)") {
            try {
                foreach ($r in $bad) { [void]$acl.RemoveAccessRuleSpecific($r) }
                Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
                Ok "Fixed permissions on $path"
            } catch { Err "Could not change $path : $($_.Exception.Message)" }
        }
    }
    if ($found -eq 0) { Ok 'No system folder or service program is writable by ordinary users.' }
}

# Server 2022 has no winget: update the commonly scored apps from the vendors' own installers, and only run an installer
# whose digital signature is valid and from the expected publisher. Updates happen in place (default location).
function Update-AppsDirect {
    $installed = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName })
    $apps = @(
        @{ Name = 'Mozilla Firefox'; Match = '^Mozilla Firefox'; Signer = 'Mozilla Corporation'; Url = 'https://download.mozilla.org/?product=firefox-latest-ssl&os=win64&lang=en-US'; File = 'firefox-setup.exe'; Args = '/S' },
        @{ Name = 'Google Chrome'; Match = '^Google Chrome$'; Signer = 'Google LLC'; Url = 'https://dl.google.com/chrome/install/googlechromestandaloneenterprise64.msi'; File = 'chrome.msi'; Args = '' },
        @{ Name = 'Notepad++'; Match = '^Notepad\+\+'; Signer = 'Notepad\+\+|Don HO'; Url = 'github:notepad-plus-plus/notepad-plus-plus:Installer\.x64\.exe$'; File = 'npp-setup.exe'; Args = '/S' },
        @{ Name = 'WinSCP'; Match = '^WinSCP'; Signer = 'Martin Prikryl'; Url = 'https://sourceforge.net/projects/winscp/files/latest/download'; File = 'winscp-setup.exe'; Args = '/VERYSILENT /NORESTART /ALLUSERS' },
        # Wireshark's installer upgrades in place and leaves the installed Npcap alone with /S
        @{ Name = 'Wireshark'; Match = '^Wireshark'; Signer = 'Wireshark Foundation'; Url = 'https://2.na.dl.wireshark.org/win64/Wireshark-latest-x64.exe'; File = 'wireshark-setup.exe'; Args = '/S' },
        # WinMerge: if the signer check refuses it, update by hand from winmerge.org (Help > Check for updates)
        @{ Name = 'WinMerge'; Match = '^WinMerge'; Signer = 'WinMerge|Sawanaka'; Url = 'github:WinMerge/winmerge:-x64-Setup\.exe$'; File = 'winmerge-setup.exe'; Args = '/VERYSILENT /NORESTART /SP-' }
    )
    $dir = Join-Path $env:TEMP 'cp_app_updates'; New-Item -ItemType Directory -Force -Path $dir | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    foreach ($a in $apps) {
        if (-not ($installed | Where-Object { $_ -match $a.Match })) { continue }
        if (-not (Ask "Download the latest $($a.Name) from its official site and install it over the current one?")) { continue }
        $url = $a.Url
        try {
            if ($url -like 'github:*') {
                $parts = $url.Split(':')
                $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$($parts[1])/releases/latest" -UseBasicParsing -ErrorAction Stop
                $url = ($rel.assets | Where-Object { $_.name -match $parts[2] } | Select-Object -First 1).browser_download_url
                if (-not $url) { Warn "No installer found in the latest $($a.Name) release."; continue }
            }
            $out = Join-Path $dir $a.File
            Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing -ErrorAction Stop
        } catch { Warn "Download of $($a.Name) failed: $($_.Exception.Message)"; continue }
        if (-not (Test-Path $out)) { Warn "Download of $($a.Name) failed."; continue }
        $sig = Get-AuthenticodeSignature -FilePath $out
        if ($sig.Status -ne 'Valid' -or "$($sig.SignerCertificate.Subject)" -notmatch $a.Signer) {
            Err "$($a.Name) installer signature is not valid / not from $($a.Signer) - NOT running it."; Remove-Item $out -Force -ErrorAction SilentlyContinue; continue
        }
        if ($out -like '*.msi') { Start-Process msiexec.exe -ArgumentList "/i `"$out`" /qn /norestart" -Wait }
        else { Start-Process -FilePath $out -ArgumentList $a.Args -Wait }
        Ok "$($a.Name) updated (signed by $($sig.SignerCertificate.Subject))."
        Remove-Item $out -Force -ErrorAction SilentlyContinue
    }
    Warn '7-Zip (7-zip.org installer over the top, same folder), LibreOffice, OpenRocket and other apps: update with their own installer or Help > Check for updates.'
}

# IIS FTP server kept: anonymous logins only if the README wants them
function Set-IISFtp {
    if (-not (Test-Path $AppCmd)) { Warn 'FTP kept: in IIS Manager set FTP Authentication per the README and do not delete files in the FTP root.'; return }
    $ftpSites = @(& $AppCmd list site /text:name 2>$null | Where-Object { $_ } | Where-Object { (& $AppCmd list site "$_" /text:bindings 2>$null) -match 'ftp/' })
    if (-not $ftpSites) { Warn 'No IIS FTP site found.'; return }
    $anon = Ask 'Does the README say FTP must allow ANONYMOUS login?'
    foreach ($site in $ftpSites) {
        & $AppCmd set site "$site" "/ftpServer.security.authentication.anonymousAuthentication.enabled:$($anon.ToString().ToLower())" | Out-Null
        & $AppCmd set site "$site" '/ftpServer.security.authentication.basicAuthentication.enabled:true' | Out-Null
        & $AppCmd set site "$site" '/ftpServer.logFile.enabled:true' | Out-Null
        Ok "FTP site '$site': anonymous=$anon, basic auth on, logging on."
    }
    Warn 'FTP: requiring SSL needs a certificate - set it in IIS Manager only if the README asks. Never delete files in the FTP root.'
}

$HostsPath = "$env:windir\System32\drivers\etc\hosts"

# "The majority of Windows updates are installed": search, download and install through the Windows Update Agent
# (the same engine Settings uses), so it works on Server 2022 and Windows 11 without extra modules.
function Install-WindowsUpdates {
    try { $sess = New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop } catch { Warn "Windows Update Agent not available: $($_.Exception.Message)"; return }
    Write-Host 'Searching for missing updates (this can take several minutes)...' -ForegroundColor Yellow
    try { $res = $sess.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'") }
    catch { Warn "Update search failed (no network or WSUS policy?): $($_.Exception.Message)"; return }
    if ($res.Updates.Count -eq 0) { Ok 'No missing Windows updates.'; return }
    foreach ($u in $res.Updates) { Write-Host "  $($u.Title)" }
    if (-not (Ask "Download and install these $($res.Updates.Count) update(s) now? (accepts Microsoft's update license terms; may need a reboot)")) { return }
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $res.Updates) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
    try {
        $dl = $sess.CreateUpdateDownloader(); $dl.Updates = $coll; Write-Host 'Downloading...'; [void]$dl.Download()
        $in = $sess.CreateUpdateInstaller();  $in.Updates = $coll; Write-Host 'Installing...';  $r = $in.Install()
        $codes = @{ 2 = 'succeeded'; 3 = 'succeeded with errors'; 4 = 'failed'; 5 = 'aborted' }
        Ok "Windows Update: $($codes[[int]$r.ResultCode]) (code $($r.ResultCode)). Reboot required: $($r.RebootRequired)"
        if ($r.RebootRequired) { Warn 'Reboot when convenient, then run Windows Update again: some updates only appear after the first batch.' }
    } catch { Err "Windows Update install failed: $($_.Exception.Message)" }
}

# README: "the default web browser for all users ... should be the latest stable version of Google Chrome".
# Per-user choices are hash-protected, so the supported way is a default-associations file applied to every user
# at sign-in (DISM import for new profiles + the "Set a default associations configuration file" policy).
function Set-ChromeDefault {
    $chrome = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $chrome) { Err 'Google Chrome is not installed - the README requires it as the default browser. Install it from google.com/chrome.'; return }
    $xml = @'
<?xml version="1.0" encoding="UTF-8"?>
<DefaultAssociations>
  <Association Identifier=".htm" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier=".html" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier=".shtml" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier=".xht" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier=".xhtml" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier="http" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
  <Association Identifier="https" ProgId="ChromeHTML" ApplicationName="Google Chrome" />
</DefaultAssociations>
'@
    $f = 'C:\ProgramData\CP_DefaultAssociations.xml'
    Set-Content -Path $f -Value $xml -Encoding UTF8
    dism /online /Import-DefaultAppAssociations:$f | Out-Null
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DefaultAssociationsConfiguration' $f 'String'
    Set-Reg 'HKLM:\SOFTWARE\Policies\Google\Chrome' 'DefaultBrowserSettingEnabled' 1
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'DefaultBrowserSettingEnabled' 0
    Ok "Chrome set as the default browser for all users ($chrome); takes effect at each user's next sign-in."
    Warn 'Update Chrome to the latest stable: chrome://settings/help (or menu 13), and check Settings > Apps > Default apps after signing out/in.'
}

# Browser security settings are scored as "Application Security": pop-ups, Safe Browsing / SmartScreen,
# dangerous downloads, saved passwords. Enterprise policies enforce them for every user.
function Invoke-Browsers {
    Step 'APPLICATION SECURITY: BROWSERS + LIBREOFFICE'
    foreach ($b in @(@('HKLM:\SOFTWARE\Policies\Google\Chrome', 'Chrome'), @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'Edge'))) {
        $k = $b[0]
        Set-Reg $k 'SafeBrowsingProtectionLevel' 1
        Set-Reg $k 'DefaultPopupsSetting' 2
        Set-Reg $k 'DownloadRestrictions' 1
        Set-Reg $k 'PasswordManagerEnabled' 0
        Set-Reg $k 'PasswordLeakDetectionEnabled' 1
        Set-Reg $k 'MetricsReportingEnabled' 0
        Set-Reg $k 'SafeBrowsingExtendedReportingEnabled' 0
        Ok "$($b[1]): Safe Browsing on, pop-ups blocked, dangerous downloads blocked, no saved passwords."
    }
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenEnabled' 1
    Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'PreventSmartScreenPromptOverride' 1
    Set-ChromeDefault
    # Firefox reads policies.json from its install folder (registry policies would make it ignore this file)
    $ff = @'
{
  "policies": {
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "PopupBlocking": { "Default": true, "Locked": true },
    "EnableTrackingProtection": { "Value": true, "Locked": true, "Cryptomining": true, "Fingerprinting": true },
    "HttpsOnlyMode": "enabled",
    "OfferToSaveLogins": false,
    "PasswordManagerEnabled": false,
    "DisablePasswordReveal": true,
    "AppAutoUpdate": true,
    "Preferences": {
      "browser.safebrowsing.malware.enabled": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.phishing.enabled": { "Value": true, "Status": "locked" },
      "browser.safebrowsing.downloads.enabled": { "Value": true, "Status": "locked" },
      "xpinstall.whitelist.required": { "Value": true, "Status": "locked" },
      "dom.disable_open_during_load": { "Value": true, "Status": "locked" },
      "signon.rememberSignons": { "Value": false, "Status": "locked" }
    }
  }
}
'@
    $found = $false
    foreach ($dir in "$env:ProgramFiles\Mozilla Firefox", "${env:ProgramFiles(x86)}\Mozilla Firefox") {
        if (-not (Test-Path (Join-Path $dir 'firefox.exe'))) { continue }
        $dist = Join-Path $dir 'distribution'
        New-Item -ItemType Directory -Force -Path $dist | Out-Null
        Set-Content -Path (Join-Path $dist 'policies.json') -Value $ff -Encoding ASCII
        Ok "Firefox ($dir): pop-ups blocked, Safe Browsing on, add-on install warning, no saved passwords (locked)."
        $found = $true
    }
    if (-not $found) { Warn 'Firefox not found in Program Files - skipped (fine if it is not installed).' }
    Set-LibreOfficeSecurity
    Warn 'Restart open browsers so they load the policies (chrome://policy, edge://policy, about:policies to confirm).'
}

# Extra malware checks that the listener hunt cannot see
function Invoke-MalwareExtras {
    Step 'EXTRA MALWARE CHECKS (web shells, accessibility binaries, hosts file, WMI, firewall rules, Defender scan)'

    # 0. Web shells in IIS folders
    try { Find-WebShells } catch { Warn "Web shell scan failed: $($_.Exception.Message)" }

    # 1. Accessibility binaries replaced by cmd.exe/powershell.exe: the copy is still Microsoft-signed, so look at the
    #    file's internal OriginalFilename. (Genuine files have their own internal names - utilman2.exe, SR.exe,
    #    ScreenMagnifier.exe - so only a SHELL/TOOL name, or a broken signature, counts as replaced.)
    foreach ($b in 'sethc.exe', 'utilman.exe', 'osk.exe', 'narrator.exe', 'magnify.exe', 'displayswitch.exe', 'atbroker.exe') {
        $p = Join-Path "$env:windir\System32" $b
        if (-not (Test-Path $p)) { continue }
        $sig  = Get-AuthenticodeSignature -FilePath $p -ErrorAction SilentlyContinue
        $orig = (Get-Item $p -ErrorAction SilentlyContinue).VersionInfo.OriginalFilename
        $bad = ($sig.Status -ne 'Valid') -or ($orig -match '(?i)^(cmd|powershell|pwsh|explorer|taskmgr|regedit|mmc|conhost|wscript|cscript|mshta|rundll32)\.exe')
        if ($bad) {
            Err "$p looks REPLACED (signature=$($sig.Status), real name=$orig) - a sticky-keys style backdoor."
            if (Ask "Restore the original $b with System File Checker?") { sfc /scanfile=$p | Out-Null; Ok "sfc /scanfile=$p run - re-check after it finishes." }
        }
    }

    # 2. hosts file: anything beyond comments and localhost silently redirects sites
    if (Test-Path $HostsPath) {
        $odd = Get-Content $HostsPath | Where-Object { $_ -notmatch '^\s*(#|$)' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' }
        if ($odd) {
            Warn 'Unusual hosts file entries (possible redirects):'; $odd | ForEach-Object { "    $_" }
            if (Ask 'Reset the hosts file to the Windows default (original backed up to C:\CP_Logs)?') {
                Copy-Item $HostsPath (Join-Path $LogDir "hosts.$Stamp.bak") -Force
                (Get-Item $HostsPath).IsReadOnly = $false
                Set-Content -Path $HostsPath -Encoding ASCII -Value @('# Copyright (c) 1993-2009 Microsoft Corp.', '#', '# localhost name resolution is handled within DNS itself.', '#	127.0.0.1       localhost', '#	::1             localhost')
                ipconfig /flushdns | Out-Null
                Ok 'hosts file reset and DNS cache flushed.'
            }
        } else { Ok 'hosts file is clean.' }
    }

    # 3. WMI event subscriptions that run a command or script when something happens (fileless persistence)
    $cons = @()
    foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        $cons += @(Get-CimInstance -Namespace root\subscription -ClassName $cls -ErrorAction SilentlyContinue)
    }
    foreach ($c in $cons) {
        $what = if ($c.CommandLineTemplate) { $c.CommandLineTemplate } else { "$($c.ScriptingEngine): $($c.ScriptText)" }
        Err "WMI persistence: $($c.CimClass.CimClassName) '$($c.Name)' runs: $what"
        if (Ask "Remove WMI subscription '$($c.Name)' (consumer + its bindings)?") {
            try {
                Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue |
                    Where-Object { "$($_.Consumer)" -like "*$($c.Name)*" } | ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction Stop }
                Remove-CimInstance -InputObject $c -ErrorAction Stop
                Ok "Removed WMI consumer $($c.Name)"
            } catch { Err "Could not remove WMI consumer $($c.Name): $($_.Exception.Message) - remove it with Autoruns (WMI tab)." }
        }
    }
    if (-not $cons) { Ok 'No command/script WMI event consumers.' }

    # 4. Inbound firewall rules that let a program in an odd place listen (e.g. nc.exe in a user folder)
    #    (apps like Zoom/Teams legitimately live in AppData too - only disable what the README does not need)
    $rules = @{}
    Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue | ForEach-Object { $rules[$_.InstanceID] = $_ }
    $byProg = @{}
    foreach ($af in Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue) {
        if (-not $rules.ContainsKey($af.InstanceID)) { continue }
        $prog = [Environment]::ExpandEnvironmentVariables("$($af.Program)")
        if (-not $prog -or $prog -in 'Any', 'System') { continue }
        $leaf = Split-Path $prog -Leaf
        $oddPath = $prog -notmatch '(?i)^C:\\(Windows|Program Files|Program Files \(x86\))\\'
        if ($oddPath -or $leaf -match '(?i)^(nc|nc64|ncat|netcat|socat|bd|tini)\.exe$') {
            if (-not $byProg.ContainsKey($prog)) { $byProg[$prog] = @() }
            $byProg[$prog] += $rules[$af.InstanceID]
        }
    }
    # one question per program (Windows usually makes a TCP and a UDP rule for each)
    foreach ($prog in $byProg.Keys) {
        $rs = $byProg[$prog]
        Warn "Inbound ALLOW rule(s) '$(($rs.DisplayName | Select-Object -Unique) -join "', '")' let this program accept connections: $prog"
        if (Ask "Disable these $($rs.Count) rule(s)? (no if the README needs this program)") {
            foreach ($r in $rs) { try { Disable-NetFirewallRule -Name $r.Name -ErrorAction Stop } catch { Err "Could not disable '$($r.DisplayName)': $($_.Exception.Message)" } }
            Ok "Disabled $($rs.Count) inbound rule(s) for $prog"
        }
    }

    # 5. Defender quick scan (catches the easy malware the checks above miss)
    if ((Get-Command Start-MpScan -ErrorAction SilentlyContinue) -and (Ask 'Run a Microsoft Defender quick scan now (a few minutes)?')) {
        try {
            Update-MpSignature -ErrorAction SilentlyContinue
            $scanStart = Get-Date
            Start-MpScan -ScanType QuickScan -ErrorAction Stop
            # only what THIS scan found (the detection history also holds old, already-handled items)
            $t = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $scanStart } | Select-Object -First 15)
            if ($t) {
                $t | ForEach-Object { Err "Defender: $($_.ThreatID) $($_.Resources -join '; ')" }
                if (Ask 'Let Defender remove all active threats it found?') { Remove-MpThreat -ErrorAction SilentlyContinue; Ok 'Defender threat removal run.' }
            } else { Ok 'Defender quick scan found nothing.' }
        } catch { Warn "Defender scan failed: $($_.Exception.Message)" }
    }
}

$ProhibitedRx = '(?i)wireshark|npcap|winpcap|ccleaner|bittorrent|utorrent|qbittorrent|vuze|frostwire|limewire|tightvnc|realvnc|ultravnc|tigervnc|' +
                'windirstat|wildtangent|burp ?suite|jellyfin|\bnmap\b|zenmap|angry ?ip|\bcain\b|john the ripper|hashcat|ophcrack|l0phtcrack|brutus|' +
                '\bthc-hydra\b|\bhydra\b|metasploit|netbus|subseven|\btini\b|goose|\bcursor\b|tic ?tac ?toe|\bsteam\b|epic games|minecraft|roblox|' +
                'solitaire|candy ?crush|teamviewer|anydesk|ammyy|radmin|logmein|keylogger|revo uninstaller|advanced systemcare|driver booster|' +
                'iobit|mcafee webadvisor|tor browser|shareit|kazaa|\bemule\b|nicehash|\bxmrig\b|' +
                '\bhfs\b|http file server|pinball|space cadet|minesweeper|sharphound|bloodhound|rubeus|powerview|' +
                'kerbrute|lazagne|seatbelt|winpeas|impacket|\bchisel\b|ngrok|advanced ip scanner|netscan|softperfect|' +
                'mimikatz|adexplorer|pingcastle|adrecon|dsinternals|secretsdump|responder|crackmapexec|netexec|purple ?knight|ldapdomaindump'
function Invoke-Software {
    Step 'PROHIBITED SOFTWARE'
    if ([string]::IsNullOrWhiteSpace($ProhibitedRx)) { Err 'Internal error: prohibited-software list is empty (an empty pattern matches EVERYTHING). Aborting this step.'; return }
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
    # SystemComponent=1 entries are hidden MSI sub-parts (e.g. 10+ "Python 3.x ..." pieces) - uninstall the parent product instead
    $found = Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and $_.DisplayName -match $ProhibitedRx -and $_.DisplayName -notmatch $script:RequiredSoftwareRx }
    Write-Host "Kept (README business software): $(@(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match $script:RequiredSoftwareRx -and $_.SystemComponent -ne 1 } | ForEach-Object DisplayName | Select-Object -Unique) -join ', ')" -ForegroundColor Green
    foreach ($a in $found) {
        Write-Host "`n$($a.DisplayName) $($a.DisplayVersion)  [$($a.InstallLocation)]" -ForegroundColor Yellow
        if (-not (Ask "Uninstall $($a.DisplayName)? (no if the README requires it)")) { continue }
        $cmd = $a.QuietUninstallString; if (-not $cmd) { $cmd = $a.UninstallString }
        if (-not $cmd) { Warn 'No uninstall command registered - remove it via Programs and Features.'; continue }
        if ($cmd -match '(?i)msiexec') {
            $guid = [regex]::Match($cmd, '\{[0-9A-Fa-f\-]+\}').Value
            if (-not $guid) { Warn "No product code in '$cmd' - use Programs and Features."; continue }
            Start-Process msiexec.exe -ArgumentList "/x $guid /qn /norestart" -Wait
        } else {
            Warn 'The uninstaller may open a window - click through it.'
            Start-Process cmd.exe -ArgumentList "/c `"$cmd`"" -Wait
        }
        Ok "Uninstall run for $($a.DisplayName)"
    }
    # Store / AppX apps (Win11-style images: WildTangent, games, Jellyfin...)
    if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {
        foreach ($p in Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { ($_.Name -match $ProhibitedRx -or $_.Name -match '(?i)xbox|solitaire|candycrush|king\.com|wildtangent') -and $_.Name -notmatch $script:RequiredSoftwareRx }) {
            if (Ask "Remove app package $($p.Name)?") { Remove-AppxPackage -Package $p.PackageFullName -AllUsers -ErrorAction SilentlyContinue; Ok "Removed $($p.Name)" }
        }
    }
    # Windows optional features that are servers in disguise
    foreach ($f in 'TelnetClient', 'TFTP', 'SimpleTCP', 'SMB1Protocol', 'MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2') {
        $st = Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue
        if ($st -and $st.State -eq 'Enabled') { Disable-WindowsOptionalFeature -Online -FeatureName $f -NoRestart | Out-Null; Ok "Disabled feature $f" }
    }
    # Portable programs that are not "installed" (CCleaner64.exe or GooseDesktop on a desktop, etc.)
    Write-Host "`nLoose executables / archives in user folders and C:\ :" -ForegroundColor Yellow
    $roots = @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) + 'C:\', 'C:\ProgramData', 'C:\Program Files', 'C:\Program Files (x86)'
    $loose = foreach ($r in $roots) {
        $depth = 0; if ($r -match '(?i)^C:\\Users\\') { $depth = 4 } elseif ($r -match '(?i)Program Files') { $depth = 1 }
        Get-ChildItem -LiteralPath $r -Recurse -Depth $depth -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '(?i)\\AppData\\Local\\(Microsoft|Packages|Temp\\.*\.tmp)' -and
                           $_.FullName -notmatch '(?i)\\(Wireshark|Npcap)\\' -and $_.Name -notmatch $script:RequiredSoftwareRx -and
                           ($_.Name -match $ProhibitedRx -or $_.Name -match '(?i)^(nc|nc64|ncat|netcat|socat|mimikatz|pwdump|wce|procdump|psexec)\.exe$') }
    }
    foreach ($f in ($loose | Sort-Object FullName -Unique)) {
        Write-Host "  $($f.FullName)"
        if (Ask "  Quarantine $($f.Name)?") {
            $proc = Get-Process | Where-Object { $_.Path -eq $f.FullName }
            $proc | Stop-Process -Force -ErrorAction SilentlyContinue
            Move-ToQuarantine $f.FullName
        }
    }
    # Portable tools ship as folders (C:\hashcat-6.2.6, C:\HFS, SpaceCadetPinball, GooseDesktop...): match folder
    # names against the same prohibited list. Program Files is left to the uninstallers above.
    $fRoots = @('C:\Users\*\*', 'C:\Users\*\*\*', 'C:\Users\*\*\*\*', 'C:\', 'C:\ProgramData', 'C:\Tools')
    $folders = Get-ChildItem $fRoots -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch '(?i)\\AppData\\|^C:\\(Windows|Program Files|Program Files \(x86\)|ProgramData\\Microsoft)(\\|$)' -and
                       $_.Name -notmatch $script:RequiredSoftwareRx -and
                       ($_.Name -match $ProhibitedRx -or $_.Name -match '(?i)^(netcat|nc|ncat|tini|brutus|cain|hashcat.*|hfs.*|pinball.*|spacecadet.*|sharphound.*|bloodhound.*|mimikatz.*)$') }
    foreach ($d in ($folders | Sort-Object FullName -Unique)) {
        if (Ask "Folder $($d.FullName) looks like prohibited software. Quarantine the whole folder?") {
            Get-Process | Where-Object { $_.Path -like "$($d.FullName)\*" } | Stop-Process -Force -ErrorAction SilentlyContinue
            Move-ToQuarantine $d.FullName
        }
    }
}

function Invoke-Files {
    Step 'PROHIBITED FILES'
    $skip = @($script:KeptShares + (Get-SmbShare | Where-Object { $_.Name -notmatch '^(ADMIN\$|IPC\$|[A-Z]\$|print\$)$' } | ForEach-Object { $_.Path })) | Where-Object { $_ } | Sort-Object -Unique
    function Test-InShare($p) { foreach ($s in $skip) { if ($p -like "$s\*") { return $true } }; return $false }
    # The README lists passwords and forensics questions hold answers: never offer them (or the scoring client) for deletion
    function Test-Protected($p) { return ($p -match ('(?i)readme|forensic|\\(' + 'Cyber' + 'Patriot|CCS|CP19)\\|scoring ?report')) }
    $media = 'mp3', 'mp4', 'wav', 'wma', 'ogg', 'flac', 'aac', 'm4a', 'avi', 'mkv', 'mov', 'wmv', 'flv', 'mpg', 'mpeg', 'm4v', '3gp', 'webm', 'mid', 'midi'
    $mf = Get-ChildItem 'C:\Users' -Recurse -File -Force -ErrorAction SilentlyContinue |
          Where-Object { $media -contains $_.Extension.TrimStart('.').ToLower() -and $_.FullName -notmatch '(?i)\\AppData\\' }
    $mf | Select-Object -ExpandProperty FullName | Out-File (Join-Path $LogDir 'media_files.txt')
    if ($mf) {
        $mf | Group-Object DirectoryName | ForEach-Object { '{0,4}  {1}' -f $_.Count, $_.Name }
        if (Ask 'Delete these media files (no if the README says any are work files)?') {
            foreach ($f in $mf) { if (Test-Protected $f.FullName) { continue }; if (Test-InShare $f.FullName) { Warn "Inside a share, NOT deleted: $($f.FullName)"; continue }; Remove-Item -LiteralPath $f.FullName -Force; Ok "Deleted $($f.FullName)" }
        }
    } else { Ok 'No media files under C:\Users.' }

    # Plain-text files with passwords ("Removed plain text file with passwords in it")
    Write-Host "`nText files mentioning passwords:" -ForegroundColor Yellow
    # every data folder on C: (not Windows / Program Files), so a password list in a share or C:\Backup is found too
    $dataRoots = @('C:\Users') + @(Get-ChildItem 'C:\' -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch '^(Users|Windows|Program Files|Program Files \(x86\)|\$Recycle\.Bin|System Volume Information|Recovery|PerfLogs|Config\.Msi|\$WinREAgent|ProgramData)$' } | ForEach-Object { $_.FullName })
    # Competition feedback: scanning every .log/.xml/.ini for the word "password" listed hundreds of Microsoft files.
    # Now: in people's own folders (Desktop, Documents, Downloads, Public...) any file mentioning passwords is listed;
    # everywhere else a file must really look like a credential (password: x, user=.. pass=.., card/SSN), Microsoft and
    # setup folders are skipped, and files owned by TrustedInstaller or SYSTEM (shipped by Windows) are skipped.
    $skipDirs = '(?i)\\(AppData|Windows\.old|\$Windows\.~BT|\$Windows\.~WS|\$GetCurrent|\$SysReset|ESD|Microsoft|WindowsApps|Packages|node_modules|\.git|Intel|AMD|NVIDIA|OneDriveTemp|MSOCache|Drivers|SYSVOL|NTDS|inetpub\\(logs|history|temp|custerr)|Windows Kits|Reference Assemblies)\\'
    $personal = '(?i)^C:\\Users\\[^\\]+\\(Desktop|Documents|Downloads|Pictures|Music|Videos|Favorites|OneDrive[^\\]*)\\|^C:\\Users\\Public\\'
    $weak     = 'password|passwd|pwd\s*[:=]|credit card|social security|\bssn\b'
    $strong   = '(?im)\b(pass(word)?|passwd|pwd|pw)\b\s*[:=]\s*\S|\b(user(name)?|login|account)\b\s*[:=].*\b(pass(word)?|passwd|pwd)\b|credit ?card\s*(no|number|#)?\s*[:=]|\b(ssn|social security( number)?)\b\s*[:=]|\b\d{3}-\d{2}-\d{4}\b'
    $txt = Get-ChildItem -LiteralPath $dataRoots -Recurse -File -Force -Include *.txt, *.csv, *.rtf, *.md, *.log, *.ini, *.xml, *.conf, *.cfg, *.bak -ErrorAction SilentlyContinue |
           Where-Object { $_.FullName -notmatch $skipDirs -and $_.Length -lt 2MB }
    $hits = @(foreach ($t in $txt) {
        if ($t.FullName -match $personal) { $pat = $weak } else { $pat = $strong }
        if (-not (Select-String -LiteralPath $t.FullName -Pattern $pat -Quiet -ErrorAction SilentlyContinue)) { continue }
        if ($t.FullName -notmatch $personal) {
            $own = ''; try { $own = (Get-Acl -LiteralPath $t.FullName -ErrorAction Stop).Owner } catch {}
            if ($own -match '(?i)TrustedInstaller|\\SYSTEM$') { continue }
        }
        $t
    })
    $hits = @($hits | Where-Object { -not (Test-Protected $_.FullName) })
    if ($hits.Count -eq 0) { Ok 'No plain-text password files found.' }
    else { $hits | ForEach-Object { "    $($_.FullName)" } }
    if ($hits.Count -and -not (Ask "$($hits.Count) file(s) above may hold passwords. Go through them one by one (shows the first lines, asks before each delete)?")) { $hits = @() }
    foreach ($h in $hits) {
        Write-Host "  $($h.FullName)"
        Get-Content -LiteralPath $h.FullName -TotalCount 5 -ErrorAction SilentlyContinue | ForEach-Object { "      $_" }
        $q = '  Delete this file?'
        if (Test-InShare $h.FullName) { $q = '  This file is INSIDE A SHARE. Delete it only if it is clearly a list of passwords (not a business document). Delete?' }
        if (Ask $q) { Remove-Item -LiteralPath $h.FullName -Force; Ok "Deleted $($h.FullName)" }
    }

    # Exploit / attack scripts (CP19 Windows 11 "Remove shellshock exploit script": C:\Users\sofia\Downloads\shellshock-exploit.py)
    Write-Host "`nScripts that look like exploits or backdoors:" -ForegroundColor Yellow
    $scr = Get-ChildItem 'C:\Users' -Recurse -File -Force -Include *.py, *.sh, *.ps1, *.psm1, *.bat, *.cmd, *.vbs, *.js, *.pl, *.rb, *.php, *.hta -ErrorAction SilentlyContinue |
           Where-Object { $_.FullName -notmatch '(?i)\\AppData\\' -and $_.Length -lt 2MB }
    foreach ($f in @($scr | Where-Object { -not (Test-Protected $_.FullName) })) {
        if ($f.Name -notmatch '(?i)exploit|shellshock|payload|revshell|reverse|backdoor|keylog|hack|crack|bind.?shell|rootkit') { continue }
        if (Test-InShare $f.FullName) { Warn "Inside a share - review only: $($f.FullName)"; continue }
        Write-Host "  $($f.FullName)"
        if (Ask '  Delete this script?') { Remove-Item -LiteralPath $f.FullName -Force; Ok "Deleted $($f.FullName)" }
    }
    # Everything else is only listed: open each one and judge it yourself (a backdoor can have an innocent name).
    $scr | Where-Object { $_.Name -notmatch '(?i)exploit|shellshock|payload|revshell|reverse|backdoor|keylog|hack|crack|bind.?shell|rootkit' } |
        Select-Object -ExpandProperty FullName | Tee-Object -FilePath (Join-Path $LogDir 'scripts_to_review.txt') | ForEach-Object { Write-Host "  review: $_" }

    # Archives of hacking tools (CP18 Server 2019 "Removed Brutus password cracker archive")
    # Skip the big system trees BEFORE recursing (filtering afterwards still walks all of C:\Windows - minutes).
    $arcRoots = @(Get-ChildItem 'C:\' -Directory -Force -ErrorAction SilentlyContinue |
                  Where-Object { $_.Name -notmatch '^(Windows|Program Files|Program Files \(x86\)|\$Recycle\.Bin|System Volume Information|Recovery|PerfLogs|Config\.Msi|\$WinREAgent)$' } |
                  ForEach-Object { $_.FullName })
    $arcFiles = @(Get-ChildItem 'C:\' -File -Force -ErrorAction SilentlyContinue) +
                @(Get-ChildItem -LiteralPath $arcRoots -Recurse -Depth 5 -File -Force -Include *.zip, *.7z, *.rar, *.tar, *.gz, *.iso, *.msi, *.exe -ErrorAction SilentlyContinue)
    $arc = $arcFiles |
           Where-Object { $_.FullName -notmatch '(?i)\\(AppData|Windows|Program Files|Program Files \(x86\)|ProgramData\\Microsoft)\\' -and
                          $_.Name -match '(?i)crack|hack|brutus|hydra|darknet|exploit|keylog|\brat\b|nmap|wireshark|metasploit|\bcain\b|ripper|hashcat|ophcrack|pyrdp|backdoor|payload|revshell|webshell|torrent|mimikatz|sharphound|bloodhound|rubeus|powerview|kerbrute|lazagne|seatbelt|winpeas|impacket|\bhfs\b' }
    foreach ($a in $arc) {
        if ((Test-InShare $a.FullName) -or (Test-Protected $a.FullName)) { continue }
        if ($a.Name -match $script:RequiredSoftwareRx) { Warn "README business software installer, kept: $($a.FullName)"; continue }
        if (Ask "Delete $($a.FullName)?") { Remove-Item -LiteralPath $a.FullName -Force; Ok "Deleted $($a.FullName)" }
    }

    # Domain controller leftovers from the migration contractor: copies of the AD database (ntds.dit, IFM media,
    # SYSTEM/SECURITY hive dumps hold every password hash) and exported zone files (the hostname list the README
    # says must not leave the company). The live files in C:\Windows\NTDS and C:\Windows\System32\dns are skipped.
    if ($script:IsDC) {
        Write-Host "`nCopies of the AD database, registry hives or DNS zone exports:" -ForegroundColor Yellow
        $dcRoots = @('C:\Users') + @($arcRoots | Where-Object { $_ -notmatch '(?i)^C:\\Users$' })
        $dcHits = Get-ChildItem -LiteralPath $dcRoots -Recurse -Depth 6 -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '(?i)^C:\\Windows\\|\\AppData\\Local\\Microsoft\\' -and
                           ($_.Name -match '(?i)^ntds\.(dit|jfm)$|^(SYSTEM|SECURITY|SAM)(\.(hiv|hive|save|bak|reg))?$|\.zone$|^(afa\.internal|_msdcs).*\.(dns|txt|bak|csv)$|zone.?(dump|export|transfer)' -or
                            $_.FullName -match '(?i)\\(Active Directory|registry)\\(ntds\.dit|SYSTEM|SECURITY)$') }
        foreach ($h in $dcHits) {
            if (Test-Protected $h.FullName) { continue }
            Err "  $($h.FullName)  ($([math]::Round($h.Length / 1KB)) KB, $($h.LastWriteTime))"
            if (Ask '  Delete this copy? (answer any forensics question about it first)') { Remove-Item -LiteralPath $h.FullName -Force; Ok "Deleted $($h.FullName)" }
        }
        if (-not $dcHits) { Ok 'No stray ntds.dit / hive / zone-file copies found.' }
    }
}

function Invoke-Backdoors {
    Step 'BACKDOORS (answer forensics about ports/processes BEFORE this)'
    if (-not (Ask 'Kill suspicious listeners and quarantine their files now?')) { return }
    $safeName = '^(System|Idle|svchost|lsass|services|wininit|spoolsv|dns|ntfrs|dfsrs|ismserv|Microsoft\.ActiveDirectory\.WebServices|inetinfo|w3wp|sqlservr|ccs.*|MsMpEng|TermService|winlogon|smss|csrss)$'
    $badName  = '^(nc|nc64|ncat|netcat|socat|bd|mfc|tini|backdoor|shell|rev|revshell|payload|meterpreter|plink|chisel|ngrok)$'
    $seen = @{}
    foreach ($c in Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue) {
        $procId = $c.OwningProcess
        if ($seen.ContainsKey($procId) -or $procId -le 4) { continue }; $seen[$procId] = $true
        $p = Get-Process -Id $procId -ErrorAction SilentlyContinue; if (-not $p) { continue }
        if ($p.ProcessName -match $safeName -and $p.ProcessName -notmatch $badName) { continue }
        $path = $p.Path
        if (-not $path) { $path = (Get-CimInstance Win32_Process -Filter "ProcessId=$procId").ExecutablePath }
        $sig = $null; if ($path) { $sig = (Get-AuthenticodeSignature -FilePath $path -ErrorAction SilentlyContinue).Status }
        $odd = ($path -and $path -notmatch '(?i)^C:\\(Windows|Program Files|Program Files \(x86\))\\')
        $unsignedSys = ($path -match '(?i)^C:\\Windows\\' -and $sig -ne 'Valid')        # mfc.exe planted in System32
        if (-not ($p.ProcessName -match $badName -or $odd -or $unsignedSys)) { continue }
        Write-Host "`nSuspicious listener: $($p.ProcessName) pid $procId port $($c.LocalPort)  path=$path  signature=$sig" -ForegroundColor Red
        $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId=$procId").CommandLine; Write-Host "  cmd: $cmd"
        if (-not (Ask "Kill pid $procId and quarantine $path?")) { continue }
        # Services / tasks that would restart it
        # Match the full path (or the bare file name as a whole word) - a plain "*nc.exe*" would also hit "...sync.exe"
        $leafRx = '(^|[\\"\s])' + [regex]::Escape((Split-Path $path -Leaf)) + '($|["\s])'
        Get-CimInstance Win32_Service | Where-Object { $_.PathName -and ($_.PathName -like "*$path*" -or $_.PathName -match $leafRx) } | ForEach-Object {
            Stop-Service -Name $_.Name -Force -ErrorAction SilentlyContinue; Set-Service -Name $_.Name -StartupType Disabled -ErrorAction SilentlyContinue
            sc.exe delete $_.Name | Out-Null; Ok "Removed service $($_.Name) that ran it"
        }
        Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $ex = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' '; $ex -like "*$path*" -or $ex -match $leafRx } | ForEach-Object {
            Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -Confirm:$false; Ok "Removed scheduled task $($_.TaskPath)$($_.TaskName)"
        }
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        Move-ToQuarantine $path
    }

    Step 'PERSISTENCE REPORT (services, scheduled tasks, Run keys, startup folders)'
    $oddRx = '(?i)\\Users\\|\\Temp\\|\\ProgramData\\(?!Microsoft)|\\AppData\\|\\Public\\|\bnc(64)?\.exe|ncat|netcat|powershell.*-e(nc|ncodedcommand)?\s|mshta|regsvr32.*http|rundll32.*http|bitsadmin|certutil.*-urlcache'
    $rep = Join-Path $LogDir 'persistence.txt'; '' | Out-File $rep
    Get-CimInstance Win32_Service | Where-Object { $_.PathName -match $oddRx } | ForEach-Object {
        "SERVICE  $($_.Name)  $($_.State)  $($_.PathName)" | Tee-Object -FilePath $rep -Append
        if (Ask "  Stop and disable service $($_.Name)?") { Stop-Service $_.Name -Force -ErrorAction SilentlyContinue; Set-Service $_.Name -StartupType Disabled -ErrorAction SilentlyContinue; Ok "Disabled $($_.Name)" }
    }
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' } | ForEach-Object {
        $act = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
        "TASK  $($_.TaskPath)$($_.TaskName)  [$($_.State)]  $act" | Tee-Object -FilePath $rep -Append
        if ($act -match $oddRx -and (Ask "  Remove task $($_.TaskName)?")) { Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -Confirm:$false; Ok "Removed task $($_.TaskName)" }
    }
    foreach ($rk in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
        $it = Get-ItemProperty $rk -ErrorAction SilentlyContinue; if (-not $it) { continue }
        foreach ($prop in $it.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }) {
            "RUNKEY  $rk  $($prop.Name) = $($prop.Value)" | Tee-Object -FilePath $rep -Append
            if ($prop.Value -match $oddRx -and (Ask "  Remove Run entry $($prop.Name)?")) { Remove-ItemProperty -Path $rk -Name $prop.Name; Ok "Removed $($prop.Name)" }
        }
    }
    Get-ChildItem 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp', 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' -File -ErrorAction SilentlyContinue |
        Where-Object Name -ne 'desktop.ini' | ForEach-Object { "STARTUP  $($_.FullName)" | Tee-Object -FilePath $rep -Append }
    # Accessibility-binary hijacks (sethc/utilman replaced by cmd)
    foreach ($b in 'sethc.exe', 'utilman.exe', 'osk.exe', 'narrator.exe', 'magnify.exe') {
        $ifeo = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$b"
        $dbg = (Get-ItemProperty $ifeo -Name Debugger -ErrorAction SilentlyContinue).Debugger
        if ($dbg) { Warn "IFEO debugger on $b -> $dbg"; if (Ask "Remove it?") { Remove-ItemProperty $ifeo -Name Debugger; Ok "Removed IFEO $b" } }
    }
    Ok "Persistence report: $rep"
}

function Invoke-CIS {
    Step 'CIS WINDOWS SERVER 2022 LEVEL 1 EXTRAS (member/standalone server profile)'
    Get-ServiceAnswers
    $role = 'MS'; if ($script:IsDC) { $role = 'DC' }

    # --- 2.2 User Rights Assignment: CIS values for rights that do not break a CP19 image ---
    $L = Export-SecPolicy
    $rights = [ordered]@{
        SeTrustedCredManAccessPrivilege = ''                                   # 2.2.1  No One
        SeTcbPrivilege                  = ''                                   # 2.2.3  No One
        SeIncreaseQuotaPrivilege        = '*S-1-5-32-544,*S-1-5-19,*S-1-5-20'  # 2.2.6
        SeBackupPrivilege               = '*S-1-5-32-544'                      # 2.2.10
        SeSystemtimePrivilege           = '*S-1-5-32-544,*S-1-5-19'            # 2.2.11
        SeTimeZonePrivilege             = '*S-1-5-32-544,*S-1-5-19'            # 2.2.12
        SeCreatePagefilePrivilege       = '*S-1-5-32-544'                      # 2.2.13
        SeCreateTokenPrivilege          = ''                                   # 2.2.14
        SeCreateGlobalPrivilege         = '*S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6'   # 2.2.15
        SeCreatePermanentPrivilege      = ''                                   # 2.2.16
        SeDebugPrivilege                = '*S-1-5-32-544'                      # 2.2.19
        SeDenyBatchLogonRight           = '*S-1-5-32-546'                      # 2.2.22 Guests
        SeDenyServiceLogonRight         = '*S-1-5-32-546'                      # 2.2.23 Guests
        SeDenyInteractiveLogonRight     = '*S-1-5-32-546'                      # 2.2.24 Guests
        SeDenyNetworkLogonRight         = '*S-1-5-32-546'                      # 2.2.21 Guests
        SeRemoteShutdownPrivilege       = '*S-1-5-32-544'                      # 2.2.29
        SeAuditPrivilege                = '*S-1-5-19,*S-1-5-20'                # 2.2.30
        SeImpersonatePrivilege          = '*S-1-5-32-544,*S-1-5-19,*S-1-5-20,*S-1-5-6'   # 2.2.31
        SeIncreaseBasePriorityPrivilege = '*S-1-5-32-544,*S-1-5-90-0'          # 2.2.32
        SeLoadDriverPrivilege           = '*S-1-5-32-544'                      # 2.2.33
        SeLockMemoryPrivilege           = ''                                   # 2.2.34
        SeSecurityPrivilege             = '*S-1-5-32-544'                      # 2.2.37
        SeRelabelPrivilege              = ''                                   # 2.2.38
        SeSystemEnvironmentPrivilege    = '*S-1-5-32-544'                      # 2.2.39
        SeManageVolumePrivilege         = '*S-1-5-32-544'                      # 2.2.40
        SeProfileSingleProcessPrivilege = '*S-1-5-32-544'                      # 2.2.41
        SeSystemProfilePrivilege        = '*S-1-5-32-544,*S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420'  # 2.2.42 (+WdiServiceHost)
        SeAssignPrimaryTokenPrivilege   = '*S-1-5-19,*S-1-5-20'                # 2.2.43
        SeRestorePrivilege              = '*S-1-5-32-544'                      # 2.2.44
        SeShutdownPrivilege             = '*S-1-5-32-544'                      # 2.2.45
        SeTakeOwnershipPrivilege        = '*S-1-5-32-544'                      # 2.2.47
    }
    if ($role -eq 'MS') {
        $rights['SeNetworkLogonRight']           = '*S-1-5-32-544,*S-1-5-11'   # 2.2.2 Administrators, Authenticated Users
        $rights['SeCreateSymbolicLinkPrivilege'] = '*S-1-5-32-544'             # 2.2.17
        $rights['SeEnableDelegationPrivilege']   = ''                          # 2.2.28 No One
    } else {
        $rights['SeNetworkLogonRight']           = '*S-1-5-32-544,*S-1-5-11,*S-1-5-9'
        $rights['SeMachineAccountPrivilege']     = '*S-1-5-32-544'
        $rights['SeEnableDelegationPrivilege']   = '*S-1-5-32-544'
    }
    # Remote Desktop must keep working when the README needs it (CIS 2.2.7: Administrators, Remote Desktop Users)
    if ($script:KeepRDP) { $rights['SeRemoteInteractiveLogonRight'] = '*S-1-5-32-544,*S-1-5-32-555' }
    if ($script:KeepIIS) { $rights['SeImpersonatePrivilege'] += ',*S-1-5-32-568' }      # IIS_IUSRS (CIS allows when IIS is installed)
    foreach ($k in @($rights.Keys)) {
        $want = @($rights[$k] -split ',' | Where-Object { $_ })
        # Keep service identities that are already there (NT SERVICE\*, IIS APPPOOL\*, Hyper-V VMs): removing
        # them breaks SQL Server, IIS app pools or Hyper-V, and they are never people.
        $cur = Get-InfValue $L 'Privilege Rights' $k
        if ($cur) { $want += @($cur -split ',' | Where-Object { $_ -match '^\*S-1-5-(80|82|83)-' }) }
        Set-InfValue $L 'Privilege Rights' $k (($want | Select-Object -Unique) -join ',')
    }
    Import-SecPolicy $L 'USER_RIGHTS'
    Ok 'User rights set to CIS values (no individual accounts hold privileged rights).'

    # --- 2.3 Security Options not already set elsewhere ---
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $wl  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $net = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $srv = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    Set-Reg $sys 'NoConnectedUser' 3                       # 2.3.1.1 Block Microsoft accounts
    Set-Reg $lsa 'CrashOnAuditFail' 0                      # 2.3.2.2
    Set-Reg $wl  'AllocateDASD' '0' 'String'               # 2.3.4.1 only Administrators format removable media
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1  # 2.3.4.2
    Set-Reg $net 'RequireSignOrSeal' 1; Set-Reg $net 'SealSecureChannel' 1; Set-Reg $net 'SignSecureChannel' 1   # 2.3.6.1-3
    Set-Reg $net 'DisablePasswordChange' 0; Set-Reg $net 'MaximumPasswordAge' 30; Set-Reg $net 'RequireStrongKey' 1 # 2.3.6.4-6
    Set-Reg $sys 'LegalNoticeCaption' 'Authorized use only' 'String'                                                 # 2.3.7.5
    Set-Reg $sys 'LegalNoticeText' 'This system is for authorized users only. Activity may be monitored and reported.' 'String'  # 2.3.7.4
    Set-Reg $wl  'CachedLogonsCount' '4' 'String'          # 2.3.7.6
    Set-Reg $wl  'PasswordExpiryWarning' 14                # 2.3.7.7
    Set-Reg $wl  'ScRemoveOption' '1' 'String'             # 2.3.7.9 lock on smart card removal
    Set-Reg $srv 'AutoDisconnect' 15                       # 2.3.9.1
    Set-Reg $srv 'enableforcedlogoff' 1                    # 2.3.9.4
    Set-Reg $srv 'SMBServerNameHardeningLevel' 1           # 2.3.9.5
    Set-Reg $srv 'NullSessionPipes' ([string[]]@('')) 'MultiString'    # 2.3.10.7 (none)
    Set-Reg $srv 'NullSessionShares' ([string[]]@('')) 'MultiString'   # 2.3.10.12 (none)
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths' 'Machine' ([string[]]@('System\CurrentControlSet\Control\ProductOptions', 'System\CurrentControlSet\Control\Server Applications', 'Software\Microsoft\Windows NT\CurrentVersion')) 'MultiString'  # 2.3.10.8
    if ($role -eq 'MS') { Set-Reg $lsa 'RestrictRemoteSAM' 'O:BAG:BAD:(A;;RC;;;BA)' 'String' }  # 2.3.10.11
    Set-Reg $lsa 'ForceGuest' 0                            # 2.3.10.13 classic sharing model
    Set-Reg $lsa 'UseMachineId' 1                          # 2.3.11.1
    Set-Reg "$lsa\MSV1_0" 'AllowNullSessionFallback' 0     # 2.3.11.2
    Set-Reg "$lsa\pku2u" 'AllowOnlineID' 0                 # 2.3.11.3
    Set-Reg "$sys\Kerberos\Parameters" 'SupportedEncryptionTypes' 2147483640   # 2.3.11.4 AES only
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1   # 2.3.11.8
    Set-Reg "$lsa\MSV1_0" 'NTLMMinClientSec' 537395200     # 2.3.11.9 NTLMv2 + 128-bit
    Set-Reg "$lsa\MSV1_0" 'NTLMMinServerSec' 537395200     # 2.3.11.10
    Set-Reg $sys 'ShutdownWithoutLogon' 0                  # 2.3.13.1
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel' 'ObCaseInsensitive' 1   # 2.3.15.1
    Set-Reg $sys 'EnableSecureUIAPaths' 1                  # 2.3.17.6
    Set-Reg $sys 'EnableVirtualization' 1                  # 2.3.17.8
    Ok 'CIS security options applied.'

    # --- 9 Firewall: inbound blocked by default, logging on every profile ---
    foreach ($p in 'Domain', 'Private', 'Public') {
        Set-NetFirewallProfile -Profile $p -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow `
            -NotifyOnListen False -LogFileName "%SystemRoot%\System32\logfiles\firewall\${p}fw.log" -LogMaxSizeKilobytes 16384 `
            -LogBlocked True -LogAllowed True -ErrorAction SilentlyContinue
    }
    if ($script:KeepRDP) { Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue }
    Ok 'Firewall: inbound block + logging (16 MB, dropped and allowed) on all profiles.'

    # --- 18 Administrative Templates (registry-backed policies) ---
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft'
    Set-Reg "$pol\Windows\Personalization" 'NoLockScreenCamera' 1                  # 18.1.1.1
    Set-Reg "$pol\Windows\Personalization" 'NoLockScreenSlideshow' 1               # 18.1.1.2
    Set-Reg "$pol\InputPersonalization" 'AllowInputPersonalization' 0               # 18.1.2.2
    Set-Reg "$pol\Windows NT\DNSClient" 'EnableMulticast' 0                         # 18.6.4.4 LLMNR off
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NodeType' 2 # 18.4.6 P-node (no NetBIOS broadcasts)
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0   # 18.4.7 no clear-text creds in memory
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' 4           # 18.4.3 SMB1 client driver off
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' 0   # 18.4.5 SEHOP
    Set-Reg $lsa 'RunAsPPL' 1                                                       # LSA protection (after reboot)
    # MSS legacy settings
    Set-Reg $wl 'AutoAdminLogon' '0' 'String'                                       # 18.5.1
    Remove-ItemProperty -Path $wl -Name 'DefaultPassword' -ErrorAction SilentlyContinue   # stored autologon password in clear text
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' 2   # 18.5.2
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting' 2    # 18.5.3
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' 0        # 18.5.4
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NoNameReleaseOnDemand' 1     # 18.5.6
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1           # 18.5.8
    Set-Reg $wl 'ScreenSaverGracePeriod' '5' 'String'                                                # 18.5.9
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security' 'WarningLevel' 90            # 18.5.12
    # Network
    Set-Reg "$pol\Windows\LanmanWorkstation" 'AllowInsecureGuestAuth' 0             # 18.6.8.1
    Set-Reg "$pol\Windows\Network Connections" 'NC_AllowNetBridge_NLA' 0            # 18.6.11.2
    Set-Reg "$pol\Windows\Network Connections" 'NC_ShowSharedAccessUI' 0            # 18.6.11.3
    Set-Reg "$pol\Windows\Network Connections" 'NC_StdDomainUserSetLocation' 1      # 18.6.11.4
    Set-Reg "$pol\Windows\NetworkProvider\HardenedPaths" '\\*\NETLOGON' 'RequireMutualAuthentication=1, RequireIntegrity=1' 'String'  # 18.6.14.1
    Set-Reg "$pol\Windows\NetworkProvider\HardenedPaths" '\\*\SYSVOL' 'RequireMutualAuthentication=1, RequireIntegrity=1' 'String'
    Set-Reg "$pol\Windows\WcmSvc\GroupPolicy" 'fMinimizeConnections' 3              # 18.6.21.1
    # Printers (PrintNightmare)
    if (-not $script:KeepPrint) { Set-Reg "$pol\Windows NT\Printers" 'RegisterSpoolerRemoteRpcEndPoint' 2 }   # 18.7.1
    Set-Reg "$pol\Windows NT\Printers\PointAndPrint" 'RestrictDriverInstallationToAdministrators' 1  # 18.7.7
    Set-Reg "$pol\Windows NT\Printers\PointAndPrint" 'NoWarningNoElevationOnInstall' 0
    Set-Reg "$pol\Windows NT\Printers\PointAndPrint" 'UpdatePromptSettings' 0
    # System
    Set-Reg "$sys\Audit" 'ProcessCreationIncludeCmdLine_Enabled' 1                  # 18.9.3.1
    Set-Reg "$pol\Windows\CredentialsDelegation" 'AllowProtectedCreds' 1           # 18.9.4.2
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy' 3   # 18.9.13.1
    Set-Reg "$pol\Windows NT\Printers" 'DisableWebPnPDownload' 1                    # 18.9.20.1.1
    Set-Reg "$pol\Windows NT\Printers" 'DisableHTTPPrinting' 1                      # 18.9.20.1.5
    Set-Reg "$pol\Windows\System" 'BlockUserFromShowingAccountDetailsOnSignin' 1    # 18.9.27.1
    Set-Reg "$pol\Windows\System" 'DontDisplayNetworkSelectionUI' 1                 # 18.9.27.2
    Set-Reg "$pol\Windows\System" 'DontEnumerateConnectedUsers' 1                   # 18.9.27.3
    if ($role -eq 'MS') { Set-Reg "$pol\Windows\System" 'EnumerateLocalUsers' 0 }   # 18.9.27.4
    Set-Reg "$pol\Windows\System" 'DisableLockScreenAppNotifications' 1             # 18.9.27.5
    Set-Reg "$pol\Windows\System" 'AllowDomainPINLogon' 0                           # 18.9.27.6
    Set-Reg "$pol\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51" 'DCSettingIndex' 1   # 18.9.33.6 password on wake
    Set-Reg "$pol\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51" 'ACSettingIndex' 1
    $tsp = "$pol\Windows NT\Terminal Services"
    Set-Reg $tsp 'fAllowUnsolicited' 0                                              # 18.9.35.1
    Set-Reg $tsp 'fAllowToGetHelp' 0                                                # 18.9.35.2
    if ($role -eq 'MS') { Set-Reg "$pol\Windows NT\Rpc" 'RestrictRemoteClients' 1 } # 18.9.36.2
    # Windows components
    Set-Reg $sys 'MSAOptional' 1                                                    # 18.10.6.1
    Set-Reg "$pol\Windows\CloudContent" 'DisableWindowsConsumerFeatures' 1          # 18.10.12.3
    Set-Reg "$pol\Windows\CredUI" 'DisablePasswordReveal' 1                         # 18.10.14.1
    Set-Reg "$pol\Windows\DataCollection" 'AllowTelemetry' 1                        # 18.10.15.1 required data only
    Set-Reg "$pol\Windows\DataCollection" 'DoNotShowFeedbackNotifications' 1
    foreach ($log in @(@('Application', 32768), @('Security', 196608), @('Setup', 32768), @('System', 32768))) {   # 18.10.26
        Set-Reg "$pol\Windows\EventLog\$($log[0])" 'Retention' '0' 'String'
        Set-Reg "$pol\Windows\EventLog\$($log[0])" 'MaxSize' $log[1]
    }
    Set-Reg "$pol\Windows\Explorer" 'NoDataExecutionPrevention' 0                   # 18.10.29.2
    Set-Reg "$pol\Windows\Explorer" 'NoHeapTerminationOnCorruption' 0               # 18.10.29.3
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'PreXPSP2ShellProtocolBehavior' 0   # 18.10.29.4
    Set-Reg $tsp 'DisablePasswordSaving' 1                                          # 18.10.57.2.2
    Set-Reg $tsp 'fDisableCdm' 1                                                    # 18.10.57.3.3.2
    Set-Reg $tsp 'fPromptForPassword' 1                                             # 18.10.57.3.9.1
    Set-Reg $tsp 'fEncryptRPCTraffic' 1                                             # 18.10.57.3.9.2
    Set-Reg $tsp 'SecurityLayer' 2                                                  # 18.10.57.3.9.3
    Set-Reg $tsp 'UserAuthentication' 1                                             # 18.10.57.3.9.4 NLA by policy
    Set-Reg $tsp 'MinEncryptionLevel' 3                                             # 18.10.57.3.9.5
    Set-Reg $tsp 'DeleteTempDirsOnExit' 1                                           # 18.10.57.3.11.1
    Set-Reg "$pol\Internet Explorer\Feeds" 'DisableEnclosureDownload' 1             # 18.10.58.1
    Set-Reg "$pol\Windows\Windows Search" 'AllowIndexingEncryptedStoresOrItems' 0   # 18.10.59.3
    # Windows Installer: "Always install with elevated privileges" is a classic privilege-escalation backdoor
    Set-Reg "$pol\Windows\Installer" 'AlwaysInstallElevated' 0                      # 18.10.81.2
    Set-Reg "$pol\Windows\Installer" 'EnableUserControl' 0                          # 18.10.81.1
    Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object {
        $k = "Registry::HKEY_USERS\$($_.PSChildName)\Software\Policies\Microsoft\Windows\Installer"
        if (Test-Path $k) { Set-ItemProperty -Path $k -Name 'AlwaysInstallElevated' -Value 0 -ErrorAction SilentlyContinue; Ok "AlwaysInstallElevated cleared for $(Get-SidName $_.PSChildName)" }
    }
    Set-Reg $sys 'DisableAutomaticRestartSignOn' 1                                  # 18.10.82.1
    Set-Reg "$pol\Windows\PowerShell\ScriptBlockLogging" 'EnableScriptBlockLogging' 1   # 18.10.87.1
    $wr = "$pol\Windows\WinRM"
    Set-Reg "$wr\Client" 'AllowBasic' 0; Set-Reg "$wr\Client" 'AllowUnencryptedTraffic' 0; Set-Reg "$wr\Client" 'AllowDigest' 0   # 18.10.89.1
    Set-Reg "$wr\Service" 'AllowBasic' 0; Set-Reg "$wr\Service" 'AllowUnencryptedTraffic' 0; Set-Reg "$wr\Service" 'DisableRunAs' 1   # 18.10.89.2
    Set-Reg "$pol\Windows\WindowsUpdate\AU" 'NoAutoRebootWithLoggedOnUsers' 0       # 18.10.92.1.1
    Set-Reg "$pol\Windows\WindowsUpdate" 'ManagePreviewBuildsPolicyValue' 1         # 18.10.92.4.1
    Ok 'CIS administrative templates applied (LLMNR, WDigest, SMB1 client, LSA protection, RDP, WinRM, Installer, event logs...).'

    # --- 18.10.43 Defender: ASR rules, network protection, removable drives ---
    try {
        $asr = @(
            '56a863a9-875e-4185-98a7-b882c64b5ce5',  # abuse of exploited vulnerable signed drivers
            '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c',  # Adobe Reader child processes
            'd4f940ab-401b-4efc-aadc-ad5f3c50688a',  # Office child processes
            '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2',  # credential stealing from lsass
            'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550',  # executable content from email
            '5beb7efe-fd9a-4556-801d-275e5ffc04cc',  # obfuscated scripts
            'd3e037e1-3eb8-44c8-a917-57927947596d',  # JS/VBS launching downloaded executables
            '3b576869-a4ec-4529-8536-b80a7769e899',  # Office creating executable content
            '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84',  # Office injecting into processes
            '26190899-1602-49e8-8b27-eb1d0a1ce869',  # Office communication app child processes
            'e6db77e5-3df2-4cf1-b95a-636979351e5b',  # persistence through WMI event subscription
            'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4',  # untrusted/unsigned processes from USB
            '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b',  # Win32 API calls from Office macros
            'c1db55ab-c21a-4637-bb3f-a12568109d35'   # advanced ransomware protection
        )
        Add-MpPreference -AttackSurfaceReductionRules_Ids $asr -AttackSurfaceReductionRules_Actions ($asr | ForEach-Object { 'Enabled' }) -ErrorAction Stop
        Set-MpPreference -EnableNetworkProtection Enabled -DisableRemovableDriveScanning $false -DisableEmailScanning $false `
                         -DisableArchiveScanning $false -CheckForSignaturesBeforeRunningScan $true -ErrorAction SilentlyContinue
        Update-MpSignature -ErrorAction SilentlyContinue
        Ok 'Defender ASR rules (block), network protection, removable-drive and email scanning on.'
    } catch { Warn "Defender ASR could not be set: $($_.Exception.Message)" }

    gpupdate /target:computer /force | Out-Null
    Warn 'Some CIS settings (LSA protection, SMB1 client driver) need a REBOOT to take effect.'
    Warn 'Left alone on purpose: renaming Administrator/Guest (the README may name them) and denying network logon to local admins (can break remote tools).'
    Sync-DcGpos     # DC: user rights / security options a GPO would undo
}

function Invoke-Verify {
    Step 'VERIFICATION'
    # ErrorActionPreference Stop: a missing registry key becomes a clean FAIL instead of a red error
    $script:CatFail = @{}; $script:CatTotal = @{}
    function Chk($label, [scriptblock]$t) {
        $c = Get-CheckCategory $label; $script:CatTotal[$c] = 1 + [int]$script:CatTotal[$c]
        $r = $false; $ErrorActionPreference = 'Stop'; try { $r = [bool](& $t) } catch {}; $ErrorActionPreference = 'Continue'
        if ($r) { Write-Host "  OK    [$c] $label" -ForegroundColor Green }
        else { Write-Host "  FAIL  [$c] $label" -ForegroundColor Red; $script:CatFail[$c] = 1 + [int]$script:CatFail[$c] }
    }
    $L = Export-SecPolicy
    Chk 'Min password length >= 14'      { [int](Get-InfValue $L 'System Access' 'MinimumPasswordLength') -ge 14 }
    Chk 'Complexity on'                  { (Get-InfValue $L 'System Access' 'PasswordComplexity') -eq '1' }
    Chk 'Reversible encryption off'      { (Get-InfValue $L 'System Access' 'ClearTextPassword') -eq '0' }
    Chk 'Audit: every subcategory Success and Failure' { @(auditpol /get /category:* | Where-Object { $_ -match '^\s{2}\S' -and $_ -notmatch 'Success and Failure' }).Count -eq 0 }
    Chk 'Audit account logon events: Success and Failure (legacy)' { (Get-InfValue $L 'Event Audit' 'AuditAccountLogon') -eq '3' }
    Chk 'Apache server signature off (if Apache)' { @(Get-ApacheConfs | Where-Object { -not (Test-ApacheSignatureOff $_) }).Count -eq 0 }
    Chk 'Audit: force subcategory settings on (SCENoApplyLegacyAuditPolicy)' { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').SCENoApplyLegacyAuditPolicy -eq 1 }
    Chk 'Lockout threshold 5-50'         { $v = [int](Get-InfValue $L 'System Access' 'LockoutBadCount'); $v -ge 5 -and $v -le 50 }
    Chk 'Everyone not in network logon'  { (Get-InfValue $L 'Privilege Rights' 'SeNetworkLogonRight') -notmatch 'S-1-1-0' }
    Chk 'Firewall on (all profiles)'     { -not (Get-NetFirewallProfile | Where-Object { -not $_.Enabled }) }
    Chk 'SMB1 off'                       { -not (Get-SmbServerConfiguration).EnableSMB1Protocol }
    Chk 'SMB server signing required'    { (Get-SmbServerConfiguration).RequireSecuritySignature }
    Chk 'Blank passwords console only'   { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').LimitBlankPasswordUse -eq 1 }
    Chk 'No anonymous SAM enumeration'   { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').RestrictAnonymousSAM -eq 1 }
    Chk 'No Defender .exe exclusion'     { -not ((Get-MpPreference).ExclusionExtension -contains 'exe') }
    Chk 'Defender real-time on'          { -not (Get-MpPreference).DisableRealtimeMonitoring }
    if ($script:IsDC) {
        Chk 'Domain Guest disabled'      { -not (Get-ADUser Guest).Enabled }
        Chk 'Domain min password length >= 14' { (Get-ADDefaultDomainPasswordPolicy).MinPasswordLength -ge 14 }
        Chk 'Domain password complexity on'    { (Get-ADDefaultDomainPasswordPolicy).ComplexityEnabled }
        Chk 'Domain lockout threshold 5'       { (Get-ADDefaultDomainPasswordPolicy).LockoutThreshold -eq 5 }
        foreach ($z in $script:ReadmeZones) { $zn = $z; Chk "DNS zone $zn allows NO zone transfers" { "$((Get-DnsServerZone -Name $zn).SecureSecondaries)" -eq 'NoTransfer' } }
        Chk 'No DNS zone allows transfers' { -not (Get-DnsServerZone | Where-Object { $_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated -and "$($_.SecureSecondaries)" -ne 'NoTransfer' }) }
        foreach ($s in $script:CriticalServices.Keys) { $sn = $s; Chk "Service $sn running (Automatic)" { $x = Get-Service $sn -ErrorAction SilentlyContinue; -not $x -or ($x.Status -eq 'Running' -and $x.StartType -eq 'Automatic') } }
        Chk 'No user with password-not-required flag' { -not (Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=32)' | Where-Object SamAccountName -ne 'Guest') }
        Chk 'No user without Kerberos pre-auth'       { -not (Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=4194304)') }
    } else {
        Chk 'Guest disabled'             { -not (Get-LocalUser Guest).Enabled }
    }
    Chk 'Chrome is the default browser (policy)' { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System').DefaultAssociationsConfiguration }
    Chk 'Wireshark still installed'      { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -match '^Wireshark' }
    Chk 'Action Center not disabled'     { -not (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' -ErrorAction SilentlyContinue).DisableNotificationCenter }
    Chk 'Simple TCP/IP disabled/absent'  { $s = Get-Service simptcp -ErrorAction SilentlyContinue; -not $s -or $s.StartType -eq 'Disabled' }
    Chk 'Remote Registry disabled'       { (Get-Service RemoteRegistry).StartType -eq 'Disabled' }
    Chk 'Windows Update auto (AUOptions 4)' { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU').AUOptions -eq 4 }
    foreach ($b in $script:BlankUsers) { $n = $b; Chk "$n now has a password" { (Get-LocalUser $n).PasswordLastSet -gt (Get-Date).AddHours(-12) } }
    if ($script:KeepRDP) {
        Chk 'RDP enabled'                { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -eq 0 }
        Chk 'RDP NLA on'                 { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication -eq 1 }
    }
    Chk 'LLMNR off (CIS 18.6.4.4)'       { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction Stop).EnableMulticast -eq 0 }
    Chk 'WDigest off (CIS 18.4.7)'        { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ErrorAction Stop).UseLogonCredential -eq 0 }
    Chk 'AlwaysInstallElevated off'       { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction Stop).AlwaysInstallElevated -eq 0 }
    Chk 'No stored autologon password'    { -not (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').DefaultPassword }
    Chk 'Firewall inbound default Block'  { -not (Get-NetFirewallProfile | Where-Object { $_.DefaultInboundAction -ne 'Block' }) }
    Chk 'No user holds Take Ownership'    { (Get-InfValue $L 'Privilege Rights' 'SeTakeOwnershipPrivilege') -notmatch 'S-1-5-21-' }
    Chk 'hosts file clean'               { -not (Get-Content $HostsPath | Where-Object { $_ -notmatch '^\s*(#|$)' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' }) }
    Chk 'sethc/utilman are the originals' { -not ('sethc.exe', 'utilman.exe', 'osk.exe' | Where-Object { (Get-Item (Join-Path "$env:windir\System32" $_)).VersionInfo.OriginalFilename -match '(?i)^(cmd|powershell|pwsh|explorer)\.exe' }) }
    Chk 'No WMI command consumers'       { -not (Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue) }
    Chk 'Chrome/Edge Safe Browsing policy' { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Google\Chrome').SafeBrowsingProtectionLevel -eq 1 }
    Chk 'RDP NLA required'               { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication -eq 1 }
    if ($script:KeepIIS -and (Test-Path $AppCmd)) { Chk 'IIS directory browsing off' { (& $AppCmd list config /section:system.webServer/directoryBrowse /text:enabled) -notcontains 'true' } }
    Chk 'LibreOffice macro security High' { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\LibreOffice\org.openoffice.Office.Common\Security\Scripting\MacroSecurityLevel').Value -eq '2' }
    Chk 'Screen saver lock (password, 15 min)' { (Get-ItemProperty 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop').ScreenSaverIsSecure -eq '1' }
    Chk 'No USERS$ share'                { -not (Get-SmbShare -Name 'USERS$' -ErrorAction SilentlyContinue) }
    Chk 'No listener named nc/bd/mfc/tini' { -not (Get-NetTCPConnection -State Listen | ForEach-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } | Where-Object { $_ -match '^(nc|nc64|ncat|netcat|bd|mfc|tini)$' }) }
    if ($script:IsDC) { $adminShort = @(Get-ADGroupMember 'Administrators' -Recursive -ErrorAction SilentlyContinue | ForEach-Object SamAccountName) }   # Domain Admins are nested
    else { $adminShort = @(Get-GroupMemberNames 'Administrators' | ForEach-Object { ($_ -split '\\')[-1] }) }
    foreach ($a in $script:AuthAdmins) { $n = $a; Chk "$n is an administrator" { $adminShort -contains $n } }
    foreach ($u in $script:AuthUsers)  { $n = $u; Chk "$n is NOT an administrator" { $adminShort -notcontains $n } }
    Write-Host "`n--- Results by scoring category ---" -ForegroundColor Cyan
    foreach ($k in 'Account Policies', 'Application Security', 'Defensive Countermeasures', 'Local Policies', 'OS Updates', 'Malware', 'Service Auditing', 'Uncategorized OS Settings', 'User Auditing') {
        if (-not $script:CatTotal[$k]) { continue }
        if ($script:CatFail[$k]) { Write-Host ('  {0,-28} {1} of {2} FAIL' -f $k, $script:CatFail[$k], $script:CatTotal[$k]) -ForegroundColor Red }
        else { Write-Host ('  {0,-28} all {1} OK' -f $k, $script:CatTotal[$k]) -ForegroundColor Green }
    }
    Write-Host '  Forensic Questions / Prohibited Files / Unwanted Software: answer and review by hand (menus 15, 11, 12)'
    Write-Host "`nManual: install ALL Windows updates + reboot, update Chrome/Firefox/Notepad++ in place, re-read the README for required shares/services." -ForegroundColor Yellow
}

# Run one section; an error inside it is shown and logged, and the script carries on (competition feedback: one
# unhandled error used to end the whole script, so nothing after it ran).
function Invoke-Section([string]$Name) {
    try { & $Name }
    catch {
        Err "$Name stopped on an error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber)). Carrying on with the rest."
        Add-Content (Join-Path $LogDir 'section_errors.log') "$(Get-Date) $Name line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
    }
}
function Invoke-All {
    Invoke-Section Invoke-Lockdown
    Invoke-Section Invoke-Users
    Invoke-Section Invoke-Groups
    Invoke-Section Invoke-Passwords
    Invoke-Section Invoke-AccountPolicy
    Invoke-Section Invoke-LocalPolicy
    Invoke-Section Invoke-Defense
    Invoke-Section Invoke-RDP
    Invoke-Section Invoke-CIS
    Invoke-Section Invoke-PermissionAudit
    Invoke-Section Invoke-Shares
    Invoke-Section Invoke-Services
    if ($script:IsDC) { Invoke-Section Invoke-DNS }
    Invoke-Section Invoke-Backdoors
    Invoke-Section Invoke-MalwareExtras
    Invoke-Section Invoke-Browsers
    Invoke-Section Invoke-Software
    Invoke-Section Invoke-Files
    Invoke-Section Invoke-Updates
    Invoke-Section Invoke-Verify
}

# ------------------------------------------------------------ start
Clear-Host
# FIRST: read-only check for anything that would stop the script from changing the system (locked GPOs, Deny
# entries on AD objects / registry / services / files, missing privileges, GPOs that undo audit policy).
# It lists them under "CHANGE THESE FIRST" and asks before unlocking anything.
Invoke-Lockdown -Startup
Write-Host ''
Write-Host 'CRITICAL: Read the README and answer ALL forensics questions FIRST.' -ForegroundColor Red
Write-Host 'Note the authorized users/admins, required groups, shares (e.g. AFA), services (RDP!) and software.'
if ($script:IsDC) { Warn 'This server is a DOMAIN CONTROLLER - users, groups, passwords and password policy are done in Active Directory; run 21 for DNS zone transfers.' }
while ($true) {
    $a = Read-Host 'Have you completed ALL forensics questions? (yes / no / helper)'
    if ($a -match '^(y|yes)$') { break }
    elseif ($a -match '^(h|helper)$') { Invoke-Forensics }
    else { Write-Host 'Do the forensics questions first. Exiting.'; Stop-Transcript | Out-Null; exit 1 }
}

while ($true) {
    Write-Host "`n========= SEMIFINALS CP19 Windows Server 2022 =========" -ForegroundColor Cyan
    Write-Host @'
   1) Users (unauthorized, admins, guest)    9) Services (Simple TCP/IP, RemoteRegistry...)
   2) Groups (create / add / remove)        10) Backdoors + persistence
   3) Set passwords                         11) Prohibited software
   4) Account policy (password, lockout)    12) Prohibited files (media, passwords, archives)
   5) Local policy (audit, rights, options) 13) Windows Update + app versions
   6) Firewall, Defender, SmartScreen, SMB1 14) Verification
   7) Remote Desktop (NLA / off)            15) Forensics helper (read-only)
   8) Shares (review / remove)              16) Create a required share
  18) Browsers + LibreOffice security       17) CIS benchmark extras (L1)
  20) File permission audit (OS perms)      19) Extra malware checks (web shells, hosts, WMI, sethc, Defender)
  21) DNS server (zone transfers OFF, secure updates, contractor leftovers)
  22) Lockdown check: what blocks changes (GPOs, Deny entries, audit policy) + unlock
   A) Run everything in recommended order    Q) Quit
'@
    try {
        switch ((Read-Host 'Choice').ToLower()) {
            '1'  { Invoke-Users }        '2'  { Invoke-Groups }      '3'  { Invoke-Passwords }
            '4'  { Invoke-AccountPolicy } '5' { Invoke-LocalPolicy }  '6'  { Invoke-Defense }
            '7'  { Invoke-RDP }          '8'  { Invoke-Shares }      '9'  { Invoke-Services }
            '10' { Invoke-Backdoors; Invoke-MalwareExtras }    '11' { Invoke-Software }    '12' { Invoke-Files }
            '13' { Invoke-Updates }      '14' { Invoke-Verify }      '15' { Invoke-Forensics }
            '16' { New-RequiredShare }   '17' { Invoke-CIS }
            '18' { Invoke-Browsers }     '19' { Invoke-MalwareExtras }   '20' { Invoke-PermissionAudit }
            '21' { Invoke-DNS }
            '22' { Invoke-Lockdown }
            'a'  { Invoke-All }
            'q'  { Stop-Transcript | Out-Null; Write-Host "Done. Logs in $LogDir"; exit 0 }
            default { Write-Host 'Unknown choice.' }
        }
    } catch {
        Err "That menu item stopped on an error: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber)). Back to the menu."
        Add-Content (Join-Path $LogDir 'section_errors.log') "$(Get-Date) menu line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
    }
}
