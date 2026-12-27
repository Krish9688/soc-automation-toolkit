<#
.SYNOPSIS
    CIS-aligned Windows client hardening - ReviewRequired
.DESCRIPTION
    Generated from CIS_Multi_OS_Security_Benchmark workbook v6.0.0 (2026-10-14). STATIC REVIEW ONLY: not executed on any system by the author. Test in a lab first.
    Default mode is AUDIT ONLY: every control is verified and reported, nothing is changed.
    Use -Apply to change settings. Before any change the script saves the previous registry values and service start modes to
    a JSON file in -BackupDir, exports the local security policy (secedit) and audit policy (auditpol) once per run.
    Use -Rollback to restore registry values / service modes from the newest backup; secedit and auditpol restores are printed
    as commands because they are whole-policy operations.
    Assumes an English-language OS (auditpol subcategory names and CSV headers are matched in English).
    Group Policy refresh can overwrite local changes; manage domain-joined machines through GPO/Intune where possible.
.PARAMETER Apply
    Make changes (otherwise audit only).
.PARAMETER Id
    Limit to specific control IDs from the workbook (e.g. WIN-NET-001). Controls here are Moderate/High risk or need approval: use -Apply only together with -Id, one control at a time, after a pilot.
.PARAMETER Rollback
    Restore values saved by the previous -Apply run.
.PARAMETER BackupDir
    Folder for backups and the log (default C:\ProgramData\CIS_Backup).
.EXAMPLE
    .\CIS_Windows_Client_ReviewRequired.ps1                        # audit only
    .\CIS_Windows_Client_ReviewRequired.ps1 -Apply -Id WIN-NET-001 # change one control
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Rollback,
    [string[]]$Id,
    [string]$BackupDir = (Join-Path $env:ProgramData 'CIS_Backup')
)
$ErrorActionPreference = 'Continue'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Error 'Run from an elevated PowerShell session.'; exit 2 }
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$log = Join-Path $BackupDir "run_$stamp.log"
Start-Transcript -Path $log -Append | Out-Null

function Get-RegState {
    param([string]$Path, [string]$Name)
    $sub = $Path -replace '^HKEY_LOCAL_MACHINE\\', ''
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub)
    if ($k -and ($k.GetValueNames() -contains $Name)) {
        $r = @{ Existed = $true; Value = $k.GetValue($Name, $null, 'DoNotExpandEnvironmentNames'); Kind = "$($k.GetValueKind($Name))" }
    } else { $r = @{ Existed = $false; Value = $null; Kind = $null } }
    if ($k) { $k.Close() }
    return $r
}

function Save-State {
    param([string]$ControlId, $Items, [string]$Service)
    foreach ($i in @($Items)) {
        if (-not $i) { continue }
        $s = Get-RegState -Path $i.P -Name $i.N
        $script:Backup += [pscustomobject]@{ Id = $ControlId; Type = 'reg'; Path = $i.P; Name = $i.N; Existed = $s.Existed; Value = $s.Value; Kind = $s.Kind }
    }
    if ($Service) {
        $svc = Get-CimInstance Win32_Service -Filter "Name='$Service'" -ErrorAction SilentlyContinue
        if ($svc) { $script:Backup += [pscustomobject]@{ Id = $ControlId; Type = 'svc'; Name = $Service; StartMode = $svc.StartMode } }
    }
}

function Restore-State {
    $file = Get-ChildItem -Path $BackupDir -Filter 'state_*.json' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $file) { Write-Warning 'No backup found.'; return }
    Write-Host "Restoring from $($file.FullName)"
    foreach ($e in (Get-Content $file.FullName -Raw | ConvertFrom-Json)) {
        if ($Id -and ($Id -notcontains $e.Id)) { continue }
        if ($e.Type -eq 'reg') {
            if ($e.Existed) {
                $val = $e.Value
                if ($e.Kind -eq 'DWord') { $val = [int]$val } elseif ($e.Kind -eq 'QWord') { $val = [long]$val }
                [Microsoft.Win32.Registry]::SetValue($e.Path, $e.Name, $val, [Microsoft.Win32.RegistryValueKind]$e.Kind)
            } else {
                $sub = $e.Path -replace '^HKEY_LOCAL_MACHINE\\', ''
                $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub, $true)
                if ($k) { $k.DeleteValue($e.Name, $false); $k.Close() }
            }
            Write-Host "restored $($e.Id): $($e.Path)\$($e.Name)"
        } elseif ($e.Type -eq 'svc') {
            $mode = switch ($e.StartMode) { 'Auto' { 'Automatic' } 'Disabled' { 'Disabled' } default { 'Manual' } }
            Set-Service -Name $e.Name -StartupType $mode
            Write-Host "restored $($e.Id): service $($e.Name) -> $mode"
        }
    }
    Write-Host 'Security policy / audit policy restores (whole-policy):'
    Write-Host "  secedit /configure /db `"$env:windir\security\database\cis_restore.sdb`" /cfg `"$BackupDir\secpol_*.inf`" /areas SECURITYPOLICY USER_RIGHTS"
    Write-Host "  auditpol /restore /file:`"$BackupDir\auditpol_*.csv`""
}

$script:Backup = @()
$Controls = New-Object System.Collections.Generic.List[object]
function Add-Control {
    param([string]$Id, [string]$Name, [string]$Risk, [scriptblock]$Verify, [scriptblock]$Remediate, $Items, [string]$Service)
    $Controls.Add([pscustomobject]@{ Id = $Id; Name = $Name; Risk = $Risk; Verify = $Verify; Remediate = $Remediate; Items = $Items; Service = $Service })
}

# ---------------------------------------------------------------------------------------------- controls
Add-Control -Id 'WIN-ACC-007' -Name 'Account lockout duration is set to 15 or more minutes' -Risk 'Moderate operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^LockoutDuration\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($null -ne $v -and $v -ge 15) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^LockoutDuration\s*=.*', 'LockoutDuration = 15' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-ACC-008' -Name 'Account lockout threshold is set to 5 or fewer invalid logon attempt(s), but not 0' -Risk 'Moderate operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^LockoutBadCount\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($null -ne $v -and $v -gt 0 -and $v -le 5) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^LockoutBadCount\s*=.*', 'LockoutBadCount = 5' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-ACC-009' -Name 'Allow Administrator account lockout is set to Enabled' -Risk 'Moderate operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^AllowAdministratorLockout\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($v -eq 1) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^AllowAdministratorLockout\s*=.*', 'AllowAdministratorLockout = 1' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-ACC-010' -Name 'Reset account lockout counter after is set to 15 or more minutes' -Risk 'Moderate operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^ResetLockoutCount\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($null -ne $v -and $v -ge 15) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^ResetLockoutCount\s*=.*', 'ResetLockoutCount = 15' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-ACC-011' -Name 'Configure password backup directory is set to Enabled: Active Directory or Enabled: Azure Active Directory' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS';N='BackupDirectory'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'BackupDirectory', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'BackupDirectory', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ACC-012' -Name 'Do not allow password expiration time longer than required by policy is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS';N='PwdExpirationProtectionEnabled'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'PwdExpirationProtectionEnabled', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'PwdExpirationProtectionEnabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ACC-013' -Name 'Enable password encryption is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS';N='ADPasswordEncryptionEnabled'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'ADPasswordEncryptionEnabled', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'ADPasswordEncryptionEnabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ACC-014' -Name 'Password Settings: Password Complexity is set to Enabled: Large letters + small letters + numbers + special characters' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS';N='PasswordComplexity'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'PasswordComplexity', $null)
if (($v -eq 4)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'PasswordComplexity', 4, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ACC-015' -Name 'Password Settings: Password Length is set to Enabled: 15 or more' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS';N='PasswordLength'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'PasswordLength', $null)
if (($null -ne $v -and $v -ge 15)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'PasswordLength', 15, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ACC-016' -Name 'Password Settings: Password Age (Days) is set to Enabled: 30 or fewer' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS';N='PasswordAgeDays'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'PasswordAgeDays', $null)
if (($null -ne $v -and $v -le 30)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'PasswordAgeDays', 30, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ACC-017' -Name 'Windows LAPS (not legacy AdmPwd CSE) manages the local administrator password' -Risk 'Requires manual review' -Items $null -Service $null `
    -Verify {
$legacy = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{D76B9641-3288-4f75-942D-087DE603E3EA}'
$laps = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config','HKLM:\SOFTWARE\Policies\Microsoft\Windows\LAPS' -ErrorAction SilentlyContinue | Where-Object { $null -ne $_.BackupDirectory }
"Legacy AdmPwd CSE present: $legacy; Windows LAPS BackupDirectory configured: $([bool]$laps)"
} `
    -Remediate $null

Add-Control -Id 'WIN-URA-002' -Name 'Access this computer from the network is set to Administrators, Remote Desktop Users' -Risk 'High operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeNetworkLogonRight\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-544','*S-1-5-32-555')
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-32-555'
if ($c -match '^SeNetworkLogonRight\s*=') { $c = $c -replace '^SeNetworkLogonRight\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-004' -Name 'Allow log on locally is set to Administrators, Users' -Risk 'Moderate operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeInteractiveLogonRight\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-544','*S-1-5-32-545')
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-545'
if ($c -match '^SeInteractiveLogonRight\s*=') { $c = $c -replace '^SeInteractiveLogonRight\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-005' -Name 'Allow log on through Remote Desktop Services is set to Administrators, Remote Desktop Users' -Risk 'Moderate operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeRemoteInteractiveLogonRight\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-544','*S-1-5-32-555')
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeRemoteInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-555'
if ($c -match '^SeRemoteInteractiveLogonRight\s*=') { $c = $c -replace '^SeRemoteInteractiveLogonRight\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-009' -Name 'Deny access to this computer from the network to include Guests, Local account' -Risk 'Moderate operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeDenyNetworkLogonRight\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-546','*S-1-5-113')
$missing = @($exp | Where-Object { $cur -notcontains $_ })
if ($missing.Count -eq 0) { 'PASS' } else { "FAIL (missing: $($missing -join ', '); current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeDenyNetworkLogonRight = *S-1-5-32-546,*S-1-5-113'
if ($c -match '^SeDenyNetworkLogonRight\s*=') { $c = $c -replace '^SeDenyNetworkLogonRight\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-013' -Name 'Deny log on through Remote Desktop Services to include Guests, Local account' -Risk 'High operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeDenyRemoteInteractiveLogonRight\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-546','*S-1-5-113')
$missing = @($exp | Where-Object { $cur -notcontains $_ })
if ($missing.Count -eq 0) { 'PASS' } else { "FAIL (missing: $($missing -join ', '); current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546,*S-1-5-113'
if ($c -match '^SeDenyRemoteInteractiveLogonRight\s*=') { $c = $c -replace '^SeDenyRemoteInteractiveLogonRight\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-UAC-003' -Name 'User Account Control Behavior of the elevation prompt for standard users is set to Automatically deny elevation requests' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='ConsentPromptBehaviorUser'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'ConsentPromptBehaviorUser', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'ConsentPromptBehaviorUser', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-UAC-006' -Name 'User Account Control Run all administrators in Admin Approval Mode is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='EnableLUA'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'EnableLUA', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'EnableLUA', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-001' -Name 'Microsoft network client Digitally sign communications always is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanworkstation\Parameters';N='RequireSecuritySignature'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanworkstation\Parameters', 'RequireSecuritySignature', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanworkstation\Parameters', 'RequireSecuritySignature', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-003' -Name 'Microsoft network client Send unencrypted password to third-party SMB servers is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanworkstation\Parameters';N='EnablePlainTextPassword'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanworkstation\Parameters', 'EnablePlainTextPassword', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanworkstation\Parameters', 'EnablePlainTextPassword', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-004' -Name 'Microsoft network server Digitally sign communications always is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanserver\Parameters';N='RequireSecuritySignature'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanserver\Parameters', 'RequireSecuritySignature', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanserver\Parameters', 'RequireSecuritySignature', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-007' -Name 'Network access Do not allow anonymous enumeration of SAM accounts is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa';N='RestrictAnonymousSAM'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'RestrictAnonymousSAM', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'RestrictAnonymousSAM', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-009' -Name 'Network access Restrict anonymous access to Named Pipes and Shares is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanserver\Parameters';N='RestrictNullSessAccess'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanserver\Parameters', 'RestrictNullSessAccess', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanserver\Parameters', 'RestrictNullSessAccess', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-012' -Name 'Network security LAN Manager authentication level is set to Send NTLMv2 response only. Refuse LM NTLM' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa';N='LMCompatibilityLevel'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'LMCompatibilityLevel', $null)
if (($v -eq 5)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'LMCompatibilityLevel', 5, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-013' -Name 'Network security LDAP client signing requirements is set to Negotiate signing or higher' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Ldap';N='LDAPClientIntegrity'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Ldap', 'LDAPClientIntegrity', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Ldap', 'LDAPClientIntegrity', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-014' -Name 'Network security Minimum session security for NTLM SSP based including secure RPC clients is set to Require NTLMv2 session security Require 128-bit encryption' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa\Msv1_0';N='NTLMMinClientSec'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa\Msv1_0', 'NTLMMinClientSec', $null)
if (($v -eq 537395200)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa\Msv1_0', 'NTLMMinClientSec', 537395200, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-015' -Name 'Network security Minimum session security for NTLM SSP based including secure RPC servers is set to Require NTLMv2 session security Require 128-bit encryption' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa\Msv1_0';N='NTLMMinServerSec'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa\Msv1_0', 'NTLMMinServerSec', $null)
if (($v -eq 537395200)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa\Msv1_0', 'NTLMMinServerSec', 537395200, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LSO-001' -Name 'Accounts Block Microsoft accounts is set to Users cant add or log on with Microsoft accounts' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System';N='NoConnectedUser'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'NoConnectedUser', $null)
if (($v -eq 3)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'NoConnectedUser', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-SVC-005' -Name 'SSDP Discovery (SSDPSRV) is set to Disabled' -Risk 'Moderate operational risk' -Items $null -Service 'SSDPSRV' `
    -Verify {
$s = Get-CimInstance Win32_Service -Filter "Name='SSDPSRV'" -ErrorAction SilentlyContinue
if (-not $s) { 'PASS (not installed)' } elseif ($s.StartMode -eq 'Disabled') { 'PASS' } else { "FAIL (StartMode: $($s.StartMode))" }
} `
    -Remediate {
if (Get-Service -Name 'SSDPSRV' -ErrorAction SilentlyContinue) { Stop-Service -Name 'SSDPSRV' -Force -ErrorAction SilentlyContinue; Set-Service -Name 'SSDPSRV' -StartupType Disabled }
}

Add-Control -Id 'WIN-SVC-006' -Name 'UPnP Device Host (upnphost) is set to Disabled' -Risk 'Moderate operational risk' -Items $null -Service 'upnphost' `
    -Verify {
$s = Get-CimInstance Win32_Service -Filter "Name='upnphost'" -ErrorAction SilentlyContinue
if (-not $s) { 'PASS (not installed)' } elseif ($s.StartMode -eq 'Disabled') { 'PASS' } else { "FAIL (StartMode: $($s.StartMode))" }
} `
    -Remediate {
if (Get-Service -Name 'upnphost' -ErrorAction SilentlyContinue) { Stop-Service -Name 'upnphost' -Force -ErrorAction SilentlyContinue; Set-Service -Name 'upnphost' -StartupType Disabled }
}

Add-Control -Id 'WIN-FWL-002' -Name 'Windows Firewall: Domain: Inbound connections is set to Block (default)' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile';N='DefaultInboundAction'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile', 'DefaultInboundAction', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile', 'DefaultInboundAction', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-009' -Name 'Windows Firewall: Private: Inbound connections is set to Block (default)' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile';N='DefaultInboundAction'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'DefaultInboundAction', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'DefaultInboundAction', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-016' -Name 'Windows Firewall: Public: Inbound connections is set to Block (default)' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile';N='DefaultInboundAction'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'DefaultInboundAction', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'DefaultInboundAction', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-018' -Name 'Windows Firewall: Public: Settings: Apply local firewall rules is set to No' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile';N='AllowLocalPolicyMerge'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'AllowLocalPolicyMerge', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'AllowLocalPolicyMerge', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-019' -Name 'Windows Firewall: Public: Settings: Apply local connection security rules is set to No' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile';N='AllowLocalIPsecPolicyMerge'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'AllowLocalIPsecPolicyMerge', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'AllowLocalIPsecPolicyMerge', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LOG-010' -Name 'Turn on PowerShell Transcription is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Powershell\Transcription';N='EnableTranscripting'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Powershell\Transcription';N='OutputDirectory'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Powershell\Transcription', 'EnableTranscripting', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Powershell\Transcription', 'OutputDirectory', $null)
if (($v0 -eq 1) -and ($v1 -eq 'Default')) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Powershell\Transcription', 'EnableTranscripting', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Powershell\Transcription', 'OutputDirectory', 'Default', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-DEF-002' -Name 'Join Microsoft MAPS is set to Disabled' -Risk 'Requires manual review' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Spynet';N='SpynetReporting'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Spynet', 'SpynetReporting', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Spynet', 'SpynetReporting', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-003' -Name 'Prevent users and apps from accessing dangerous websites is set to Enabled Block' -Risk 'Requires testing before deployment' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection';N='EnableNetworkProtection'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection', 'EnableNetworkProtection', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection', 'EnableNetworkProtection', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-013' -Name 'Configure detection for potentially unwanted applications is set to Enabled Block' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender';N='PUAProtection'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender', 'PUAProtection', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender', 'PUAProtection', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-EXP-001' -Name 'Configure Attack Surface Reduction rules is set to Enabled' -Risk 'Requires testing before deployment' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR';N='ExploitGuard_ASR_Rules'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR', 'ExploitGuard_ASR_Rules', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR', 'ExploitGuard_ASR_Rules', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-EXP-002' -Name 'Configure Attack Surface Reduction rules Set the state for each ASR rule is configured' -Risk 'Requires testing before deployment' -Items $null -Service $null `
    -Verify {
$p = 'HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
$miss = @('26190899-1602-49e8-8b27-eb1d0a1ce869','3b576869-a4ec-4529-8536-b80a7769e899','56a863a9-875e-4185-98a7-b882c64b5ce5','5beb7efe-fd9a-4556-801d-275e5ffc04cc','75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84','7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c','92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b','9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2','b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4','be9ba2d9-53ea-4cdc-84e5-9b1eeee46550','d3e037e1-3eb8-44c8-a917-57927947596d','d4f940ab-401b-4efc-aadc-ad5f3c50688a','e6db77e5-3df2-4cf1-b95a-636979351e5b' | Where-Object { [Microsoft.Win32.Registry]::GetValue($p, $_, $null) -ne '1' })
if ($miss.Count -eq 0) { 'PASS' } else { "FAIL (not set to Block: $($miss -join ', '))" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '26190899-1602-49e8-8b27-eb1d0a1ce869', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '3b576869-a4ec-4529-8536-b80a7769e899', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '56a863a9-875e-4185-98a7-b882c64b5ce5', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '5beb7efe-fd9a-4556-801d-275e5ffc04cc', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', 'd3e037e1-3eb8-44c8-a917-57927947596d', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', 'd4f940ab-401b-4efc-aadc-ad5f3c50688a', '1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', 'e6db77e5-3df2-4cf1-b95a-636979351e5b', '1', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-EXP-003' -Name 'Exploit protection system mitigations (DEP, SEHOP, bottom-up ASLR, high-entropy ASLR)' -Risk 'Requires testing before deployment' -Items $null -Service $null `
    -Verify {
$m = Get-ProcessMitigation -System
if ($m.DEP.Enable -ne 'OFF' -and $m.SEHOP.Enable -ne 'OFF' -and $m.ASLR.BottomUp -ne 'OFF' -and $m.ASLR.HighEntropy -ne 'OFF') { 'PASS' } else { 'FAIL (a system mitigation is OFF)' }
} `
    -Remediate {
Set-ProcessMitigation -System -Enable DEP,SEHOP,BottomUp,HighEntropy
}

Add-Control -Id 'WIN-CRD-001' -Name 'Encryption Oracle Remediation is set to Enabled Force Updated Clients' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters';N='AllowEncryptionOracle'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters', 'AllowEncryptionOracle', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters', 'AllowEncryptionOracle', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-CRD-003' -Name 'Turn On Virtualization Based Security is set to Enabled' -Risk 'Requires testing before deployment' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard';N='EnableVirtualizationBasedSecurity'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'EnableVirtualizationBasedSecurity', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'EnableVirtualizationBasedSecurity', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-CRD-004' -Name 'Turn On Virtualization Based Security: Select Platform Security Level is set to Secure Boot or higher' -Risk 'Requires testing before deployment' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard';N='RequirePlatformSecurityFeatures'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'RequirePlatformSecurityFeatures', $null)
if (($v -eq 3)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'RequirePlatformSecurityFeatures', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-CRD-005' -Name 'Turn On Virtualization Based Security Virtualization Based Protection of Code Integrity is set to Enabled with UEFI lock' -Risk 'Requires testing before deployment' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard';N='HypervisorEnforcedCodeIntegrity'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'HypervisorEnforcedCodeIntegrity', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'HypervisorEnforcedCodeIntegrity', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-CRD-006' -Name 'Turn On Virtualization Based Security Require UEFI Memory Attributes Table is set to True checked' -Risk 'Requires testing before deployment' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard';N='HVCIMATRequired'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'HVCIMATRequired', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'HVCIMATRequired', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-CRD-007' -Name 'Turn On Virtualization Based Security Credential Guard Configuration is set to Enabled with UEFI lock' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard';N='LsaCfgFlags'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'LsaCfgFlags', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'LsaCfgFlags', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-CRD-008' -Name 'Turn On Virtualization Based Security Secure Launch Configuration is set to Enabled' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard';N='ConfigureSystemGuardLaunch'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'ConfigureSystemGuardLaunch', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard', 'ConfigureSystemGuardLaunch', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-CRD-009' -Name 'Allow Custom SSPs and APs to be loaded into LSASS is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='AllowCustomSSPsAPs'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'AllowCustomSSPsAPs', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'AllowCustomSSPsAPs', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-CRD-010' -Name 'Configures LSASS to run as a protected process is set to Enabled: Enabled with UEFI Lock' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa';N='RunAsPPL'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa', 'RunAsPPL', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa', 'RunAsPPL', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-001' -Name 'Configure Offer Remote Assistance is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='fAllowUnsolicited'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'fAllowUnsolicited', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'fAllowUnsolicited', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-002' -Name 'Configure Solicited Remote Assistance is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='fAllowToGetHelp'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'fAllowToGetHelp', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'fAllowToGetHelp', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-003' -Name 'Do not allow passwords to be saved is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='DisablePasswordSaving'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'DisablePasswordSaving', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'DisablePasswordSaving', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-004' -Name 'Allow users to connect remotely by using Remote Desktop Services is set to Disabled' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services';N='fDenyTSConnections'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDenyTSConnections', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDenyTSConnections', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-005' -Name 'Allow UI Automation redirection is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services';N='EnableUiaRedirection'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'EnableUiaRedirection', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'EnableUiaRedirection', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-006' -Name 'Do not allow COM port redirection is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services';N='fDisableCcm'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisableCcm', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisableCcm', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-007' -Name 'Do not allow drive redirection is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services';N='fDisableCdm'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisableCdm', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisableCdm', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-008' -Name 'Do not allow location redirection is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services';N='fDisableLocationRedir'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisableLocationRedir', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisableLocationRedir', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-009' -Name 'Do not allow LPT port redirection is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services';N='fDisableLPT'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisableLPT', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisableLPT', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-010' -Name 'Do not allow supported Plug and Play device redirection is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services';N='fDisablePNPRedir'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisablePNPRedir', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Terminal Services', 'fDisablePNPRedir', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-011' -Name 'Always prompt for password upon connection is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='fPromptForPassword'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'fPromptForPassword', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'fPromptForPassword', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-012' -Name 'Require secure RPC communication is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='fEncryptRPCTraffic'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'fEncryptRPCTraffic', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'fEncryptRPCTraffic', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-013' -Name 'Require use of specific security layer for remote RDP connections is set to Enabled SSL' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='SecurityLayer'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'SecurityLayer', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'SecurityLayer', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-014' -Name 'Require user authentication for remote connections by using Network Level Authentication is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='UserAuthentication'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'UserAuthentication', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'UserAuthentication', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-016' -Name 'Set time limit for active but idle Remote Desktop Services sessions is set to Enabled 15 minutes or less, but not Never (0)' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='MaxIdleTime'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'MaxIdleTime', $null)
if (($null -ne $v -and $v -gt 0 -and $v -le 900000)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'MaxIdleTime', 900000, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-017' -Name 'Set time limit for disconnected sessions is set to Enabled 1 minute' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='MaxDisconnectionTime'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'MaxDisconnectionTime', $null)
if (($v -eq 60000)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'MaxDisconnectionTime', 60000, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-018' -Name 'Do not delete temp folders upon exit is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='DeleteTempDirsOnExit'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'DeleteTempDirsOnExit', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'DeleteTempDirsOnExit', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-022' -Name 'WinRM service: Allow Basic authentication is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service';N='AllowBasic'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service', 'AllowBasic', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service', 'AllowBasic', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-023' -Name 'WinRM service: Allow remote server management through WinRM is set to Disabled' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service';N='AllowAutoConfig'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service', 'AllowAutoConfig', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service', 'AllowAutoConfig', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-026' -Name 'Allow Remote Shell Access is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service\Winrs';N='AllowRemoteShellAccess'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service\Winrs', 'AllowRemoteShellAccess', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service\Winrs', 'AllowRemoteShellAccess', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PAT-001' -Name 'No auto-restart with logged on users for scheduled automatic updates installations is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au';N='NoAutoRebootWithLoggedOnUsers'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au', 'NoAutoRebootWithLoggedOnUsers', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au', 'NoAutoRebootWithLoggedOnUsers', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PAT-002' -Name 'Configure Automatic Updates is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au';N='NoAutoUpdate'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au';N='AUOptions'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au', 'NoAutoUpdate', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au', 'AUOptions', $null)
if (($v0 -eq 0) -and ($v1 -eq 4)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au', 'NoAutoUpdate', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au', 'AUOptions', 4, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PAT-003' -Name 'Configure Automatic Updates: Scheduled install day is set to 0 - Every day' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au';N='ScheduledInstallDay'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au', 'ScheduledInstallDay', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windowsupdate\Au', 'ScheduledInstallDay', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PAT-006' -Name 'Select when Preview Builds and Feature Updates are received is set to Enabled: 180 or more days' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate';N='DeferFeatureUpdates'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate';N='DeferFeatureUpdatesPeriodInDays'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate', 'DeferFeatureUpdates', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate', 'DeferFeatureUpdatesPeriodInDays', $null)
if (($v0 -eq 1) -and ($null -ne $v1 -and $v1 -ge 180)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate', 'DeferFeatureUpdates', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate', 'DeferFeatureUpdatesPeriodInDays', 180, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PAT-007' -Name 'Select when Quality Updates are received is set to Enabled 0 days' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate';N='DeferQualityUpdates'},@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate';N='DeferQualityUpdatesPeriodInDays'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'DeferQualityUpdates', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'DeferQualityUpdatesPeriodInDays', $null)
if (($v0 -eq 1) -and ($v1 -eq 0)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'DeferQualityUpdates', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'DeferQualityUpdatesPeriodInDays', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PAT-008' -Name 'Enable optional updates is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate';N='AllowOptionalContent'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'AllowOptionalContent', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'AllowOptionalContent', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-BLK-001' -Name 'Allow enhanced PINs for startup is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE';N='UseEnhancedPin'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'UseEnhancedPin', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'UseEnhancedPin', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-BLK-002' -Name 'Choose how BitLocker-protected operating system drives can be recovered: Configure storage of BitLocker recovery information to AD DS: is set to Enabled: Store recovery passwords and key packages' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE';N='OSActiveDirectoryInfoToStore'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'OSActiveDirectoryInfoToStore', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'OSActiveDirectoryInfoToStore', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-BLK-003' -Name 'Configure use of hardware-based encryption for operating system drives is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE';N='OSHardwareEncryption'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'OSHardwareEncryption', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'OSHardwareEncryption', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-BLK-004' -Name 'Require additional authentication at startup is set to Enabled' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE';N='UseAdvancedStartup'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'UseAdvancedStartup', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'UseAdvancedStartup', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-BLK-005' -Name 'Require additional authentication at startup: Configure TPM startup PIN: is set to Enabled: Require startup PIN with TPM' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE';N='UseTPMPIN'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'UseTPMPIN', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'UseTPMPIN', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-BLK-006' -Name 'Disallow standard users from changing the BitLocker PIN or password' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE';N='DisallowStandardUserPINReset'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'DisallowStandardUserPINReset', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\FVE', 'DisallowStandardUserPINReset', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-001' -Name 'Apply UAC restrictions to local accounts on network logons is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='LocalAccountTokenFilterPolicy'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'LocalAccountTokenFilterPolicy', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'LocalAccountTokenFilterPolicy', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-002' -Name 'Configure RPC packet level privacy setting for incoming connections is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Print';N='RpcAuthnLevelPrivacyEnabled'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Print', 'RpcAuthnLevelPrivacyEnabled', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Print', 'RpcAuthnLevelPrivacyEnabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-003' -Name 'Configure SMB v1 client driver is set to Enabled Disable driver recommended' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\mrxsmb10';N='Start'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\mrxsmb10', 'Start', $null)
if (($v -eq 4)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\mrxsmb10', 'Start', 4, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-004' -Name 'Configure SMB v1 server is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters';N='SMB1'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'SMB1', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'SMB1', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-007' -Name 'NetBT NodeType configuration is set to Enabled: P-node recommended' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NetBT\Parameters';N='NodeType'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NodeType', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NetBT\Parameters', 'NodeType', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-023' -Name 'Configure NetBIOS settings is set to Enabled: Disable NetBIOS name resolution on public networks' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient';N='EnableNetbios'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableNetbios', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableNetbios', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-024' -Name 'Turn off multicast name resolution is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\DNSClient';N='EnableMulticast'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-033' -Name 'Hardened UNC Paths is set to Enabled with Require Mutual Authentication Require Integrity and Require Privacy set for all NETLOGON and SYSVOL shares' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Networkprovider\Hardenedpaths';N='\\*\NETLOGON'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Networkprovider\Hardenedpaths';N='\\*\SYSVOL'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Networkprovider\Hardenedpaths', '\\*\NETLOGON', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Networkprovider\Hardenedpaths', '\\*\SYSVOL', $null)
if (($v0 -eq 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1') -and ($v1 -eq 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1')) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Networkprovider\Hardenedpaths', '\\*\NETLOGON', 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1', [Microsoft.Win32.RegistryValueKind]::String)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Networkprovider\Hardenedpaths', '\\*\SYSVOL', 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-NET-034' -Name 'Disable IPv6 Ensure TCPIP6 Parameter DisabledComponents is set to 0xff 255' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\TCPIP6\Parameters';N='DisabledComponents'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\TCPIP6\Parameters', 'DisabledComponents', $null)
if (($v -eq 255)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\TCPIP6\Parameters', 'DisabledComponents', 255, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-037' -Name 'Minimize the number of simultaneous connections to the Internet or a Windows Domain is set to Enabled: 3 = Prevent Wi-Fi when on Ethernet' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcmsvc\Grouppolicy';N='fMinimizeConnections'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcmsvc\Grouppolicy', 'fMinimizeConnections', $null)
if (($v -eq 3)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcmsvc\Grouppolicy', 'fMinimizeConnections', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-038' -Name 'Prohibit connection to non-domain networks when connected to domain authenticated network is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcmsvc\Grouppolicy';N='fBlockNonDomain'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcmsvc\Grouppolicy', 'fBlockNonDomain', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcmsvc\Grouppolicy', 'fBlockNonDomain', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-041' -Name 'Disable NetBIOS over TCP/IP on all network interfaces' -Risk 'High operational risk' -Items $null -Service $null `
    -Verify {
$bad = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' | Where-Object { $_.PSChildName -like 'Tcpip_*' } | Where-Object { (Get-ItemProperty $_.PSPath).NetbiosOptions -ne 2 })
if ($bad.Count -eq 0) { 'PASS' } else { "FAIL ($($bad.Count) interface(s) not disabled)" }
} `
    -Remediate {
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' | Where-Object { $_.PSChildName -like 'Tcpip_*' } | ForEach-Object { Set-ItemProperty -Path $_.PSPath -Name NetbiosOptions -Value 2 -Type DWord }
}

Add-Control -Id 'WIN-PRN-001' -Name 'Allow Print Spooler to accept client connections is set to Disabled' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers';N='RegisterSpoolerRemoteRpcEndPoint'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers', 'RegisterSpoolerRemoteRpcEndPoint', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers', 'RegisterSpoolerRemoteRpcEndPoint', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRN-002' -Name 'Configure Redirection Guard is set to Enabled: Redirection Guard Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers';N='RedirectionguardPolicy'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers', 'RedirectionguardPolicy', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers', 'RedirectionguardPolicy', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRN-003' -Name 'Configure RPC connection settings: Protocol to use for outgoing RPC connections is set to Enabled: RPC over TCP' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\RPC';N='RpcUseNamedPipeProtocol'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\RPC', 'RpcUseNamedPipeProtocol', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\RPC', 'RpcUseNamedPipeProtocol', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRN-004' -Name 'Configure RPC listener settings: Protocols to allow for incoming RPC connections is set to Enabled: RPC over TCP' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\RPC';N='RpcProtocols'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\RPC', 'RpcProtocols', $null)
if (($v -eq 5)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\RPC', 'RpcProtocols', 5, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRN-005' -Name 'Limits print driver installation to Administrators is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint';N='RestrictDriverInstallationToAdministrators'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'RestrictDriverInstallationToAdministrators', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'RestrictDriverInstallationToAdministrators', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRN-006' -Name 'Point and Print Restrictions: When installing drivers for a new connection is set to Enabled: Show warning and elevation prompt' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint';N='NoWarningNoElevationOnInstall'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'NoWarningNoElevationOnInstall', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'NoWarningNoElevationOnInstall', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRN-007' -Name 'Point and Print Restrictions: When updating drivers for an existing connection is set to Enabled: Show warning and elevation prompt' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint';N='UpdatePromptSettings'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'UpdatePromptSettings', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint', 'UpdatePromptSettings', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-005' -Name 'Enable App Installer is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller';N='EnableAppInstaller'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller', 'EnableAppInstaller', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller', 'EnableAppInstaller', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-012' -Name 'Disable all apps from Microsoft Store is set to Disabled' -Risk 'Requires manual review' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore';N='DisableStoreApps'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore', 'DisableStoreApps', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate $null

Add-Control -Id 'WIN-APP-016' -Name 'Turn off the Store application is set to Enabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore';N='RemoveWindowsStore'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore', 'RemoveWindowsStore', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore', 'RemoveWindowsStore', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-021' -Name 'Configure App Install Control (allow apps from the Microsoft Store only)' -Risk 'Requires testing before deployment' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen';N='ConfigureAppInstallControlEnabled'},@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen';N='ConfigureAppInstallControl'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen', 'ConfigureAppInstallControlEnabled', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen', 'ConfigureAppInstallControl', $null)
if (($v0 -eq 1) -and ($v1 -eq 'StoreOnly')) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen', 'ConfigureAppInstallControlEnabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\SmartScreen', 'ConfigureAppInstallControl', 'StoreOnly', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-APP-022' -Name 'Deploy an App Control for Business (WDAC) policy' -Risk 'High operational risk' -Items $null -Service $null `
    -Verify {
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
"CodeIntegrityPolicyEnforcementStatus: $($dg.CodeIntegrityPolicyEnforcementStatus) (0=Off, 1=Audit, 2=Enforced); UsermodeCodeIntegrityPolicyEnforcementStatus: $($dg.UsermodeCodeIntegrityPolicyEnforcementStatus)"
} `
    -Remediate $null

Add-Control -Id 'WIN-TIM-002' -Name 'Enable Windows NTP Server is set to Disabled' -Risk 'Moderate operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\W32Time\Timeproviders\Ntpserver';N='Enabled'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\W32Time\Timeproviders\Ntpserver', 'Enabled', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\W32Time\Timeproviders\Ntpserver', 'Enabled', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-TLS-001' -Name 'Disable TLS 1.0 (SCHANNEL client and server)' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server';N='Enabled'},@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server';N='DisabledByDefault'},@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client';N='Enabled'},@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client';N='DisabledByDefault'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server', 'Enabled', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server', 'DisabledByDefault', $null)
$v2 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client', 'Enabled', $null)
$v3 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client', 'DisabledByDefault', $null)
if (($v0 -eq 0) -and ($v1 -eq 1) -and ($v2 -eq 0) -and ($v3 -eq 1)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1, $v2, $v3) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server', 'Enabled', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server', 'DisabledByDefault', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client', 'Enabled', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client', 'DisabledByDefault', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-TLS-002' -Name 'Disable TLS 1.1 (SCHANNEL client and server)' -Risk 'High operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server';N='Enabled'},@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server';N='DisabledByDefault'},@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client';N='Enabled'},@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client';N='DisabledByDefault'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server', 'Enabled', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server', 'DisabledByDefault', $null)
$v2 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client', 'Enabled', $null)
$v3 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client', 'DisabledByDefault', $null)
if (($v0 -eq 0) -and ($v1 -eq 1) -and ($v2 -eq 0) -and ($v3 -eq 1)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1, $v2, $v3) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server', 'Enabled', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server', 'DisabledByDefault', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client', 'Enabled', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client', 'DisabledByDefault', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

# ---------------------------------------------------------------------------------------------- runner
if ($Rollback) { Restore-State; Stop-Transcript | Out-Null; exit 0 }

if ($Apply -and -not $Id) { Write-Error 'ReviewRequired controls must be applied one at a time: pass -Apply together with -Id <control id>.'; exit 3 }
$selected = if ($Id) { $Controls | Where-Object { $Id -contains $_.Id } } else { $Controls }
if ($Id -and -not $selected) { Write-Warning 'No matching control IDs in this script.'; Stop-Transcript | Out-Null; exit 1 }
if ($Apply) {
    secedit /export /cfg (Join-Path $BackupDir "secpol_$stamp.inf") /areas SECURITYPOLICY USER_RIGHTS | Out-Null
    $apFile = Join-Path $BackupDir "auditpol_$stamp.csv"
    auditpol /backup "/file:$apFile" | Out-Null
}
$summary = @{ PASS = 0; FAIL = 0; CHANGED = 0; MANUAL = 0 }
foreach ($c in $selected) {
    $out = @(& $c.Verify) | Select-Object -Last 1
    $ok = ("$out" -like 'PASS*')
    if ($ok) { $summary.PASS++; Write-Host "[PASS ] $($c.Id)  $($c.Name)"; continue }
    if (-not $c.Remediate) { $summary.MANUAL++; Write-Host "[MANUAL] $($c.Id)  $($c.Name)  ->  $out"; continue }
    $summary.FAIL++
    Write-Host "[FAIL ] $($c.Id)  [$($c.Risk)]  $($c.Name)  ->  $out"
    if ($Apply) {
        Save-State -ControlId $c.Id -Items $c.Items -Service $c.Service
        & $c.Remediate
        $after = @(& $c.Verify) | Select-Object -Last 1
        if ("$after" -like 'PASS*') { $summary.CHANGED++; Write-Host "        applied, now PASS" } else { Write-Warning "        applied but verification says: $after (reboot or Group Policy refresh may be needed)" }
    }
}
if ($Apply -and $script:Backup.Count -gt 0) {
    $script:Backup | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $BackupDir "state_$stamp.json") -Encoding UTF8
    Write-Host "Backup written to $BackupDir\state_$stamp.json"
}
Write-Host ("Summary: PASS={0} FAIL={1} CHANGED={2} MANUAL/AUDIT-ONLY={3}" -f $summary.PASS, $summary.FAIL, $summary.CHANGED, $summary.MANUAL)
if ($Apply) { Write-Host 'Some settings need a reboot or gpupdate /force to take effect.' }
Stop-Transcript | Out-Null
