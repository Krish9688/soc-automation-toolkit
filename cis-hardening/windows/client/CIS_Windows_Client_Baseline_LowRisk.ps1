<#
.SYNOPSIS
    CIS-aligned Windows client hardening - Baseline LowRisk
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
    Limit to specific control IDs from the workbook (e.g. WIN-NET-001). All controls here are low operational risk but still verify in a pilot first.
.PARAMETER Rollback
    Restore values saved by the previous -Apply run.
.PARAMETER BackupDir
    Folder for backups and the log (default C:\ProgramData\CIS_Backup).
.EXAMPLE
    .\CIS_Windows_Client_Baseline_LowRisk.ps1                        # audit only
    .\CIS_Windows_Client_Baseline_LowRisk.ps1 -Apply -Id WIN-NET-001 # change one control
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
Add-Control -Id 'WIN-ACC-001' -Name 'Enforce password history is set to 24 or more passwords' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^PasswordHistorySize\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($null -ne $v -and $v -ge 24) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^PasswordHistorySize\s*=.*', 'PasswordHistorySize = 24' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-ACC-002' -Name 'Maximum password age is set to 365 or fewer days but not 0' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^MaximumPasswordAge\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($null -ne $v -and $v -gt 0 -and $v -le 365) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^MaximumPasswordAge\s*=.*', 'MaximumPasswordAge = 365' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-ACC-003' -Name 'Minimum password age is set to 1 or more days' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^MinimumPasswordAge\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($null -ne $v -and $v -ge 1) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^MinimumPasswordAge\s*=.*', 'MinimumPasswordAge = 1' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-ACC-004' -Name 'Minimum password length is set to 14 or more characters' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^MinimumPasswordLength\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($null -ne $v -and $v -ge 14) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^MinimumPasswordLength\s*=.*', 'MinimumPasswordLength = 14' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-ACC-005' -Name 'Password must meet complexity requirements is set to Enabled' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^PasswordComplexity\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($v -eq 1) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^PasswordComplexity\s*=.*', 'PasswordComplexity = 1' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-ACC-006' -Name 'Store passwords using reversible encryption is set to Disabled' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^ClearTextPassword\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($v -eq 0) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^ClearTextPassword\s*=.*', 'ClearTextPassword = 0' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-001' -Name 'Access Credential Manager as a trusted caller is set to No One' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeTrustedCredManAccessPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @()
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeTrustedCredManAccessPrivilege = '
if ($c -match '^SeTrustedCredManAccessPrivilege\s*=') { $c = $c -replace '^SeTrustedCredManAccessPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-003' -Name 'Act as part of the operating system is set to No One' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeTcbPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @()
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeTcbPrivilege = '
if ($c -match '^SeTcbPrivilege\s*=') { $c = $c -replace '^SeTcbPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-006' -Name 'Create a token object is set to No One' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeCreateTokenPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @()
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeCreateTokenPrivilege = '
if ($c -match '^SeCreateTokenPrivilege\s*=') { $c = $c -replace '^SeCreateTokenPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-007' -Name 'Create permanent shared objects is set to No One' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeCreatePermanentPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @()
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeCreatePermanentPrivilege = '
if ($c -match '^SeCreatePermanentPrivilege\s*=') { $c = $c -replace '^SeCreatePermanentPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-008' -Name 'Debug programs is set to Administrators' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeDebugPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-544')
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeDebugPrivilege = *S-1-5-32-544'
if ($c -match '^SeDebugPrivilege\s*=') { $c = $c -replace '^SeDebugPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-010' -Name 'Deny log on as a batch job to include Guests' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeDenyBatchLogonRight\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-546')
$missing = @($exp | Where-Object { $cur -notcontains $_ })
if ($missing.Count -eq 0) { 'PASS' } else { "FAIL (missing: $($missing -join ', '); current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeDenyBatchLogonRight = *S-1-5-32-546'
if ($c -match '^SeDenyBatchLogonRight\s*=') { $c = $c -replace '^SeDenyBatchLogonRight\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-011' -Name 'Deny log on as a service to include Guests' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeDenyServiceLogonRight\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-546')
$missing = @($exp | Where-Object { $cur -notcontains $_ })
if ($missing.Count -eq 0) { 'PASS' } else { "FAIL (missing: $($missing -join ', '); current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeDenyServiceLogonRight = *S-1-5-32-546'
if ($c -match '^SeDenyServiceLogonRight\s*=') { $c = $c -replace '^SeDenyServiceLogonRight\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-012' -Name 'Deny log on locally to include Guests' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeDenyInteractiveLogonRight\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-546')
$missing = @($exp | Where-Object { $cur -notcontains $_ })
if ($missing.Count -eq 0) { 'PASS' } else { "FAIL (missing: $($missing -join ', '); current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeDenyInteractiveLogonRight = *S-1-5-32-546'
if ($c -match '^SeDenyInteractiveLogonRight\s*=') { $c = $c -replace '^SeDenyInteractiveLogonRight\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-014' -Name 'Enable computer and user accounts to be trusted for delegation is set to No One' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeEnableDelegationPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @()
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeEnableDelegationPrivilege = '
if ($c -match '^SeEnableDelegationPrivilege\s*=') { $c = $c -replace '^SeEnableDelegationPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-015' -Name 'Lock pages in memory is set to No One' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeLockMemoryPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @()
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeLockMemoryPrivilege = '
if ($c -match '^SeLockMemoryPrivilege\s*=') { $c = $c -replace '^SeLockMemoryPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-016' -Name 'Modify an object label is set to No One' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeRelabelPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @()
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeRelabelPrivilege = '
if ($c -match '^SeRelabelPrivilege\s*=') { $c = $c -replace '^SeRelabelPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-017' -Name 'Shut down the system is set to Administrators, Users' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeShutdownPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-544','*S-1-5-32-545')
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-545'
if ($c -match '^SeShutdownPrivilege\s*=') { $c = $c -replace '^SeShutdownPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-URA-018' -Name 'Take ownership of files or other objects is set to Administrators' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_urv_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$m = Select-String -Path $f -Pattern '^SeTakeOwnershipPrivilege\s*=\s*(.*)$'; Remove-Item $f -Force
$cur = if ($m) { @($m.Matches[0].Groups[1].Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
$exp = @('*S-1-5-32-544')
if ((@($cur | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')) { 'PASS' } else { "FAIL (current: $($cur -join ', '))" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_ur_$PID.inf"; secedit /export /cfg $f /areas USER_RIGHTS | Out-Null
$c = Get-Content $f; $line = 'SeTakeOwnershipPrivilege = *S-1-5-32-544'
if ($c -match '^SeTakeOwnershipPrivilege\s*=') { $c = $c -replace '^SeTakeOwnershipPrivilege\s*=.*', $line } else { $c = $c -replace '^\[Privilege Rights\]', "[Privilege Rights]`r`n$line" }
$c | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_ur.sdb" /cfg $f /areas USER_RIGHTS | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-UAC-001' -Name 'User Account Control Admin Approval Mode for the Built-in Administrator account is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='FilterAdministratorToken'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'FilterAdministratorToken', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'FilterAdministratorToken', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-UAC-002' -Name 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode is set to Prompt for consent on the secure desktop or higher' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='ConsentPromptBehaviorAdmin'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'ConsentPromptBehaviorAdmin', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'ConsentPromptBehaviorAdmin', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-UAC-004' -Name 'User Account Control Detect application installations and prompt for elevation is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='EnableInstallerDetection'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'EnableInstallerDetection', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'EnableInstallerDetection', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-UAC-005' -Name 'User Account Control Only elevate UIAccess applications that are installed in secure locations is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='EnableSecureUIAPaths'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'EnableSecureUIAPaths', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'EnableSecureUIAPaths', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-UAC-007' -Name 'User Account Control Switch to the secure desktop when prompting for elevation is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='PromptOnSecureDesktop'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'PromptOnSecureDesktop', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'PromptOnSecureDesktop', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-002' -Name 'Microsoft network client Digitally sign communications if server agrees is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanworkstation\Parameters';N='EnableSecuritySignature'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanworkstation\Parameters', 'EnableSecuritySignature', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanworkstation\Parameters', 'EnableSecuritySignature', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-005' -Name 'Microsoft network server Digitally sign communications if client agrees is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanserver\Parameters';N='EnableSecuritySignature'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanserver\Parameters', 'EnableSecuritySignature', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Lanmanserver\Parameters', 'EnableSecuritySignature', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-006' -Name 'Network access Allow anonymous SID Name translation is set to Disabled' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^LSAAnonymousNameLookup\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($v -eq 0) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^LSAAnonymousNameLookup\s*=.*', 'LSAAnonymousNameLookup = 0' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-AUT-008' -Name 'Network access Let Everyone permissions apply to anonymous users is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa';N='EveryoneIncludesAnonymous'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'EveryoneIncludesAnonymous', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'EveryoneIncludesAnonymous', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-010' -Name 'Network security Allow LocalSystem NULL session fallback is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa\Msv1_0';N='AllowNullSessionFallback'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa\Msv1_0', 'AllowNullSessionFallback', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa\Msv1_0', 'AllowNullSessionFallback', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUT-011' -Name 'Network security Do not store LAN Manager hash value on next password change is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa';N='NoLMHash'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'NoLMHash', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'NoLMHash', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LSO-002' -Name 'Accounts Guest account status is set to Disabled' -Risk 'Low operational risk' -Items $null -Service $null `
    -Verify {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
$m = Select-String -Path $f -Pattern '^EnableGuestAccount\s*=\s*(\S+)'; Remove-Item $f -Force
$v = if ($m) { [int]$m.Matches[0].Groups[1].Value } else { $null }
if ($v -eq 0) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$f = Join-Path $env:TEMP "cis_secpol_$PID.inf"; secedit /export /cfg $f /areas SECURITYPOLICY | Out-Null
(Get-Content $f) -replace '^EnableGuestAccount\s*=.*', 'EnableGuestAccount = 0' | Set-Content $f -Encoding Unicode
secedit /configure /db "$env:windir\security\database\cis_secpol.sdb" /cfg $f /areas SECURITYPOLICY | Out-Null
Remove-Item $f -Force
}

Add-Control -Id 'WIN-LSO-003' -Name 'Accounts Limit local account use of blank passwords to console logon only is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa';N='LimitBlankPasswordUse'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'LimitBlankPasswordUse', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Lsa', 'LimitBlankPasswordUse', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LSO-004' -Name 'Audit Force audit policy subcategory settings Windows Vista or later to override audit policy category settings is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Lsa';N='SCENoApplyLegacyAuditPolicy'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Lsa', 'SCENoApplyLegacyAuditPolicy', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Lsa', 'SCENoApplyLegacyAuditPolicy', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LSO-005' -Name 'Interactive logon Do not require CTRL+ALT+DEL is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='DisableCAD'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'DisableCAD', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'DisableCAD', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LSO-006' -Name 'Interactive logon Dont display last signed-in is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='DontDisplayLastUserName'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'DontDisplayLastUserName', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'DontDisplayLastUserName', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LSO-007' -Name 'Interactive logon Machine inactivity limit is set to 900 or fewer seconds but not 0' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='InactivityTimeoutSecs'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'InactivityTimeoutSecs', $null)
if (($null -ne $v -and $v -gt 0 -and $v -le 900)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'InactivityTimeoutSecs', 900, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LSO-008' -Name 'System objects Strengthen default permissions of internal system objects e.g. Symbolic Links is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Session Manager';N='ProtectionMode'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Session Manager', 'ProtectionMode', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Session Manager', 'ProtectionMode', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-SVC-001' -Name 'Remote Procedure Call (RPC) Locator (RpcLocator) is set to Disabled' -Risk 'Low operational risk' -Items $null -Service 'RpcLocator' `
    -Verify {
$s = Get-CimInstance Win32_Service -Filter "Name='RpcLocator'" -ErrorAction SilentlyContinue
if (-not $s) { 'PASS (not installed)' } elseif ($s.StartMode -eq 'Disabled') { 'PASS' } else { "FAIL (StartMode: $($s.StartMode))" }
} `
    -Remediate {
if (Get-Service -Name 'RpcLocator' -ErrorAction SilentlyContinue) { Stop-Service -Name 'RpcLocator' -Force -ErrorAction SilentlyContinue; Set-Service -Name 'RpcLocator' -StartupType Disabled }
}

Add-Control -Id 'WIN-SVC-002' -Name 'Routing and Remote Access (RemoteAccess) is set to Disabled' -Risk 'Low operational risk' -Items $null -Service 'RemoteAccess' `
    -Verify {
$s = Get-CimInstance Win32_Service -Filter "Name='RemoteAccess'" -ErrorAction SilentlyContinue
if (-not $s) { 'PASS (not installed)' } elseif ($s.StartMode -eq 'Disabled') { 'PASS' } else { "FAIL (StartMode: $($s.StartMode))" }
} `
    -Remediate {
if (Get-Service -Name 'RemoteAccess' -ErrorAction SilentlyContinue) { Stop-Service -Name 'RemoteAccess' -Force -ErrorAction SilentlyContinue; Set-Service -Name 'RemoteAccess' -StartupType Disabled }
}

Add-Control -Id 'WIN-SVC-003' -Name 'Simple TCP/IP Services (simptcp) is set to Disabled or Not Installed' -Risk 'Low operational risk' -Items $null -Service 'simptcp' `
    -Verify {
$s = Get-CimInstance Win32_Service -Filter "Name='simptcp'" -ErrorAction SilentlyContinue
if (-not $s) { 'PASS (not installed)' } elseif ($s.StartMode -eq 'Disabled') { 'PASS' } else { "FAIL (StartMode: $($s.StartMode))" }
} `
    -Remediate {
if (Get-Service -Name 'simptcp' -ErrorAction SilentlyContinue) { Stop-Service -Name 'simptcp' -Force -ErrorAction SilentlyContinue; Set-Service -Name 'simptcp' -StartupType Disabled }
}

Add-Control -Id 'WIN-SVC-004' -Name 'Special Administration Console Helper (sacsvr) is set to Disabled or Not Installed' -Risk 'Low operational risk' -Items $null -Service 'sacsvr' `
    -Verify {
$s = Get-CimInstance Win32_Service -Filter "Name='sacsvr'" -ErrorAction SilentlyContinue
if (-not $s) { 'PASS (not installed)' } elseif ($s.StartMode -eq 'Disabled') { 'PASS' } else { "FAIL (StartMode: $($s.StartMode))" }
} `
    -Remediate {
if (Get-Service -Name 'sacsvr' -ErrorAction SilentlyContinue) { Stop-Service -Name 'sacsvr' -Force -ErrorAction SilentlyContinue; Set-Service -Name 'sacsvr' -StartupType Disabled }
}

Add-Control -Id 'WIN-FWL-001' -Name 'Windows Firewall: Domain: Firewall state is set to On (recommended)' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windowsfirewall\Domainprofile';N='EnableFirewall'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windowsfirewall\Domainprofile', 'EnableFirewall', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windowsfirewall\Domainprofile', 'EnableFirewall', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-003' -Name 'Windows Firewall: Domain: Settings: Display a notification is set to No' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile';N='DisableNotifications'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile', 'DisableNotifications', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile', 'DisableNotifications', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-004' -Name 'Windows Firewall: Domain: Logging: Name is set to %SystemRoot%/System32/logfiles/firewall/domainfw.log' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging';N='LogFilePath'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogFilePath', $null)
if (($v -eq '%SystemRoot%\System32\logfiles\firewall\domainfw.log')) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogFilePath', '%SystemRoot%\System32\logfiles\firewall\domainfw.log', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-FWL-005' -Name 'Windows Firewall: Domain: Logging: Size limit (KB) is set to 16,384 KB or greater' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging';N='LogFileSize'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogFileSize', $null)
if (($null -ne $v -and $v -ge 16384)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogFileSize', 16384, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-006' -Name 'Windows Firewall: Domain: Logging: Log dropped packets is set to Yes' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging';N='LogDroppedPackets'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogDroppedPackets', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogDroppedPackets', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-007' -Name 'Windows Firewall: Domain: Logging: Log successful connections is set to Yes' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging';N='LogSuccessfulConnections'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogSuccessfulConnections', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogSuccessfulConnections', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-008' -Name 'Windows Firewall: Private: Firewall state is set to On (recommended)' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile';N='EnableFirewall'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'EnableFirewall', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'EnableFirewall', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-010' -Name 'Windows Firewall: Private: Settings: Display a notification is set to No' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile';N='DisableNotifications'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'DisableNotifications', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'DisableNotifications', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-011' -Name 'Windows Firewall: Private: Logging: Name is set to %SystemRoot%/System32/logfiles/firewall/privatefw.log' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging';N='LogFilePath'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogFilePath', $null)
if (($v -eq '%SystemRoot%\System32\logfiles\firewall\privatefw.log')) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogFilePath', '%SystemRoot%\System32\logfiles\firewall\privatefw.log', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-FWL-012' -Name 'Windows Firewall: Private: Logging: Size limit (KB) is set to 16,384 KB or greater' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging';N='LogFileSize'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogFileSize', $null)
if (($null -ne $v -and $v -ge 16384)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogFileSize', 16384, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-013' -Name 'Windows Firewall: Private: Logging: Log dropped packets is set to Yes' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging';N='LogDroppedPackets'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogDroppedPackets', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogDroppedPackets', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-014' -Name 'Windows Firewall: Private: Logging: Log successful connections is set to Yes' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging';N='LogSuccessfulConnections'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogSuccessfulConnections', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogSuccessfulConnections', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-015' -Name 'Windows Firewall: Public: Firewall state is set to On (recommended)' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile';N='EnableFirewall'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'EnableFirewall', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'EnableFirewall', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-017' -Name 'Windows Firewall: Public: Settings: Display a notification is set to No' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile';N='DisableNotifications'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'DisableNotifications', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'DisableNotifications', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-020' -Name 'Windows Firewall: Public: Logging: Name is set to %SystemRoot%/System32/logfiles/firewall/publicfw.log' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging';N='LogFilePath'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogFilePath', $null)
if (($v -eq '%SystemRoot%\System32\logfiles\firewall\publicfw.log')) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogFilePath', '%SystemRoot%\System32\logfiles\firewall\publicfw.log', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-FWL-021' -Name 'Windows Firewall: Public: Logging: Size limit (KB) is set to 16,384 KB or greater' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging';N='LogFileSize'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogFileSize', $null)
if (($null -ne $v -and $v -ge 16384)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogFileSize', 16384, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-022' -Name 'Windows Firewall: Public: Logging: Log dropped packets is set to Yes' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging';N='LogDroppedPackets'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogDroppedPackets', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogDroppedPackets', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-023' -Name 'Windows Firewall: Public: Logging: Log successful connections is set to Yes' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging';N='LogSuccessfulConnections'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogSuccessfulConnections', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogSuccessfulConnections', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-024' -Name 'Windows Firewall: Private profile default outbound action = Allow' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile';N='DefaultOutboundAction'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'DefaultOutboundAction', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'DefaultOutboundAction', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-FWL-025' -Name 'Windows Firewall: Public profile default outbound action = Allow' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile';N='DefaultOutboundAction'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'DefaultOutboundAction', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'DefaultOutboundAction', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUD-001' -Name 'Audit Credential Validation is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Credential Validation" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-002' -Name 'Audit Application Group Management is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Application Group Management" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Application Group Management" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-003' -Name 'Audit Security Group Management is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Security Group Management" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Security Group Management" /success:enable
}

Add-Control -Id 'WIN-AUD-004' -Name 'Audit User Account Management is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"User Account Management" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-005' -Name 'Audit Process Creation is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Process Creation" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Process Creation" /success:enable
}

Add-Control -Id 'WIN-AUD-006' -Name 'Audit Account Lockout is set to include Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Account Lockout" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Account Lockout" /failure:enable
}

Add-Control -Id 'WIN-AUD-007' -Name 'Audit Group Membership is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Group Membership" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Group Membership" /success:enable
}

Add-Control -Id 'WIN-AUD-008' -Name 'Audit Logoff is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Logoff" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Logoff" /success:enable
}

Add-Control -Id 'WIN-AUD-009' -Name 'Audit Logon is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Logon" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-010' -Name 'Audit Special Logon is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Special Logon" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Special Logon" /success:enable
}

Add-Control -Id 'WIN-AUD-011' -Name 'Audit Detailed File Share is set to include Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Detailed File Share" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Detailed File Share" /failure:enable
}

Add-Control -Id 'WIN-AUD-012' -Name 'Audit File Share is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"File Share" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"File Share" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-013' -Name 'Audit Other Object Access Events is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Other Object Access Events" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-014' -Name 'Audit Removable Storage is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Removable Storage" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Removable Storage" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-015' -Name 'Audit Audit Policy Change is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Audit Policy Change" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Audit Policy Change" /success:enable
}

Add-Control -Id 'WIN-AUD-016' -Name 'Audit Authentication Policy Change is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Authentication Policy Change" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Authentication Policy Change" /success:enable
}

Add-Control -Id 'WIN-AUD-017' -Name 'Audit Authorization Policy Change is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Authorization Policy Change" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Authorization Policy Change" /success:enable
}

Add-Control -Id 'WIN-AUD-018' -Name 'Audit MPSSVC Rule-Level Policy Change is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"MPSSVC Rule-Level Policy Change" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"MPSSVC Rule-Level Policy Change" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-019' -Name 'Audit Other Policy Change Events is set to include Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Other Policy Change Events" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Other Policy Change Events" /failure:enable
}

Add-Control -Id 'WIN-AUD-020' -Name 'Audit Sensitive Privilege Use is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Sensitive Privilege Use" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Sensitive Privilege Use" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-021' -Name 'Audit IPsec Driver is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"IPsec Driver" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"IPsec Driver" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-022' -Name 'Audit Other System Events is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Other System Events" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Other System Events" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-023' -Name 'Audit Security State Change is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Security State Change" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Security State Change" /success:enable
}

Add-Control -Id 'WIN-AUD-024' -Name 'Audit Security System Extension is set to include Success' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Security System Extension" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Security System Extension" /success:enable
}

Add-Control -Id 'WIN-AUD-025' -Name 'Audit System Integrity is set to Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"System Integrity" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"System Integrity" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-026' -Name 'Include command line in process creation events is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System\Audit';N='ProcessCreationIncludeCmdLine_Enabled'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-AUD-027' -Name 'Audit Other Logon/Logoff Events: Success and Failure' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Other Logon/Logoff Events" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success' -and $s -match 'Failure') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable
}

Add-Control -Id 'WIN-AUD-028' -Name 'Audit Plug and Play Events: Success only' -Risk 'Safe under stated prerequisites' -Items $null -Service $null `
    -Verify {
$s = (auditpol /get /subcategory:"Plug and Play Events" /r | ConvertFrom-Csv).'Inclusion Setting'
if ($s -match 'Success') { 'PASS' } else { "FAIL (current: $s)" }
} `
    -Remediate {
auditpol /set /subcategory:"Plug and Play Events" /success:enable
}

Add-Control -Id 'WIN-LOG-001' -Name 'Application Control Event Log behavior when the log file reaches its maximum size is set to Disabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\EventLog\Application';N='Retention'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\EventLog\Application', 'Retention', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\EventLog\Application', 'Retention', '0', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-LOG-002' -Name 'Application Specify the maximum log file size KB is set to Enabled 32768 or greater' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Application';N='MaxSize'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Application', 'MaxSize', $null)
if (($null -ne $v -and $v -ge 32768)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Application', 'MaxSize', 32768, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LOG-003' -Name 'Security Control Event Log behavior when the log file reaches its maximum size is set to Disabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Security';N='Retention'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Security', 'Retention', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Security', 'Retention', '0', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-LOG-004' -Name 'Security Specify the maximum log file size KB is set to Enabled 196608 or greater' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Security';N='MaxSize'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Security', 'MaxSize', $null)
if (($null -ne $v -and $v -ge 196608)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Security', 'MaxSize', 196608, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LOG-005' -Name 'Setup Control Event Log behavior when the log file reaches its maximum size is set to Disabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Setup';N='Retention'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Setup', 'Retention', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Setup', 'Retention', '0', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-LOG-006' -Name 'Setup Specify the maximum log file size KB is set to Enabled 32768 or greater' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Setup';N='MaxSize'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Setup', 'MaxSize', $null)
if (($null -ne $v -and $v -ge 32768)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\Setup', 'MaxSize', 32768, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LOG-007' -Name 'System Control Event Log behavior when the log file reaches its maximum size is set to Disabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\System';N='Retention'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\System', 'Retention', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\System', 'Retention', '0', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-LOG-008' -Name 'System Specify the maximum log file size KB is set to Enabled 32768 or greater' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\System';N='MaxSize'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\System', 'MaxSize', $null)
if (($null -ne $v -and $v -ge 32768)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Eventlog\System', 'MaxSize', 32768, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-LOG-009' -Name 'Turn on PowerShell Script Block Logging is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging';N='EnableScriptBlockLogging'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-001' -Name 'Configure local setting override for reporting to Microsoft MAPS is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Spynet';N='LocalSettingOverrideSpynetReporting'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Spynet', 'LocalSettingOverrideSpynetReporting', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Spynet', 'LocalSettingOverrideSpynetReporting', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-004' -Name 'Enable file hash computation feature is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine';N='EnableFileHashComputation'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine', 'EnableFileHashComputation', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine', 'EnableFileHashComputation', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-005' -Name 'Scan all downloaded files and attachments is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection';N='DisableIOAVProtection'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableIOAVProtection', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableIOAVProtection', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-006' -Name 'Turn off real-time protection is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection';N='DisableRealtimeMonitoring'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableRealtimeMonitoring', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableRealtimeMonitoring', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-007' -Name 'Turn on behavior monitoring is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Real-Time Protection';N='DisableBehaviorMonitoring'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableBehaviorMonitoring', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableBehaviorMonitoring', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-008' -Name 'Turn on script scanning is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection';N='DisableScriptScanning'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableScriptScanning', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableScriptScanning', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-009' -Name 'Configure Watson events is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Reporting';N='DisableGenericRePorts'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Reporting', 'DisableGenericRePorts', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Reporting', 'DisableGenericRePorts', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-010' -Name 'Scan packed executables is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Scan';N='DisablePackedExeScanning'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Scan', 'DisablePackedExeScanning', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Scan', 'DisablePackedExeScanning', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-011' -Name 'Scan removable drives is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Scan';N='DisableRemovableDriveScanning'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Scan', 'DisableRemovableDriveScanning', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Scan', 'DisableRemovableDriveScanning', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-012' -Name 'Turn on e-mail scanning is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Scan';N='DisableEmailScanning'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Scan', 'DisableEmailScanning', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender\Scan', 'DisableEmailScanning', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-DEF-014' -Name 'Turn off Microsoft Defender AntiVirus is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender';N='DisableAntiSpyware'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender', 'DisableAntiSpyware', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender', 'DisableAntiSpyware', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-CRD-002' -Name 'Remote host allows delegation of non-exportable credentials is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation';N='AllowProtectedCreds'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation', 'AllowProtectedCreds', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation', 'AllowProtectedCreds', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-015' -Name 'Set client connection encryption level is set to Enabled High Level' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services';N='MinEncryptionLevel'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'MinEncryptionLevel', $null)
if (($v -eq 3)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Terminal Services', 'MinEncryptionLevel', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-019' -Name 'WinRM client: Allow Basic authentication is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Client';N='AllowBasic'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Client', 'AllowBasic', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Client', 'AllowBasic', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-020' -Name 'WinRM client: Allow unencrypted traffic is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Client';N='AllowUnencryptedTraffic'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Client', 'AllowUnencryptedTraffic', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Client', 'AllowUnencryptedTraffic', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-021' -Name 'WinRM client: Disallow Digest authentication is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Client';N='AllowDigest'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Client', 'AllowDigest', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Client', 'AllowDigest', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-024' -Name 'WinRM service: Allow unencrypted traffic is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service';N='AllowUnencryptedTraffic'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service', 'AllowUnencryptedTraffic', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service', 'AllowUnencryptedTraffic', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-RDP-025' -Name 'WinRM service: Disallow WinRM from storing RunAs credentials is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service';N='DisableRunAs'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service', 'DisableRunAs', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Winrm\Service', 'DisableRunAs', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PAT-004' -Name 'Remove access to “Pause updates” feature is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate';N='SetDisablePauseUXAccess'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate', 'SetDisablePauseUXAccess', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate', 'SetDisablePauseUXAccess', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PAT-005' -Name 'Manage preview builds is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate';N='ManagePreviewBuildsPolicyValue'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate', 'ManagePreviewBuildsPolicyValue', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate', 'ManagePreviewBuildsPolicyValue', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-005' -Name 'Enable Certificate Padding is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography\Wintrust\Config';N='EnableCertPaddingCheck'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'EnableCertPaddingCheck', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-006' -Name 'Enable Structured Exception Handling Overwrite Protection SEHOP is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\kernel';N='DisableExceptionChainValidation'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\kernel', 'DisableExceptionChainValidation', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\kernel', 'DisableExceptionChainValidation', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-008' -Name 'WDigest Authentication is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest';N='UseLogonCredential'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest', 'UseLogonCredential', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest', 'UseLogonCredential', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-009' -Name 'MSS AutoAdminLogon Enable Automatic Logon is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows Nt\CurrentVersion\Winlogon';N='AutoAdminLogon'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows Nt\CurrentVersion\Winlogon', 'AutoAdminLogon', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows Nt\CurrentVersion\Winlogon', 'AutoAdminLogon', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-010' -Name 'MSS: (DisableIPSourceRouting IPv6) IP source routing protection level is set to Enabled: Highest protection, source routing is completely disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters';N='DisableIPSourceRouting'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters', 'DisableIPSourceRouting', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters', 'DisableIPSourceRouting', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-011' -Name 'MSS: (DisableIPSourceRouting) IP source routing protection level is set to Enabled: Highest protection, source routing is completely disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters';N='DisableIPSourceRouting'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'DisableIPSourceRouting', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'DisableIPSourceRouting', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-012' -Name 'MSS: (DisableSavePassword) Prevent the dial-up password from being saved is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\RasMan\Parameters';N='DisableSavePassword'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\RasMan\Parameters', 'DisableSavePassword', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\RasMan\Parameters', 'DisableSavePassword', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-013' -Name 'MSS EnableICMPRedirect Allow ICMP redirects to override OSPF generated routes is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters';N='EnableICMPRedirect'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'EnableICMPRedirect', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'EnableICMPRedirect', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-014' -Name 'MSS KeepAliveTime How often keep-alive packets are sent in milliseconds is set to Enabled 300000 or 5 minutes' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters';N='KeepAliveTime'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'KeepAliveTime', $null)
if (($v -eq 300000)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'KeepAliveTime', 300000, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-015' -Name 'MSS NoNameReleaseOnDemand Allow the computer to ignore NetBIOS name release requests except from WINS servers is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Netbt\Parameters';N='NoNameReleaseOnDemand'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Netbt\Parameters', 'NoNameReleaseOnDemand', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Netbt\Parameters', 'NoNameReleaseOnDemand', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-016' -Name 'MSS: (PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway addresses is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Tcpip\Parameters';N='PerformRouterDiscovery'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Tcpip\Parameters', 'PerformRouterDiscovery', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Tcpip\Parameters', 'PerformRouterDiscovery', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-017' -Name 'MSS SafeDllSearchMode Enable Safe DLL search mode is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Session Manager';N='SafeDllSearchMode'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Session Manager', 'SafeDllSearchMode', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Control\Session Manager', 'SafeDllSearchMode', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-018' -Name 'MSS ScreenSaverGracePeriod The time in seconds before the screen saver grace period expires is set to Enabled 5 or fewer seconds' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows Nt\Currentversion\Winlogon';N='ScreenSaverGracePeriod'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows Nt\Currentversion\Winlogon', 'ScreenSaverGracePeriod', $null)
if (($v -eq 5)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows Nt\Currentversion\Winlogon', 'ScreenSaverGracePeriod', '5', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-NET-019' -Name 'MSS TcpMaxDataRetransmissions IPv6 How many times unacknowledged data is retransmitted is set to Enabled 3' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Tcpip6\Parameters';N='TcpMaxDataRetransmissions'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Tcpip6\Parameters', 'TcpMaxDataRetransmissions', $null)
if (($v -eq 3)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Tcpip6\Parameters', 'TcpMaxDataRetransmissions', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-020' -Name 'MSS TcpMaxDataRetransmissions How many times unacknowledged data is retransmitted is set to Enabled 3' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Tcpip\Parameters';N='TcpMaxDataRetransmissions'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Tcpip\Parameters', 'TcpMaxDataRetransmissions', $null)
if (($v -eq 3)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Tcpip\Parameters', 'TcpMaxDataRetransmissions', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-021' -Name 'MSS WarningLevel Percentage threshold for the security event log at which the system will generate a warning is set to Enabled 90 or less' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Eventlog\Security';N='WarningLevel'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Eventlog\Security', 'WarningLevel', $null)
if (($null -ne $v -and $v -le 90)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Services\Eventlog\Security', 'WarningLevel', 90, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-022' -Name 'Configure DNS over HTTPS (DoH) name resolution is set to Enabled: Allow DoH or higher' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient';N='DoHPolicy'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'DoHPolicy', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'DoHPolicy', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-025' -Name 'Enable Font Providers is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System';N='EnableFontProviders'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System', 'EnableFontProviders', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System', 'EnableFontProviders', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-026' -Name 'Enable insecure guest logons is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lanmanworkstation';N='AllowInsecureGuestAuth'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lanmanworkstation', 'AllowInsecureGuestAuth', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lanmanworkstation', 'AllowInsecureGuestAuth', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-027' -Name 'Turn on Mapper I O LLTDIO driver is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd';N='AllowLLTDIOOndomain'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd';N='AllowLLTDIOOnPublicNet'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd';N='EnableLLTDIO'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd';N='ProhibitLLTDIOOnPrivateNet'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'AllowLLTDIOOndomain', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'AllowLLTDIOOnPublicNet', $null)
$v2 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'EnableLLTDIO', $null)
$v3 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'ProhibitLLTDIOOnPrivateNet', $null)
if (($v0 -eq 0) -and ($v1 -eq 0) -and ($v2 -eq 0) -and ($v3 -eq 0)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1, $v2, $v3) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'AllowLLTDIOOndomain', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'AllowLLTDIOOnPublicNet', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'EnableLLTDIO', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'ProhibitLLTDIOOnPrivateNet', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-028' -Name 'Turn on Responder RSPNDR driver is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd';N='AllowRspndrOnDomain'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd';N='AllowRspndrOnPublicNet'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd';N='EnableRspndr'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd';N='ProhibitRspndrOnPrivateNet'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'AllowRspndrOnDomain', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'AllowRspndrOnPublicNet', $null)
$v2 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'EnableRspndr', $null)
$v3 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'ProhibitRspndrOnPrivateNet', $null)
if (($v0 -eq 0) -and ($v1 -eq 0) -and ($v2 -eq 0) -and ($v3 -eq 0)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1, $v2, $v3) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'AllowRspndrOnDomain', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'AllowRspndrOnPublicNet', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'EnableRspndr', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Lltd', 'ProhibitRspndrOnPrivateNet', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-029' -Name 'Turn off Microsoft Peer-to-Peer Networking Services is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Peernet';N='Disabled'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Peernet', 'Disabled', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Peernet', 'Disabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-030' -Name 'Prohibit installation and configuration of Network Bridge on your DNS domain network is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Network Connections';N='NC_AllowNetBridge_NLA'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Network Connections', 'NC_AllowNetBridge_NLA', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Network Connections', 'NC_AllowNetBridge_NLA', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-031' -Name 'Prohibit use of Internet Connection Sharing on your DNS domain network is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Network Connections';N='NC_ShowSharedAccessUI'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Network Connections', 'NC_ShowSharedAccessUI', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Network Connections', 'NC_ShowSharedAccessUI', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-032' -Name 'Require domain users to elevate when setting a networks location is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Network Connections';N='NC_StdDomainUserSetLocation'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Network Connections', 'NC_StdDomainUserSetLocation', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Network Connections', 'NC_StdDomainUserSetLocation', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-035' -Name 'Configuration of wireless settings using Windows Connect Now is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars';N='EnableRegistrars'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars';N='DisableUPnPRegistrar'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars';N='DisableInBand802DOT11Registrar'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars';N='DisableFlashConfigRegistrar'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars';N='DisableWPDRegistrar'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'EnableRegistrars', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'DisableUPnPRegistrar', $null)
$v2 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'DisableInBand802DOT11Registrar', $null)
$v3 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'DisableFlashConfigRegistrar', $null)
$v4 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'DisableWPDRegistrar', $null)
if (($v0 -eq 0) -and ($v1 -eq 0) -and ($v2 -eq 0) -and ($v3 -eq 0) -and ($v4 -eq 0)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1, $v2, $v3, $v4) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'EnableRegistrars', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'DisableUPnPRegistrar', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'DisableInBand802DOT11Registrar', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'DisableFlashConfigRegistrar', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Registrars', 'DisableWPDRegistrar', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-036' -Name 'Prohibit access of the Windows Connect Now wizards is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Ui';N='DisableWcnUi'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Ui', 'DisableWcnUi', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wcn\Ui', 'DisableWcnUi', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-NET-039' -Name 'Allow Windows to automatically connect to suggested open hotspots, to networks shared by contacts, and to hotspots offering paid services is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config';N='AutoConnectAllowedOEM'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config', 'AutoConnectAllowedOEM', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config', 'AutoConnectAllowedOEM', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-001' -Name 'Prevent enabling lock screen camera is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Personalization';N='NoLockScreenCamera'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Personalization', 'NoLockScreenCamera', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Personalization', 'NoLockScreenCamera', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-002' -Name 'Prevent enabling lock screen slide show is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Personalization';N='NoLockScreenSlideshow'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Personalization', 'NoLockScreenSlideshow', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Personalization', 'NoLockScreenSlideshow', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-003' -Name 'Allow users to enable online speech recognition services is set to Disabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\InputPersonalization';N='AllowInputPersonalization'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\InputPersonalization', 'AllowInputPersonalization', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\InputPersonalization', 'AllowInputPersonalization', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-004' -Name 'Allow Online Tips is set to Disabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer';N='AllowOnlineTips'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'AllowOnlineTips', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'AllowOnlineTips', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-005' -Name 'Turn off access to the Store is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Explorer';N='NoUseStoreOpenWith'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoUseStoreOpenWith', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoUseStoreOpenWith', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-006' -Name 'Turn off downloading of print drivers over HTTP is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Printers';N='DisableWebPnPDownload'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Printers', 'DisableWebPnPDownload', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Printers', 'DisableWebPnPDownload', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-007' -Name 'Turn off handwriting personalization data sharing is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Tabletpc';N='PreventHandwritingDataSharing'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Tabletpc', 'PreventHandwritingDataSharing', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Tabletpc', 'PreventHandwritingDataSharing', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-008' -Name 'Turn off handwriting recognition error reporting is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Handwritingerrorreports';N='PreventHandwritingErrorReports'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Handwritingerrorreports', 'PreventHandwritingErrorReports', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Handwritingerrorreports', 'PreventHandwritingErrorReports', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-009' -Name 'Turn off Internet Connection Wizard if URL connection is referring to Microsoft.com is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Internet Connection Wizard';N='ExitOnMSICW'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Internet Connection Wizard', 'ExitOnMSICW', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Internet Connection Wizard', 'ExitOnMSICW', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-010' -Name 'Turn off Internet download for Web publishing and online ordering wizards is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer';N='NoWebServices'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoWebServices', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoWebServices', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-011' -Name 'Turn off printing over HTTP is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Printers';N='DisableHTTPPrinting'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Printers', 'DisableHTTPPrinting', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Printers', 'DisableHTTPPrinting', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-012' -Name 'Turn off Registration if URL connection is referring to Microsoft.com is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Registration Wizard Control';N='NoRegistration'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Registration Wizard Control', 'NoRegistration', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Registration Wizard Control', 'NoRegistration', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-013' -Name 'Turn off Search Companion content file updates is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Searchcompanion';N='DisableContentFileUpdates'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Searchcompanion', 'DisableContentFileUpdates', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Searchcompanion', 'DisableContentFileUpdates', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-014' -Name 'Turn off the Order Prints picture task is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer';N='NoOnlinePrintsWizard'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoOnlinePrintsWizard', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoOnlinePrintsWizard', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-015' -Name 'Turn off the Publish to Web task for files and folders is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer';N='NoPublishingWizard'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoPublishingWizard', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoPublishingWizard', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-016' -Name 'Turn off the Windows Messenger Customer Experience Improvement Program is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Messenger\Client';N='CEIP'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Messenger\Client', 'CEIP', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Messenger\Client', 'CEIP', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-017' -Name 'Turn off Windows Customer Experience Improvement Program is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Sqmclient\Windows';N='CEIPEnable'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Sqmclient\Windows', 'CEIPEnable', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Sqmclient\Windows', 'CEIPEnable', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-018' -Name 'Turn off Windows Error Reporting is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Error Reporting';N='Disabled'},@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PCHealth\ErrorReporting';N='DoReport'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Error Reporting', 'Disabled', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PCHealth\ErrorReporting', 'DoReport', $null)
if (($v0 -eq 1) -and ($v1 -eq 0)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Error Reporting', 'Disabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PCHealth\ErrorReporting', 'DoReport', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-019' -Name 'Allow Diagnostic Data is set to Enabled: Diagnostic data off (not recommended) or Enabled: Send required diagnostic data' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection';N='AllowTelemetry'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowTelemetry', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowTelemetry', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-020' -Name 'Disable OneSettings Downloads is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection';N='DisableOneSettingsDownloads'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'DisableOneSettingsDownloads', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'DisableOneSettingsDownloads', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-021' -Name 'Do not show feedback notifications is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Datacollection';N='DoNotShowFeedbackNotifications'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Datacollection', 'DoNotShowFeedbackNotifications', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Datacollection', 'DoNotShowFeedbackNotifications', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-022' -Name 'Limit Diagnostic Log Collection is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection';N='LimitDiagnosticLogCollection'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'LimitDiagnosticLogCollection', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'LimitDiagnosticLogCollection', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-023' -Name 'Limit Dump Collection is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection';N='LimitDumpCollection'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'LimitDumpCollection', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'LimitDumpCollection', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-PRV-024' -Name 'Download Mode is NOT set to Enabled: Internet' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization';N='DODownloadMode'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization', 'DODownloadMode', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization', 'DODownloadMode', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-001' -Name 'Allow a Windows app to share application data between users is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Currentversion\Appmodel\Statemanager';N='AllowSharedLocalAppData'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Currentversion\Appmodel\Statemanager', 'AllowSharedLocalAppData', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Currentversion\Appmodel\Statemanager', 'AllowSharedLocalAppData', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-002' -Name 'Prevent non-admin users from installing packaged Windows apps is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Appx';N='BlockNonAdminUserInstall'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Appx', 'BlockNonAdminUserInstall', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Appx', 'BlockNonAdminUserInstall', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-003' -Name 'Allow Microsoft accounts to be optional is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='MSAOptional'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'MSAOptional', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'MSAOptional', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-004' -Name 'Block launching Universal Windows apps with Windows Runtime API access from hosted content. is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System';N='BlockHostedAppAccessWinRT'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'BlockHostedAppAccessWinRT', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\System', 'BlockHostedAppAccessWinRT', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-006' -Name 'Enable App Installer Experimental Features is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller';N='EnableExperimentalFeatures'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller', 'EnableExperimentalFeatures', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller', 'EnableExperimentalFeatures', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-007' -Name 'Enable App Installer Hash Override is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller';N='EnableHashOverride'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller', 'EnableHashOverride', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller', 'EnableHashOverride', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-008' -Name 'Enable App Installer ms-appinstaller protocol is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller';N='EnableMSAppInstallerProtocol'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller', 'EnableMSAppInstallerProtocol', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppInstaller', 'EnableMSAppInstallerProtocol', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-009' -Name 'Turn off Data Execution Prevention for Explorer is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Explorer';N='NoDataExecutionPrevention'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Explorer', 'NoDataExecutionPrevention', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Explorer', 'NoDataExecutionPrevention', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-010' -Name 'Turn off heap termination on corruption is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Explorer';N='NoHeapTerminationOnCorruption'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Explorer', 'NoHeapTerminationOnCorruption', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Explorer', 'NoHeapTerminationOnCorruption', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-011' -Name 'Turn off shell protocol protected mode is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer';N='PreXPSP2ShellProtocolBehavior'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'PreXPSP2ShellProtocolBehavior', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'PreXPSP2ShellProtocolBehavior', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-013' -Name 'Only display the private store within the Microsoft Store is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore';N='RequirePrivateStoreOnly'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore', 'RequirePrivateStoreOnly', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore', 'RequirePrivateStoreOnly', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-014' -Name 'Turn off Automatic Download and Install of updates is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore';N='AutoDownload'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore', 'AutoDownload', $null)
if (($v -eq 4)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore', 'AutoDownload', 4, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-015' -Name 'Turn off the offer to update to the latest version of Windows is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore';N='DisableOSUpgrade'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore', 'DisableOSUpgrade', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsStore', 'DisableOSUpgrade', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-017' -Name 'Configure Windows Defender SmartScreen is set to Enabled: Warn and prevent bypass' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='EnableSmartScreen'},@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='ShellSmartScreenLevel'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'EnableSmartScreen', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'ShellSmartScreenLevel', $null)
if (($v0 -eq 1) -and ($v1 -eq 'Block')) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'EnableSmartScreen', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'ShellSmartScreenLevel', 'Block', [Microsoft.Win32.RegistryValueKind]::String)
}

Add-Control -Id 'WIN-APP-018' -Name 'Allow user control over installs is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer';N='EnableUserControl'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer', 'EnableUserControl', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer', 'EnableUserControl', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-019' -Name 'Always install with elevated privileges is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer';N='AlwaysInstallElevated'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer', 'AlwaysInstallElevated', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-APP-020' -Name 'Prevent Internet Explorer security prompt for Windows Installer scripts is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer';N='SafeForScripting'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer', 'SafeForScripting', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Installer', 'SafeForScripting', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-REM-001' -Name 'Disallow Autoplay for non-volume devices is set to Enabled' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Explorer';N='NoAutoplayfornonVolume'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Explorer', 'NoAutoplayfornonVolume', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Explorer', 'NoAutoplayfornonVolume', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-REM-002' -Name 'Set the default behavior for AutoRun is set to Enabled Do not execute any autorun commands' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer';N='NoAutorun'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoAutorun', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoAutorun', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-REM-003' -Name 'Turn off Autoplay is set to Enabled All drives' -Risk 'Safe under stated prerequisites' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer';N='NoDriveTypeAutoRun'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoDriveTypeAutoRun', $null)
if (($v -eq 255)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Explorer', 'NoDriveTypeAutoRun', 255, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-TIM-001' -Name 'Enable Windows NTP Client is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\W32Time\Timeproviders\Ntpclient';N='Enabled'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\W32Time\Timeproviders\Ntpclient', 'Enabled', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\W32Time\Timeproviders\Ntpclient', 'Enabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-001' -Name 'Turn off notifications network usage is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications';N='NoCloudApplicationNotification'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications', 'NoCloudApplicationNotification', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications', 'NoCloudApplicationNotification', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-002' -Name 'Prevent device metadata retrieval from the Internet is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Device Metadata';N='PreventDeviceMetadataFromNetwork'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Device Metadata', 'PreventDeviceMetadataFromNetwork', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Device Metadata', 'PreventDeviceMetadataFromNetwork', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-003' -Name 'Boot-Start Driver Initialization Policy is set to Enabled Good unknown and bad but critical' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\System\Currentcontrolset\Policies\Earlylaunch';N='DriverLoadPolicy'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Policies\Earlylaunch', 'DriverLoadPolicy', $null)
if (($v -eq 3)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\System\Currentcontrolset\Policies\Earlylaunch', 'DriverLoadPolicy', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-004' -Name 'Configure registry policy processing Do not apply during periodic background processing is set to Enabled FALSE' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Group Policy\{35378Eac-683F-11D2-A89A-00C04Fbbcfa2}';N='NoBackgroundPolicy'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Group Policy\{35378Eac-683F-11D2-A89A-00C04Fbbcfa2}', 'NoBackgroundPolicy', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Group Policy\{35378Eac-683F-11D2-A89A-00C04Fbbcfa2}', 'NoBackgroundPolicy', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-005' -Name 'Configure registry policy processing Process even if the Group Policy objects have not changed is set to Enabled TRUE' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Group Policy\{35378Eac-683F-11D2-A89A-00C04Fbbcfa2}';N='NoGPOListChanges'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Group Policy\{35378Eac-683F-11D2-A89A-00C04Fbbcfa2}', 'NoGPOListChanges', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Group Policy\{35378Eac-683F-11D2-A89A-00C04Fbbcfa2}', 'NoGPOListChanges', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-006' -Name 'Continue experiences on this device is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System';N='EnableCdp'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System', 'EnableCdp', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System', 'EnableCdp', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-007' -Name 'Turn off background refresh of Group Policy is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System';N='DisableBkGndGroupPolicy'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableBkGndGroupPolicy', $null)
if (($v -eq $null)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Policies\System', $true); if ($k) { $k.DeleteValue('DisableBkGndGroupPolicy', $false); $k.Close() }
}

Add-Control -Id 'WIN-ADM-008' -Name 'Support device authentication using certificate is set to Enabled Automatic' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters';N='DevicePKInitBehavior'},@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters';N='DevicePKInitEnabled'}) -Service $null `
    -Verify {
$v0 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters', 'DevicePKInitBehavior', $null)
$v1 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters', 'DevicePKInitEnabled', $null)
if (($v0 -eq 0) -and ($v1 -eq 1)) { 'PASS' } else { "FAIL (current: " + (@($v0, $v1) -join ', ') + ")" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters', 'DevicePKInitBehavior', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters', 'DevicePKInitEnabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-009' -Name 'Enumeration policy for external devices incompatible with Kernel DMA Protection is set to Enabled Block All' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Kernel DMA Protection';N='DeviceEnumerationPolicy'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Kernel DMA Protection', 'DeviceEnumerationPolicy', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Kernel DMA Protection', 'DeviceEnumerationPolicy', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-010' -Name 'Disallow copying of user input methods to the system account for sign-in is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Control Panel\International';N='BlockUserInputMethodsForSignIn'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Control Panel\International', 'BlockUserInputMethodsForSignIn', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Control Panel\International', 'BlockUserInputMethodsForSignIn', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-011' -Name 'Block user from showing account details on sign-in is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='BlockUserFromShowingAccountDetailsOnSignin'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'BlockUserFromShowingAccountDetailsOnSignin', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'BlockUserFromShowingAccountDetailsOnSignin', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-012' -Name 'Do not display network selection UI is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='DontDisplayNetworkSelectionUI'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'DontDisplayNetworkSelectionUI', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'DontDisplayNetworkSelectionUI', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-013' -Name 'Do not enumerate connected users on domain-joined computers is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='DontEnumerateConnectedUsers'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'DontEnumerateConnectedUsers', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'DontEnumerateConnectedUsers', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-014' -Name 'Enumerate local users on domain-joined computers is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='EnumerateLocalUsers'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'EnumerateLocalUsers', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'EnumerateLocalUsers', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-015' -Name 'Turn off app notifications on the lock screen is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='DisableLockScreenAppNotifications'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'DisableLockScreenAppNotifications', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'DisableLockScreenAppNotifications', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-016' -Name 'Turn off picture password sign-in is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='BlockDomainPicturePassword'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'BlockDomainPicturePassword', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'BlockDomainPicturePassword', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-017' -Name 'Turn on convenience PIN sign-in is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='AllowDomainPINLogon'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'AllowDomainPINLogon', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'AllowDomainPINLogon', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-018' -Name 'Allow Clipboard synchronization across devices is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='AllowCrossDeviceClipboard'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'AllowCrossDeviceClipboard', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'AllowCrossDeviceClipboard', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-019' -Name 'Allow upload of User Activities is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='UploadUserActivities'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'UploadUserActivities', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'UploadUserActivities', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-020' -Name 'Allow network connectivity during connected-standby on battery is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9';N='DCSettingIndex'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9', 'DCSettingIndex', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9', 'DCSettingIndex', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-021' -Name 'Allow network connectivity during connected-standby plugged in is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9';N='ACSettingIndex'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9', 'ACSettingIndex', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9', 'ACSettingIndex', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-022' -Name 'Require a password when a computer wakes on battery is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51';N='DCSettingIndex'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51', 'DCSettingIndex', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51', 'DCSettingIndex', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-023' -Name 'Require a password when a computer wakes plugged in is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51';N='ACSettingIndex'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51', 'ACSettingIndex', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51', 'ACSettingIndex', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-024' -Name 'Enable RPC Endpoint Mapper Client Authentication is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Rpc';N='EnableAuthEpResolution'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Rpc', 'EnableAuthEpResolution', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Rpc', 'EnableAuthEpResolution', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-025' -Name 'Restrict Unauthenticated RPC clients is set to Enabled Authenticated' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Rpc';N='RestrictRemoteClients'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Rpc', 'RestrictRemoteClients', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Rpc', 'RestrictRemoteClients', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-026' -Name 'Microsoft Support Diagnostic Tool Turn on MSDT interactive communication with support provider is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Scripteddiagnosticsprovider\Policy';N='DisableQueryRemoteServer'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Scripteddiagnosticsprovider\Policy', 'DisableQueryRemoteServer', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Scripteddiagnosticsprovider\Policy', 'DisableQueryRemoteServer', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-027' -Name 'Enable Disable PerfTrack is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wdi\{9C5A40Da-B965-4Fc3-8781-88Dd50A6299D}';N='ScenarioExecutionEnabled'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wdi\{9C5A40Da-B965-4Fc3-8781-88Dd50A6299D}', 'ScenarioExecutionEnabled', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Wdi\{9C5A40Da-B965-4Fc3-8781-88Dd50A6299D}', 'ScenarioExecutionEnabled', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-028' -Name 'Turn off the advertising ID is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Advertisinginfo';N='DisabledByGroupPolicy'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Advertisinginfo', 'DisabledByGroupPolicy', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Advertisinginfo', 'DisabledByGroupPolicy', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-029' -Name 'Let Windows apps activate with voice while the system is locked is set to Enabled: Force Deny' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppPrivacy';N='LetAppsActivateWithVoiceAboveLock'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppPrivacy', 'LetAppsActivateWithVoiceAboveLock', $null)
if (($v -eq 2)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\AppPrivacy', 'LetAppsActivateWithVoiceAboveLock', 2, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-030' -Name 'Configure enhanced anti-spoofing is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Biometrics\Facialfeatures';N='EnhancedAntiSpoofing'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Biometrics\Facialfeatures', 'EnhancedAntiSpoofing', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Biometrics\Facialfeatures', 'EnhancedAntiSpoofing', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-031' -Name 'Allow Use of Camera is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Camera';N='AllowCamera'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Camera', 'AllowCamera', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Camera', 'AllowCamera', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-032' -Name 'Turn off cloud consumer account state content is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CloudContent';N='DisableConsumerAccountStateContent'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableConsumerAccountStateContent', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableConsumerAccountStateContent', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-033' -Name 'Turn off cloud optimized content is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CloudContent';N='DisableCloudOptimizedContent'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableCloudOptimizedContent', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableCloudOptimizedContent', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-034' -Name 'Turn off Microsoft consumer experiences is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CloudContent';N='DisableWindowsConsumerFeatures'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableWindowsConsumerFeatures', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableWindowsConsumerFeatures', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-035' -Name 'Do not display the password reveal button is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Credui';N='DisablePasswordReveal'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Credui', 'DisablePasswordReveal', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Credui', 'DisablePasswordReveal', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-036' -Name 'Enumerate administrator accounts on elevation is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Credui';N='EnumerateAdministrators'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Credui', 'EnumerateAdministrators', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\Currentversion\Policies\Credui', 'EnumerateAdministrators', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-037' -Name 'Prevent the use of security questions for local accounts is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System';N='NoLocalPasswordResetQuestions'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'NoLocalPasswordResetQuestions', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\System', 'NoLocalPasswordResetQuestions', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-038' -Name 'Turn off Push To Install service is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PushToInstall';N='DisablePushToInstall'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PushToInstall', 'DisablePushToInstall', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PushToInstall', 'DisablePushToInstall', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-039' -Name 'Prevent downloading of enclosures is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Internet Explorer\Feeds';N='DisableEnclosureDownload'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Internet Explorer\Feeds', 'DisableEnclosureDownload', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Internet Explorer\Feeds', 'DisableEnclosureDownload', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-040' -Name 'Allow Cloud Search is set to Enabled Disable Cloud Search' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search';N='AllowCloudSearch'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowCloudSearch', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowCloudSearch', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-041' -Name 'Allow Cortana is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search';N='AllowCortana'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowCortana', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowCortana', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-042' -Name 'Allow Cortana above lock screen is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search';N='AllowCortanaAboveLock'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowCortanaAboveLock', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowCortanaAboveLock', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-043' -Name 'Allow indexing of encrypted files is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search';N='AllowIndexingEncryptedStoresOrItems'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowIndexingEncryptedStoresOrItems', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowIndexingEncryptedStoresOrItems', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-044' -Name 'Allow search and Cortana to use location is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search';N='AllowSearchToUseLocation'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowSearchToUseLocation', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Windows Search', 'AllowSearchToUseLocation', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-045' -Name 'Turn off KMS Client Online AVS Validation is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Currentversion\Software Protection Platform';N='NoGenTicket'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Currentversion\Software Protection Platform', 'NoGenTicket', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Nt\Currentversion\Software Protection Platform', 'NoGenTicket', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-046' -Name 'Allow widgets is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Dsh';N='AllowNewsAndInterests'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Dsh', 'AllowNewsAndInterests', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Dsh', 'AllowNewsAndInterests', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-047' -Name 'Enables or disables Windows Game Recording and Broadcasting is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\GameDVR';N='AllowGameDVR'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\GameDVR', 'AllowGameDVR', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\GameDVR', 'AllowGameDVR', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-048' -Name 'Allow suggested apps in Windows Ink Workspace is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsInkWorkspace';N='AllowSuggestedAppsInWindowsInkWorkspace'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsInkWorkspace', 'AllowSuggestedAppsInWindowsInkWorkspace', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsInkWorkspace', 'AllowSuggestedAppsInWindowsInkWorkspace', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-049' -Name 'Allow Windows Ink Workspace is set to Enabled: On, but disallow access above lock OR Enabled: Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsInkWorkspace';N='AllowWindowsInkWorkspace'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsInkWorkspace', 'AllowWindowsInkWorkspace', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\WindowsInkWorkspace', 'AllowWindowsInkWorkspace', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-050' -Name 'Sign-in and lock last interactive user automatically after a restart is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System';N='DisableAutomaticRestartSignOn'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableAutomaticRestartSignOn', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System', 'DisableAutomaticRestartSignOn', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-051' -Name 'Allow clipboard sharing with Windows Sandbox is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Sandbox';N='AllowClipboardRedirection'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Sandbox', 'AllowClipboardRedirection', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Sandbox', 'AllowClipboardRedirection', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-052' -Name 'Allow networking in Windows Sandbox is set to Disabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Sandbox';N='AllowNetworking'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Sandbox', 'AllowNetworking', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\Sandbox', 'AllowNetworking', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-ADM-053' -Name 'Prevent users from modifying settings is set to Enabled' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender Security Center\App and Browser protection';N='DisallowExploitProtectionOverride'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender Security Center\App and Browser protection', 'DisallowExploitProtectionOverride', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows Defender Security Center\App and Browser protection', 'DisallowExploitProtectionOverride', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-EDG-001' -Name 'Microsoft Edge: Block third-party cookies' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge';N='BlockThirdPartyCookies'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge', 'BlockThirdPartyCookies', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge', 'BlockThirdPartyCookies', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-EDG-002' -Name 'Microsoft Edge: Configure tracking prevention level (Strict)' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge';N='TrackingPrevention'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge', 'TrackingPrevention', $null)
if (($v -eq 3)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge', 'TrackingPrevention', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-EDG-003' -Name 'Microsoft Edge: Disable the built-in password manager' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge';N='PasswordManagerEnabled'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge', 'PasswordManagerEnabled', $null)
if (($v -eq 0)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge', 'PasswordManagerEnabled', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

Add-Control -Id 'WIN-EDG-004' -Name 'Microsoft Edge: Send Do Not Track requests' -Risk 'Low operational risk' -Items @(@{P='HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge';N='ConfigureDoNotTrack'}) -Service $null `
    -Verify {
$v = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge', 'ConfigureDoNotTrack', $null)
if (($v -eq 1)) { 'PASS' } else { "FAIL (current: $v)" }
} `
    -Remediate {
[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge', 'ConfigureDoNotTrack', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
}

# ---------------------------------------------------------------------------------------------- runner
if ($Rollback) { Restore-State; Stop-Transcript | Out-Null; exit 0 }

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
