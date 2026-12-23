#requires -version 5.1
<#
.SYNOPSIS
  Capability-private registry settings of script 39: read, judge, change and read back.
.DESCRIPTION
  One entry per setting. A Group Policy value wins over the local one and is never written below. Every change is
  confirmed on its own, read back and recorded with the previous value.
#>

function New-Capability39Setting {
  param([string]$Name, [string]$Path, [string]$Code, [int]$Target, [int[]]$Accept)
  return [pscustomobject]@{ Name = $Name; Path = $Path; Code = $Code; Target = $Target; Accept = $Accept; Readable = $true; Present = $false; Local = $null; Policy = $null }
}

function Get-Capability39Setting {
  param([hashtable]$RunState)
  $guard = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
  $platform = $RunState.effective.RequirePlatformSecurityFeatures
  $flags = $RunState.effective.LsaCfgFlags
  # Without an explicit target a stronger or locked value is as good as the default and stays.
  $platformAccept = if ($RunState.explicit.ContainsKey('RequirePlatformSecurityFeatures')) { @($platform) } else { @(1, 3) }
  $flagsAccept = if ($RunState.explicit.ContainsKey('LsaCfgFlags')) { @($flags) } else { @(1, 2) }
  $settings = @(
    New-Capability39Setting -Name 'EnableVirtualizationBasedSecurity' -Path $guard -Code 'CG-VBS' -Target 1 -Accept 1
    New-Capability39Setting -Name 'RequirePlatformSecurityFeatures' -Path $guard -Code 'CG-PlatformSecurityFeatures' -Target $platform -Accept $platformAccept
    New-Capability39Setting -Name 'LsaCfgFlags' -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Code 'CG-LsaCfgFlags' -Target $flags -Accept $flagsAccept
  )
  $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'
  foreach ($setting in $settings) {
    $setting.Readable = (Test-RegKeyReadable -Path $setting.Path) -and (Test-RegKeyReadable -Path $policyPath)
    $setting.Present = $null -ne (Get-RegValue -Path $setting.Path -Name $setting.Name)
    $setting.Local = Get-RegDwordOrNull -Path $setting.Path -Name $setting.Name
    $setting.Policy = Get-RegDwordOrNull -Path $policyPath -Name $setting.Name
    $setting
  }
}

function Add-Capability39Finding {
  param([hashtable]$RunState, $Setting, [string]$Code, [string]$Severity, [string]$Message)
  Add-Finding -FindingList $RunState.findings -Code $Code -Severity $Severity -Message $Message -Extra @{ Setting = $Setting.Name }
}

function Add-Capability39SettingFinding {
  param([hashtable]$RunState, $Setting)
  $name = $Setting.Name
  if (-not $Setting.Readable) {
    Add-Capability39Finding -RunState $RunState -Setting $Setting -Code 'CG-ReadFailed' -Severity 'High' -Message "$name could not be checked: the registry or policy key was not readable."
  } elseif ($null -eq $Setting.Policy) {
    Add-Capability39LocalFinding -RunState $RunState -Setting $Setting
  } elseif ($Setting.Policy -notin $Setting.Accept) {
    Add-Capability39Finding -RunState $RunState -Setting $Setting -Code 'CG-PolicyConflict' -Severity 'High' -Message ("Group Policy sets {0}={1}, the target is {2}. The policy wins; the local value is not written." -f $name, $Setting.Policy, $Setting.Target)
  }
}

function Add-Capability39LocalFinding {
  param([hashtable]$RunState, $Setting)
  $name = $Setting.Name
  if ($Setting.Present -and $null -eq $Setting.Local) {
    Add-Capability39Finding -RunState $RunState -Setting $Setting -Code "$($Setting.Code)-WrongType" -Severity 'Medium' -Message "$name is not a REG_DWORD value, so Windows ignores it."
  } elseif ($null -eq $Setting.Local) {
    $severity = if ($name -eq 'EnableVirtualizationBasedSecurity') { 'High' } else { 'Medium' }
    Add-Capability39Finding -RunState $RunState -Setting $Setting -Code "$($Setting.Code)-NotConfigured" -Severity $severity -Message "$name not configured (registry value absent)."
  } elseif ($Setting.Local -notin $Setting.Accept) {
    $kind = Get-Capability39DriftKind -Name $name -Value $Setting.Local
    Add-Capability39Finding -RunState $RunState -Setting $Setting -Code "$($Setting.Code)-$($kind.Suffix)" -Severity $kind.Severity -Message ("{0} is {1}; the target is {2}." -f $name, $Setting.Local, $Setting.Target)
  }
}

function Get-Capability39DriftKind {
  param([string]$Name, [int]$Value)
  if ($Name -eq 'EnableVirtualizationBasedSecurity') { return @{ Suffix = 'NotEnabled'; Severity = 'High' } }
  $known = @{ RequirePlatformSecurityFeatures = 1, 3; LsaCfgFlags = 0, 1, 2 }
  if ($Value -notin $known[$Name]) { return @{ Suffix = 'Invalid'; Severity = 'Medium' } }
  if ($Name -eq 'LsaCfgFlags' -and $Value -eq 0) { return @{ Suffix = 'Disabled'; Severity = 'High' } }
  return @{ Suffix = 'TargetDrift'; Severity = 'Medium' }
}

function Add-Capability39LockNote {
  param([hashtable]$RunState)
  $flags = $RunState.settings | Where-Object Name -EQ 'LsaCfgFlags'
  if ($Mode -ne 'Remediate' -or $flags.Local -ne 1 -or 1 -in $flags.Accept) { return }
  Add-Finding -FindingList $RunState.findings -Code 'CG-UEFI-Lock-Note' -Severity 'Low' -Message 'LsaCfgFlags=1 (UEFI lock) may prevent changing/disabling it via registry.'
}

function Get-Capability39ActionText {
  param($Setting)
  $text = "Set $($Setting.Name)=$($Setting.Target)"
  if ($Setting.Name -eq 'LsaCfgFlags' -and $Setting.Target -eq 1) { $text += ' (with UEFI lock: cannot be undone through the registry)' }
  if ($Setting.Name -eq 'LsaCfgFlags' -and $Setting.Target -eq 2) { $text += ' (without UEFI lock)' }
  $was = if ($Setting.Present) { [string](Get-RegValue -Path $Setting.Path -Name $Setting.Name) } else { 'not set' }
  return "$text, was $was (reboot required)"
}

function Get-Capability39State {
  $state = [ordered]@{}
  $guard = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
  foreach ($name in 'EnableVirtualizationBasedSecurity', 'RequirePlatformSecurityFeatures') { $state[$name] = Get-RegDwordOrNull -Path $guard -Name $name }
  $state['LsaCfgFlags'] = Get-RegDwordOrNull -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LsaCfgFlags'
  return [pscustomobject]$state
}

# The old values are written next to the evidence before the first change, so a failure midway leaves a record.
function Save-Capability39PreviousValue {
  param([hashtable]$RunState)
  if ($RunState.previousValues.Count) { return }
  $RunState.previousValues = @($RunState.settings | ForEach-Object { [pscustomobject]@{ Path = $_.Path; Name = $_.Name; Previous = Get-RegValue -Path $_.Path -Name $_.Name } })
  $evidence = @($RunState.effective.ExportPath, $OutputPath, $RunState.effective.ExportCsvBasePath) | Where-Object { $_ } | Select-Object -First 1
  if (-not $evidence) { return }
  $file = '{0}.previous-values-{1:yyyyMMdd-HHmmss}.json' -f $evidence.TrimEnd('\', '/'), (Get-Date)
  try { Save-Json -InputObject $RunState.previousValues -Path $file }
  catch { Add-Finding -FindingList $RunState.findings -Code 'CG-PreviousValuesNotSaved' -Severity 'Low' -Message "The previous values are only in this result: $($_.Exception.Message)" }
}

function Set-Capability39Value {
  param([hashtable]$RunState, $Setting)
  if (-not $RunState.entry.ShouldProcess("$($Setting.Path)\$($Setting.Name)", (Get-Capability39ActionText -Setting $Setting))) { return }
  Save-Capability39PreviousValue -RunState $RunState
  $previous = Get-RegValue -Path $Setting.Path -Name $Setting.Name
  $problem = 'The value read back differs.'
  try { [void](Set-RegDword -Path $Setting.Path -Name $Setting.Name -Value $Setting.Target -ErrorAction Stop) }
  catch { $problem = $_.Exception.Message }
  $now = Get-RegDwordOrNull -Path $Setting.Path -Name $Setting.Name
  if ($null -eq $now -or $now -ne $Setting.Target) {
    $RunState.registryWriteFailed = $true
    Add-Finding -FindingList $RunState.findings -Code 'CG-RegWriteFailed' -Severity 'High' -Message ("{0} could not be set to {1}. {2}" -f $Setting.Name, $Setting.Target, $problem)
    return
  }
  $Setting.Local = $now
  $Setting.Present = $true
  $RunState.rebootRequired = $true
  $was = if ($null -eq $previous) { 'not set' } else { "$previous" }
  $RunState.changes.Add(("{0}: {1} -> {2}" -f $Setting.Name, $was, $now))
  Set-Capability39Resolved -RunState $RunState -Name $Setting.Name
}

function Set-Capability39Resolved {
  param([hashtable]$RunState, [string]$Name)
  foreach ($finding in @($RunState.findings)) {
    if ($finding.PSObject.Properties['Setting'] -and $finding.Setting -eq $Name) { $finding | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force }
  }
}

function Test-Capability39Writable {
  param($Setting)
  return ($Setting.Readable -and $null -eq $Setting.Policy -and ($null -eq $Setting.Local -or $Setting.Local -notin $Setting.Accept))
}

function Invoke-Capability39Remediation {
  param([hashtable]$RunState)
  if ($RunState.configError) { return }
  foreach ($setting in $RunState.settings) {
    if (Test-Capability39Writable -Setting $setting) { Set-Capability39Value -RunState $RunState -Setting $setting }
  }
}

function Test-Capability39Compliant {
  param([hashtable]$RunState)
  foreach ($setting in $RunState.settings) {
    $value = if ($null -ne $setting.Policy) { $setting.Policy } else { $setting.Local }
    if (-not $setting.Readable -or $null -eq $value -or $value -notin $setting.Accept) { return $false }
  }
  return $true
}

# $null (with a finding) when Win32_DeviceGuard cannot say whether Credential Guard (service 1) runs.
function Get-Capability39Running {
  param([hashtable]$RunState)
  try {
    $guard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction Stop
    if ($null -eq $guard) { throw 'No Win32_DeviceGuard instance.' }
    return (1 -in @($guard.SecurityServicesRunning))
  } catch {
    Add-Finding -FindingList $RunState.findings -Code 'CG-RuntimeUnknown' -Severity 'Medium' -Message "The running state of Credential Guard could not be checked: $($_.Exception.Message)"
    return $null
  }
}

# The registry only says what is configured, so the running state is compared with it.
function Add-Capability39RuntimeFinding {
  param([hashtable]$RunState)
  $running = Get-Capability39Running -RunState $RunState
  if ($null -eq $running) { return }
  $flags = $RunState.settings | Where-Object Name -EQ 'LsaCfgFlags'
  $wanted = $(if ($null -ne $flags.Policy) { $flags.Policy } else { $flags.Target }) -in 1, 2
  if ($wanted -and -not $running) {
    Add-Finding -FindingList $RunState.findings -Code 'CG-NotRunning' -Severity 'Medium' -Message 'Credential Guard is not running (a change takes effect after a restart).'
  } elseif ($running -and -not $wanted) {
    Add-Finding -FindingList $RunState.findings -Code 'CG-StillRunning' -Severity 'Medium' -Message 'Credential Guard is still running (a change takes effect after a restart; a UEFI lock keeps it on).'
  }
}

function Export-Capability39Result {
  param([hashtable]$RunState)
  if ($RunState.effective.ExportPath) { Save-Json -InputObject $RunState.result -Path $RunState.effective.ExportPath -Depth 6 }
  $folder = $RunState.effective.ExportCsvBasePath
  if (-not $folder) { return }
  Save-Csv -InputObject @($RunState.result.Summary) -Path (Join-Path $folder 'summary.csv')
  Save-Csv -InputObject @($RunState.result.Findings) -Path (Join-Path $folder 'findings.csv')
}
