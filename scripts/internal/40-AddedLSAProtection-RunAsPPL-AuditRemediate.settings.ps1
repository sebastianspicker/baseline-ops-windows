#requires -version 5.1
<#
.SYNOPSIS
  Capability-private registry settings of script 40: read, judge, change and read back.
.DESCRIPTION
  A Group Policy value wins over the local one and is never written below. An existing 1 or 2 counts as on unless the
  configuration names a target. Every change is confirmed on its own, read back and recorded with the previous value.
#>

# A missing key is readable (its values are simply not set); a refused one is not.
function Test-LsaKeyReadable {
  param([string]$Path)
  try { [void](Get-Item -LiteralPath $Path -ErrorAction Stop) }
  catch { if ([string]$_.CategoryInfo.Category -ne 'ObjectNotFound') { return $false } }
  return $true
}

# 0 when the build cannot be read; it is then treated as too old for the value 2.
function Get-LsaOsBuild {
  try { return [int](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).BuildNumber }
  catch { return 0 }
}

function Get-LsaAcceptedValue {
  param([hashtable]$Config, [bool]$Explicit, [int]$Build)
  $accept = if ($Explicit) { @($Config.TargetRunAsPPL) } else { @(1, 2) }
  # Before build 22621 Windows does not know the value 2.
  if ($Build -lt 22621) { $accept = @($accept | Where-Object { $_ -ne 2 }) }
  return $accept
}

function New-LsaSetting {
  param([hashtable]$RunState, [string]$Name)
  $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
  $config = $RunState.config
  $setting = [pscustomobject]@{
    Name = $Name; Path = $lsa; Code = 'LSA-PPLBoot'; Target = $config.TargetRunAsPPL
    Accept = @(Get-LsaAcceptedValue -Config $config -Explicit $RunState.explicitTarget -Build $RunState.build)
    Delete = $false; Readable = (Test-LsaKeyReadable -Path $lsa); Policy = $null
    Present = $null -ne (Get-RegValue -Path $lsa -Name $Name)
    Local = Get-RegDwordOrNull -Path $lsa -Name $Name
  }
  # Only RunAsPPL has a Group Policy value and can be removed.
  if ($Name -eq 'RunAsPPL') { Add-LsaPplDetail -Setting $setting -DisableMethod $config.DisableMethod }
  return $setting
}

function Add-LsaPplDetail {
  param($Setting, [string]$DisableMethod)
  $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
  $Setting.Code = 'LSA-PPL'
  $Setting.Delete = $Setting.Target -eq 0 -and $DisableMethod -ieq 'DeleteValue'
  $Setting.Readable = $Setting.Readable -and (Test-LsaKeyReadable -Path $policy)
  $Setting.Policy = Get-RegDwordOrNull -Path $policy -Name $Setting.Name
}

function Get-LsaSetting {
  param([hashtable]$RunState)
  New-LsaSetting -RunState $RunState -Name 'RunAsPPL'
  if ($RunState.config.ManageRunAsPPLBoot) { New-LsaSetting -RunState $RunState -Name 'RunAsPPLBoot' }
}

function Test-LsaValueAccepted {
  param($Setting, [AllowNull()]$Value, [bool]$Present)
  if ($Setting.Delete -and -not $Present) { return $true }
  return ($null -ne $Value -and $Value -in $Setting.Accept)
}

function Add-LsaSettingFinding {
  param([hashtable]$RunState, $Setting)
  if (-not $Setting.Readable) {
    Add-Finding -FindingList $RunState.findings -Code 'LSA-ReadFailed' -Severity 'High' -Message "$($Setting.Name) could not be checked: the registry or policy key was not readable."
  } elseif ($null -ne $Setting.Policy) {
    if (-not (Test-LsaValueAccepted -Setting $Setting -Value $Setting.Policy -Present $true)) {
      Add-Finding -FindingList $RunState.findings -Code 'LSA-PPL-PolicyConflict' -Severity 'High' -Message ("Group Policy sets RunAsPPL={0}, the target is {1}. The policy wins; the local value is not written." -f $Setting.Policy, $Setting.Target)
    }
  } elseif (-not (Test-LsaValueAccepted -Setting $Setting -Value $Setting.Local -Present $Setting.Present)) {
    $item = Get-LsaValueFinding -Setting $Setting -Build $RunState.build
    Add-Finding -FindingList $RunState.findings -Code $item.Code -Severity $item.Severity -Message $item.Message
  }
}

function Get-LsaValueFinding {
  param($Setting, [int]$Build)
  $name = $Setting.Name
  $value = $Setting.Local
  if ($Setting.Present -and $null -eq $value) { return (New-LsaAuditFinding "$($Setting.Code)-WrongType" 'Medium' "$name is not a REG_DWORD value, so Windows ignores it.") }
  if ($value -eq 2 -and $Build -lt 22621) { return (New-LsaAuditFinding "$($Setting.Code)-NotEnforced" 'High' "$name is 2, which Windows enforces only from build 22621.") }
  $off = Get-LsaPplOffFinding -Setting $Setting
  if ($off) { return $off }
  return (New-LsaAuditFinding "$($Setting.Code)-TargetDrift" 'Medium' ("{0} is {1}; target is {2}." -f $name, (Format-Nullable $value), $Setting.Target))
}

# $null unless RunAsPPL should be on and is not.
function Get-LsaPplOffFinding {
  param($Setting)
  if ($Setting.Name -ne 'RunAsPPL' -or $Setting.Target -eq 0) { return $null }
  $Value = $Setting.Local
  if ($null -eq $Value) { return (New-LsaAuditFinding 'LSA-PPL-Missing' 'High' 'RunAsPPL is not set (effectively disabled).') }
  if ($Value -eq 0) { return (New-LsaAuditFinding 'LSA-PPL-Off' 'High' 'RunAsPPL is 0 (Added LSA protection disabled).') }
  if ($Value -notin 1, 2) { return (New-LsaAuditFinding 'LSA-PPL-Invalid' 'Medium' "RunAsPPL has unexpected value: $Value") }
  return $null
}

function Get-LsaState {
  $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
  return [pscustomobject]@{
    RunAsPPL     = Get-RegDwordOrNull -Path $lsa -Name 'RunAsPPL'
    RunAsPPLBoot = Get-RegDwordOrNull -Path $lsa -Name 'RunAsPPLBoot'
  }
}

# The old values are written next to the evidence before the first change, so a failure midway leaves a record.
function Save-LsaPreviousValue {
  param([hashtable]$RunState)
  if ($RunState.previousValues.Count) { return }
  $RunState.previousValues = @(foreach ($name in 'RunAsPPL', 'RunAsPPLBoot') {
      $path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
      [pscustomobject]@{ Path = $path; Name = $name; Previous = Get-RegValue -Path $path -Name $name }
    })
  if (-not $RunState.config.ExportPath) { return }
  $file = '{0}.previous-values-{1:yyyyMMdd-HHmmss}.json' -f $RunState.config.ExportPath, (Get-Date)
  try { Save-Json -InputObject $RunState.previousValues -Path $file }
  catch { Add-Finding -FindingList $RunState.findings -Code 'LSA-PreviousValuesNotSaved' -Severity 'Low' -Message "The previous values are only in this result: $($_.Exception.Message)" }
}

function Get-LsaActionText {
  param($Setting)
  $was = if ($Setting.Present) { [string](Get-RegValue -Path $Setting.Path -Name $Setting.Name) } else { 'not set' }
  if ($Setting.Delete) { return "Remove registry value, was $was" }
  $lock = switch ($Setting.Target) {
    1 { ' (with UEFI lock: cannot be undone through the registry)' }
    2 { ' (without UEFI lock)' }
    default { '' }
  }
  return "Set $($Setting.Name)=$($Setting.Target)$lock, was $was"
}

# Returns the message of a failed write, or $null when the value read back is the wanted one.
function Write-LsaValue {
  param($Setting)
  $problem = 'The value read back differs.'
  try {
    if ($Setting.Delete) { [void](Remove-RegValueIfExists -Path $Setting.Path -Name $Setting.Name -ErrorAction Stop) }
    else { [void](Set-RegDword -Path $Setting.Path -Name $Setting.Name -Value $Setting.Target -ErrorAction Stop) }
  } catch { $problem = $_.Exception.Message }
  if ($Setting.Delete) { $done = $null -eq (Get-RegValue -Path $Setting.Path -Name $Setting.Name) }
  else {
    $now = Get-RegDwordOrNull -Path $Setting.Path -Name $Setting.Name
    $done = $null -ne $now -and $now -eq $Setting.Target
  }
  if ($done) { return $null }
  return $problem
}

function Set-LsaValue {
  param([hashtable]$RunState, $Setting)
  if (-not $RunState.entry.ShouldProcess("$($Setting.Path)\$($Setting.Name)", (Get-LsaActionText -Setting $Setting))) { return }
  Save-LsaPreviousValue -RunState $RunState
  $previous = Get-RegValue -Path $Setting.Path -Name $Setting.Name
  $written = if ($Setting.Delete) { '<deleted>' } else { "$($Setting.Target)" }
  $problem = Write-LsaValue -Setting $Setting
  if ($problem) {
    $RunState.registryWriteFailed = $true
    Add-Finding -FindingList $RunState.findings -Code 'LSA-RegWriteFailed' -Severity 'High' -Message "$($Setting.Name) could not be set to $written. $problem"
    return
  }
  $RunState.rebootRequired = $true
  $RunState.changes.Add(("{0}: {1} -> {2}" -f $Setting.Name, (Format-Nullable $previous), $written))
  # A value this Windows does not enforce is written on request, but its finding stays open.
  if (Test-LsaValueAccepted -Setting $Setting -Value $Setting.Target -Present (-not $Setting.Delete)) { Set-LsaResolved -RunState $RunState -Code $Setting.Code }
}

# The drift findings of a setting carry its code as prefix (LSA-PPL-, LSA-PPLBoot-).
function Set-LsaResolved {
  param([hashtable]$RunState, [string]$Code)
  $RunState.findings.ToArray() | Where-Object { $_.Code -like "$Code-*" } | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force
}

function Invoke-LsaSettingRemediation {
  param([hashtable]$RunState, $Setting)
  if (-not $Setting.Readable -or $null -ne $Setting.Policy) { return }
  if (Test-LsaValueAccepted -Setting $Setting -Value $Setting.Local -Present $Setting.Present) { return }
  if (-not $RunState.explicitTarget -and $RunState.build -lt 22621) {
    Add-Finding -FindingList $RunState.findings -Code 'LSA-PPL-NeedsUefiLock' -Severity 'Medium' `
      -Message "$($Setting.Name) not set: before build 22621 LSA protection needs the UEFI lock. Set TargetRunAsPPL = 1 in the configuration to accept it."
    return
  }
  Set-LsaValue -RunState $RunState -Setting $Setting
}

function Invoke-LsaRemediation {
  param([hashtable]$RunState)
  if ($RunState.blocked) { return }
  # A lock that exists is kept by the firmware, whatever the registry says afterwards.
  if (@($RunState.settings | Where-Object { $_.Local -eq 1 -and $_.Target -ne 1 -and 1 -notin $_.Accept }).Count) {
    Add-Finding -FindingList $RunState.findings -Code 'LSA-UEFI-Lock-Note' -Severity 'Low' -Message 'LSA protection was set with the UEFI lock; the lock stays active whatever the registry says.'
  }
  foreach ($setting in $RunState.settings) { Invoke-LsaSettingRemediation -RunState $RunState -Setting $setting }
}
