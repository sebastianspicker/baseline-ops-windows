#requires -version 5.1
<#
.SYNOPSIS
  Provides private LAPS hygiene phases.
.DESCRIPTION
  Preserves policy precedence, rotation decisions, diagnostics, and result reporting for the public capability.
#>

function Test-LapsConfigType {
  param($Value, $Like)
  if ($Like -is [bool]) { return ($Value -is [bool]) }
  return ($Value -is [int] -or $Value -is [long])
}
function Merge-LapsConfigSection {
  param($Base, $Override, [string]$Section)
  $given = $Override.PSObject.Properties[$Section]
  if (-not $given) { return }
  if ($given.Value -isnot [System.Management.Automation.PSCustomObject]) { throw "Configuration file cannot be used: $Section must be an object." }
  foreach ($key in @($Base.$Section.PSObject.Properties.Name)) {
    $entry = $given.Value.PSObject.Properties[$key]
    if (-not $entry) { continue }
    if (-not (Test-LapsConfigType -Value $entry.Value -Like $Base.$Section.$key)) { throw "Configuration file cannot be used: $Section.$key has the wrong type." }
    $Base.$Section.$key = $entry.Value
  }
}
function Merge-ConfigObject {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Base,
    [Parameter(Mandatory)]$Override
  )
  foreach ($section in 'EventLog', 'PolicyDefaults', 'Remediation', 'Console') {
    Merge-LapsConfigSection -Base $Base -Override $Override -Section $section
  }
  return $Base
}
function Get-LapsIgnoredConfigKey {
  param($Override)
  # A file must not choose event source names or folders that an elevated run writes to.
  foreach ($name in 'EventLog.Source', 'EventLog.LogName', 'Remediation.DiagnosticsFolder') {
    $section, $key = $name -split '\.'
    $given = $Override.PSObject.Properties[$section]
    if ($given -and $given.Value.PSObject.Properties[$key]) { $name }
  }
}
# --------------------------- Formatted Console Helpers --------------------------------
# Never type UI parameters as [bool]; accept anything and normalize internally.
function ConvertTo-BoolSafe {
  [CmdletBinding()]
  param([AllowNull()]$Value, [bool]$Default = $false)
  if ($null -eq $Value) {
    return $Default
  }
  if ($Value -is [bool]) {
    return [bool]$Value
  }
  if ($Value -is [int] -or $Value -is [long]) {
    return ([int]$Value -ne 0)
  }
  $s = [string]$Value
  if ([string]::IsNullOrWhiteSpace($s)) {
    return $Default
  }
  return ConvertTo-LapsTextBool -Value $s -Default $Default
}
function Get-StyleForOk {
  param([AllowNull()]$Ok)
  if (ConvertTo-BoolSafe -Value $Ok -Default $false) {
    return 'Good'
  }
  return 'Bad'
}
function Get-StyleForBool {
  param([AllowNull()]$Value)
  if (ConvertTo-BoolSafe -Value $Value -Default $false) {
    return 'Good'
  }
  return 'Dim'
}
# --------------------------- Event Log Helpers -------------------------------------
function Try-WriteHealthEvent {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][bool]$Enabled,
    [Parameter(Mandatory)][int]$Id,
    [Parameter(Mandatory)][string]$Msg,
    [ValidateSet('Information', 'Warning', 'Error')]
    [string]$Level = 'Information',
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$LogName
  )
  if (-not $Enabled) {
    return $false
  }
  return (Write-HealthEvent -LogName $LogName -Source $Source -Level $Level -Id $Id -Message $Msg -PassThru)
}
# --------------------------- Core Helpers ------------------------------------------
function To-Iso {
  param($dt)
  if ($null -eq $dt) {
    return $null
  }
  try {
    return (Get-Date $dt).ToString('s')
  }
  catch {
    return [string]$dt
  }
}
function Get-RegistryPropertiesCount {
  param($obj)
  if (-not $obj) {
    return 0
  }
  $skip = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')
  return @($obj.PSObject.Properties.Name | Where-Object { $_ -notin $skip }).Count
}

. (Join-Path $PSScriptRoot '02-LAPS-Hygiene.observations.ps1')
. (Join-Path $PSScriptRoot '02-LAPS-Hygiene.runtime.ps1')
. (Join-Path $PSScriptRoot '02-LAPS-Hygiene.presentation.ps1')
